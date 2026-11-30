//! Zero-knowledge query policy.
//!
//! With `ZkMode::Enabled` the engine permits only aggregate-shaped results.
//! The check inspects the DataFusion logical plan, not the SQL text, and is
//! an allowlist: one `Aggregate` over one scan of a dataset table, wrapped
//! in projections, filters, sorts, limits, and aliases. Below the aggregate
//! only filters and column renames may appear, so it reads every matching
//! row. Joins, set operations, windows, grouping sets (`ROLLUP`, `CUBE`,
//! `GROUPING SETS`), sorts or limits below the aggregate, `DISTINCT`,
//! `VALUES`, table functions (`generate_series`, `range`), subquery
//! expressions, and aggregates that return member values
//! (`min`, `max`, `array_agg`, `string_agg`, `first_value`, …) are refused
//! rather than analysed. Grouping sets put subtotal rows beside group rows,
//! so one result could be differenced to recover a suppressed cohort; `min`
//! and `max` return one row's value however large the cohort (ADR 0015).
//! `SUM` and `AVG` take no `DISTINCT`: the p% rule ([`crate::dominance`])
//! weighs each row as one contribution, not each distinct value. The
//! `COUNT(*) AS n` and minimum-cohort gates in [`crate::disclosure`] and
//! the p% rule apply on top of this one.
//!
//! [`expressions_cannot_fail`] adds a third check on the analyzed plan:
//! every expression must be one that cannot fail at runtime, so a query's
//! outcome (error or result) never depends on rows that suppression would
//! hide (ADR 0011).
//!
//! A refusal names its reason ([`PlanRefusal`]), the first construct the
//! gate refuses as it walks the plan from the top. The plan follows from
//! the SQL and the table's schema alone, so a reason describes the query,
//! never the data.
//!
//! It bounds what leaves the enclave; it complements, not replaces,
//! attestation and envelope encryption.

use std::fmt;
use std::sync::Arc;

use arrow::array::{RecordBatch, RecordBatchOptions};
use arrow::datatypes::{DataType, Schema};
use datafusion::common::tree_node::{TreeNode, TreeNodeRecursion};
use datafusion::common::{DFSchema, ScalarValue};
use datafusion::datasource::source_as_provider;
use datafusion::logical_expr::execution_props::ExecutionProps;
use datafusion::logical_expr::expr::{AggregateFunction, Cast};
use datafusion::logical_expr::physical_planning_context::PhysicalPlanningContext;
use datafusion::logical_expr::{
    BinaryExpr, Expr, ExprSchemable, JoinType, LogicalPlan, Operator, TableScan,
};
use datafusion::physical_expr::create_physical_expr;

/// Aggregates that return one summary value per group. Not `min` or `max`:
/// each returns one row's value, whatever the cohort size (ADR 0015).
pub const PERMITTED_AGGREGATES: &[&str] = &["count", "sum", "avg"];

/// Why the gate refused a plan ([`crate::QueryError::ZkPolicy`]). Each is a
/// construct of the query, named by a stable code ([`as_str`](Self::as_str))
/// that the API returns as the refusal's `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanRefusal {
    /// The result is not an aggregate: its rows would be the table's.
    NoAggregate,
    /// The query reads no dataset table: no `FROM`, a `VALUES` list, or a
    /// table function such as `generate_series`, whose rows the query makes
    /// itself.
    NoTable,
    Join,
    /// `UNION`, `INTERSECT` or `EXCEPT`. `INTERSECT` and `EXCEPT` are
    /// planned as semi and anti joins, so those joins are this too.
    SetOperation,
    Window,
    /// `SELECT DISTINCT`.
    Distinct,
    /// A scalar subquery, `IN (SELECT …)` or `EXISTS`.
    Subquery,
    /// `ROLLUP`, `CUBE` or `GROUPING SETS`.
    GroupingSets,
    /// An aggregate below the aggregate.
    NestedAggregate,
    /// An operator that makes rows of its own: `UNNEST` or a recursive
    /// query.
    RowGenerating,
    /// `LIMIT`, `OFFSET` or `ORDER BY` below the aggregate, which picks rows
    /// by position.
    LimitBelowAggregate,
    /// Below the aggregate, a column that is computed rather than selected
    /// or renamed.
    ComputedBelowAggregate,
    /// An aggregate whose argument is not a plain column or a literal.
    ComputedArgument,
    /// An aggregate other than `COUNT`, `SUM` and `AVG`.
    AggregateNotPermitted,
    /// An aggregate with `FILTER (WHERE …)`.
    AggregateFilter,
    /// An aggregate with `ORDER BY` among its arguments.
    AggregateOrderBy,
    /// `SUM` or `AVG` with `DISTINCT`.
    AggregateDistinct,
    /// `SUM` or `AVG` over an interval, which has no magnitude for the p%
    /// rule to weigh.
    SumOfInterval,
    /// An expression that can fail at runtime (ADR 0011).
    ExpressionMayFail,
    /// Any other operator, such as `EXPLAIN` or `DESCRIBE`.
    OperatorNotPermitted,
}

impl PlanRefusal {
    /// Every reason, in the order of [`as_str`](Self::as_str)'s table.
    pub const ALL: &[PlanRefusal] = &[
        Self::NoAggregate,
        Self::NoTable,
        Self::Join,
        Self::SetOperation,
        Self::Window,
        Self::Distinct,
        Self::Subquery,
        Self::GroupingSets,
        Self::NestedAggregate,
        Self::RowGenerating,
        Self::LimitBelowAggregate,
        Self::ComputedBelowAggregate,
        Self::ComputedArgument,
        Self::AggregateNotPermitted,
        Self::AggregateFilter,
        Self::AggregateOrderBy,
        Self::AggregateDistinct,
        Self::SumOfInterval,
        Self::ExpressionMayFail,
        Self::OperatorNotPermitted,
    ];

    /// The stable code for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoAggregate => "no_aggregate",
            Self::NoTable => "no_table",
            Self::Join => "join",
            Self::SetOperation => "set_operation",
            Self::Window => "window",
            Self::Distinct => "distinct",
            Self::Subquery => "subquery",
            Self::GroupingSets => "grouping_sets",
            Self::NestedAggregate => "nested_aggregate",
            Self::RowGenerating => "row_generating",
            Self::LimitBelowAggregate => "limit_below_aggregate",
            Self::ComputedBelowAggregate => "computed_below_aggregate",
            Self::ComputedArgument => "computed_argument",
            Self::AggregateNotPermitted => "aggregate_not_permitted",
            Self::AggregateFilter => "aggregate_filter",
            Self::AggregateOrderBy => "aggregate_order_by",
            Self::AggregateDistinct => "aggregate_distinct",
            Self::SumOfInterval => "sum_of_interval",
            Self::ExpressionMayFail => "expression_may_fail",
            Self::OperatorNotPermitted => "operator_not_permitted",
        }
    }

    /// A fixed message for the caller. It names the construct, never a
    /// value from the query or the data.
    pub fn message(self) -> &'static str {
        match self {
            Self::NoAggregate => "the query must aggregate: row-level results are not permitted",
            Self::NoTable => "the query must read the dataset's table",
            Self::Join => "joins are not permitted",
            Self::SetOperation => "UNION, INTERSECT and EXCEPT are not permitted",
            Self::Window => "window functions are not permitted",
            Self::Distinct => "SELECT DISTINCT is not permitted; group with GROUP BY instead",
            Self::Subquery => {
                "subquery expressions (scalar subqueries, IN and EXISTS) are not permitted"
            }
            Self::GroupingSets => "ROLLUP, CUBE and GROUPING SETS are not permitted",
            Self::NestedAggregate => "an aggregate over another aggregate is not permitted",
            Self::RowGenerating => {
                "operators that generate rows (UNNEST, recursive queries) are not permitted"
            }
            Self::LimitBelowAggregate => {
                "LIMIT, OFFSET and ORDER BY are not permitted below the aggregate"
            }
            Self::ComputedBelowAggregate => {
                "below the aggregate, a subquery may only select and rename columns"
            }
            Self::ComputedArgument => "aggregate arguments must be plain columns",
            Self::AggregateNotPermitted => "only COUNT, SUM and AVG are permitted",
            Self::AggregateFilter => "FILTER on an aggregate is not permitted",
            Self::AggregateOrderBy => "ORDER BY inside an aggregate is not permitted",
            Self::AggregateDistinct => "SUM and AVG do not take DISTINCT",
            Self::SumOfInterval => "SUM and AVG of an interval are not permitted",
            Self::ExpressionMayFail => {
                "an expression in the query could fail on some rows and is not permitted"
            }
            Self::OperatorNotPermitted => "the query uses an operator that is not permitted",
        }
    }
}

impl fmt::Display for PlanRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// `Ok` when the plan's output is a single permitted aggregation over whole
/// table columns, so no raw value can reach the result. Otherwise the first
/// construct refused, walking down from the top of the plan.
pub fn is_aggregate_only(plan: &LogicalPlan) -> Result<(), PlanRefusal> {
    if has_subqueries(plan) {
        return Err(PlanRefusal::Subquery);
    }
    match plan {
        LogicalPlan::Aggregate(aggregate) => {
            if aggregate.group_expr.iter().any(is_grouping_set) {
                return Err(PlanRefusal::GroupingSets);
            }
            aggregate
                .aggr_expr
                .iter()
                .try_for_each(permitted_aggregate)?;
            rows_reach_unchanged(&aggregate.input)
        }
        LogicalPlan::Projection(_)
        | LogicalPlan::Filter(_)
        | LogicalPlan::Sort(_)
        | LogicalPlan::Limit(_)
        | LogicalPlan::SubqueryAlias(_) => single_input(plan)
            .ok_or(PlanRefusal::OperatorNotPermitted)
            .and_then(is_aggregate_only),
        // No aggregate above the table: its rows would be the result.
        LogicalPlan::TableScan(_) => Err(PlanRefusal::NoAggregate),
        other => Err(refused_operator(other)),
    }
}

/// Longest `LIKE`/`ILIKE` pattern, in characters. Arrow compiles a pattern
/// to a regex when a row reaches it, and a longer one can exceed the regex
/// size limit, failing only for some data.
pub const MAX_LIKE_PATTERN_CHARS: usize = 1000;

/// Scalar functions that cannot fail on any input.
const TOTAL_FUNCTIONS: &[&str] = &["coalesce", "nullif", "lower", "upper"];

/// True when no expression in the analyzed (type-coerced) plan can fail at
/// runtime. It must see the analyzed plan: coercion inserts casts, such as
/// a string to an integer, that fail on some values. Unknown expression
/// kinds count as able to fail.
pub fn expressions_cannot_fail(analyzed: &LogicalPlan) -> bool {
    let may_fail = analyzed.exists(|node| {
        let schema = match node.inputs()[..] {
            [input] => input.schema(),
            _ => node.schema(),
        };
        Ok(!node
            .expressions()
            .iter()
            .all(|expr| expr_cannot_fail(expr, schema)))
    });
    matches!(may_fail, Ok(false))
}

fn expr_cannot_fail(expr: &Expr, schema: &DFSchema) -> bool {
    matches!(
        expr.exists(|e| Ok(!node_cannot_fail(e, schema) || !constant_evaluates(e))),
        Ok(false)
    )
}

/// A subtree without columns runs as a scalar, which can fail where the
/// same operation on a column wraps (negating `i64::MIN`). Evaluate it here,
/// so whether it fails cannot depend on the data.
fn constant_evaluates(expr: &Expr) -> bool {
    if matches!(expr, Expr::Literal(..)) || !expr.column_refs().is_empty() {
        return true;
    }
    match expr.exists(|e| Ok(matches!(e, Expr::AggregateFunction(_)))) {
        Ok(true) => return true,
        Ok(false) => {}
        Err(_) => return false,
    }
    let Ok(physical) = create_physical_expr(
        expr,
        &DFSchema::empty(),
        &ExecutionProps::new(),
        &PhysicalPlanningContext::default(),
    ) else {
        return false;
    };
    let options = RecordBatchOptions::new().with_row_count(Some(1));
    RecordBatch::try_new_with_options(Arc::new(Schema::empty()), vec![], &options)
        .is_ok_and(|batch| physical.evaluate(&batch).is_ok())
}

/// The rule for one expression node; its children are checked separately.
fn node_cannot_fail(expr: &Expr, schema: &DFSchema) -> bool {
    match expr {
        Expr::Alias(_)
        | Expr::Column(_)
        | Expr::Literal(..)
        | Expr::Not(_)
        | Expr::IsNull(_)
        | Expr::IsNotNull(_)
        | Expr::IsTrue(_)
        | Expr::IsFalse(_)
        | Expr::IsUnknown(_)
        | Expr::IsNotTrue(_)
        | Expr::IsNotFalse(_)
        | Expr::IsNotUnknown(_)
        | Expr::Between(_)
        | Expr::Case(_)
        | Expr::TryCast(_)
        // Its arguments are plain columns or literals (`is_permitted_aggregate`).
        | Expr::AggregateFunction(_) => true,
        Expr::BinaryExpr(binary) => binary_cannot_fail(binary, schema),
        // Integer minus wraps on a column but fails on a constant `i64::MIN`,
        // and projection merging can turn one into the other. `0 - x` wraps on both.
        Expr::Negative(inner) => type_of(inner, schema) == Some(DataType::Float64),
        Expr::Like(like) => like_pattern_cannot_fail(&like.pattern),
        Expr::InList(in_list) => in_list.list.iter().all(|item| match item {
            Expr::Literal(..) => true,
            Expr::Cast(cast) => matches!(*cast.expr, Expr::Literal(..)) && cast_cannot_fail(cast, schema),
            _ => false,
        }),
        Expr::Cast(cast) => cast_cannot_fail(cast, schema),
        Expr::ScalarFunction(function) => TOTAL_FUNCTIONS.contains(&function.name()),
        _ => false,
    }
}

fn binary_cannot_fail(binary: &BinaryExpr, schema: &DFSchema) -> bool {
    use Operator::*;
    let left = type_of(&binary.left, schema);
    let right = type_of(&binary.right, schema);
    match binary.op {
        Eq | NotEq | Lt | LtEq | Gt | GtEq | And | Or | IsDistinctFrom | IsNotDistinctFrom
        | StringConcat => true,
        // Integer arithmetic wraps and float arithmetic follows IEEE 754.
        Plus | Minus | Multiply => left == right && is_wrapping_number(left.as_ref()),
        Divide | Modulo => match (left, right) {
            (Some(DataType::Float64), Some(DataType::Float64)) => true,
            (Some(DataType::Int64), Some(DataType::Int64)) => is_safe_int_divisor(&binary.right),
            _ => false,
        },
        _ => false,
    }
}

/// A string literal, possibly cast to the column's string type, no longer
/// than [`MAX_LIKE_PATTERN_CHARS`].
fn like_pattern_cannot_fail(pattern: &Expr) -> bool {
    let literal = match pattern {
        Expr::Cast(cast) => cast.expr.as_ref(),
        other => other,
    };
    match literal {
        Expr::Literal(value, _) => value
            .try_as_str()
            .is_some_and(|s| s.is_none_or(|s| s.chars().count() <= MAX_LIKE_PATTERN_CHARS)),
        _ => false,
    }
}

/// A cast of a literal is a constant, checked by [`constant_evaluates`]; a
/// column only by a conversion that accepts every value.
fn cast_cannot_fail(cast: &Cast, schema: &DFSchema) -> bool {
    let to = cast.field.data_type();
    if matches!(cast.expr.as_ref(), Expr::Literal(..)) {
        return true;
    }
    let Some(from) = type_of(&cast.expr, schema) else {
        return false;
    };
    from == *to
        || (from == DataType::Int64 && *to == DataType::Float64)
        || (is_string(to)
            && (is_string(&from)
                || matches!(
                    from,
                    DataType::Boolean | DataType::Int64 | DataType::Float64
                )))
}

/// `i64::MIN / -1` overflows, and zero divides by zero.
fn is_safe_int_divisor(expr: &Expr) -> bool {
    matches!(expr, Expr::Literal(ScalarValue::Int64(Some(v)), _) if *v != 0 && *v != -1)
}

fn is_wrapping_number(data_type: Option<&DataType>) -> bool {
    matches!(data_type, Some(DataType::Int64 | DataType::Float64))
}

fn is_string(data_type: &DataType) -> bool {
    matches!(
        data_type,
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
    )
}

fn type_of(expr: &Expr, schema: &DFSchema) -> Option<DataType> {
    expr.get_type(schema).ok()
}

/// Below the aggregate every row reaches it unchanged: filters may drop
/// rows, projections may only rename columns, and nothing may add rows or
/// pick rows by position (no sort or limit).
fn rows_reach_unchanged(plan: &LogicalPlan) -> Result<(), PlanRefusal> {
    if has_subqueries(plan) {
        return Err(PlanRefusal::Subquery);
    }
    match plan {
        LogicalPlan::TableScan(scan) if is_dataset_scan(scan) => Ok(()),
        LogicalPlan::TableScan(_) => Err(PlanRefusal::NoTable),
        LogicalPlan::Projection(projection) => {
            if !projection.expr.iter().all(is_column) {
                return Err(PlanRefusal::ComputedBelowAggregate);
            }
            rows_reach_unchanged(&projection.input)
        }
        LogicalPlan::Filter(_) | LogicalPlan::SubqueryAlias(_) => single_input(plan)
            .ok_or(PlanRefusal::OperatorNotPermitted)
            .and_then(rows_reach_unchanged),
        LogicalPlan::Aggregate(_) => Err(PlanRefusal::NestedAggregate),
        LogicalPlan::Sort(_) | LogicalPlan::Limit(_) => Err(PlanRefusal::LimitBelowAggregate),
        other => Err(refused_operator(other)),
    }
}

/// Whether `scan` reads a table that a `QueryScope` registered, a steward's
/// decrypted dataset (`ParquetTable`). A table function such as
/// `generate_series` or `range` is planned as a table scan too, of rows the
/// query makes itself, and so would any other provider a session held.
fn is_dataset_scan(scan: &TableScan) -> bool {
    source_as_provider(&scan.source).is_ok_and(|provider| provider.is::<crate::ParquetTable>())
}

/// The reason for an operator the gate admits nowhere.
fn refused_operator(plan: &LogicalPlan) -> PlanRefusal {
    match plan {
        LogicalPlan::EmptyRelation(_) | LogicalPlan::Values(_) => PlanRefusal::NoTable,
        LogicalPlan::Join(join) if is_semi_or_anti(join.join_type) => PlanRefusal::SetOperation,
        LogicalPlan::Join(_) => PlanRefusal::Join,
        LogicalPlan::Union(_) => PlanRefusal::SetOperation,
        // `UNION` without `ALL` is a distinct union.
        LogicalPlan::Distinct(distinct)
            if matches!(distinct.input().as_ref(), LogicalPlan::Union(_)) =>
        {
            PlanRefusal::SetOperation
        }
        LogicalPlan::Distinct(_) => PlanRefusal::Distinct,
        LogicalPlan::Window(_) => PlanRefusal::Window,
        LogicalPlan::Unnest(_) | LogicalPlan::RecursiveQuery(_) => PlanRefusal::RowGenerating,
        LogicalPlan::Subquery(_) => PlanRefusal::Subquery,
        _ => PlanRefusal::OperatorNotPermitted,
    }
}

/// How `INTERSECT` and `EXCEPT` are planned.
fn is_semi_or_anti(join_type: JoinType) -> bool {
    matches!(
        join_type,
        JoinType::LeftSemi | JoinType::LeftAnti | JoinType::RightSemi | JoinType::RightAnti
    )
}

/// `ROLLUP`, `CUBE` and `GROUPING SETS` group the same rows more than once.
fn is_grouping_set(expr: &Expr) -> bool {
    match expr {
        Expr::Alias(alias) => is_grouping_set(&alias.expr),
        Expr::GroupingSet(_) => true,
        _ => false,
    }
}

/// A permitted function over plain columns or literals, with no `FILTER`
/// or ordering, so it cannot be narrowed to a subset of its group, and no
/// `DISTINCT` on a sum or mean.
fn permitted_aggregate(expr: &Expr) -> Result<(), PlanRefusal> {
    let agg = aggregate_call(expr).ok_or(PlanRefusal::AggregateNotPermitted)?;
    if !PERMITTED_AGGREGATES.contains(&agg.func.name()) {
        Err(PlanRefusal::AggregateNotPermitted)
    } else if agg.params.distinct && crate::dominance::is_masked(agg) {
        Err(PlanRefusal::AggregateDistinct)
    } else if agg.params.filter.is_some() {
        Err(PlanRefusal::AggregateFilter)
    } else if !agg.params.order_by.is_empty() {
        Err(PlanRefusal::AggregateOrderBy)
    } else if !agg
        .params
        .args
        .iter()
        .all(|arg| is_column(arg) || is_non_null_literal(arg))
    {
        Err(PlanRefusal::ComputedArgument)
    } else {
        Ok(())
    }
}

fn single_input(plan: &LogicalPlan) -> Option<&LogicalPlan> {
    match plan.inputs()[..] {
        [input] => Some(input),
        _ => None,
    }
}

fn has_subqueries(plan: &LogicalPlan) -> bool {
    !matches!(
        plan.apply_subqueries(|_| Ok(TreeNodeRecursion::Stop)),
        Ok(TreeNodeRecursion::Continue)
    )
}

pub(crate) fn aggregate_call(expr: &Expr) -> Option<&AggregateFunction> {
    match expr {
        Expr::Alias(alias) => aggregate_call(&alias.expr),
        Expr::AggregateFunction(agg) => Some(agg),
        _ => None,
    }
}

fn is_column(expr: &Expr) -> bool {
    match expr {
        Expr::Alias(alias) => is_column(&alias.expr),
        Expr::Column(_) => true,
        _ => false,
    }
}

pub(crate) fn is_non_null_literal(expr: &Expr) -> bool {
    matches!(expr, Expr::Literal(value, _) if !value.is_null())
}
