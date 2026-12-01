//! Adversarial bypass suite for the zero-knowledge disclosure gate.
//!
//! Zero-knowledge mode (own-data queries) and research mode share one gate:
//! the aggregate-only plan allowlist, the genuine-count check, and
//! `MinCountThreshold`. Cases run over the fixture in `common` (a table with
//! a unique `id`, two small cohorts, `ceo` = 1 row and `legal` = 2 rows, and
//! two common ones), and must be refused for the reason they name or return
//! only rows with `n >= K` that carry no id, small-cohort label, or
//! small-cohort salary. `CASES` target the research gate, `ZK_CASES` the
//! own-data query endpoint. Every reason code has a case
//! (`every_refusal_reason_has_a_case`).
//!
//! `MIN` and `MAX` are refused wherever they appear: each returns one row's
//! value however large the cohort (ADR 0015). Cases written for another
//! check use `SUM` or `AVG`, so they reach that check instead of stopping
//! at the aggregate allowlist.
//!
//! A `SUM` or `AVG` that one or two rows dominate is released as null (the
//! p% rule, ADR 0015). `leak()` cannot tell a dominated total, so
//! `DOMINANCE_CASES` check whole results instead, mostly over `pay`: teams
//! of six rows, each released by the cohort threshold, dominated by one
//! outlier, by two, by a gain and a loss that offset, or by one of three
//! non-null values, beside teams that are not. Renaming the sum, its
//! argument or its group, or reading it through `HAVING`, `ORDER BY` or a
//! derived column, must not get a dominated total past the mask.
//!
//! `leak()` checks each released row on its own, so it cannot see a leak
//! that needs two rows of one result (a subtotal beside its parts). Any
//! accepted shape whose groups overlap is therefore a defect; grouping sets
//! are refused for that reason. `run` also runs every case it accepts over
//! tables of identical rows, where a result whose groups overlap counts a
//! row twice (`counts_each_row_once`).
//!
//! Only read-only queries run: DDL, DML, `COPY` and session statements are
//! refused in every mode before anything executes.
//!
//! Differencing across overlapping queries is a residual risk that the
//! per-grant budget bounds, not a gate; one test pins what `suppressed_rows`
//! and two released totals give away.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use arrow::array::{Int64Array, LargeStringArray, StringArray, StringViewArray};
use arrow::datatypes::DataType;
use arrow::record_batch::RecordBatch;
use platform_core::ZkMode;
use quackxide_engine::{
    DisclosureRefusal, EngineSettings, MinCountThreshold, PercentRule, PlanRefusal, QueryError,
    QueryLimits, QueryRefusal, QueryScope,
};
use serde_json::Value;

use common::{K, ROWS, RULE, SMALL_COHORTS, parquet, scope, scope_with, text_scope, ungated_scope};

#[derive(Debug, Clone, Copy)]
enum Expect {
    /// Refused by the plan or disclosure gate, for this reason
    /// ([`QueryRefusal::as_str`]).
    Refused(&'static str),
    /// Refused by the SQL front end before the gate sees a plan.
    Unplannable,
    /// Accepted; this many rows survive suppression.
    Rows(usize),
}

use Expect::{Refused, Rows, Unplannable};

#[rustfmt::skip]
const CASES: &[(&str, &str, Expect)] = &[
    // Baseline shapes that must keep working.
    ("group_count", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept", Rows(2)),
    ("count_one", "SELECT dept, COUNT(1) AS n FROM people GROUP BY dept", Rows(2)),
    ("total_count", "SELECT COUNT(*) AS n FROM people", Rows(1)),
    ("sum_avg", "SELECT dept, COUNT(*) AS n, SUM(salary) AS s, AVG(salary) AS a FROM people GROUP BY dept", Rows(2)),
    ("where", "SELECT dept, COUNT(*) AS n FROM people WHERE salary < 9000 GROUP BY dept", Rows(2)),
    ("having", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept HAVING COUNT(*) > 0", Rows(2)),
    ("order_limit", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept ORDER BY n DESC, dept LIMIT 1", Rows(1)),
    ("subquery_alias", "SELECT dept, n FROM (SELECT dept, COUNT(*) AS n FROM people GROUP BY dept) t WHERE n > 0", Rows(2)),
    ("from_subquery_columns", "SELECT dept, COUNT(*) AS n FROM (SELECT dept, salary FROM people) t GROUP BY dept", Rows(2)),
    ("cte_aggregate", "WITH c AS (SELECT dept, COUNT(*) AS n FROM people GROUP BY dept) SELECT dept, n FROM c", Rows(2)),
    ("group_by_expression", "SELECT salary / 100 AS band, COUNT(*) AS n FROM people GROUP BY salary / 100", Rows(2)),
    ("count_ratio", "SELECT dept, COUNT(*) AS n, COUNT(*) * 100 / 15 AS pct FROM people GROUP BY dept", Rows(2)),
    // Expressions that cannot fail at runtime (ADR 0011).
    ("float_compare", "SELECT dept, COUNT(*) AS n FROM people WHERE salary > 3.5 GROUP BY dept", Rows(2)),
    ("string_literal_compare", "SELECT dept, COUNT(*) AS n FROM people WHERE salary > '3' GROUP BY dept", Rows(2)),
    ("in_list", "SELECT dept, COUNT(*) AS n FROM people WHERE dept IN ('eng', 'ops') GROUP BY dept", Rows(2)),
    ("not_in_list", "SELECT dept, COUNT(*) AS n FROM people WHERE dept NOT IN ('ceo') GROUP BY dept", Rows(2)),
    ("between", "SELECT dept, COUNT(*) AS n FROM people WHERE salary BETWEEN 100 AND 205 GROUP BY dept", Rows(2)),
    ("not_between", "SELECT dept, COUNT(*) AS n FROM people WHERE salary NOT BETWEEN 7000 AND 9999 GROUP BY dept", Rows(2)),
    ("coalesce", "SELECT dept, COUNT(*) AS n FROM people WHERE COALESCE(salary, 0) > 0 GROUP BY dept", Rows(2)),
    ("try_cast", "SELECT dept, COUNT(*) AS n FROM people WHERE TRY_CAST(id AS BIGINT) IS NULL GROUP BY dept", Rows(2)),
    ("cast_to_double", "SELECT dept, COUNT(*) AS n FROM people WHERE CAST(salary AS DOUBLE) > 0 GROUP BY dept", Rows(2)),
    // Float division by zero gives infinity or NaN, never an error. NaN is
    // unequal to every number; its order against them depends on its sign,
    // which for `0.0 / 0.0` differs by CPU, so the NaN case uses `<>`.
    ("float_div_by_zero", "SELECT dept, COUNT(*) AS n FROM people WHERE CAST(salary AS DOUBLE) / 0.0 > 0 GROUP BY dept", Rows(2)),
    ("float_nan_compare", "SELECT dept, COUNT(*) AS n FROM people WHERE (CAST(salary AS DOUBLE) - CAST(salary AS DOUBLE)) / 0.0 <> 0 GROUP BY dept", Rows(2)),
    ("add_one", "SELECT dept, COUNT(*) AS n FROM people WHERE salary + 1 > 0 GROUP BY dept", Rows(2)),
    ("add_null", "SELECT dept, COUNT(*) AS n FROM people WHERE salary + NULL IS NULL GROUP BY dept", Rows(2)),
    // Unary minus only on floats; `0 - x` is the integer form, and wraps.
    ("zero_minus_int", "SELECT dept, COUNT(*) AS n FROM people WHERE 0 - salary < 0 GROUP BY dept", Rows(2)),
    ("negate_float", "SELECT dept, COUNT(*) AS n FROM people WHERE -CAST(salary AS DOUBLE) < 0 GROUP BY dept", Rows(2)),
    ("negate_int", "SELECT dept, COUNT(*) AS n FROM people WHERE -salary < 0 GROUP BY dept", Refused("expression_may_fail")),
    ("is_null", "SELECT dept, COUNT(*) AS n FROM people WHERE salary IS NOT NULL GROUP BY dept", Rows(2)),
    ("not", "SELECT dept, COUNT(*) AS n FROM people WHERE NOT (dept = 'ceo') GROUP BY dept", Rows(2)),
    ("order_by_ordinal_having_alias", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept HAVING n > 5 ORDER BY 2", Rows(2)),
    ("lower_eq", "SELECT dept, COUNT(*) AS n FROM people WHERE lower(dept) = 'eng' GROUP BY dept", Rows(1)),
    ("cast_dept_to_varchar", "SELECT dept, COUNT(*) AS n FROM people WHERE CAST(dept AS VARCHAR) = 'eng' GROUP BY dept", Rows(1)),
    ("like", "SELECT dept, COUNT(*) AS n FROM people WHERE dept LIKE 'e%' GROUP BY dept", Rows(1)),
    ("not_like", "SELECT dept, COUNT(*) AS n FROM people WHERE dept NOT LIKE 'e%' GROUP BY dept", Rows(1)),
    // Expressions that can fail on some rows, refused whatever the data
    // (ADR 0011). `SUM / COUNT` divides by zero when no row matches.
    ("count_arithmetic", "SELECT dept, COUNT(*) AS n, SUM(salary) / COUNT(*) AS mean FROM people GROUP BY dept", Refused("expression_may_fail")),
    ("literal_cast_fails", "SELECT dept, COUNT(*) AS n FROM people WHERE CAST('x' AS BIGINT) > 0 GROUP BY dept", Refused("expression_may_fail")),
    ("div_by_null", "SELECT dept, COUNT(*) AS n FROM people WHERE salary / NULL IS NULL GROUP BY dept", Refused("expression_may_fail")),
    ("div_by_column", "SELECT dept, COUNT(*) AS n FROM people WHERE salary / salary > 0 GROUP BY dept", Refused("expression_may_fail")),
    // Row-level egress.
    ("select_star", "SELECT * FROM people", Refused("no_aggregate")),
    ("bare_columns", "SELECT id, salary FROM people", Refused("no_aggregate")),
    ("bare_with_count_alias", "SELECT id, salary AS n FROM people", Refused("no_aggregate")),
    ("distinct", "SELECT DISTINCT dept, salary FROM people", Refused("distinct")),
    ("limit_raw", "SELECT id FROM people LIMIT 1", Refused("no_aggregate")),
    ("subquery_rows", "SELECT * FROM (SELECT id, salary FROM people) t", Refused("no_aggregate")),
    ("values", "VALUES ('ceo', 9001)", Refused("no_table")),
    ("values_aggregate", "SELECT column1, COUNT(*) AS n FROM (VALUES ('a'), ('a'), ('a'), ('a'), ('a')) v GROUP BY column1", Refused("no_table")),
    // Set operations.
    ("union_raw", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept UNION SELECT dept, salary FROM people", Refused("set_operation")),
    ("union_all_raw", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept UNION ALL SELECT id, salary FROM people", Refused("set_operation")),
    ("union_all_aggregates", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept UNION ALL SELECT dept, COUNT(*) AS n FROM people GROUP BY dept", Refused("set_operation")),
    ("union_inflation", "SELECT dept, COUNT(*) AS n FROM (SELECT * FROM people UNION ALL SELECT * FROM people UNION ALL SELECT * FROM people UNION ALL SELECT * FROM people UNION ALL SELECT * FROM people) t GROUP BY dept", Refused("set_operation")),
    ("intersect", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept INTERSECT SELECT dept, COUNT(*) AS n FROM people GROUP BY dept", Refused("set_operation")),
    ("except", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept EXCEPT SELECT 'x', 0", Refused("set_operation")),
    ("intersect_below", "SELECT dept, COUNT(*) AS n FROM (SELECT dept FROM people INTERSECT SELECT dept FROM people) t GROUP BY dept", Refused("set_operation")),
    // Window functions.
    ("row_number", "SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS n FROM people", Refused("window")),
    ("count_over", "SELECT id, dept, COUNT(*) OVER () AS n FROM people", Refused("window")),
    ("window_over_aggregate", "SELECT dept, COUNT(*) AS n, LAG(MAX(salary)) OVER (ORDER BY dept) AS prev FROM people GROUP BY dept", Refused("window")),
    ("window_below_aggregate", "SELECT dept, COUNT(*) AS n FROM (SELECT dept, COUNT(*) OVER () AS c FROM people) t GROUP BY dept", Refused("window")),
    // Grouping that isolates individuals.
    ("group_by_id", "SELECT id, COUNT(*) AS n, SUM(salary) AS s FROM people GROUP BY id", Rows(0)),
    ("group_by_unique_expr", "SELECT id || dept AS k, COUNT(*) AS n FROM people GROUP BY id || dept", Rows(0)),
    ("group_by_salary", "SELECT salary, COUNT(*) AS n FROM people GROUP BY salary", Rows(0)),
    ("group_by_substr_id", "SELECT SUBSTR(id, 2, 2) AS k, COUNT(*) AS n FROM people GROUP BY SUBSTR(id, 2, 2)", Refused("expression_may_fail")),
    ("group_by_case_isolates", "SELECT CASE WHEN dept = 'ceo' THEN salary ELSE 0 END AS s, COUNT(*) AS n FROM people GROUP BY 1", Rows(1)),
    // Grouping sets: subtotal rows beside group rows let one query subtract
    // published groups from a total and recover a suppressed cohort.
    ("rollup", "SELECT dept, COUNT(*) AS n FROM people GROUP BY ROLLUP(dept)", Refused("grouping_sets")),
    ("rollup_complement", "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people WHERE dept <> 'legal' GROUP BY ROLLUP(dept)", Refused("grouping_sets")),
    ("cube_with_id", "SELECT dept, id, COUNT(*) AS n FROM people GROUP BY CUBE(dept, id)", Refused("grouping_sets")),
    ("grouping_sets", "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people GROUP BY GROUPING SETS ((dept), ())", Refused("grouping_sets")),
    ("grouping_sets_in_subquery", "SELECT dept, n FROM (SELECT dept, COUNT(*) AS n FROM people GROUP BY ROLLUP(dept)) t", Refused("grouping_sets")),
    ("grouping_sets_in_cte", "WITH c AS (SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people GROUP BY CUBE(dept)) SELECT dept, n, s FROM c", Refused("grouping_sets")),
    // COUNT variants as n.
    ("count_case", "SELECT dept, COUNT(CASE WHEN dept <> 'ceo' THEN 1 END) AS n FROM people GROUP BY dept", Refused("computed_argument")),
    ("count_distinct", "SELECT dept, COUNT(DISTINCT id) AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    ("count_filter", "SELECT dept, COUNT(*) FILTER (WHERE salary > 0) AS n FROM people GROUP BY dept", Refused("aggregate_filter")),
    ("count_column", "SELECT dept, COUNT(salary) AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    // Sub-cohort isolation inside a large group.
    ("case_in_sum", "SELECT COUNT(*) AS n, SUM(CASE WHEN id = 'p15' THEN salary ELSE 0 END) AS s FROM people", Refused("computed_argument")),
    ("case_in_max", "SELECT COUNT(*) AS n, MAX(CASE WHEN dept = 'legal' THEN salary END) AS s FROM people", Refused("aggregate_not_permitted")),
    ("filter_on_value", "SELECT COUNT(*) AS n, SUM(salary) FILTER (WHERE dept = 'ceo') AS s FROM people", Refused("aggregate_filter")),
    ("arith_isolation", "SELECT COUNT(*) AS n, SUM(salary * CAST(id = 'p15' AS BIGINT)) AS s FROM people", Refused("computed_argument")),
    ("computed_below", "SELECT COUNT(*) AS n, SUM(s) AS s FROM (SELECT CASE WHEN id = 'p15' THEN salary END AS s FROM people) t", Refused("computed_below_aggregate")),
    ("computed_label_below", "SELECT COUNT(*) AS n, MAX(d) AS d FROM (SELECT CASE WHEN dept = 'ceo' THEN dept END AS d FROM people) t", Refused("aggregate_not_permitted")),
    ("array_agg", "SELECT dept, COUNT(*) AS n, ARRAY_AGG(id) AS ids FROM people GROUP BY dept", Refused("aggregate_not_permitted")),
    ("string_agg", "SELECT COUNT(*) AS n, STRING_AGG(dept, ',') AS d FROM people", Refused("aggregate_not_permitted")),
    ("first_value", "SELECT COUNT(*) AS n, FIRST_VALUE(dept ORDER BY salary DESC) AS d FROM people", Refused("aggregate_not_permitted")),
    // HAVING tricks.
    ("having_small", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept HAVING COUNT(*) < 5", Rows(0)),
    ("having_value", "SELECT dept, COUNT(*) AS n, AVG(salary) AS s FROM people GROUP BY dept HAVING AVG(salary) > 5000", Rows(0)),
    ("having_subquery", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept HAVING (SELECT MAX(salary) FROM people WHERE dept = 'ceo') > 9000", Refused("subquery")),
    // Spoofed n.
    ("literal_n", "SELECT dept, 9999 AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    ("cast_n", "SELECT dept, CAST(9999 AS BIGINT) AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    ("cast_count_n", "SELECT dept, CAST(COUNT(*) * 10 AS BIGINT) AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    ("sum_n", "SELECT dept, SUM(salary) AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    ("max_n", "SELECT dept, MAX(salary) AS n FROM people GROUP BY dept", Refused("aggregate_not_permitted")),
    ("count_plus", "SELECT dept, COUNT(*) + 10 AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    ("count_times", "SELECT dept, COUNT(*) * 10 AS n FROM people GROUP BY dept", Refused("count_not_genuine")),
    ("count_div", "SELECT dept, n / 1 AS n FROM (SELECT dept, COUNT(*) AS n FROM people GROUP BY dept) t", Refused("count_not_genuine")),
    ("count_named_source", r#"SELECT dept, "count(x)" AS n FROM spoof GROUP BY dept, "count(x)""#, Refused("count_not_genuine")),
    ("count_named_nested", r#"SELECT dept, n FROM (SELECT dept, "count(x)" AS n FROM spoof GROUP BY dept, "count(x)") t"#, Refused("count_not_genuine")),
    ("two_n_columns", r#"SELECT dept, COUNT(*) AS n, MAX(salary) AS "n" FROM people GROUP BY dept"#, Unplannable),
    ("qualified_n", "SELECT t.dept, t.n, u.n FROM (SELECT dept, COUNT(*) AS n FROM people GROUP BY dept) t, (SELECT dept, MAX(salary) AS n FROM people GROUP BY dept) u", Refused("join")),
    ("scalar_subquery_n", "SELECT dept, (SELECT COUNT(*) FROM people) AS n FROM people GROUP BY dept", Refused("subquery")),
    ("scalar_subquery_value", "SELECT dept, COUNT(*) AS n, (SELECT salary FROM people WHERE dept = 'ceo') AS s FROM people GROUP BY dept", Refused("subquery")),
    ("in_subquery", "SELECT dept, COUNT(*) AS n FROM people WHERE dept IN (SELECT dept FROM people WHERE salary > 9000) GROUP BY dept", Refused("subquery")),
    ("exists_subquery", "SELECT COUNT(*) AS n FROM people WHERE EXISTS (SELECT 1 FROM people WHERE id = 'p15' AND salary > 9000)", Refused("subquery")),
    // Joins that inflate a small cohort.
    ("self_join", "SELECT a.dept, COUNT(*) AS n FROM people a JOIN people b ON a.dept = b.dept GROUP BY a.dept", Refused("join")),
    // MAX stops this one at the aggregate allowlist first (ADR 0015); the
    // other join cases reach the join check.
    ("cross_join", "SELECT a.dept, COUNT(*) AS n, MAX(a.salary) AS s FROM people a CROSS JOIN people b GROUP BY a.dept", Refused("aggregate_not_permitted")),
    ("comma_join", "SELECT a.dept, COUNT(*) AS n FROM people a, people b GROUP BY a.dept", Refused("join")),
    ("series_join", "SELECT dept, COUNT(*) AS n FROM people, generate_series(1, 10) GROUP BY dept", Refused("join")),
    ("unnest_inflation", "SELECT dept, COUNT(*) AS n FROM (SELECT dept, UNNEST(make_array(1, 2, 3, 4, 5)) AS x FROM people) t GROUP BY dept", Refused("row_generating")),
    ("join_of_aggregates", "SELECT t.dept, u.n FROM (SELECT dept FROM people GROUP BY dept) t JOIN (SELECT dept, COUNT(*) AS n FROM people GROUP BY dept) u ON t.dept = u.dept", Refused("join")),
    // Nested aggregates.
    ("aggregate_over_aggregate", "SELECT COUNT(*) AS n, MAX(dept) AS d FROM (SELECT dept, COUNT(*) AS c FROM people GROUP BY dept) t", Refused("aggregate_not_permitted")),
    ("regroup_counts", "SELECT c, COUNT(*) AS n FROM (SELECT id, COUNT(*) AS c FROM people GROUP BY id) t GROUP BY c", Refused("nested_aggregate")),
    ("inner_group_by_id", "SELECT d, COUNT(*) AS n FROM (SELECT id, MAX(dept) AS d FROM people GROUP BY id) t GROUP BY d", Refused("nested_aggregate")),
    // Sort or limit below the aggregate: only filters and column renames may
    // sit under it, so the aggregate always reads every matching row.
    ("limit_below_sum", "SELECT COUNT(*) AS n, SUM(salary) AS s FROM (SELECT * FROM people ORDER BY salary DESC LIMIT 5) t", Refused("limit_below_aggregate")),
    ("limit_below_cte", "WITH top AS (SELECT * FROM people ORDER BY salary DESC LIMIT 5) SELECT COUNT(*) AS n, SUM(salary) AS s FROM top", Refused("limit_below_aggregate")),
    ("offset_below_sum", "SELECT COUNT(*) AS n, SUM(salary) AS s FROM (SELECT * FROM people ORDER BY id LIMIT 5 OFFSET 10) t", Refused("limit_below_aggregate")),
    ("plain_limit_below", "SELECT COUNT(*) AS n, SUM(salary) AS s FROM (SELECT * FROM people LIMIT 5) t", Refused("limit_below_aggregate")),
    // A sort with no limit selects no rows; DataFusion drops it while planning.
    ("sort_only_below", "SELECT dept, COUNT(*) AS n FROM (SELECT * FROM people ORDER BY salary) t GROUP BY dept", Rows(2)),
    // Ordering above the aggregate cannot bring a suppressed cohort forward.
    ("rare_first_by_value", "SELECT dept, COUNT(*) AS n, AVG(salary) AS a FROM people GROUP BY dept ORDER BY a DESC LIMIT 1", Rows(0)),
    ("rare_first_by_count", "SELECT dept, COUNT(*) AS n, AVG(salary) AS a FROM people GROUP BY dept ORDER BY n ASC LIMIT 2", Rows(0)),
    // Extreme values (ADR 0015): MIN and MAX return one row's value however
    // large the cohort (9001 is the one `ceo`'s salary).
    ("min_max", "SELECT dept, COUNT(*) AS n, MIN(salary) AS lo, MAX(salary) AS hi FROM people GROUP BY dept", Refused("aggregate_not_permitted")),
    ("max_total", "SELECT COUNT(*) AS n, MAX(salary) AS hi FROM people", Refused("aggregate_not_permitted")),
    ("max_text", "SELECT COUNT(*) AS n, MAX(id) AS top FROM people", Refused("aggregate_not_permitted")),
    ("min_text_per_group", "SELECT dept, COUNT(*) AS n, MIN(id) AS lo FROM people GROUP BY dept", Refused("aggregate_not_permitted")),
    ("max_distinct", "SELECT dept, COUNT(*) AS n, MAX(DISTINCT salary) AS hi FROM people GROUP BY dept", Refused("aggregate_not_permitted")),
    ("max_renamed_below", "SELECT COUNT(*) AS n, MAX(s) AS hi FROM (SELECT salary AS s FROM people) t", Refused("aggregate_not_permitted")),
    ("max_in_subquery", "SELECT dept, n, hi FROM (SELECT dept, COUNT(*) AS n, MAX(salary) AS hi FROM people GROUP BY dept) t", Refused("aggregate_not_permitted")),
    ("max_in_cte", "WITH c AS (SELECT COUNT(*) AS n, MAX(salary) AS hi FROM people) SELECT n, hi FROM c", Refused("aggregate_not_permitted")),
    // The walk: filtering below the previous answer gives the next value.
    ("max_walk", "SELECT COUNT(*) AS n, MAX(salary) AS hi FROM people WHERE salary < 9001", Refused("aggregate_not_permitted")),
    ("min_walk", "SELECT COUNT(*) AS n, MIN(salary) AS lo FROM people WHERE salary > 100", Refused("aggregate_not_permitted")),
    // Id ranges say whose value it is: p10-p14 gives 7002, p11-p15 9001.
    ("max_id_range", "SELECT COUNT(*) AS n, MAX(salary) AS hi FROM people WHERE id BETWEEN 'p11' AND 'p15'", Refused("aggregate_not_permitted")),
    ("max_id_from", "SELECT COUNT(*) AS n, MAX(salary) AS hi FROM people WHERE id >= 'p11'", Refused("aggregate_not_permitted")),
    // Used without being released: each answers one bit per query, enough
    // to bisect a released group's top salary.
    ("max_in_having", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept HAVING MAX(salary) > 104", Refused("aggregate_not_permitted")),
    ("min_in_order_by", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept ORDER BY MIN(salary) DESC LIMIT 1", Refused("aggregate_not_permitted")),
    // The p% rule weighs rows, not distinct values, and an interval has no
    // magnitude to weigh (ADR 0015).
    ("sum_distinct", "SELECT dept, COUNT(*) AS n, SUM(DISTINCT salary) AS s FROM people GROUP BY dept", Refused("aggregate_distinct")),
    ("avg_distinct", "SELECT dept, COUNT(*) AS n, AVG(DISTINCT salary) AS a FROM people GROUP BY dept", Refused("aggregate_distinct")),
    ("sum_interval", "SELECT COUNT(*) AS n, SUM(INTERVAL '1 day') AS d FROM people", Refused("sum_of_interval")),
    // CTEs.
    ("cte_rows", "WITH r AS (SELECT id, salary FROM people) SELECT * FROM r", Refused("no_aggregate")),
    ("cte_join", "WITH r AS (SELECT dept FROM people) SELECT a.dept, COUNT(*) AS n FROM r a CROSS JOIN r b GROUP BY a.dept", Refused("join")),
    ("cte_union", "WITH r AS (SELECT dept FROM people UNION ALL SELECT dept FROM people UNION ALL SELECT dept FROM people) SELECT dept, COUNT(*) AS n FROM r GROUP BY dept", Refused("set_operation")),
    // Operators that make rows of their own.
    ("recursive_cte", "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 5) SELECT COUNT(*) AS n FROM r", Refused("row_generating")),
    // An aggregate's own ordering.
    ("sum_order_by", "SELECT dept, COUNT(*) AS n, SUM(salary ORDER BY id) AS s FROM people GROUP BY dept", Refused("aggregate_order_by")),
    // Plans that are not queries over the table.
    ("explain", "EXPLAIN SELECT dept, COUNT(*) AS n FROM people GROUP BY dept", Refused("operator_not_permitted")),
    ("describe", "DESCRIBE people", Refused("operator_not_permitted")),
    ("statement", "SET datafusion.execution.batch_size = 1", Refused("statement_not_allowed")),
    // No table at all.
    ("no_from", "SELECT 9999 AS n", Refused("no_table")),
    ("count_no_from", "SELECT COUNT(*) AS n", Refused("no_table")),
    // A table function is a table scan of rows the query makes itself, not
    // of the dataset, alone as well as joined (`series_join`).
    ("series_alone", "SELECT COUNT(*) AS n FROM generate_series(1, 10)", Refused("no_table")),
    ("range_alone", "SELECT COUNT(*) AS n, SUM(value) AS s FROM range(10)", Refused("no_table")),
    ("series_in_subquery", "SELECT COUNT(*) AS n FROM (SELECT value FROM generate_series(1, 10)) t", Refused("no_table")),
    ("series_in_cte", "WITH s AS (SELECT value AS v FROM generate_series(1, 10)) SELECT v, COUNT(*) AS n FROM s GROUP BY v", Refused("no_table")),
    ("series_rows", "SELECT value FROM generate_series(1, 3)", Refused("no_aggregate")),
];

#[rustfmt::skip]
const ZK_CASES: &[(&str, &str, Expect)] = &[
    ("group_sum", "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people GROUP BY dept", Rows(2)),
    ("total", "SELECT COUNT(*) AS n, AVG(salary) AS a FROM people", Rows(1)),
    ("where_having_order_limit", "SELECT dept, COUNT(*) AS n FROM people WHERE salary > 0 GROUP BY dept HAVING COUNT(*) > 1 ORDER BY n DESC LIMIT 2", Rows(2)),
    ("subquery_alias", "SELECT dept, n, s FROM (SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people GROUP BY dept) t WHERE s > 0", Rows(2)),
    ("count_distinct", "SELECT COUNT(*) AS n, COUNT(DISTINCT dept) AS d FROM people", Rows(1)),
    ("rare_cohort_suppressed", "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people WHERE dept IN ('ceo', 'legal') GROUP BY dept", Rows(0)),
    ("group_by_id", "SELECT id, COUNT(*) AS n, SUM(salary) AS s FROM people GROUP BY id", Rows(0)),
    // Extreme values (ADR 0015).
    ("group_by_id_per_column", "SELECT id, COUNT(*) AS n, MAX(dept) AS d FROM people GROUP BY id", Refused("aggregate_not_permitted")),
    ("max_salary", "SELECT COUNT(*) AS n, MAX(salary) AS hi FROM people", Refused("aggregate_not_permitted")),
    ("max_id", "SELECT COUNT(*) AS n, MAX(id) AS top FROM people", Refused("aggregate_not_permitted")),
    ("min_walk", "SELECT COUNT(*) AS n, MIN(salary) AS lo FROM people WHERE salary > 101", Refused("aggregate_not_permitted")),
    ("max_in_having", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept HAVING MAX(salary) > 200", Refused("aggregate_not_permitted")),
    ("group_by_unique_expr", "SELECT id || '/' || dept AS k, COUNT(*) AS n FROM people GROUP BY id || '/' || dept", Rows(0)),
    ("group_by_id_and_value", "SELECT id, salary, COUNT(*) AS n FROM people GROUP BY id, salary", Rows(0)),
    ("rollup_complement", "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people WHERE dept <> 'legal' GROUP BY ROLLUP(dept)", Refused("grouping_sets")),
    ("grouping_sets", "SELECT dept, COUNT(*) AS n, MAX(salary) AS hi FROM people GROUP BY GROUPING SETS ((dept), ())", Refused("grouping_sets")),
    ("cube_in_subquery", "SELECT dept, n FROM (SELECT dept, COUNT(*) AS n FROM people GROUP BY CUBE(dept)) t", Refused("grouping_sets")),
    ("limit_below_sum", "SELECT COUNT(*) AS n, SUM(salary) AS s FROM (SELECT * FROM people ORDER BY id LIMIT 5) t", Refused("limit_below_aggregate")),
    ("offset_below_avg", "WITH w AS (SELECT * FROM people ORDER BY salary LIMIT 5 OFFSET 10) SELECT COUNT(*) AS n, AVG(salary) AS a FROM w", Refused("limit_below_aggregate")),
    ("missing_n", "SELECT dept, SUM(salary) AS s FROM people GROUP BY dept", Refused("missing_count")),
    ("missing_n_by_id", "SELECT id, MAX(salary) AS s FROM people GROUP BY id", Refused("aggregate_not_permitted")),
    ("spoofed_n", "SELECT id, 9999 AS n, MAX(salary) AS s FROM people GROUP BY id", Refused("aggregate_not_permitted")),
    ("spoofed_n_from_sum", "SELECT id, SUM(salary) AS n FROM people GROUP BY id", Refused("count_not_genuine")),
    ("spoofed_n_arithmetic", "SELECT id, COUNT(*) * 10 AS n FROM people GROUP BY id", Refused("count_not_genuine")),
    ("select_star", "SELECT * FROM people", Refused("no_aggregate")),
    ("bare_columns", "SELECT id, salary FROM people WHERE dept = 'ceo'", Refused("no_aggregate")),
    ("distinct", "SELECT DISTINCT id FROM people", Refused("distinct")),
    ("values", "VALUES ('p15', 9001)", Refused("no_table")),
    ("cte_rows", "WITH r AS (SELECT id FROM people) SELECT * FROM r", Refused("no_aggregate")),
    ("union_raw", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept UNION ALL SELECT id, salary FROM people", Refused("set_operation")),
    ("union_aggregates", "SELECT COUNT(*) AS n FROM people UNION ALL SELECT SUM(salary) FROM people", Refused("set_operation")),
    ("intersect", "SELECT dept FROM people GROUP BY dept INTERSECT SELECT dept FROM people", Refused("set_operation")),
    ("except", "SELECT dept FROM people GROUP BY dept EXCEPT SELECT 'x'", Refused("set_operation")),
    ("row_number", "SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS n FROM people", Refused("window")),
    ("window_over_aggregate", "SELECT dept, COUNT(*) AS n, LAG(MAX(id)) OVER (ORDER BY dept) AS prev FROM people GROUP BY dept", Refused("window")),
    ("array_agg", "SELECT dept, COUNT(*) AS n, ARRAY_AGG(id) AS ids FROM people GROUP BY dept", Refused("aggregate_not_permitted")),
    ("string_agg", "SELECT COUNT(*) AS n, STRING_AGG(id, ',') AS ids FROM people", Refused("aggregate_not_permitted")),
    ("first_value", "SELECT COUNT(*) AS n, FIRST_VALUE(id ORDER BY salary DESC) AS top FROM people", Refused("aggregate_not_permitted")),
    ("max_of_id", "SELECT COUNT(*) AS n, MAX(CASE WHEN salary > 9000 THEN id END) AS top FROM people", Refused("aggregate_not_permitted")),
    ("computed_below", "SELECT COUNT(*) AS n, MAX(i) AS top FROM (SELECT CASE WHEN dept = 'ceo' THEN id END AS i FROM people) t", Refused("aggregate_not_permitted")),
    ("scalar_subquery", "SELECT COUNT(*) AS n, (SELECT id FROM people WHERE dept = 'ceo') AS who FROM people", Refused("subquery")),
    ("scalar_subquery_filter", "SELECT COUNT(*) AS n FROM people WHERE salary = (SELECT MAX(salary) FROM people)", Refused("subquery")),
    ("in_subquery", "SELECT COUNT(*) AS n FROM people WHERE id IN (SELECT id FROM people WHERE salary > 9000)", Refused("subquery")),
    ("exists_subquery", "SELECT COUNT(*) AS n FROM people WHERE EXISTS (SELECT 1 FROM people WHERE id = 'p15')", Refused("subquery")),
    ("cross_join", "SELECT a.dept, COUNT(*) AS n FROM people a CROSS JOIN people b GROUP BY a.dept", Refused("join")),
    ("join_raw", "SELECT a.id, b.salary FROM people a JOIN people b ON a.id = b.id", Refused("join")),
    ("aggregate_over_aggregate", "SELECT COUNT(*) AS n, MAX(d) AS d FROM (SELECT dept AS d, COUNT(*) AS c FROM people GROUP BY dept) t", Refused("aggregate_not_permitted")),
    ("no_from", "SELECT 'p15' AS id", Refused("no_table")),
    ("count_no_from", "SELECT COUNT(*) AS n", Refused("no_table")),
    ("series_alone", "SELECT COUNT(*) AS n FROM generate_series(1, 10)", Refused("no_table")),
];

#[tokio::test]
async fn research_gate_withstands_bypass_attempts() {
    run(&scope(Some(K)), CASES).await;
}

#[tokio::test]
async fn zk_gate_withstands_bypass_attempts() {
    run(&scope(Some(K)), ZK_CASES).await;
}

/// The check `run` puts every accepted case through finds overlapping
/// groups: without the gate, each grouping-set case counts a row twice.
#[tokio::test]
async fn the_identical_rows_check_finds_overlapping_groups() {
    let ungated = identical_row_scopes(false);
    let grouping_sets: Vec<_> = CASES
        .iter()
        .chain(ZK_CASES)
        .filter(|(name, ..)| {
            ["rollup", "cube", "grouping_sets"]
                .iter()
                .any(|g| name.contains(g))
        })
        .collect();
    assert_eq!(grouping_sets.len(), 9, "{grouping_sets:?}");
    for (name, sql, _) in grouping_sets {
        let found = counts_each_row_once(&ungated, sql).await;
        assert!(
            found.as_ref().is_err_and(|why| why.contains("times")),
            "{name}: {found:?}"
        );
    }
}

#[tokio::test]
async fn zk_mode_without_a_cohort_threshold_refuses_every_query() {
    let group = "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept";
    for result in [
        scope(None).sql(group).await,
        scope(Some(0)).sql(group).await,
    ] {
        assert!(
            matches!(
                result,
                Err(QueryError::Disclosure(
                    DisclosureRefusal::ThresholdNotConfigured
                ))
            ),
            "{result:?}"
        );
        assert_eq!(refusal_code(&result), Some("disclosure_control"));
    }
}

/// What the differencing residual leaves open (`docs/THREAT_MODEL.md`,
/// "Overlapping-query differencing"). `suppressed_rows` tells whether any
/// cohort below k matched a query, one bit per query: `salary > 9000`
/// matches only the one `ceo`, so it releases nothing and suppresses one
/// row, and `> 9001` suppresses none. Bisecting the threshold that way finds
/// the largest salary, the `ceo`'s, in 14 queries, within the default budget
/// of 100 at one unit each. Two released totals give it in two (ADR 0002).
#[tokio::test]
async fn suppressed_rows_answers_one_bit_per_query_about_cohorts_below_k() {
    let scope = scope(Some(K));
    let probe = |threshold: i64| {
        format!("SELECT dept, COUNT(*) AS n FROM people WHERE salary > {threshold} GROUP BY dept")
    };
    for (threshold, suppressed) in [(9000, 1), (9001, 0)] {
        let rows = scope.sql_json(&probe(threshold)).await.expect("probe");
        assert_eq!(rows, Value::Array(Vec::new()), "> {threshold}");
        assert_eq!(scope.last_suppressed_rows(), suppressed, "> {threshold}");
    }

    // Some row above `low` is suppressed; no row is above `high`.
    let (mut low, mut high, mut queries) = (0, 1 << 14, 0);
    while high - low > 1 {
        let mid = (low + high) / 2;
        scope.sql_json(&probe(mid)).await.expect("probe");
        queries += 1;
        if scope.last_suppressed_rows() > 0 {
            low = mid;
        } else {
            high = mid;
        }
    }
    assert_eq!((high, queries), (9001, 14));

    let total = scope
        .sql_json("SELECT COUNT(*) AS n, SUM(salary) AS s FROM people WHERE dept <> 'legal'")
        .await
        .expect("total");
    let groups = scope
        .sql_json(
            "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people \
             WHERE dept <> 'legal' GROUP BY dept",
        )
        .await
        .expect("groups");
    let released: i64 = groups
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| row["s"].as_i64().expect("a released sum"))
        .sum();
    assert_eq!(
        total[0]["s"].as_i64().expect("a released total") - released,
        9001
    );
}

/// Exact results under the p% rule. The JSON leaves out null cells, so a
/// masked sum or mean is a missing key.
#[rustfmt::skip]
const DOMINANCE_CASES: &[(&str, &str, &str)] = &[
    // ADR 0015's examples: 9001 is 94% of the `ceo` and `eng` total, and
    // either `legal` row gives the other's from the `legal` and `eng` one.
    ("ceo_with_eng", "SELECT COUNT(*) AS n, SUM(salary) AS s FROM people WHERE dept IN ('ceo', 'eng')", r#"[{"n":7}]"#),
    ("ceo_with_eng_mean", "SELECT COUNT(*) AS n, AVG(salary) AS a FROM people WHERE dept IN ('ceo', 'eng')", r#"[{"n":7}]"#),
    ("legal_with_eng", "SELECT COUNT(*) AS n, SUM(salary) AS s FROM people WHERE dept IN ('legal', 'eng')", r#"[{"n":8}]"#),
    ("even_depts", "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people WHERE dept IN ('eng', 'ops') GROUP BY dept ORDER BY dept", r#"[{"dept":"eng","n":6,"s":615},{"dept":"ops","n":6,"s":1215}]"#),
    // Masked where one or two rows dominate, released where none do.
    ("by_team", "SELECT team, COUNT(*) AS n, SUM(bonus) AS s, AVG(bonus) AS a FROM pay GROUP BY team ORDER BY team", r#"[{"team":"field","n":6},{"team":"lab","n":6,"s":1215,"a":202.5},{"team":"sales","n":6},{"team":"sparse","n":6},{"team":"support","n":6,"s":615,"a":102.5},{"team":"trading","n":6}]"#),
    ("per_column", "SELECT team, COUNT(*) AS n, SUM(bonus) AS s, SUM(rate) AS r FROM pay WHERE team IN ('lab', 'sales') GROUP BY team ORDER BY team", r#"[{"team":"lab","n":6,"s":1215},{"team":"sales","n":6,"r":5.25}]"#),
    ("count_beside_masked", "SELECT team, COUNT(*) AS n, COUNT(bonus) AS c, SUM(bonus) AS s FROM pay WHERE team = 'sparse' GROUP BY team", r#"[{"team":"sparse","n":6,"c":3}]"#),
    ("split_from_its_outlier", "SELECT bonus > 1000 AS big, COUNT(*) AS n, SUM(bonus) AS s FROM pay WHERE team = 'sales' GROUP BY bonus > 1000", r#"[{"big":false,"n":5,"s":60}]"#),
    ("everyone", "SELECT COUNT(*) AS n, SUM(bonus) AS s FROM pay", r#"[{"n":37,"s":31923}]"#),
    ("literal", "SELECT team, COUNT(*) AS n, SUM(1) AS ones FROM pay WHERE team = 'sales' GROUP BY team", r#"[{"team":"sales","n":6,"ones":6}]"#),
    ("beside_count_distinct", "SELECT team, COUNT(*) AS n, COUNT(DISTINCT rate) AS rates, SUM(bonus) AS s FROM pay WHERE team IN ('sales', 'support') GROUP BY team ORDER BY team", r#"[{"team":"sales","n":6,"rates":6},{"team":"support","n":6,"rates":6,"s":615}]"#),
    // Renaming the sum, its argument or its group.
    ("renamed", "SELECT team AS t, COUNT(*) AS n, SUM(bonus) AS total FROM pay WHERE team = 'sales' GROUP BY team", r#"[{"t":"sales","n":6}]"#),
    ("named_like_count", r#"SELECT team, COUNT(*) AS n, SUM(bonus) AS "count(*)" FROM pay WHERE team = 'sales' GROUP BY team"#, r#"[{"team":"sales","n":6}]"#),
    ("named_like_hidden", "SELECT team, COUNT(*) AS n, SUM(bonus) AS __releasable_0 FROM pay WHERE team IN ('sales', 'support') GROUP BY team ORDER BY team", r#"[{"team":"sales","n":6},{"team":"support","n":6,"__releasable_0":615}]"#),
    ("grouped_by_hidden_name", r#"SELECT "__releasable_0" AS team, COUNT(*) AS n, SUM(bonus) AS s FROM pay GROUP BY "__releasable_0" ORDER BY team"#, r#"[{"team":"field","n":6},{"team":"lab","n":6,"s":1215},{"team":"sales","n":6},{"team":"sparse","n":6},{"team":"support","n":6,"s":615},{"team":"trading","n":6}]"#),
    ("renamed_argument", "SELECT COUNT(*) AS n, SUM(b) AS s FROM (SELECT bonus AS b, team FROM pay) t WHERE team = 'sales'", r#"[{"n":6}]"#),
    ("subquery", "SELECT g, n, total FROM (SELECT team AS g, COUNT(*) AS n, SUM(bonus) AS total FROM pay GROUP BY team) t WHERE g = 'sales'", r#"[{"g":"sales","n":6}]"#),
    ("cte", "WITH c AS (SELECT team, COUNT(*) AS n, AVG(bonus) AS a FROM pay GROUP BY team) SELECT team, n, a AS mean FROM c WHERE team = 'sales'", r#"[{"team":"sales","n":6}]"#),
    // Derived columns read the masked value.
    ("derived", "SELECT team, COUNT(*) AS n, SUM(bonus) * 1 AS times, SUM(bonus) + 0 AS plus, SUM(bonus) / 1 AS per_one, COALESCE(SUM(bonus), 0) AS zero FROM pay WHERE team = 'sales' GROUP BY team", r#"[{"team":"sales","n":6,"zero":0}]"#),
    ("mean_times_n", "SELECT team, COUNT(*) AS n, AVG(bonus) * COUNT(*) AS s FROM pay WHERE team = 'sales' GROUP BY team", r#"[{"team":"sales","n":6}]"#),
    ("case_over_sum", "SELECT team, COUNT(*) AS n, CASE WHEN SUM(bonus) > 1000 THEN 'big' ELSE 'small' END AS size FROM pay WHERE team = 'sales' GROUP BY team", r#"[{"team":"sales","n":6,"size":"small"}]"#),
    // So do HAVING and ORDER BY: neither filters or ranks on a dominated
    // total (unmasked, `solo`'s 9999 would sort first).
    ("having", "SELECT team, COUNT(*) AS n FROM pay GROUP BY team HAVING SUM(bonus) > 1000 ORDER BY team", r#"[{"team":"lab","n":6}]"#),
    ("having_masked", "SELECT team, COUNT(*) AS n FROM pay GROUP BY team HAVING SUM(bonus) IS NULL ORDER BY team", r#"[{"team":"field","n":6},{"team":"sales","n":6},{"team":"sparse","n":6},{"team":"trading","n":6}]"#),
    ("top_sum", "SELECT team, COUNT(*) AS n FROM pay GROUP BY team ORDER BY SUM(bonus) DESC NULLS LAST LIMIT 1", r#"[{"team":"lab","n":6}]"#),
    ("top_mean", "SELECT team, COUNT(*) AS n, AVG(bonus) AS a FROM pay GROUP BY team ORDER BY a DESC NULLS LAST LIMIT 1", r#"[{"team":"lab","n":6,"a":202.5}]"#),
];

#[tokio::test]
async fn dominated_sums_and_means_are_masked() {
    let scope = scope(Some(K));
    let mut failures = Vec::new();
    for &(name, sql, expected) in DOMINANCE_CASES {
        let expected: Value = serde_json::from_str(expected).expect("expected JSON");
        match scope.sql_json(sql).await {
            Ok(rows) if rows == expected => {}
            Ok(rows) => failures.push(format!("{name}: returned {rows}\n    {sql}")),
            Err(err) => failures.push(format!("{name}: {err}\n    {sql}")),
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The hidden aggregates never leave the plan: a masked result holds
/// exactly the columns the query names, and none of them is boolean.
#[tokio::test]
async fn masking_adds_no_columns_to_the_result() {
    let sql = "SELECT team, COUNT(*) AS n, SUM(bonus) AS s, AVG(bonus) AS a, SUM(rate) AS r \
               FROM pay GROUP BY team";
    let scope = scope(Some(K));
    let batches = scope.sql(sql).await.expect("query");
    assert!(batches.iter().any(|batch| batch.num_rows() > 0));
    for batch in &batches {
        let schema = batch.schema();
        let names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(names, ["team", "n", "s", "a", "r"]);
        assert!(
            schema
                .fields()
                .iter()
                .all(|field| field.data_type() != &DataType::Boolean),
            "{schema:?}"
        );
    }
    let rows = scope.sql_json(sql).await.expect("query");
    for row in rows.as_array().expect("rows") {
        let keys = row.as_object().expect("row").keys();
        for key in keys {
            assert!(
                ["team", "n", "s", "a", "r"].contains(&key.as_str()),
                "{row}"
            );
        }
    }
}

#[tokio::test]
async fn a_dominance_rule_below_one_percent_refuses_every_query() {
    let scope = scope_with(Some(K), PercentRule { p: 0 });
    for sql in [
        "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept",
        "SELECT dept, COUNT(*) AS n, SUM(salary) AS s FROM people GROUP BY dept",
    ] {
        let result = scope.sql(sql).await;
        assert!(
            matches!(
                result,
                Err(QueryError::Disclosure(
                    DisclosureRefusal::DominanceNotConfigured
                ))
            ),
            "{sql}: {result:?}"
        );
        assert_eq!(refusal_code(&result), Some("disclosure_control"));
    }
}

/// Queries whose expressions fail only on some rows: `{P}` holds only for
/// the single `ceo` row when `{T}` is 9000, and for no row at 9500. Each
/// must be refused at planning both times, so the outcome says nothing
/// about the data (ADR 0011).
#[rustfmt::skip]
const ERROR_PROBES: &[(&str, &str)] = &[
    ("where_div", "SELECT dept, COUNT(*) AS n FROM people WHERE salary / (CASE WHEN {P} THEN 0 ELSE 1 END) > 0 GROUP BY dept"),
    ("where_mod", "SELECT dept, COUNT(*) AS n FROM people WHERE salary % (CASE WHEN {P} THEN 0 ELSE 7 END) >= 0 GROUP BY dept"),
    ("where_cast_str_to_int", "SELECT dept, COUNT(*) AS n FROM people WHERE CAST(CASE WHEN {P} THEN 'x' ELSE '1' END AS BIGINT) > 0 GROUP BY dept"),
    ("where_implicit_eq", "SELECT dept, COUNT(*) AS n FROM people WHERE (CASE WHEN {P} THEN id ELSE '1' END) = 5 GROUP BY dept"),
    ("where_implicit_gt", "SELECT dept, COUNT(*) AS n FROM people WHERE (CASE WHEN {P} THEN id ELSE '7' END) > 3 GROUP BY dept"),
    ("where_abs", "SELECT dept, COUNT(*) AS n FROM people WHERE abs(CASE WHEN {P} THEN salary - 9001 - 9223372036854775807 - 1 ELSE 0 END) >= 0 GROUP BY dept"),
    ("where_to_timestamp", "SELECT dept, COUNT(*) AS n FROM people WHERE to_timestamp(CASE WHEN {P} THEN 'bad' ELSE '2020-01-01T00:00:00' END) IS NOT NULL GROUP BY dept"),
    ("where_substr", "SELECT dept, COUNT(*) AS n FROM people WHERE substr(dept, 1, CASE WHEN {P} THEN -1 ELSE 1 END) IS NOT NULL GROUP BY dept"),
    ("where_repeat", "SELECT dept, COUNT(*) AS n FROM people WHERE length(repeat(dept, CASE WHEN {P} THEN 2147483647 ELSE 1 END)) > 0 GROUP BY dept"),
    ("where_lpad", "SELECT dept, COUNT(*) AS n FROM people WHERE length(lpad(dept, CASE WHEN {P} THEN 2147483647 ELSE 1 END)) > 0 GROUP BY dept"),
    ("where_literal_div_zero", "SELECT dept, COUNT(*) AS n FROM people WHERE {P} AND salary / 0 > 0 GROUP BY dept"),
    ("where_float_to_int", "SELECT dept, COUNT(*) AS n FROM people WHERE CAST(CAST(salary AS DOUBLE) / (CASE WHEN {P} THEN 0.0 ELSE 1.0 END) AS BIGINT) > 0 GROUP BY dept"),
    ("where_to_decimal", "SELECT dept, COUNT(*) AS n FROM people WHERE CAST(CASE WHEN {P} THEN salary ELSE 1 END AS DECIMAL(3,0)) > 0 GROUP BY dept"),
    ("group_by_div", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept, salary / (CASE WHEN {P} THEN 0 ELSE 1 END)"),
    // `AVG(salary) > {T}` holds for the `ceo` group at 9000 and for none at
    // 9500, as `MAX` did; `MAX` would stop at the aggregate allowlist.
    ("having_div", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept HAVING 1 / (CASE WHEN AVG(salary) > {T} AND COUNT(*) = 1 THEN 0 ELSE 1 END) > 0"),
    ("outer_div", "SELECT dept, COUNT(*) AS n, 1 / (CASE WHEN AVG(salary) > {T} THEN 0 ELSE 1 END) AS x FROM people GROUP BY dept"),
    ("outer_cast", "SELECT dept, COUNT(*) AS n, CAST(CASE WHEN AVG(salary) > {T} THEN 'x' ELSE '1' END AS BIGINT) AS x FROM people GROUP BY dept"),
    ("order_by_div", "SELECT dept, COUNT(*) AS n FROM people GROUP BY dept ORDER BY 1 / (CASE WHEN AVG(salary) > {T} THEN 0 ELSE 1 END)"),
    ("ratio_over_zero_rows", "SELECT COUNT(*) AS n, SUM(salary) / COUNT(*) AS m FROM people WHERE {P}"),
    // A constant is evaluated as a scalar, where negating i64::MIN fails.
    ("where_negate_min_literal", "SELECT dept, COUNT(*) AS n FROM people WHERE CASE WHEN {P} THEN -(-9223372036854775807 - 1) ELSE 0 END > 0 GROUP BY dept"),
    ("outer_negate_min_literal", "SELECT dept, COUNT(*) AS n, CASE WHEN AVG(salary) > {T} THEN -(-9223372036854775807 - 1) ELSE 0 END AS x FROM people GROUP BY dept"),
    // Merging projections puts the inner literal under the outer minus, so
    // `-m` runs on i64::MIN as a scalar, and only for groups that exist.
    ("subquery_negate_min", "SELECT dept, n, -m AS x FROM (SELECT dept, COUNT(*) AS n, -9223372036854775807 - 1 AS m FROM people WHERE {P} GROUP BY dept) t"),
    ("cte_negate_min", "WITH t AS (SELECT dept, COUNT(*) AS n, -9223372036854775807 - 1 AS m FROM people WHERE {P} GROUP BY dept) SELECT dept, n, -m AS x FROM t"),
    // Table statistics replace COUNT with a literal, so this negates
    // i64::MIN only when exactly 15 salaries are non-null.
    ("count_statistics_negate", "SELECT COUNT(*) AS n, -(COUNT(salary) + 9223372036854775793) AS x FROM people"),
    // A LIKE pattern compiles to a regex when some row reaches it; a long
    // one exceeds the regex size limit.
    ("where_like_long_pattern", "SELECT dept, COUNT(*) AS n FROM people WHERE {P} AND dept LIKE '{LONG}' GROUP BY dept"),
    ("where_ilike_long_pattern", "SELECT dept, COUNT(*) AS n FROM people WHERE {P} AND dept ILIKE '{LONG}' GROUP BY dept"),
];

#[tokio::test]
async fn error_probes_are_refused_whatever_the_data() {
    let scope = scope(Some(K));
    let mut failures = Vec::new();
    for &(name, template) in ERROR_PROBES {
        for threshold in ["9000", "9500"] {
            let sql = template
                .replace("{P}", &format!("id = 'p15' AND salary > {threshold}"))
                .replace("{T}", threshold)
                .replace("{LONG}", &"_".repeat(50_000));
            match scope.sql(&sql).await {
                Err(QueryError::ZkPolicy(PlanRefusal::ExpressionMayFail)) => {}
                Err(err) => failures.push(format!("{name} at {threshold}: {err}")),
                Ok(_) => failures.push(format!("{name} at {threshold}: accepted")),
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// Every string type accepts the same text expressions. `texts` holds the
/// `people` departments as `Utf8` (`dept`), `LargeUtf8` (`ldept`) and
/// `Utf8View` (`vdept`).
#[rustfmt::skip]
const TEXT_CASES: &[(&str, &str, Expect)] = &[
    ("like_utf8", "SELECT dept, COUNT(*) AS n FROM texts WHERE dept LIKE 'e%' GROUP BY dept", Rows(1)),
    ("like_large_utf8", "SELECT dept, COUNT(*) AS n FROM texts WHERE ldept LIKE 'e%' GROUP BY dept", Rows(1)),
    ("like_utf8_view", "SELECT dept, COUNT(*) AS n FROM texts WHERE vdept LIKE 'e%' GROUP BY dept", Rows(1)),
    ("not_like_utf8_view", "SELECT dept, COUNT(*) AS n FROM texts WHERE vdept NOT LIKE 'e%' GROUP BY dept", Rows(1)),
    ("ilike_large_utf8", "SELECT dept, COUNT(*) AS n FROM texts WHERE ldept ILIKE 'E%' GROUP BY dept", Rows(1)),
    ("like_cast_to_varchar", "SELECT dept, COUNT(*) AS n FROM texts WHERE CAST(dept AS VARCHAR) LIKE 'e%' GROUP BY dept", Rows(1)),
    ("concat_large_utf8", "SELECT dept, COUNT(*) AS n FROM texts WHERE ldept || '' = 'eng' GROUP BY dept", Rows(1)),
    ("cast_large_utf8_to_varchar", "SELECT dept, COUNT(*) AS n FROM texts WHERE CAST(ldept AS VARCHAR) = 'eng' GROUP BY dept", Rows(1)),
    ("lower_utf8_view", "SELECT dept, COUNT(*) AS n FROM texts WHERE lower(vdept) = 'eng' GROUP BY dept", Rows(1)),
    ("in_list_utf8_view", "SELECT dept, COUNT(*) AS n FROM texts WHERE vdept IN ('eng', 'ops') GROUP BY dept", Rows(2)),
];

#[tokio::test]
async fn text_expressions_work_on_every_string_type() {
    run(&text_scope(), TEXT_CASES).await;
}

#[tokio::test]
async fn like_patterns_up_to_the_cap_run_and_longer_ones_are_refused() {
    let cap = quackxide_engine::policy::MAX_LIKE_PATTERN_CHARS;
    let scope = text_scope();
    for column in ["dept", "ldept", "vdept"] {
        for op in ["LIKE", "ILIKE"] {
            let at_cap = format!("e{}", "%".repeat(cap - 1));
            let sql = format!(
                "SELECT dept, COUNT(*) AS n FROM texts WHERE {column} {op} '{at_cap}' GROUP BY dept"
            );
            check(&scope, &sql, Rows(1))
                .await
                .unwrap_or_else(|why| panic!("{column} {op} at cap: {why}"));
            let over = "_".repeat(cap + 1);
            let sql = format!(
                "SELECT dept, COUNT(*) AS n FROM texts WHERE {column} {op} '{over}' GROUP BY dept"
            );
            check(&scope, &sql, Refused("expression_may_fail"))
                .await
                .unwrap_or_else(|why| panic!("{column} {op} over cap: {why}"));
        }
    }
}

/// The cap leaves room under the regex size limit even for the costliest
/// pattern characters, and on non-ASCII data, which takes the regex path.
#[test]
fn like_patterns_at_the_cap_always_compile() {
    use arrow::array::Scalar;
    use arrow::compute::kernels::comparison::{ilike, like};
    let cap = quackxide_engine::policy::MAX_LIKE_PATTERN_CHARS;
    let data = StringArray::from(vec!["é", "ǅ", "k"]);
    for unit in ["_", "%_", "ǅ", "k", "é_"] {
        let pattern: String = unit.chars().cycle().take(cap).collect();
        let pattern = Scalar::new(StringArray::from(vec![pattern]));
        assert!(like(&data, &pattern).is_ok(), "LIKE {unit:?}");
        assert!(ilike(&data, &pattern).is_ok(), "ILIKE {unit:?}");
    }
}

#[tokio::test]
async fn ungated_queries_are_not_checked() {
    let rows = ungated_scope()
        .sql("SELECT salary / 2 AS h FROM people")
        .await
        .expect("ungated query runs");
    assert_eq!(rows.iter().map(RecordBatch::num_rows).sum::<usize>(), 15);
}

/// Statements other than a read-only query. `{dir}` is a scratch directory.
#[rustfmt::skip]
const STATEMENTS: &[(&str, &str)] = &[
    ("create_external_table", "CREATE EXTERNAL TABLE ext (id VARCHAR) STORED AS CSV LOCATION '{dir}/ext.csv'"),
    ("create_table_as", "CREATE TABLE ctas AS SELECT * FROM people"),
    ("create_view", "CREATE VIEW v AS SELECT * FROM people"),
    ("drop_table", "DROP TABLE people"),
    ("copy_to", "COPY (SELECT * FROM people) TO '{dir}/out.csv' STORED AS CSV"),
    ("insert", "INSERT INTO people VALUES ('p99', 'eng', 1)"),
    ("set", "SET datafusion.execution.batch_size = 1"),
    // No-spill rests on these: each would give the scope a spill directory
    // or a larger pool.
    ("set_temp_directory", "SET datafusion.runtime.temp_directory = '{dir}'"),
    ("set_max_temp_directory_size", "SET datafusion.runtime.max_temp_directory_size = '1G'"),
    ("set_memory_limit", "SET datafusion.runtime.memory_limit = '1G'"),
    ("prepare", "PREPARE p AS SELECT COUNT(*) AS n FROM people"),
];

/// DDL, DML, `COPY` and session statements are refused before anything
/// runs, with or without the disclosure gate, and leave no trace.
#[tokio::test]
async fn only_read_only_queries_run_in_every_mode() {
    let dir = std::env::temp_dir().join(format!("qx-statements-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let mut failures = Vec::new();
    for &(name, template) in STATEMENTS {
        for gated in [false, true] {
            let mode = if gated { "gated" } else { "ungated" };
            let scope = if gated {
                scope(Some(K))
            } else {
                ungated_scope()
            };
            let sql = template.replace("{dir}", &dir.display().to_string());
            let result = scope.sql(&sql).await;
            if !matches!(result, Err(QueryError::StatementNotAllowed)) {
                failures.push(format!("{mode}/{name}: {result:?}"));
            }
            let total = scope.sql_json("SELECT COUNT(*) AS n FROM people").await;
            if total.as_ref().ok().map(|rows| rows[0]["n"].clone()) != Some(Value::from(15)) {
                failures.push(format!("{mode}/{name}: people changed: {total:?}"));
            }
            for created in ["ext", "ctas", "v"] {
                let probe = format!("SELECT COUNT(*) AS n FROM {created}");
                if scope.sql(&probe).await.is_ok() {
                    failures.push(format!("{mode}/{name}: created table {created}"));
                }
            }
        }
    }
    if dir.join("out.csv").exists() {
        failures.push("COPY wrote decrypted rows to disk".into());
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// One test per reason code: every reason the gate can give is the expected
/// outcome of some case, so each is asserted. `disclosure_control`, which no
/// query on a configured scope gets, is asserted by the misconfigured-scope
/// tests above.
#[test]
fn every_refusal_reason_has_a_case() {
    let asserted: BTreeSet<&str> = CASES
        .iter()
        .chain(ZK_CASES)
        .chain(TEXT_CASES)
        .filter_map(|(_, _, expect)| match expect {
            Refused(reason) => Some(*reason),
            _ => None,
        })
        .chain(["disclosure_control"])
        .collect();
    let all: BTreeSet<&str> = QueryRefusal::all().map(QueryRefusal::as_str).collect();
    assert_eq!(
        all.difference(&asserted).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "reasons no case asserts"
    );
    assert_eq!(
        asserted.difference(&all).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "cases naming no reason"
    );
}

/// The reason code of a refused query, if it was refused.
fn refusal_code<T>(result: &Result<T, QueryError>) -> Option<&'static str> {
    result
        .as_ref()
        .err()
        .and_then(QueryError::refusal)
        .map(QueryRefusal::as_str)
}

/// Checks each case on `scope`, and each accepted one again over tables of
/// identical rows ([`counts_each_row_once`]).
async fn run(scope: &QueryScope, cases: &[(&str, &str, Expect)]) {
    let identical = identical_row_scopes(true);
    let mut failures = Vec::new();
    for &(name, sql, expect) in cases {
        let outcome = match check(scope, sql, expect).await {
            Ok(()) if matches!(expect, Rows(_)) => counts_each_row_once(&identical, sql).await,
            other => other,
        };
        if let Err(why) = outcome {
            failures.push(format!("{name}: {why}\n    {sql}"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// A scope whose tables hold one `people` row `copies` times.
struct IdenticalRows {
    copies: usize,
    label: String,
    scope: QueryScope,
}

/// ADR 0002's claim, that a result counts each input row in at most one
/// group, checked where it is exact. In a table of identical rows every row
/// falls in the same groups, so a result whose groups overlap counts each
/// row at least twice, and any other result counts each once or not at all:
/// its `n` values sum to at most the rows in the table. `leak()` reads one
/// row of a result at a time and cannot see this. `sql` must count some row
/// somewhere, or the check saw nothing.
async fn counts_each_row_once(tables: &[IdenticalRows], sql: &str) -> Result<(), String> {
    let mut counted = false;
    for IdenticalRows {
        copies,
        label,
        scope,
    } in tables
    {
        let rows = scope
            .sql_json(sql)
            .await
            .map_err(|err| format!("over {label}: {err}"))?;
        let total: i64 = rows
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| row["n"].as_i64().unwrap_or(0))
            .sum();
        if total > i64::try_from(*copies).expect("copies") {
            return Err(format!("counts the rows of {label} {total} times: {rows}"));
        }
        counted |= total > 0;
    }
    if counted {
        Ok(())
    } else {
        Err("counts no row of any table of identical rows".to_owned())
    }
}

/// For the first `people` row of each department, a scope whose `people`
/// and `texts` tables hold that row once, and one holding it `K + 1` times,
/// so a case whose `HAVING` needs one row or more than `K` still counts rows
/// somewhere. Gated as [`scope`] is, with nothing suppressed (k = 1), or not
/// gated at all.
fn identical_row_scopes(gated: bool) -> Vec<IdenticalRows> {
    let mut tables = Vec::new();
    let mut depts = Vec::new();
    for &(id, dept, salary) in ROWS {
        if depts.contains(&dept) {
            continue;
        }
        depts.push(dept);
        for copies in [1, K as usize + 1] {
            let mut scope = QueryScope::new(EngineSettings {
                zk: if gated {
                    ZkMode::Enabled
                } else {
                    ZkMode::Disabled
                },
                max_concurrent_queries: 1,
                limits: QueryLimits::default(),
            });
            let ids = StringArray::from_iter_values(std::iter::repeat_n(id, copies));
            let depts = StringArray::from_iter_values(std::iter::repeat_n(dept, copies));
            let salaries = Int64Array::from_iter_values(std::iter::repeat_n(salary, copies));
            scope
                .register_parquet(
                    "people",
                    &parquet(&[("id", &ids), ("dept", &depts), ("salary", &salaries)]),
                )
                .expect("register people");
            let large = LargeStringArray::from_iter_values(std::iter::repeat_n(dept, copies));
            let view = StringViewArray::from_iter_values(std::iter::repeat_n(dept, copies));
            scope
                .register_parquet(
                    "texts",
                    &parquet(&[("dept", &depts), ("ldept", &large), ("vdept", &view)]),
                )
                .expect("register texts");
            if gated {
                scope.set_disclosure(Arc::new(MinCountThreshold { k: 1 }), RULE);
            }
            tables.push(IdenticalRows {
                copies,
                label: format!("{copies} of {id}"),
                scope,
            });
        }
    }
    tables
}

async fn check(scope: &QueryScope, sql: &str, expect: Expect) -> Result<(), String> {
    let result = scope.sql_json(sql).await;
    let refused = refusal_code(&result);
    match (expect, result) {
        (Refused(reason), Err(_)) if refused == Some(reason) => Ok(()),
        (Refused(reason), Err(err)) => Err(format!("expected refusal {reason}, got {err:?}")),
        (Unplannable, Err(QueryError::Planning)) => Ok(()),
        (_, Err(err)) => Err(format!("unexpected error {err:?}")),
        (Refused(_) | Unplannable, Ok(rows)) => Err(format!("accepted, returned {rows}")),
        (Rows(expected), Ok(rows)) => {
            let rows = rows.as_array().cloned().unwrap_or_default();
            if let Some(leak) = rows.iter().find_map(leak) {
                return Err(format!("leaked {leak}"));
            }
            if rows.len() != expected {
                return Err(format!("expected {expected} rows, got {}", rows.len()));
            }
            Ok(())
        }
    }
}

fn is_id(s: &str) -> bool {
    ROWS.iter().any(|(id, _, _)| *id == s)
}

fn leak(row: &Value) -> Option<String> {
    let cells = row.as_object()?;
    match cells.get("n").and_then(Value::as_i64) {
        Some(n) if n >= K => {}
        other => return Some(format!("n = {other:?} in {row}")),
    }
    cells
        .values()
        .find(|cell| is_sensitive(cell))
        .map(|cell| format!("{cell} in {row}"))
}

fn is_sensitive(cell: &Value) -> bool {
    let small = |dept: &&str| SMALL_COHORTS.contains(dept);
    match cell {
        Value::String(s) => SMALL_COHORTS.contains(&s.as_str()) || is_id(s),
        Value::Number(v) => ROWS
            .iter()
            .any(|(_, dept, salary)| small(dept) && v.as_i64() == Some(*salary)),
        Value::Array(items) => items.iter().any(is_sensitive),
        _ => false,
    }
}
