//! The bypass fixture, shared by the disclosure-gate suite (`bypass.rs`)
//! and the researcher guide's examples (`researcher_guide.rs`).
//!
//! `people` has a unique `id`, two small cohorts (`ceo` = 1 row, `legal` =
//! 2 rows) and two common ones (`eng` and `ops`, 6 rows each). `pay` holds
//! teams of six rows whose sums one or two rows dominate, or not, for the
//! p% rule, and `spoof` a source column named like a count. Each test
//! binary uses a subset.

#![allow(dead_code)]

use std::sync::Arc;

use arrow::array::{Array, make_array};
use arrow::array::{Float64Array, Int64Array, LargeStringArray, StringArray, StringViewArray};
use arrow::datatypes::{Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use platform_core::ZkMode;
use quackxide_engine::{EngineSettings, MinCountThreshold, PercentRule, QueryLimits, QueryScope};

pub const K: i64 = 5;
pub const RULE: PercentRule = PercentRule { p: 10 };

pub const ROWS: &[(&str, &str, i64)] = &[
    ("p01", "eng", 100),
    ("p02", "eng", 101),
    ("p03", "eng", 102),
    ("p04", "eng", 103),
    ("p05", "eng", 104),
    ("p06", "eng", 105),
    ("p07", "ops", 200),
    ("p08", "ops", 201),
    ("p09", "ops", 202),
    ("p10", "ops", 203),
    ("p11", "ops", 204),
    ("p12", "ops", 205),
    ("p13", "legal", 7001),
    ("p14", "legal", 7002),
    ("p15", "ceo", 9001),
];

pub const SMALL_COHORTS: &[&str] = &["legal", "ceo"];

/// `pay`: `(id, team, bonus, rate)`. Each team but `solo` has six rows,
/// so the cohort threshold releases it; whether its sums are masked is up
/// to the p% rule.
#[rustfmt::skip]
pub const PAY: &[(&str, &str, Option<i64>, f64)] = &[
    // Even bonuses and rates: released.
    ("u1", "support", Some(100), 1.0),
    ("u2", "support", Some(101), 1.25),
    ("u3", "support", Some(102), 1.5),
    ("u4", "support", Some(103), 1.75),
    ("u5", "support", Some(104), 2.0),
    ("u6", "support", Some(105), 2.25),
    // One outlier: 5000 of 5060. Even rates.
    ("s1", "sales", Some(10), 0.25),
    ("s2", "sales", Some(11), 0.5),
    ("s3", "sales", Some(12), 0.75),
    ("s4", "sales", Some(13), 1.0),
    ("s5", "sales", Some(14), 1.25),
    ("s6", "sales", Some(5000), 1.5),
    // Two outliers: each learns the other's from the total.
    ("f1", "field", Some(1), 2.0),
    ("f2", "field", Some(2), 2.0),
    ("f3", "field", Some(3), 2.0),
    ("f4", "field", Some(4), 2.0),
    ("f5", "field", Some(4000), 2.0),
    ("f6", "field", Some(4001), 2.0),
    // A gain and a loss that offset: the total is 20.
    ("t1", "trading", Some(5000), 1.0),
    ("t2", "trading", Some(-4990), 1.0),
    ("t3", "trading", Some(1), 1.0),
    ("t4", "trading", Some(2), 1.0),
    ("t5", "trading", Some(3), 1.0),
    ("t6", "trading", Some(4), 1.0),
    // Six rows, three bonuses.
    ("x1", "sparse", Some(7000), 1.0),
    ("x2", "sparse", None, 1.0),
    ("x3", "sparse", None, 1.0),
    ("x4", "sparse", None, 1.0),
    ("x5", "sparse", Some(1), 1.0),
    ("x6", "sparse", Some(2), 1.0),
    // Even bonuses; one rate is not a number.
    ("l1", "lab", Some(200), 1.0),
    ("l2", "lab", Some(201), 2.0),
    ("l3", "lab", Some(202), 3.0),
    ("l4", "lab", Some(203), 4.0),
    ("l5", "lab", Some(204), 5.0),
    ("l6", "lab", Some(205), f64::NAN),
    // Below k.
    ("o1", "solo", Some(9999), 1.0),
];

/// A scope without the disclosure gate (own-data queries with ZK off).
pub fn ungated_scope() -> QueryScope {
    let mut scope = QueryScope::new(EngineSettings {
        zk: ZkMode::Disabled,
        max_concurrent_queries: 1,
        limits: QueryLimits::default(),
    });
    let ids = StringArray::from_iter_values(ROWS.iter().map(|r| r.0));
    let depts = StringArray::from_iter_values(ROWS.iter().map(|r| r.1));
    let salaries = Int64Array::from_iter_values(ROWS.iter().map(|r| r.2));
    scope
        .register_parquet(
            "people",
            &parquet(&[("id", &ids), ("dept", &depts), ("salary", &salaries)]),
        )
        .expect("register people");
    scope
}

/// A zero-knowledge scope (k = `K`) whose `texts` table holds each `people`
/// department as `Utf8`, `LargeUtf8` and `Utf8View`.
pub fn text_scope() -> QueryScope {
    let mut scope = QueryScope::new(EngineSettings {
        zk: ZkMode::Enabled,
        max_concurrent_queries: 1,
        limits: QueryLimits::default(),
    });
    let depts = || ROWS.iter().map(|r| r.1);
    let utf8 = StringArray::from_iter_values(depts());
    let large = LargeStringArray::from_iter_values(depts());
    let view = StringViewArray::from_iter_values(depts());
    scope
        .register_parquet(
            "texts",
            &parquet(&[("dept", &utf8), ("ldept", &large), ("vdept", &view)]),
        )
        .expect("register texts");
    scope.set_disclosure(Arc::new(MinCountThreshold { k: K }), RULE);
    scope
}

/// A zero-knowledge scope with a `MinCountThreshold` of `k`, if given, and
/// the p% rule at `RULE`.
pub fn scope(k: Option<i64>) -> QueryScope {
    scope_with(k, RULE)
}

/// [`ROWS`] as the `people` table's Parquet: `id`, `dept` and `salary`.
pub fn people_parquet() -> Vec<u8> {
    let ids = StringArray::from_iter_values(ROWS.iter().map(|r| r.0));
    let depts = StringArray::from_iter_values(ROWS.iter().map(|r| r.1));
    let salaries = Int64Array::from_iter_values(ROWS.iter().map(|r| r.2));
    parquet(&[("id", &ids), ("dept", &depts), ("salary", &salaries)])
}

/// [`scope`], with the p% rule at `rule`.
pub fn scope_with(k: Option<i64>, rule: PercentRule) -> QueryScope {
    let mut scope = QueryScope::new(EngineSettings {
        zk: ZkMode::Enabled,
        max_concurrent_queries: 1,
        limits: QueryLimits::default(),
    });
    scope
        .register_parquet("people", &people_parquet())
        .expect("register people");

    let depts = StringArray::from_iter_values(["ceo"]);
    let fake = Int64Array::from_iter_values([9999]);
    scope
        .register_parquet("spoof", &parquet(&[("dept", &depts), ("count(x)", &fake)]))
        .expect("register spoof");

    // `__releasable_0` repeats `team` under the name of a hidden column.
    let ids = StringArray::from_iter_values(PAY.iter().map(|r| r.0));
    let teams = StringArray::from_iter_values(PAY.iter().map(|r| r.1));
    let bonuses = Int64Array::from_iter(PAY.iter().map(|r| r.2));
    let rates = Float64Array::from_iter_values(PAY.iter().map(|r| r.3));
    scope
        .register_parquet(
            "pay",
            &parquet(&[
                ("id", &ids),
                ("team", &teams),
                ("__releasable_0", &teams),
                ("bonus", &bonuses),
                ("rate", &rates),
            ]),
        )
        .expect("register pay");

    if let Some(k) = k {
        scope.set_disclosure(Arc::new(MinCountThreshold { k }), rule);
    }
    scope
}

pub fn parquet(columns: &[(&str, &dyn Array)]) -> Vec<u8> {
    let schema = Arc::new(Schema::new(
        columns
            .iter()
            .map(|(name, array)| {
                Field::new(*name, array.data_type().clone(), array.null_count() > 0)
            })
            .collect::<Vec<_>>(),
    ));
    let arrays = columns
        .iter()
        .map(|(_, array)| make_array(array.to_data()))
        .collect();
    let batch = RecordBatch::try_new(schema.clone(), arrays).expect("batch");
    let mut buf = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut buf, schema, None).expect("writer");
    writer.write(&batch).expect("write");
    writer.close().expect("close");
    buf
}
