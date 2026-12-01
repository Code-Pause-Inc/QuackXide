//! Every SQL example in `docs/RESEARCHER_GUIDE.md` runs over the bypass
//! fixture (`common`), and gets the outcome its first comment lines state,
//! so the guide cannot drift from the gate. An outcome is one of:
//!
//! * `-- Rows: <JSON>`, then optionally `-- Suppressed: <count>`: exactly
//!   these released rows, and that many groups withheld (0 if not stated);
//! * `-- Refused: <reason>`: a refusal with that reason code;
//! * `-- Error: query_invalid`: SQL that does not plan.
//!
//! Every reason a query's SQL can be refused for has an example.

mod common;

use std::collections::BTreeSet;

use quackxide_engine::disclosure::DISCLOSURE_CONTROL;
use quackxide_engine::{QueryError, QueryRefusal, QueryScope};
use serde_json::Value;

use common::{K, people_parquet, scope};

const GUIDE: &str = include_str!("../../../../docs/RESEARCHER_GUIDE.md");

#[derive(Debug)]
enum Outcome {
    Rows { rows: Value, suppressed: usize },
    Refused(String),
    Unplannable,
}

#[derive(Debug)]
struct Example {
    /// The line of the guide that opens the example's block.
    line: usize,
    sql: String,
    outcome: Outcome,
}

/// The guide's ```` ```sql ```` blocks.
fn examples() -> Vec<Example> {
    let mut examples = Vec::new();
    let mut lines = GUIDE.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        if line.trim_end() != "```sql" {
            continue;
        }
        let block: Vec<&str> = lines
            .by_ref()
            .map(|(_, line)| line)
            .take_while(|line| line.trim_end() != "```")
            .collect();
        examples.push(example(index + 1, &block));
    }
    examples
}

fn example(line: usize, block: &[&str]) -> Example {
    let comments: Vec<&str> = block
        .iter()
        .map_while(|line| line.strip_prefix("-- "))
        .collect();
    let sql = block[comments.len()..].join("\n");
    let field = |name: &str| {
        comments
            .iter()
            .find_map(|comment| comment.strip_prefix(name))
            .map(str::trim)
    };
    let outcome = if let Some(rows) = field("Rows:") {
        Outcome::Rows {
            rows: serde_json::from_str(rows)
                .unwrap_or_else(|err| panic!("line {line}: rows are not JSON: {err}")),
            suppressed: field("Suppressed:").map_or(0, |count| {
                count
                    .parse()
                    .unwrap_or_else(|_| panic!("line {line}: suppressed {count:?}"))
            }),
        }
    } else if let Some(reason) = field("Refused:") {
        Outcome::Refused(reason.to_owned())
    } else if field("Error:") == Some("query_invalid") {
        Outcome::Unplannable
    } else {
        panic!("line {line}: the example states no outcome: {comments:?}");
    };
    Example { line, sql, outcome }
}

/// The fixture, with `people` also registered under a name that needs its
/// quotes, as a slug that is not an identifier does.
fn guide_scope() -> QueryScope {
    let mut scope = scope(Some(K));
    scope
        .register_parquet("2026-cohorts", &people_parquet())
        .expect("register 2026-cohorts");
    scope
}

#[tokio::test]
async fn every_example_in_the_guide_gets_its_documented_outcome() {
    let scope = guide_scope();
    let examples = examples();
    assert!(examples.len() > 20, "found {} examples", examples.len());
    let mut failures = Vec::new();
    for example in &examples {
        let result = scope.sql_json(&example.sql).await;
        let suppressed = scope.last_suppressed_rows();
        let documented = match (&example.outcome, &result) {
            (
                Outcome::Rows {
                    rows,
                    suppressed: n,
                },
                Ok(got),
            ) => got == rows && suppressed == *n,
            (Outcome::Refused(reason), Err(err)) => {
                err.refusal().map(QueryRefusal::as_str) == Some(reason.as_str())
            }
            (Outcome::Unplannable, Err(QueryError::Planning)) => true,
            _ => false,
        };
        if !documented {
            failures.push(format!(
                "line {}: documented {:?}, got {result:?} with {suppressed} suppressed\n{}",
                example.line, example.outcome, example.sql
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n\n"));
}

/// `disclosure_control` follows from the deployment's settings or from a
/// resource limit, never from the SQL, so the guide explains it without an
/// example.
#[test]
fn every_refusal_reason_has_an_example() {
    let documented: BTreeSet<String> = examples()
        .into_iter()
        .filter_map(|example| match example.outcome {
            Outcome::Refused(reason) => Some(reason),
            _ => None,
        })
        .collect();
    let mut missing = Vec::new();
    for reason in QueryRefusal::all().map(QueryRefusal::as_str) {
        let covered = if reason == DISCLOSURE_CONTROL {
            GUIDE.contains(&format!("`{reason}`: "))
        } else {
            documented.contains(reason)
        };
        if !covered {
            missing.push(reason);
        }
    }
    assert!(
        missing.is_empty(),
        "reasons the guide has no example of: {missing:?}"
    );
}
