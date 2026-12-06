# Architecture Decision Records

Significant design decisions are recorded here, one file per decision,
numbered in order: `NNNN-short-title.md`. A record is never rewritten after
it is accepted; a later record supersedes it.

Write a record when a change alters a trust boundary, a cryptographic
suite, a wire or storage format, the disclosure gate, a public API, or a
dependency that handles plaintext or keys.

## Template

```markdown
# NNNN. Title

* Status: Proposed | Accepted | Superseded by NNNN
* Date: YYYY-MM-DD

## Context

The problem and the forces at play.

## Decision

What we will do.

## Consequences

What becomes easier or harder, and what must now be true.
```

## Records

* [0001. Hybrid post-quantum cryptographic suites](0001-hybrid-post-quantum-suites.md)
* [0002. Refuse grouping sets and positional subsets in the disclosure gate](0002-refuse-grouping-sets-and-positional-subsets.md)
* [0003. Connector data as versioned snapshots](0003-connector-data-as-versioned-snapshots.md)
* [0004. Key custody and attested key release](0004-key-custody.md)
* [0005. Query and deployment topology](0005-query-topology.md):
  extends 0004's key-release condition with the deployment configuration
* [0006. Sign-in, identity and token signatures](0006-sign-in-and-tokens.md)
* [0007. Hybrid suite construction, libraries, browser key storage and migration](0007-hybrid-suite-construction.md)
* [0008. Upgrade DataFusion, Arrow, Parquet, and `object_store`](0008-datafusion-55-upgrade.md)
* [0009. Production mode: one runtime switch, refused development paths](0009-production-mode.md)
* [0010. Sealed research queries and results](0010-sealed-research-queries-and-results.md)
* [0011. Refuse expressions that can fail at runtime in the disclosure gate](0011-refuse-expressions-that-can-fail-at-runtime.md)
* [0012. Steward dataset upload](0012-steward-dataset-upload.md)
* [0013. Per-query resource limits](0013-per-query-resource-limits.md)
* [0014. Steward upload in the browser: the Parquet footer reader and the seal](0014-browser-upload-footer-reader.md)
* [0015. Refuse `MIN` and `MAX`, and mask dominated sums, in the disclosure gate](0015-refuse-min-max-and-mask-dominated-sums.md)
* [0016. Registry store: versioned records in the vault bucket](0016-registry-store.md)
* [0017. Upgrade DataFusion to 56, Arrow and Parquet to 60, and `object_store` to 0.14](0017-datafusion-56-upgrade.md):
  replaces 0008's versions
* [0018. A query budget on own-data queries](0018-own-data-query-budget.md)
