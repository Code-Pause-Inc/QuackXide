<p align="center"><img src="assets/logo.png" alt="QuackXide" width="320"></p>

# QuackXide

**Confidential analytics for organizations that need to work with sensitive data.**

> Data goes in. Analysis comes out. The dataset doesn't.

## Purpose

QuackXide lets organizations open a dataset for analysis while keeping the
underlying records under their control. Data stewards decide who can use a
dataset and can revoke access. Approved collaborators can ask their own
aggregate questions, and the steward gets an audit trail of access and query
activity.

## Why use it

Sending a copy of a dataset gives the recipient more than the answer they
need. Sending a report means the data owner has to prepare another one every
time someone has a follow-up question. QuackXide gives approved collaborators
a way to explore the data while enforcing the rules on what comes back.

- **Clinical research.** A hospital lets an outside research team compare
  outcomes across cohorts without transferring patient records.
- **Supply chain analysis.** A carrier lets a customer compare average delivery
  delays by region without sending individual shipment or customer records.
- **Internal reporting.** A data-owning team gives another department access
  to aggregate trends while keeping the underlying records in its own workspace.

## How it works

1. **Upload and publish.** A steward uploads a Parquet dataset. The browser
   encrypts it before sending it. The steward publishes a listing with a data
   dictionary so collaborators know what questions the dataset can answer.
2. **Request and approve access.** A researcher requests access to the listed
   dataset. The steward decides whether to grant it and can withdraw it later.
3. **Query and review results.** The researcher runs a supported aggregate
   query in the browser. QuackXide checks access, runs the query in a verified
   enclave, and applies disclosure controls before returning the result.

The [researcher guide](docs/RESEARCHER_GUIDE.md) shows supported queries and
how to interpret released groups, withheld results, and refusals.

## Security posture

| Boundary | What it protects |
| --- | --- |
| **Data at rest** | Dataset contents are encrypted before storage. Listings and access records are separate from the encrypted dataset. |
| **Data in use** | The query engine decrypts and processes the data in an attested confidential computing environment, in memory. |
| **Results** | Researchers receive aggregates, not source records. Disclosure rules withhold small groups and mask totals that would reveal too much about individual records. The enclave signs and encrypts the released result for the intended researcher. |
| **Oversight** | Dataset grants are revocable. The audit stream records security decisions and outcomes without copying source records into the log. |

The [threat model](docs/THREAT_MODEL.md) explains the trust boundaries, the
scope of each control, and how those controls are tested.

## System at a glance

| Component | Role |
| --- | --- |
| **Steward and researcher workspaces** | React and TypeScript frontends for publishing datasets, approving access, and running research queries. The browser crypto worker handles encryption and opens results. |
| **Encrypted Drive** | A separate workspace for files encrypted with browser-held keys before upload. |
| **API and query engine** | A Rust service built on Axum, with Apache DataFusion, Arrow, and Parquet for aggregate analysis and disclosure checks. |
| **Vault and access registry** | The vault stores encrypted dataset snapshots. The registry records listings, requests, grants, and usage. |

The production deployment design runs the API and query engine together in
Google Confidential Space on Intel TDX, with Cloud KMS controlling key release
to the attested workload. See the [architecture](docs/ARCHITECTURE.md) for
the full data paths and [design decisions](docs/adr/) for the reasoning
behind them.

## Development

For a hands-on walkthrough with synthetic data, follow the
[local setup guide](docs/LOCAL_SETUP.md). The
[simulated enclave](docs/LOCAL_SETUP.md#simulated-tee-local-docker) lets the team
exercise the upload and research workflow locally.

| For more detail | Read |
| --- | --- |
| Set up a workstation and run checks | [Development guide](docs/DEVELOPMENT.md) |
| Understand verification and performance | [Testing](docs/TESTING.md) and [benchmarks](docs/BENCHMARKS.md) |
| Compare the local simulation and production topology | [Simulated enclave and Google Cloud](docs/SIMULATED_TEE_GCP_GUIDE.md) |
| Check release scope and fixture requirements | [Project scope](docs/PROJECT_SCOPE.md) and [data policy](docs/DATA_POLICY.md) |

## Team

**Founder and maintainer:** Jeremy L.D. Ryan (@AxolDad), Code Pause, Inc.

**University of San Francisco core contribution team:** Jake Abendroth,
William Shenker, Angelina Tam, and Gabriel Zubovsky.

[Full contributor credits](CONTRIBUTORS.md)

## Contributing

[Contribution guide](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) ·
[Security reporting](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

Copyright 2026 Code Pause, Inc., Jeremy L.D. Ryan (@AxolDad) <Jeremy.Ryan@codepause.com>.

Licensed under either of Apache License, Version 2.0 (`LICENSE-APACHE`) or
MIT license (`LICENSE-MIT`), at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in
QuackXide by you, as defined in the Apache-2.0 license, shall be
dual-licensed as above, without any additional terms or conditions.
