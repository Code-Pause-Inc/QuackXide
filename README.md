<p align="center"><img src="assets/logo.png" alt="QuackXide" width="200"></p>

# QuackXide

**Data goes in. Analysis comes out. The dataset doesn’t.**

QuackXide lets organizations run collaborative analysis on sensitive data
without handing over the underlying records. The data owner decides who
can use a dataset. Approved collaborators can ask their own aggregate
questions, and the owner keeps an audit trail of access and activity.

## When to use it

- **Clinical research.** A hospital lets an outside research team compare
  outcomes across cohorts while keeping patient records under hospital control.
- **Supply chain analysis.** A carrier lets a customer compare average delivery
  delays by region without sending individual shipment or customer records.

Use QuackXide when collaborators need to ask follow-up questions, but the
organization holding the data needs to keep control of the records.

## How it works

1. **Publish a dataset.** A data steward uploads the encrypted dataset and
   publishes a dictionary that describes what’s available.
2. **Grant access.** The steward approves a collaborator’s access to that
   dataset and can revoke it when the work is finished.
3. **Run the analysis.** The collaborator submits aggregate queries from
   their browser. QuackXide applies the disclosure rules to each answer and
   returns the results the collaborator is allowed to see.

## How the data stays protected

QuackXide stores dataset contents encrypted and runs queries in a verified
confidential computing environment. It withholds small groups and masks
overly revealing totals before releasing results. Results are signed and
encrypted for the intended collaborator; access and query activity are
recorded for audit.

## Explore the documentation

- [Architecture](docs/ARCHITECTURE.md): how the browser, storage, and query engine fit together.
- [Threat model](docs/THREAT_MODEL.md): who can see what, and how the controls are enforced.
- [Researcher guide](docs/RESEARCHER_GUIDE.md): supported analysis, query examples, and how to read results.
- [Benchmarks](docs/BENCHMARKS.md): what is measured and how to reproduce it.
- [Release scope](docs/PROJECT_SCOPE.md) and [design decisions](docs/adr/): the v1 design and decisions behind it.

## Development

[Run QuackXide locally](docs/LOCAL_SETUP.md), including the
[simulated enclave](docs/LOCAL_SETUP.md#simulated-tee-local-docker).
See the [development guide](docs/DEVELOPMENT.md),
[testing guide](docs/TESTING.md), and [data policy](docs/DATA_POLICY.md).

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
