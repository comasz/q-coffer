# Contributing

Thanks for helping. Please read this, the [development guide](docs/development.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and the [security model](SECURITY_MODEL.md) before opening a pull request.

## Licence of contributions

Everything you contribute is licensed under the project's [Apache License 2.0](LICENSE). You keep your copyright.

## Sign your commits (DCO)

Every commit must carry a Developer Certificate of Origin sign-off, certifying that you wrote the change or have the right to submit it under the project's licence, as set out at [developercertificate.org](https://developercertificate.org). Add it with `git commit -s`.

## Welcome

- Bug fixes and tests, especially tests that try to break a rule in the security model.
- Simpler setup and clearer wording in the app.
- New one-click connectors for agent clients.
- Secret format hints for more services.
- Documentation and translations.

## Declined

- Home-made cryptography, new primitives or constructions, or crypto code outside `internal/crypto`.
- Any classical-only encryption, key exchange or TLS fallback.
- Any way for the server to see plaintext values, names, notes or private keys.
- Any way for an agent to create or widen a grant, or to reach a break-glass item.
- Telemetry, analytics or "phone home" features.
- Large features the [README](README.md#deliberately-small) leaves out on purpose, such as certificate issuing, dynamic database credentials or clustering.
- Dependencies under GPL or AGPL, or code copied from other projects without a compatible licence and a NOTICE entry.
- Real secrets, keys or tokens anywhere, including tests and commit messages.

## Before you open a pull request

- [ ] Commits are signed off (`git commit -s`).
- [ ] `task test`, `task lint`, `task check-secrets`, `task check-licences`, `task check-data` and `task check-crypto` pass.
- [ ] New behaviour has tests, including a test for the rule it could break.
- [ ] Only obviously fake secret values in tests.
- [ ] New settings have documented defaults.

## Reporting security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
