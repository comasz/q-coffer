# 05 Dev tooling

> Part of q-coffer, licensed under Apache-2.0.

One task runner holds every command a developer needs.

## Task runner

Use [Task](https://taskfile.dev) (go-task) with a single `Taskfile.yml` at the repo root. Every public task has a one-line `desc`, so `task --list` documents it.

| Task | What it does | Notes |
| --- | --- | --- |
| `setup` | Download Go modules and web app dependencies | |
| `build` | Build the web app, embed it, build `bin/qcoffer` | |
| `test` | All unit tests with the race detector | Fake secrets only; no network except `httptest` servers |
| `test-interop` | Decrypt q-coffer exports and the file that wraps the owner's keys with the standard `age` tool, and check q-coffer signatures with OpenSSL | Each part skips cleanly when its tool is missing (for signatures, an OpenSSL that knows ML-DSA, version 3.5 or newer), unless `QCOFFER_TEST_REQUIRE_AGE` or `QCOFFER_TEST_REQUIRE_OPENSSL_MLDSA` is set, which makes a missing tool a failure |
| `fuzz` | Run the fuzz tests for a short, fixed time | |
| `lint` | `go vet`, golangci-lint, `check-crypto` | |
| `format` | Format Go and TypeScript | |
| `check-secrets` | gitleaks over history, staged and unstaged changes, then the project's own patterns | Never prints a value |
| `check-licences` | Fail on any dependency licence not compatible with Apache-2.0 | Looks at every module the dependency graph names, compiled or not, so each must be listed with its licence in `scripts/licences.allow` |
| `check-data` | Fail if a vault database, export, backup, key file or `.env` is tracked by git | |
| `check-crypto` | Fail if any package outside `internal/crypto` imports a cryptographic package, or any banned algorithm is imported anywhere | Core security invariant. The WebAuthn library may be named by `internal/passkey` only |
| `dev` | Run the vault locally with a throwaway data directory and fake secrets | |

**Tests never reach a real keychain.** The program gets its keychain from one function that a test replaces, and the adapter for the real one refuses every call inside a test binary, so a test that forgets to give itself a keychain finds none. `internal/keychain/keychaintest` has a keychain in memory with a fault for every way a real one misbehaves (locked, denied, slow, gone, forgetful), and one set of checks that it and the adapter must both pass.

**Tasks that must never exist:** anything that prints a secret, a private key or the `.env` file; anything that turns off TLS or post-quantum key exchange; anything that talks to a real secret service or a real account.

## Continuous integration

Run on every pull request and push to main: `test`, `lint`, `check-secrets`, `check-licences`, `check-data` and `check-crypto`. The test job installs a pinned `age` and sets `QCOFFER_TEST_REQUIRE_AGE`, so the age interop tests really run. It also sets `QCOFFER_TEST_REQUIRE_OPENSSL_MLDSA`: the OpenSSL on the runner image is 3.5 or newer and can do ML-DSA, so the signature interop tests really run too. Where a developer's OpenSSL cannot do ML-DSA, as is the case with the LibreSSL that ships with macOS, those tests skip, and the known-answer signatures pinned in the tests, which three independent implementations agree on, carry the same comparison in every run. The test that connects to the server with OpenSSL (`QCOFFER_TEST_REQUIRE_OPENSSL_TLS`) is not made mandatory in CI: it needs an OpenSSL that can do ML-DSA in TLS and `X25519MLKEM768`, and skips without one, so it always runs for a developer who has such an OpenSSL (`task test-interop`). A separate Secret scan workflow runs gitleaks over the full history. In the GitHub repository settings, turn on secret scanning with push protection and Dependabot alerts.
