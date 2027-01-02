# Development guide

How q-coffer is built, and the rules every change must follow. Read it before writing code or opening a pull request.

## Read first, in this order

1. [README.md](../README.md) for what the project is.
2. [SECURITY_MODEL.md](../SECURITY_MODEL.md). Its rules override anything else when they conflict.
3. [01-crypto-spec.md](01-crypto-spec.md), then [02-agent-access-spec.md](02-agent-access-spec.md), [03-break-glass-spec.md](03-break-glass-spec.md) and [04-app-spec.md](04-app-spec.md).
4. [05-dev-tooling.md](05-dev-tooling.md).

## Build order

Build in this order. Each phase ends with passing tests and a short summary of what changed.

1. **Foundations.** Go module, package layout, settings, linting, tests, CI, task runner, the crypto import check.
2. **Crypto core.** Sealing and opening with age hybrid recipients, ML-DSA signing with context strings, key splitting, identities, versioned formats. Nothing stores or sends a secret before this exists and is tested.
3. **Storage and audit.** SQLite store holding ciphertext only, items and versions, signed grants, the signed audit chain.
4. **Server.** The HTTP API, hybrid-post-quantum-only TLS, signed requests, owner passkey login.
5. **CLI and owner keys.** Setup, owner and recovery identities, the OS keychain, the recovery kit, add, list, import, export.
6. **Agent access.** Pairing, grants, HTTP and run modes, output scrubbing, the MCP server, one-click connectors, "ask every time", revoke and lock.
7. **Web app.** The setup wizard and the Secrets, Agents, Activity and Settings screens, with the crypto core compiled to WebAssembly so the browser uses the same code.
8. **Break glass.** Split keys, phone QR approval, waiting periods, second approvers, alerts, reveal once, rotate reminders, drills, TOTP fallback.
9. **Packaging.** Release builds for macOS, Linux and Windows, Docker image, Homebrew formula, MCP Bundle, signed releases, install script.
10. **Hardening.** Longer fuzzing, a threat-model review against the security model, an independent review checklist, version 0.1.0.

## Rules that are never broken

These restate [SECURITY_MODEL.md](../SECURITY_MODEL.md) for people writing code. The security model wins if they ever differ.

- **Zero knowledge.** The server never receives a plaintext value, name, note or private key.
- **Post-quantum only.** Hybrid ML-KEM-768 + X25519 for every encryption, `X25519MLKEM768` only for TLS, ML-DSA-65 for signatures. No classical fallback.
- **No home-made cryptography.** Only the Go standard library, age and the libraries listed in the crypto spec. All crypto code in `internal/crypto`.
- **Agents use, never see,** unless the owner turned on reveal. Agents never touch break glass. Only the owner grants.
- **No secrets in the repo, logs or errors.** Tests use obviously fake values such as `test-value-not-a-real-secret`. Never commit `.env`, a vault database, an export or a key file.
- **Settings, not constants.** Every timeout, expiry, limit and default lives in settings with documented defaults.
- **Licences.** Only dependencies under licences compatible with Apache-2.0 (MIT, BSD, ISC, Apache-2.0, MPL-2.0). No GPL or AGPL. Prefer the Go standard library.

## Code layout

| Package | Responsibility |
| --- | --- |
| `cmd/qcoffer` | The single binary: vault, CLI and agent helper |
| `internal/crypto` | The only package that touches cryptography: seal, open, sign, verify, split, combine, identities |
| `internal/keys` | Making and storing identities: the owner's keys and an agent's (a folder has a role, and the role names its files and its keychain entry), wrapped with a key in the OS keychain or in plain files, the recovery kit, the setup of a new vault |
| `internal/keychain` | The OS keychain behind a small interface (the library that talks to it is named here only); `keychaintest` has one in memory for tests |
| `internal/privatefs` | The file operations that private key files need, shared by the owner's keys and the server's keys: a private folder, whole files linked into place, the folder flushed, plain files only |
| `internal/secrets` | The owner's side of keeping secrets: sealing a new secret to the owner and the recovery key, signing it (one at a time, or a whole file's worth at once, all or none), removing one with the owner's signed removal, listing and opening what the vault holds through the owner's own keys (the vault is never trusted for them), reading every secret as the age files an export holds and writing them to a folder, and checking every version against what this computer has seen of the vault |
| `internal/seen` | What the owner's device remembers of the vault: the newest version it has checked of each secret, one small file each in a private folder beside the owner's keys, so that a vault that shows an older version is noticed (no name, no note, no value, and no cryptography of its own) |
| `internal/store` | SQLite storage of ciphertext, public keys and signed records |
| `internal/vault` | Items, versions, grants and their rules |
| `internal/audit` | The hash-chained, signed audit log |
| `internal/server` | HTTP API, TLS configuration, request signature checks, the passkey and session addresses, the agent pairing addresses, and what a client needs of them (`ClientTLSConfig`, `SignHTTPRequest`, `EncodePairingRequest`, `ExplainConnectionError`); `servertest` has a certificate, a fake vault that answers as a test says, and the real vault with an owner, for the tests of programs that talk to one |
| `internal/passkey` | The owner's passkey login: options and checks (go-webauthn, named here only), the steps and sessions kept in memory |
| `internal/pairing` | The pairing requests that are waiting for the owner, kept in memory: their codes, their time, and the rule that each is answered once |
| `internal/agentclient` | The agent's side of pairing: the request and what it was paired with (two small files in the agent's folder), the client of the vault that reads its answers strictly, and the pairing itself (`Pair`), which checks the owner's approval against the owner's fingerprint |
| `internal/agent` | The helper's HTTP and run modes, output scrubbing |
| `internal/mcp` | The MCP server |
| `internal/breakglass` | Approvals, share release, waiting periods, second approvers, TOTP |
| `internal/settings` | Settings with documented defaults |
| `web/` | The Next.js web app, exported as static files and embedded in the binary |

## Conventions

- Go 1.27 or newer: `crypto/mldsa` first shipped in Go 1.27 (`crypto/hpke` in Go 1.26), and `go.mod` says so.
- Pure Go, no cgo, so the binary cross-compiles everywhere. SQLite through `modernc.org/sqlite`.
- **Tests for every rule:** a classical-only TLS client is refused; a tampered ciphertext or signature fails; a request with an old timestamp or reused nonce fails; an agent cannot reach a break-glass item; an expired grant is refused; output scrubbing catches encoded values.
- **Plain language.** Errors and audit entries are written for the owner, not as stack traces.
- Use the task runner commands in [05-dev-tooling.md](05-dev-tooling.md) rather than ad hoc shell commands.
