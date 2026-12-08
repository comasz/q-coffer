# 01 Crypto spec

> Part of q-coffer, licensed under Apache-2.0.

How q-coffer encrypts, signs and splits keys. The short version: everything encrypted uses **age with hybrid post-quantum recipients**, everything signed uses **ML-DSA-65**, and every connection uses **hybrid post-quantum TLS**. All of it comes from the Go standard library or age. Nothing is home-made.

## Algorithms

| Purpose | Algorithm | Implementation | Why |
| --- | --- | --- | --- |
| Encrypting secrets and sealed messages | age v1.3 hybrid recipients (`mlkem768x25519`, ML-KEM-768 + X25519, also known as X-Wing), payload ChaCha20-Poly1305 | `filippo.io/age` | Open, audited, widely used format. Hybrid: safe if either ML-KEM or X25519 holds. Exports can be decrypted with the standard `age` tool. |
| Signing grants, requests and audit entries | ML-DSA-65 (FIPS 204), with a context string per purpose | Go `crypto/mldsa` | NIST standard, in the Go standard library. |
| Transport | TLS 1.3, key exchange `X25519MLKEM768` only | Go `crypto/tls` | Hybrid post-quantum key exchange. Classical-only clients are refused. |
| Hashing (audit chain, fingerprints) | SHA-512 | Go `crypto/sha512` | Large margin against quantum search. |
| Splitting break-glass keys | XOR for 2-of-2; Shamir secret sharing over GF(256) for 2-of-3 | A vetted, licence-compatible Shamir implementation (for example OpenBao's, MPL-2.0) | Information-theoretically secure, so unaffected by quantum computers. Never written from scratch. |
| Randomness | Operating system CSPRNG | Go `crypto/rand` | `math/rand` is banned outside tests. |
| Passkey approvals | WebAuthn, user verification required | `github.com/go-webauthn/webauthn` | Phishing-resistant, built into every modern phone, cross-device QR flow included. |
| TOTP fallback | RFC 6238, 6 digits, 30 seconds | A vetted library such as `github.com/pquerna/otp` | Only if the owner turns it on. Symmetric, so not exposed to quantum attacks, but phishable. |

**Signatures are ML-DSA-65 alone, not a hybrid.** Hybrid (composite) ML-DSA signatures are still being standardised. Every signed format carries an algorithm identifier and a version, so composite signatures can be added once the IETF standard is published, without breaking old data.

**Context strings.** Every ML-DSA signature uses a context string naming its purpose, so a signature made for one purpose can never be replayed for another: `q-coffer/v1/grant`, `q-coffer/v1/request`, `q-coffer/v1/audit`, `q-coffer/v1/pairing`, `q-coffer/v1/release`.

## Identities

An identity is a key pair. Private keys never leave the device they were made on, except the owner identity, which travels only between the owner's own devices, encrypted.

| Identity | Made on | Keys | Private key kept in |
| --- | --- | --- | --- |
| **Owner** | First owner device, during setup | age hybrid identity (decrypt) and ML-DSA-65 (sign grants) | Wrapped by a device key: the OS keychain on desktops, or a key derived from a passkey (WebAuthn PRF) in the browser |
| **Recovery** | During setup | age hybrid identity | Only on the printed recovery kit (text and QR code). The vault keeps only the public recipient. |
| **Agent** | The agent's machine, at pairing | age hybrid identity and ML-DSA-65 | The OS keychain, or a file readable only by the user (mode 0600) where no keychain exists |
| **Break glass** | During setup | age hybrid identity, split into shares | Never whole. See below. |
| **Server** | First start | ML-DSA-65 (signs audit entries) and the TLS key | The server's data directory |

### Key text formats

Public keys (recipients) and private keys (identities) are written in the standard age text formats, so the `age` tool can use them too:

| Key | Text | Length |
| --- | --- | --- |
| Recipient (public) | `age1pq1…` | 1959 characters |
| Identity (private) | `AGE-SECRET-KEY-PQ-1…` | 77 characters |

q-coffer reads only these two forms. It refuses every other kind of key and says why: classic X25519 keys (`age1…`, `AGE-SECRET-KEY-1…`) are not quantum-safe, and SSH, plugin and hardware-token keys are not supported. A key must be in exactly its canonical form, with no spaces, no changed letter case and no extra text. No error message repeats the text that was read, because it may be a private key, and a private key never turns into text by accident: printing, logging or encoding an identity gives a short placeholder or an error.

A recipient whose X25519 half is a point of small order is well-formed, but encrypting to it fails, so the hybrid can never quietly be as weak as ML-KEM alone.

## What is encrypted to whom

- **A normal secret** is an age file encrypted to: the owner, the recovery identity, and each agent currently granted that secret.
- **The secret's name, notes and settings** are a separate small age file with the same recipients. The server sees only an opaque id, sizes and timestamps.
- **A break-glass item** is encrypted to the break-glass identity and the recovery identity only. It is **not** encrypted to the owner directly, so an owner device alone cannot open it.
- **Changing who can read a secret** (granting or revoking) means the owner's device decrypts and re-encrypts it to the new set of recipients. The server never sees the plaintext.

**Revoking cannot erase what an agent already saw.** An agent that held a grant may have kept the ciphertext and its own key. Revoking stops the server from handing out new copies and makes the agent helper refuse to use it, but real revocation means rotating the secret. The app says so whenever a grant is revoked.

## Break-glass key splitting

The break-glass identity's secret seed is split as soon as it is created, and the whole seed is wiped:

- **2-of-2 (default):** share **D** is encrypted to the owner identity and stored on the vault. Share **S** is held by the vault server and released only after a fresh passkey approval. Neither share alone reveals anything.
- **2-of-3 (with a second approver):** Shamir shares for the owner (D), the server (S, released after the owner's passkey approval) and the second approver (encrypted to their identity, released after their own passkey approval). Two approvals are needed.

When an approval succeeds, the server encrypts share S to a fresh one-time age identity made by the requesting device for this request. The device combines the shares, decrypts the item, shows it, and wipes the combined seed. The recovery identity can always open break-glass items directly. That is what the recovery kit is for, and why it must be stored offline.

## Request signing (no bearer tokens for agents)

Agents and devices never hold an API key or bearer token. Every request is signed:

- The signature covers the method, path, a SHA-512 hash of the body, a timestamp and a random nonce, with context `q-coffer/v1/request`.
- The server rejects a request whose timestamp is more than 60 seconds off, or whose nonce it has already seen in the last 5 minutes.
- A leaked agent config file is harmless, because the private key is in the keychain, not the file.

Browser sessions for the owner use a passkey login and a short-lived session cookie (`HttpOnly`, `Secure`, `SameSite=Strict`).

## Audit chain

Each audit entry holds a sequence number, the time, the actor (owner, agent or device id), the action, the item id (never the name or value), the result, and the SHA-512 hash of the previous entry. The server signs each entry with ML-DSA-65. A signed agent request is kept with the entry it caused. `qcoffer audit verify` checks every hash and signature from the first entry.

## Formats and versioning

- Every stored object starts with a format version and an algorithm identifier.
- Unknown versions or algorithms are refused, never guessed.
- A new algorithm is added as a new version. Old data stays readable until the owner re-encrypts it, which happens automatically in the background after an upgrade.

## Rules for crypto code

- All cryptographic code lives in `internal/crypto`. Other packages call its small API: `Seal`, `Open`, `Sign`, `Verify`, `Split`, `Combine`, `NewIdentity`. `task check-crypto` fails the build otherwise.
- Banned everywhere: `crypto/md5`, `crypto/sha1` (except inside the TOTP library), `crypto/des`, `crypto/rc4`, `crypto/rsa`, `crypto/dsa`, `crypto/elliptic`, and `math/rand` outside tests.
- Every function in `internal/crypto` has tests, including tampering tests (a changed byte must fail), wrong-key tests, and fuzz tests for every parser.
- Secret material is wiped from memory when no longer needed, where Go allows it. Secrets are never converted to strings for logging or errors.
