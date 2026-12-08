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

**Context strings.** Every ML-DSA signature uses a context string naming its purpose, so a signature made for one purpose can never be replayed for another: `q-coffer/v1/grant`, `q-coffer/v1/request`, `q-coffer/v1/audit`, `q-coffer/v1/pairing`, `q-coffer/v1/release` and `q-coffer/v1/item`, which covers a stored secret version (see [Sealed messages](#sealed-messages)).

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

## Sealed messages

`Seal` encrypts a message to one or more recipients, and `Open` decrypts it with the identity of any one of them. They are the only way the rest of q-coffer encrypts or decrypts a secret, a name, a note or a share.

**Format.** What `Seal` writes is an ordinary age file: the `age-encryption.org/v1` line, one `mlkem768x25519` recipient stanza for each recipient, a MAC, and the ChaCha20-Poly1305 payload in 64 KiB chunks. Nothing is added or changed, so `age -d -i KEY FILE` opens it with the identity of any one recipient, and `Open` opens what the `age` tool makes for hybrid recipients. `Seal` takes only hybrid recipients, so a classic key cannot be sealed to. A recipient named twice is written once. The file is not yet wrapped in q-coffer's own versioned envelope (see [Formats and versioning](#formats-and-versioning)); until it is, the first line is the only version marker, and `Open` refuses any other.

**Everything or nothing.** `Open` checks the whole file, to its last byte, before it returns anything. A file that was cut short (also exactly between two chunks), added to, rearranged, mixed with another file or changed in any single bit gives an error and no data, not even the part before the damage. A failed `Open` erases what it had already decrypted.

**What `Open` refuses on purpose.** A file with a recipient stanza of any type other than `mlkem768x25519`, even next to a hybrid one. The age specification says a reader should ignore stanzas it does not know, but a file that a classic key, a passphrase or an unknown kind of key can also open is only as safe as that key, and q-coffer never writes one. The `age` tool itself will not make such a file. The age project's published test files are part of the tests, and the four where this rule makes the result differ from the specification are listed there by name.

**Limits.** Both functions take limits from the settings: the largest message (`limits.max_secret_bytes` for a secret, `limits.max_metadata_bytes` for names and notes) and the most recipients (`limits.max_recipients`, at most 1024, which is all one age file can hold). Zero or missing limits are refused, so forgetting them can never mean "no limit". `Open` applies them too, because what it reads may come from a server that is not trusted. A limit must therefore never be lowered below what stored data was sealed with.

**What the server learns.** The size of the file, which gives the length of the message exactly, and the number of recipients. It does not learn who they are, because hybrid recipients are anonymous, and it learns nothing of the message.

**What sealing does not do.**

- It does not say who sealed a message. A recipient is a public key, the server knows every public key, and anyone who knows one can seal a message that its owner will open without complaint. A server could therefore make up a value.
- It does not tie a message to a place or a time. A stored file can be swapped for another one sealed to the same recipients, or for an older version of itself.
- It does not take back what a former recipient kept. Sealing again without them closes the new file to them, not the old one.

So every sealed file that is stored is covered by a record signed by its owner that names the item, the version and the SHA-512 hash of the file (context `q-coffer/v1/item`), and readers check that record before they use the value. Sealing keeps a message secret, and the signature says where it belongs and who put it there.

**Errors.** They are written for the owner, never contain any of the data (the age library quotes the start of what it is given, so its errors are never passed on), and say what to do with the answer:

| Error | Meaning | What a caller does |
| --- | --- | --- |
| Wrong key | The data is sealed for other keys. A damaged part meant for this key reads the same way. | Routine, for example after an agent was revoked. |
| Damaged or changed | The header or the message does not check out. | An integrity alarm: audit it, and treat the stored copy as bad. |
| Not sealed by q-coffer | It does not start like an age file. | A bug or a wrong file. |
| Also meant for a key that is not quantum-safe | The refusal above. | Refuse, and report it. |
| Too large, too many recipients | Over the limits. | Refuse. |

**Memory.** Go cannot erase the copies of a message that the age library makes while it works, so wiping is a best effort. The caller erases the result of `Open` when it is done with it.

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
