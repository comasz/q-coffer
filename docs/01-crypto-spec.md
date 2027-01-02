# 01 Crypto spec

> Part of q-coffer, licensed under Apache-2.0.

How q-coffer encrypts, signs and splits keys. The short version: everything encrypted uses **age with hybrid post-quantum recipients**, everything signed uses **ML-DSA-65**, and every connection uses **hybrid post-quantum TLS**. All of it comes from the Go standard library or age. Nothing is home-made.

## Algorithms

| Purpose | Algorithm | Implementation | Why |
| --- | --- | --- | --- |
| Encrypting secrets and sealed messages | age v1.3 hybrid recipients (`mlkem768x25519`, ML-KEM-768 + X25519, also known as X-Wing), payload ChaCha20-Poly1305 | `filippo.io/age` | Open, audited, widely used format. Hybrid: safe if either ML-KEM or X25519 holds. Exports can be decrypted with the standard `age` tool. |
| Signing grants, requests, audit entries, pairings, break-glass releases and stored secret versions | ML-DSA-65 (FIPS 204), with a context string per purpose | Go `crypto/mldsa` (Go 1.27 or newer) | NIST standard, in the Go standard library. |
| Transport | TLS 1.3, key exchange `X25519MLKEM768` only | Go `crypto/tls` | Hybrid post-quantum key exchange. Classical-only clients are refused. |
| Hashing (audit chain, fingerprints) | SHA-512 | Go `crypto/sha512` | Large margin against quantum search. |
| Splitting break-glass keys | Shamir secret sharing over GF(256), for 2-of-2 and 2-of-3 | `helper/shamir` of OpenBao's SDK (MPL-2.0), as a Go module | Information-theoretically secure, so unaffected by quantum computers. Never written from scratch: not even the 2-of-2 case, which is a threshold of 2 with 2 shares. |
| Randomness | Operating system CSPRNG | Go `crypto/rand` | `math/rand` is banned outside tests. |
| Passkey login and approvals | WebAuthn, user verification required; ML-DSA passkeys first, EdDSA, ES256 and RS256 until devices make ML-DSA ones | `github.com/go-webauthn/webauthn`, named by `internal/passkey` only | Phishing-resistant, built into every modern phone, cross-device QR flow included. See [Passkeys and sessions](#passkeys-and-sessions). |
| TOTP fallback | RFC 6238, 6 digits, 30 seconds | A vetted library such as `github.com/pquerna/otp` | Only if the owner turns it on. Symmetric, so not exposed to quantum attacks, but phishable. |

**Signatures are ML-DSA-65 alone, not a hybrid.** Hybrid (composite) ML-DSA signatures are still being standardised. Every signed format carries an algorithm identifier and a version, so composite signatures can be added once the IETF standard is published, without breaking old data.

**Context strings.** Every ML-DSA signature uses a context string naming its purpose, so a signature made for one purpose can never be replayed for another: `q-coffer/v1/grant`, `q-coffer/v1/request`, `q-coffer/v1/audit`, `q-coffer/v1/pairing`, `q-coffer/v1/release` and `q-coffer/v1/item`, which covers a stored secret version (see [Sealed messages](#sealed-messages)). How a signature is made, checked and written down is in [Signatures](#signatures).

## Identities

An identity is a key pair. Private keys never leave the device they were made on, except the owner identity, which travels only between the owner's own devices, encrypted.

| Identity | Made on | Keys | Private key kept in |
| --- | --- | --- | --- |
| **Owner** | First owner device, during setup | age hybrid identity (decrypt) and ML-DSA-65 (sign grants and secret versions) | Wrapped by a device key: one file sealed to a key that only the OS keychain holds (see [Wrapped owner keys](#wrapped-owner-keys)). In the browser, a key derived from a passkey (WebAuthn PRF), which is not built yet. On a computer with no keychain, two files with mode 0600 in a folder with mode 0700, protected by their mode alone. |
| **Recovery** | During setup | age hybrid identity | Only on the printed recovery kit (text and QR code, see [the app spec](04-app-spec.md#the-recovery-kit)). The vault keeps only the public recipient. |
| **Agent** | The agent's machine, at pairing | age hybrid identity and ML-DSA-65 | Kept as the owner's are (see [Wrapped owner keys](#wrapped-owner-keys)), in a folder of their own with other file names: one file, `agent-keys.wrapped`, wrapped with a key in the OS keychain (an account that starts with `agent-keys-`), or, where no keychain exists, two files with mode 0600, `agent-identity.key` and `agent-signing.key`. The code that reads one role's folder refuses the other's. They are never moved under the keychain later: `keys protect` is the owner's. |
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

### Wrapped owner keys

The owner's two private keys are kept in a private folder on the owner's device, in one of two forms. Which one is the owner's setting `keys.storage` (see [the app spec](04-app-spec.md#where-the-owners-keys-are-kept)).

**Wrapped** (a keychain): one file, `owner-keys.wrapped`, with mode 0600.

| Bytes | Holds |
| --- | --- |
| 0 | the format of the file, 1 |
| 1 | what protects it, 1: a key in the operating system's keychain |
| 2 to 17 | the id of that key, 16 random bytes |
| 18 to the end | a sealed message ([Sealed messages](#sealed-messages)) to one recipient, the device key, of 111 bytes: the owner's signing key (34 bytes, as `Export` writes it) and then the owner's identity as text (77 bytes), with nothing between them |

The **device key** is an age hybrid identity made for this vault on this device, at the moment the owner's keys are kept. It is kept in the operating system's keychain (the macOS Keychain, the Secret Service on Linux, the Windows Credential Manager) under the service `q-coffer` and the account `owner-keys-` followed by the id in hex, and nowhere else: not in a file, and its public half is not stored at all. So somebody who has only the folder, from a backup or a synced folder or a copied disk, cannot open the file, and cannot make another file that this one could be swapped for, because they do not know what to seal to. The seal is the ordinary [`Seal`](#sealed-messages) under fixed limits (111 bytes, one recipient) that are facts about the format and not settings, so nothing in the settings can make a wrapped file unreadable.

**Plain** (no keychain on this computer, or the owner chose it): `owner-identity.key`, an age identity file, and `owner-signing.key`, the 34-byte signing key, each with mode 0600. They are protected by their mode and by nothing else.

A folder holds one form or the other. A folder that holds both is refused by every reader until the move that left it so is run again (`qcoffer keys protect`), because nothing can say which is the owner's.

**How the keys are kept.** The device key goes to the keychain first, under a name that no entry has: an entry is never replaced, because replacing the key that wraps the owner's keys would lock them away for good. It is read back, and must be what was given, before anything is sealed to it. Then the file is written whole or not at all. If anything fails after the keychain took the key, the entry is removed again, also when the owner stops the program. **How they are opened.** The file is read, the keychain is asked for the entry its id names, and the sealed part is opened with it. Opening never writes to the keychain, never makes an entry and never replaces one. An entry that is missing, an entry that holds another key, an entry that is not a key, and a file that was changed in any bit are told apart and refused, and nothing is repaired or made again: a new key would not open the old file.

**What opens it without q-coffer.** Take the file's first 18 bytes and the sealed message's own two header bytes off (the age tool refuses them), and `age -d -i DEVICEKEY` prints the two keys, for somebody who has both the folder and the keychain. The tests do exactly this with the age tool.

**What the keychain does not do.** It keeps the key away from a copy of the folder. It does not keep it from a program that runs as the same user while the keychain is unlocked, which can ask for the key as q-coffer does; how much it has to do to ask depends on the system, and it should be assumed to be nothing. On Linux the Secret Service hands the key over D-Bus in the plain session mode the library uses, on the local connection only; q-coffer adds no encryption of its own to that hand-over and says nothing more of it than this.

## What is encrypted to whom

- **A normal secret** is an age file encrypted to: the owner, the recovery identity, and each agent currently granted that secret. The owner's device seals to the recovery and break-glass keys only after it has checked the owner's signature on them ([Recipient records](#recipient-records)).
- **The secret's name, notes and settings** are a separate small age file with the same recipients. The server sees only an opaque id, sizes and timestamps.
- **A break-glass item** is encrypted to the break-glass identity and the recovery identity only. It is **not** encrypted to the owner directly, so an owner device alone cannot open it.
- **Changing who can read a secret** (granting or revoking) means the owner's device decrypts and re-encrypts it to the new set of recipients. The server never sees the plaintext.

**Revoking cannot erase what an agent already saw.** An agent that held a grant may have kept the ciphertext and its own key. Revoking stops the server from handing out new copies and makes the agent helper refuse to use it, but real revocation means rotating the secret. The app says so whenever a grant is revoked.

## Sealed messages

`Seal` encrypts a message to one or more recipients, and `Open` decrypts it with the identity of any one of them. They are the only way the rest of q-coffer encrypts or decrypts a secret, a name, a note or a share.

**Format.** What `Seal` writes is a sealed message: the two bytes that every q-coffer object starts with (the format version and the algorithm, both 1, see [Formats and versioning](#formats-and-versioning)), then an ordinary age file: the `age-encryption.org/v1` line, one `mlkem768x25519` recipient stanza for each recipient, a MAC, and the ChaCha20-Poly1305 payload in 64 KiB chunks. The age file is not changed in any way. `AgeFile` takes the two bytes off, and `age -d -i KEY FILE` opens what is left with the identity of any one recipient; this is what an export writes, so that the age tool and the recovery kit open it without q-coffer. A stored message, header and all, is not an age file, and the age tool refuses it. `Open` opens what the age tool makes for hybrid recipients once those two bytes are put in front of it. `Seal` takes only hybrid recipients, so a classic key cannot be sealed to. A recipient named twice is written once. Algorithm 1 of a sealed message means exactly this: an age v1 file whose recipients are all hybrid.

**The header comes first.** `Open` and `AgeFile` look at the two bytes before anything else, before the size and before the age file. Any pair other than 1, 1 is a format or an algorithm this version does not know and is refused as that, whatever follows and however large it is, so that a message of a later format is never reported as damaged or as too large. Fewer than two bytes are not a sealed message at all. A plain age file, which has no header, starts with the letter `a` and so is refused as an unknown format: it has to be put in its envelope first. With the right header, what follows must start with the age line, or it is not a sealed message.

**The header is not protected by the encryption.** It sits outside the age file, so whoever stores a message can change it. Today that can only make the message unreadable, because only one pair is read. A second algorithm will need its reader to check that the body really is what the algorithm byte says. What makes sure that a stored message is the one that was stored is the signed record for it, which covers every byte, the header included.

**Everything or nothing.** `Open` checks the whole file, to its last byte, before it returns anything. A file that was cut short (also exactly between two chunks), added to, rearranged, mixed with another file or changed in any single bit gives an error and no data, not even the part before the damage. A failed `Open` erases what it had already decrypted.

**What `Open` refuses on purpose.** A file with a recipient stanza of any type other than `mlkem768x25519`, even next to a hybrid one. The age specification says a reader should ignore stanzas it does not know, but a file that a classic key, a passphrase or an unknown kind of key can also open is only as safe as that key, and q-coffer never writes one. The `age` tool itself will not make such a file. The age project's published test files are part of the tests, and the four where this rule makes the result differ from the specification are listed there by name.

**Limits.** Both functions take limits from the settings: the largest message (`limits.max_secret_bytes` for a secret, `limits.max_metadata_bytes` for names and notes) and the most recipients (`limits.max_recipients`, at most 1024, which is all one age file can hold). Zero or missing limits are refused, so forgetting them can never mean "no limit". `Open` applies them too, because what it reads may come from a server that is not trusted. A limit must therefore never be lowered below what stored data was sealed with.

**What the server learns.** The size of the message, which gives the length of the plain text exactly, the number of recipients, and the format version and algorithm. It does not learn who they are, because hybrid recipients are anonymous, and it learns nothing of the message.

**What sealing does not do.**

- It does not say who sealed a message. A recipient is a public key, the server knows every public key, and anyone who knows one can seal a message that its owner will open without complaint. A server could therefore make up a value.
- It does not tie a message to a place or a time. A stored message can be swapped for another one sealed to the same recipients, or for an older version of itself.
- It does not take back what a former recipient kept. Sealing again without them closes the new file to them, not the old one.

So every sealed message that is stored is covered by a record signed by its owner that names the item, the version and the SHA-512 hash of the whole message, the two header bytes included (context `q-coffer/v1/item`), and readers check that record before they use the value. Sealing keeps a message secret, and the signature says where it belongs and who put it there.

**Errors.** They are written for the owner, never contain any of the data (the age library quotes the start of what it is given, so its errors are never passed on), and say what to do with the answer:

| Error | Meaning | What a caller does |
| --- | --- | --- |
| Wrong key | The data is sealed for other keys. A damaged part meant for this key reads the same way. | Routine, for example after an agent was revoked. |
| Damaged or changed | The header or the message does not check out. | An integrity alarm: audit it, and treat the stored copy as bad. |
| A format or algorithm this version does not know | The two header bytes are not 1 and 1: a message of a later format, a plain age file, or something else. | Refuse, and update q-coffer. If that does not help, the data is damaged. |
| Not sealed by q-coffer | Fewer than two bytes, or no age file after the header. | A bug or a wrong file. |
| Also meant for a key that is not quantum-safe | The refusal above. | Refuse, and report it. |
| Too large, too many recipients | Over the limits. | Refuse. |

**Memory.** Go cannot erase the copies of a message that the age library makes while it works, so wiping is a best effort. The caller erases the result of `Open` when it is done with it.

## Signatures

`Sign` signs a message with a signing key, for one purpose, and `Verify` checks the signature with the matching verifying key and the same purpose. They are the only way the rest of q-coffer signs or checks a grant, a request, an audit entry, a pairing, a break-glass release, a stored secret version or a recipient record.

**Keys and formats.** A signing key is an ML-DSA-65 private key, kept as the 32-byte seed it is made from, so its public half is always derived from it and the two cannot disagree. A verifying key is the public half. Every binary form starts with two bytes, the format version and the algorithm (both 1 today), and a reader refuses every other pair instead of guessing, so that another algorithm, such as a composite signature, can be added later without old data being misread.

| | Binary form | Size |
| --- | --- | --- |
| Signing key | version, algorithm, seed | 34 bytes |
| Verifying key | version, algorithm, ML-DSA-65 public key | 1954 bytes |
| Signature | version, algorithm, ML-DSA-65 signature | 3311 bytes |

A verifying key is also written as text: the unpadded URL-safe base64 of RFC 4648, 2606 characters, with exactly one text for each key so that it can sit in a URL, a file name, JSON or TOML. Its fingerprint is the SHA-512 hash of that text, in hex. A signing key never turns into text by accident: printing, logging or encoding one gives a short placeholder that names it by its fingerprint, or an error, and `Export` is the only way to get the key out.

**Purposes.** Every signature is made for one purpose, which is the ML-DSA context string, part of what is signed. A signature made for one purpose fails for every other purpose, with the same key and the same message. The program picks one of the seven below. It cannot pass other text, there is no default, and the empty purpose is an error.

| Purpose | Context string | Signs |
| --- | --- | --- |
| Grant | `q-coffer/v1/grant` | The owner's permission for an agent to use a secret |
| Request | `q-coffer/v1/request` | One request to the vault, by the agent or device that makes it |
| Audit | `q-coffer/v1/audit` | One entry of the audit log, by the server |
| Pairing | `q-coffer/v1/pairing` | An agent's request to be paired (by the agent), and the owner's record of an approved agent (by the owner); a new device will use it too. See [Pairing records](#pairing-records) |
| Release | `q-coffer/v1/release` | The approval that releases a share of a break-glass key |
| Item | `q-coffer/v1/item` | One stored version of a secret, or the owner's removal of it, by the owner |
| Recipient | `q-coffer/v1/recipient` | The owner's statement of which public key the recovery role and the break-glass role seal to |

**What a signature says.** That the holder of the key signed exactly these bytes, for this purpose. It says nothing more, and the caller must supply the rest:

- *When.* A signature can be shown again later. What is signed must carry what makes it fresh and unique (a time, a nonce, a sequence number), and whoever checks the signature must check that too.
- *What the bytes mean.* `Sign` signs the bytes it is given. A signed record must be written so that two different records can never have the same bytes, for example with fixed fields or with the length of each field written before it, or one signature could fit a record it was not made for. `Sign` and `Verify` set no limit on the size of a message, because what is signed is a short record that q-coffer builds itself; a large thing, such as a stored file, is signed through its SHA-512 hash.
- *Whose key and which purpose.* The verifying key to check against must come from somewhere already trusted, such as the owner key stored at setup, and the purpose must come from the code that is checking. Neither may be taken from the signature or from the data it covers: a signature made with any key at all checks out against that key's own public half.

**How it signs.** ML-DSA-65 as FIPS 204 defines it (the pure variant, not the pre-hash one), with the context string above. Every signature uses fresh randomness, which is FIPS 204's default, so signing the same message twice gives two different signatures that both check out. Before a signature is returned it is checked against the key's public half, so a signature that a fault or a bug damaged is never handed out.

**Everything or nothing.** `Verify` answers yes or gives an error, never a partial answer. A signature that was cut short, added to or changed in any way, a changed message, another key and another purpose all fail. Only ML-DSA-65 is accepted: a key or a signature of another ML-DSA parameter set is refused, however well formed it is.

**What is refused on purpose.** A purpose that does not exist. An empty message, which is nearly always a record that was never filled in, and whose signature would be good for every other empty record of the same purpose. A signing key whose seed is all zeros, which anybody can compute and which means a buffer was read before it was filled in. A verifying key or its text in any form but the exact one.

**Errors.** As with sealing, they are constants written for the owner, and none contains any of the data.

| Error | Meaning | What a caller does |
| --- | --- | --- |
| The signature does not match | It is damaged, was made by another key or for another purpose, or the data it covers was changed. Nothing says which. | An integrity alarm: refuse the record, treat it as forged or damaged, and audit it. |
| Not a signature | It is empty, cut short or has something added. | Refuse. |
| A format or algorithm this version does not know | The version or algorithm bytes are not 1 and 1. | Refuse, and update q-coffer. |
| Unknown purpose | The program asked for a purpose that does not exist. | A bug in the program, not in the data. |
| Nothing to sign | The message is empty. | A bug in the program. |
| No key | The key is empty, or the signing key was destroyed. | |
| Could not sign | Signing failed, or the result did not check out. Nothing was made. | Should not happen. Report it. |

**Standard signatures.** The 3309 bytes after the two header bytes are an ordinary FIPS 204 signature over the message, made with the context string, and a key made from a seed is the standard ML-DSA-65 key for that seed. The tests pin twelve deterministic signatures that Go, OpenSSL and a pure JavaScript implementation all produce byte for byte, and, where an OpenSSL that knows ML-DSA is installed, check signatures in both directions with fresh randomness.

**Memory.** Go cannot erase the copies of a key that the standard library makes, so `Destroy` stops a signing key from being used and releases it, and does not promise that it is gone from memory. Signing and checking never change what they are given.

## Item records

A sealed message does not say where it belongs or who made it (see [Sealed messages](#sealed-messages)), so every stored version of an item has a record that the owner signs. `SignItemRecord` makes the signature when the owner's device adds an item, rotates it or removes it, and `VerifyItemRecord` checks it. The vault checks it before it stores a version, and every reader checks it before it uses one, with the owner's verifying key from where it is already trusted (the one kept when the vault was made), never one that came with the data.

**What is signed.** Exactly 162 bytes, every field with a fixed size and a fixed place, so no field can lend a byte to its neighbour and two records that differ anywhere never have the same bytes (a test tries the cases that break a record written without fixed sizes, such as a byte that moves from the value to the metadata):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | The record format, 1 |
| 1 | 1 | The kind of record, 1: one version of an item (6: the owner's removal of the item, see below) |
| 2 | 16 | The item id |
| 18 | 8 | The version number, big endian |
| 26 | 8 | The time the owner made the version, in seconds since 1970, big endian |
| 34 | 64 | SHA-512 of the whole sealed value, its two header bytes included |
| 98 | 64 | SHA-512 of the whole sealed metadata, its two header bytes included |

The signature is an ordinary `Sign` for the purpose `q-coffer/v1/item`, so the same bytes signed for any other purpose do not check out as an item record, and an item signature is no good for any other purpose. The metadata is in the record so that whoever stores a version cannot give a value another version's name and notes. A later format of the record is a new format byte, never a change to these.

**Removing an item.** The owner removes an item by signing one more version of it, the last it will have: the same fields in the same layout, with the kind byte 6 in place of 1 (`ItemRecord.Removed`), signed for the same purpose. It carries a sealed value and sealed metadata like any version, because the vault keeps one shape for a version; they are two sealed empty messages, to the owner and the recovery key, and a reader asks the kind first and opens neither. The kind is under the signature, so **a removal is never taken for a live version and a live version never for a removal**, by whoever stores it or shows it: each fails the other's check as "the signature does not match" (the tests try it both ways, and with the bytes signed for every other purpose). A removal is a version like any other, so what is said below holds for it: a device remembers its number and its digest, and a vault that hides it, to show the secret as it was, shows an older version than the device has seen. Nothing in the vault is trusted to delete anything: a secret is gone for the owner only because the owner signed that it is.

What a removal does not do is erase. The earlier versions stay in the vault, value included, sealed to the owner and the recovery key, and it does not take back what anybody saw: a secret that may have been seen has to be replaced where it is used. Nothing follows a removal: the vault takes no further version for the item and no grant that allows anything, and a history in which a version comes after a removal is damaged. A new secret with the same name is a new item.

**What it refuses.** Signing refuses a record without an item id (all zeros), with a number below 1 or a time before 1970, and a value or metadata that is not a sealed message (a plain value, a name that was never sealed, a bare age file or a signature put where a message belongs). Checking refuses the same fields, and answers "the signature does not match" for everything else: a value or name that changed in any bit, a value moved to another item or another version number, another time, another key, another purpose.

**What it does not say.** That a version is the newest. An older version, shown again with its own signature, still checks out, because it was signed and its number is the one in the record. What the record gives a reader is that number, signed, so a reader that remembers the newest number it has seen for an item can refuse a server that shows less: the owner's devices do (see [What this computer remembers](04-app-spec.md#what-this-computer-remembers)). A reader with no such memory (a device that has never seen the item) cannot tell, and the audit log, which records every change, is what shows a hidden version afterwards.

**The item digest.** What a device remembers of a version is its number and a digest that names it: SHA-512 of the label `q-coffer/v1/item-seen` and a zero byte, followed by the 162 signed bytes above (`ItemRecordDigest`). The digest covers the item, the number, the time, the kind (a version or a removal) and every byte of the sealed value and metadata, and **not the signature**: ML-DSA signing is hedged, so the same record signed twice has two signatures and one digest. The same number with another digest is another version (the owner signed two under one number, or the vault made one up), which a device that remembers the first notices. The digest is a name and not a proof: it is only ever made from a version that `VerifyItemRecord` has accepted, and it is checked against a known answer worked out outside this code.

## Grant records

A grant is the owner's permission for one agent to use one item (see [the agent access spec](02-agent-access-spec.md#grants)). `SignGrant` makes the owner's signature on it, and `VerifyGrant` checks the signature **and the time** in one call: there is no way to check a grant without saying what time it is, so no caller can forget the expiry.

**What is signed.** Every number has a fixed size and every list entry starts with its length, so no field can lend a byte to its neighbour (a test tries the cases that break a record without lengths, such as a byte that moves from one host to the next, or an entry from the hosts to the programs):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | The record format, 1 |
| 1 | 1 | The kind of record, 2: a grant (1 is an item version) |
| 2 | 1 | Flags: bit 0 reveal, bit 1 ask every time, bit 2 no expiry |
| 3 | 8 | The serial, big endian |
| 11 | 8 | When the owner made the grant, seconds since 1970, big endian |
| 19 | 8 | When it ends, big endian; 0 for no expiry |
| 27 | 16 | The item id |
| 43 | 64 | The agent: SHA-512 of the binary form of the agent's verifying key |
| 107 | 1 + ... | The number of hosts, then each: 1 byte of length and the host |
| ... | 1 + ... | The number of programs, then each: 1 byte of length and the program |

The signature is an ordinary `Sign` for the purpose `q-coffer/v1/grant`. A grant is for an item, not for one of its versions; the agent checks each version against its item record. The agent is named by its key, not by a name the server keeps, so the grant belongs to whoever holds that private key and the agent proves it by signing its requests.

**What it refuses, when signing and when checking.** A grant with no item or no agent, a serial below 1, a negative time, an end that is not after the time it was issued, "no expiry" together with an end, or an end of 0 without "no expiry" (an expiry that was never filled in is not "never"). Hosts must be lower-case letters, digits, hyphens and dots in labels of 1 to 63 characters, at most 253 in all, with no port, wildcard, trailing dot, upper case or non-ASCII (an international name is written in its `xn--` form). A program must be a bare name with no separator and no colon, or an absolute path (`/...` or `C:\...`) with no empty, `.` or `..` part; a relative path such as `./gh` is refused, and so is any control character. Both lists must be in strictly ascending order, which also rules out repeats, and hold at most 64 entries (the settings can lower that, never raise it). Nothing is normalised on the way in or out, so there is one spelling for each grant.

**Checking.** In this order: the grant is complete and well formed (an error that says so), the signature (the same errors as any signature), then the time. The signature comes before the time so that a forged grant is never reported as merely out of date. A grant is good before the second it ends and not in it, and a grant dated later than the clock plus the allowed skew (`requests.max_clock_skew`) is not yet in force. The zero time is never in force, and a negative skew counts as none.

**What it does not say.** That the grant is the newest one for the agent and the item: an older grant, shown again, still verifies, which is how a server could keep showing the grant from before the owner narrowed it. The serial is in the signed bytes so that a reader that remembers the highest serial it has seen for the pair can refuse an older one; the vault's `Checker.Authorize` takes that number. A reader that has never seen the pair cannot tell. It also does not say who is asking, and it does not stop a copy of a grant held by someone else from being used by the agent it names; the caller checks that the requester holds the key.

## Recipient records

A secret is sealed to the owner, to the recovery key and (for break glass) to the break-glass key. The owner's device has its own key in its own key folder, but the other two it reads from the vault, and the vault is a file that somebody else may be able to write. If the recovery key could be replaced there, every secret sealed afterwards would open for whoever made the new key, and nothing would show it. So the owner signs which key each of those two roles seals to: `SignRecipientRecord` makes the signature when the vault is set up (and would again if a key were ever replaced), and `VerifyRecipientRecord` checks it. The owner's device checks it, with the owner's verifying key from its own key folder (never one from the vault), before it seals to a key it read from the vault, and refuses the key if the check fails.

**What is signed.** Exactly 91 bytes, every field with a fixed size and a fixed place:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | The record format, 1 |
| 1 | 1 | The kind of record, 5 (1 is an item version, 2 a grant, 3 an audit entry, 4 a request, 6 the removal of an item) |
| 2 | 1 | The role: 1 the recovery key, 2 the break-glass key |
| 3 | 8 | The serial, big endian |
| 11 | 16 | The vault's id for the key entry |
| 27 | 64 | SHA-512 of the key's text (`age1pq1...`), which is the key's fingerprint |

The signature is an ordinary `Sign` for the purpose `q-coffer/v1/recipient`. The role, the entry and the key are all in it, so a key cannot be moved to the other role, an entry cannot be given another key, and a record cannot be used for any entry but its own. The serial is 1 for the first key of a role and goes up if the owner ever replaces it.

**What it refuses.** Signing and checking both refuse a role that is not 1 or 2, an entry of all zeros, a serial below 1 and a missing key, as an incomplete record, before they look at any signature, so a half-read row is never reported as a forged one. Everything else (another key, role, entry or serial, another signer, another purpose) is "the signature does not match".

**How the vault is read.** The vault keeps one record for each role and serial, and the key itself in its list of public keys. A reader takes the record with the highest serial for the role, rebuilds the record from the key entry that record names, and checks the signature; it never falls back to an older record. A role with no record is refused, and so is a key entry that is not there, that has no recipient, or that is of another kind. A key in the list that no record names is never used: someone who can write the file can add as many as they like.

**What it does not say.** That the record is the newest: an older record, shown again with its own signature, still checks out, and a reader that remembers the highest serial it has seen for a role would notice (nothing replaces these keys yet, so there is only serial 1). It does not cover the owner's own key, which the owner's device takes from its own identity and never from the vault, or the keys of agents, which the owner approves one by one when an agent is paired. The recovery kit carries the fingerprint of the recovery key on paper, which nobody who holds the computer or the vault can change, so the owner can compare it with the one the vault reports (`qcoffer keys check --vault`).

## Pairing records

An agent is paired in two signed steps: the agent asks, and the owner approves. Both steps are signed for the purpose `q-coffer/v1/pairing`, and each is a record of its own kind (7 and 8), so that a signature on one is never a signature on the other, even when the same key makes both (a test tries it). What happens between the two steps, where the request waits and how the owner's device is shown it, is in [the agent access spec](02-agent-access-spec.md#pairing-a-new-agent).

**The request.** `SignPairingRequest` is what an agent does with its own signing key. It signs exactly 154 bytes of fixed fields and then its label after one length byte, so no field can lend a byte to its neighbour:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | The record format, 1 |
| 1 | 1 | The kind of record, 7: a pairing request |
| 2 | 8 | The time, in seconds since 1970, big endian |
| 10 | 16 | The nonce, 16 random bytes that are never zeros |
| 26 | 64 | SHA-512 of the binary form of the agent's verifying key (the hash that names the agent in a grant) |
| 90 | 64 | SHA-512 of the text of the agent's recipient |
| 154 | 1 + n | The label: its length, then its bytes |

`VerifyPairingRequest` checks that the request is whole, then the signature with **the key the request itself names**, then the time (within `requests.max_clock_skew` of the clock it is given; there is no way to check a request without a clock, and the signature comes before the time so that a forged request is never reported as merely old). A request that is not whole, or that is signed with another key than the one it names, is refused when signing.

**A request proves that its sender holds the key it names, and nothing more.** Anybody can make a request with a key of their own and it checks out; the control is in the tests. It is not trust, and the owner does not approve an agent because its request verifies. What makes a request the right one is the **code**, and for more care the key's fingerprint, compared with what the agent shows on its own screen.

**The code and the id.** `PairingCode` is 6 to 12 digits (the setting `pairing.code_digits`, 6 by default), written with leading zeros, taken from SHA-512 of the label `q-coffer/v1/pairing-code`, a zero byte and the signed bytes (the first 8 bytes of the hash as a number, reduced to the digits). It is derived, so nobody picks the code of a request, and it does not depend on the signature, which is randomised: the agent works it out from its own request before it sends it, and the owner's device works it out from the request it receives, and the two show the same digits only if they hold the same request, in every field. The id (`PairingRequest.ID`) is the first 16 bytes of SHA-512 of `q-coffer/v1/pairing-id`, a zero byte and the signed bytes: the same request sent twice is one request. Both are pinned by known answers worked out with Python's hashlib, so an agent and an owner's device of different versions of q-coffer show the same code.

**What the code does not do.** It is a comparison made by a person, not a secret and not a password, and six digits are a million codes. Somebody who can make requests and is willing to try about a million of them, which takes minutes, can find one with the same code as a request they have seen, so the code keeps honest mistakes and casual attackers out and nothing more. In personal mode the only one who can reach the vault is somebody on the same computer and the vault takes at most `pairing.max_pending` requests at a time; in server mode, and against a vault that is itself the attacker, the check that cannot be ground is the fingerprint of the agent's key, and the owner is shown both. A longer code (`pairing.code_digits`, up to 12) makes grinding a million times harder for each digit added.

**The label** is what the agent calls itself, 1 to 64 bytes of letters, marks, numbers, punctuation, symbols and the ordinary space, with no space at either end (`ValidPairingLabel`). Control characters, invisible formatting characters such as zero-width marks and the direction overrides that reorder text, line and paragraph separators and every other kind of space are refused, so that what the owner is shown is plain text without the characters that move or reorder what is around it. Letters of right-to-left scripts are allowed, and beside digits or punctuation they can change the order in which those are shown, so a screen shows the label apart from the code and the fingerprint. A mark (an accent, a variation selector) must follow a character it can combine with, not the start of the label or a space, where it would attach itself to whatever is shown before the label, and at least one character must show: a label of the fillers that some scripts have for blanks (the Braille blank and the Hangul fillers), or of marks alone, is refused. It proves nothing, and it does not stop a label looking like another: letters of another alphabet that look alike, or a filler among other text, are allowed. That is why the label is never what the owner decides on.

**The owner's record.** `SignAgentRecord` is what the owner's device does when the owner approves an agent. It signs exactly 218 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | The record format, 1 |
| 1 | 1 | The kind of record, 8: an approved agent |
| 2 | 16 | The vault's id for the agent's key entry, never zeros. An agent approved through the pairing addresses has the id of its request (`PairingRequest.ID`), so it knows its own key id before the owner answers; the vault takes the id from the request it holds, never from the approval |
| 18 | 8 | The time of approval, big endian, 1 or more |
| 26 | 64 | SHA-512 of the binary form of the agent's verifying key |
| 90 | 64 | SHA-512 of the text of the agent's recipient |
| 154 | 64 | SHA-512 of the whole sealed label, its two header bytes included |

The label is the agent's name as the owner chose it, sealed to the owner and the recovery key like the name of a secret. It is in the record through its hash so that whoever stores the record cannot give an agent another agent's name, which would make the owner revoke the wrong one. The signature is an ordinary `Sign` for the purpose `q-coffer/v1/pairing`. Signing refuses a record that is not whole (`ErrBadAgentRecord`) and a label that is not a sealed message as `Seal` makes it; checking refuses the same fields before it looks at the signature, and says "the signature does not match" for everything else: another key, another recipient, another entry, another time, a label changed in any bit, another signer.

**How the vault is read.** The vault keeps the agent's two public keys in its list of keys, which anyone who can write the file can change, so a device takes an agent's recipient or verifying key only through this record, checked with the owner's key from its own key folder (or, for the agent itself, the key the owner gave it), never one from the vault. A key in the list that no record names is not an approved agent. See [the vault database](04-app-spec.md#the-vault-database) for how it is stored.

**What it does not say.** That the agent is still approved: revoking an agent is a later record, not built yet, and an approval that was once made still checks out. That the request it answers was the one the owner believes: that is the code and the fingerprint. It is safe for concurrent use, as every function here is.

## Splitting

`Split` divides a secret into shares, and `Combine` puts any threshold of them back together. They are the only way the rest of q-coffer splits a key, and break glass uses them for its own (see [Break-glass key splitting](#break-glass-key-splitting)).

**The scheme.** Shamir's secret sharing over GF(2^8), from the `helper/shamir` package of OpenBao's SDK (MPL-2.0), used as a Go module and not changed. Every byte of the secret has a polynomial of its own, with that byte as its constant term and random coefficients from the operating system's generator, and a share holds the value of each polynomial at one point. Any `threshold` shares fix the polynomials, and fewer fix nothing: every secret is exactly as likely as every other, whatever a computer can try, so quantum computers gain nothing. That does not depend on any assumption, only on the randomness being good. The library does its arithmetic without lookup tables indexed by secret values, which is what HashiCorp's Vault had to fix in CVE-2023-25000, a cache-timing weakness.

Break glass needs two shapes, 2-of-2 and 2-of-3, and both are made by this one scheme: a 2-of-2 split is a threshold of 2 with 2 shares, as secure as splitting with XOR, and q-coffer contains no secret sharing arithmetic of its own to review or to get wrong: what it adds are the checks around the library. The SDK module requires many other modules for its other packages, and the licence check lists every one of them, but only this one package is compiled, and it imports nothing but the standard library.

**Shares and their format.** A share is a versioned binary object, 22 bytes longer than the secret. It starts with the version and the algorithm, like the keys and signatures above, and the algorithm byte is scoped to the kind of object: for a share, 1 means this scheme.

| Field | Size | Meaning |
| --- | --- | --- |
| Version | 1 byte | 1 |
| Algorithm | 1 byte | 1, Shamir's secret sharing over GF(2^8) |
| Threshold | 1 byte | How many shares give the secret back, 2 to 16 |
| Size | 2 bytes | How many bytes the secret has, most significant byte first, 16 to 1024 |
| Split | 16 bytes | A random identifier, the same in every share of one split |
| Values | the size of the secret | One value for each byte of the secret |
| x | 1 byte | The share's point, never 0, different in every share |

A reader refuses every version and algorithm it does not know before it looks at anything else. The size must be exactly what is there, so a share that was cut short or has something added is refused on its own. A share at x = 0 is refused: its values would be the secret itself, and the library does not check, so whoever could write one down could choose what `Combine` returns. Like a key, a share never turns into text by accident: printing, logging or encoding one gives a placeholder or an error, and `Export` is the way to get it out.

**Limits.** At least 2 shares must be needed, no more than are made, and at most 16 are made (the scheme allows 255, but the work of combining grows with the square of the number of shares, and break glass splits between two or three holders). The secret is 16 to 1024 bytes: it is a key (an identity is 77 bytes) and never a user's data. These are limits of the format and not settings. The lower limit of 16 bytes is what lets `Split` check its own work without ever failing by chance, as below.

**What `Split` checks before it hands anything out.** All the shares together must give the secret back, and every share must lie on the same polynomial as the others. And fewer than the threshold must not give it back, and no share may be the secret itself: that is how shares look when a library has divided a secret for a lower threshold than was asked for, which would give it away without a word. A fault or a bug that fails either gives an error and no shares. The library's own copies are erased, and so are the copies `Combine` works on.

**What `Combine` checks, and what it cannot.** It refuses too few shares, shares of different splits (a secret that was split again leaves old shares behind, and they never combine with new ones), shares of different thresholds or sizes, a share given twice, and a share that is empty or was destroyed. If more shares than the threshold are given, the secret is recovered from the first threshold of them and every other share must lead to the same secret, so a changed share is noticed when there is one to spare.

With exactly the threshold number nothing can be checked: any set of that many shares leads to some secret, so a share whose values were changed gives a wrong secret and no error. Nothing in a share says otherwise, and nothing could without a share alone saying something about the secret. The threshold and the identifier are not authenticated either: they catch mistakes, not a person who means harm, and a person who holds every share can make them say anything. **The caller therefore checks what `Combine` returns against something it already trusts.** For a break-glass key that is the identity itself: the text must parse as one identity, its public key must be the one on record, and it must open what it was meant to open. A wrong share fails the first of those: the text of an identity ends in a checksum, which notices a change to one character for certain and a larger change with all but a one-in-a-billion chance.

**Errors.** As with sealing and signing, they are constants written for the owner, and none contains the secret or a share.

| Error | Meaning | What a caller does |
| --- | --- | --- |
| Cannot split this way | The secret is shorter than 16 bytes or the numbers of shares make no sense. | A bug in the program, not in the data. |
| Too large | The secret is over 1024 bytes. | Refuse. |
| Not a share | It is empty, cut short, has something added, or has a threshold, size or x that no share has. | Refuse. Try another copy. |
| A format or algorithm this version does not know | The version or algorithm bytes are not 1 and 1. | Refuse, and update q-coffer. |
| No share | The share is nil or was destroyed. | Fetch the share again. |
| More shares are needed | Fewer shares than the threshold. | Ask for another share. |
| Shares do not belong together | Different splits, thresholds or sizes. | Use the shares of one split. After a split was made again, the old ones are stale. |
| A share was given twice | The same x twice. | Ask for another share. |
| Shares do not agree | More than the threshold were given and they do not lead to one secret. | An integrity alarm: a share was changed or damaged. Nothing says which. |
| Could not split, could not combine | A fault that should not happen. | Report it. |

**Memory.** The bytes of a share are the package's own, so `Share.Destroy` really overwrites them. Go cannot erase every copy the standard library and the library make while they work, so wiping the rest is best effort, and the caller erases the secret that `Combine` returns when it is done with it.

**Known answers.** The tests keep one split that `Split` made and read it back, so that shares stored by one version are read by every later one, and they write shares byte by byte from the layout above, with values taken from products FIPS 197 prints for the AES field (which is the field the library works in), so no code of q-coffer or of the library had a part in making them. They also pin what the library does not do, so that a version that changes it is noticed: it does not know the threshold, a changed share or a share at x = 0.

## Break-glass key splitting

The break-glass identity's secret key is split as soon as it is created, and the whole key is wiped. Both shapes below use `Split` and `Combine` (see [Splitting](#splitting)):

- **2-of-2 (default):** share **D** is encrypted to the owner identity and stored on the vault. Share **S** is held by the vault server and released only after a fresh passkey approval. Neither share alone reveals anything.
- **2-of-3 (with a second approver):** a threshold of 2 with three shares, for the owner (D), the server (S, released after the owner's passkey approval) and the second approver (encrypted to their identity, released after their own passkey approval). Two approvals are needed.

**At setup** (`qcoffer init`, see [the app spec](04-app-spec.md#qcoffer-init)) the device makes the break-glass identity, splits its 77-byte text with `Split` into two shares (a threshold of 2 with 2 shares) and wipes the whole key and the text. Before anything is kept it checks that `Combine` of the two shares gives back exactly the key that was split, and that the owner's share, sealed and then opened with the owner's identity, is the share that went in. Share D is sealed to the owner's recipient only, under limits that are facts of the share format and not settings (one recipient, at most 1046 bytes: a secret of 1024 bytes and 22 of header), so that a change to the settings can never make a sealed share unreadable. D and S are kept in the vault's `breakglass_shares` table, one row for each holder of each key, S as `Share.Export` writes it. After the vault holds them, they are read back and put together again with the owner's saved key: the result must be an identity whose public half is the one on record.

When an approval succeeds, the server encrypts share S to a fresh one-time age identity made by the requesting device for this request. The device combines the shares and **checks the result before it uses it**: the text must be one identity, whose public key is the one on record for the item. Then it decrypts the item, shows it, and wipes the combined key. A server that sent a wrong share, or a share of an old split, is found out by that check and can do no more than refuse to help. The recovery identity can always open break-glass items directly. That is what the recovery kit is for, and why it must be stored offline.

## Transport (TLS)

Every connection to the server is TLS 1.3 with the key exchange `X25519MLKEM768` (ML-KEM-768 and X25519 together) and nothing else. One function, `TLSConfig` in `internal/server`, builds the configuration the server listens with: the minimum and the maximum version are both TLS 1.3, the list of key exchanges holds only `X25519MLKEM768`, and there is no callback that could change either per client. A client that cannot do the hybrid key exchange gets an alert at the handshake and no HTTP answer: not a classical-only client (X25519, P-256, P-384, P-521), not a client that offers only another hybrid (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), not a client that asks for TLS 1.2 or older. A client that offers the hybrid group among others gets the hybrid group, whatever order it lists them in. Session tickets are off, so every connection makes its own key exchange and there is no ticket key to keep. Only HTTP/1.1 is offered, and the server asks clients for no certificate: a client proves who it is by what it signs (see [Request signing](#request-signing-no-bearer-tokens-for-agents)), not in TLS.

**A second lock.** The handler of the API looks at the connection each request came over, and refuses it (403, in plain words) unless it is TLS 1.3 with `X25519MLKEM768`. The configuration already allows nothing else, so the check only matters if a listener were ever built without it, and a test builds exactly such a listener to show it.

**The certificate is post-quantum too.** The server makes its own certificate on first start: self-signed, for a server only (it cannot sign other certificates), with an ML-DSA-65 key made for TLS and for nothing else, so the key that signs the audit log is never used for it. It holds the names in the setting `server.names` and no others, and the server answers a request only if its `Host` is one of those names, which stops a web page from reaching the vault by a name of its own. The certificate is valid for `server.certificate_valid_for` (a year by default). A client trusts the server by holding that certificate (`ClientTLSConfig` in `internal/server` is a client configuration that trusts exactly one certificate and offers only the hybrid key exchange), not through a certificate authority. An ML-DSA certificate cannot be used before TLS 1.3 at all, which is one more reason an older client fails.

**What this does not do.** Key exchange is what keeps recorded traffic from being read later; a signature can only be forged by someone who has a quantum computer at the time of the connection, so this is the part that matters most, and it is the part that is hybrid. The hybrid also means that if ML-KEM turns out to have a flaw, X25519 still holds, and the other way round. Web browsers cannot check an ML-DSA certificate yet. The server mode described in the app spec, where the owner gives a certificate of their own, is not built yet (the TLS configuration takes any certificate, but only the self-made one is loaded today), and how a browser reaches a vault in personal mode is decided with the web app. The server does not speak plain HTTP on any port.

**Checked against another implementation.** A test connects to the running server with the OpenSSL tool (3.5 or newer), which shares no code with Go: its client verifies the ML-DSA-65 certificate, agrees `X25519MLKEM768`, and is refused when it offers only X25519, P-256, the other hybrid or TLS 1.2. It skips where OpenSSL is older, unless `QCOFFER_TEST_REQUIRE_OPENSSL_TLS` is set.

## Request signing (no bearer tokens for agents)

Agents and devices never hold an API key or bearer token. Every request to a protected address is signed with the private key of the agent or device, for the purpose `q-coffer/v1/request`, and a copy of a request is no use for any other request or for a second use of the same one. A leaked agent config file is harmless, because the private key is in the keychain, not the file.

**The record.** A request record holds the id of the signing key's entry in the vault, the time, a random 16-byte nonce, the method, the vault's address, the target and the body. Only the hash of the body is signed (SHA-512 of all of it, an empty body and no body being the same), and the signed bytes have one layout, so two different requests never have the same bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | The record format, 1 |
| 1 | 1 | The kind of record, 4 (item record 1, grant 2, audit entry 3) |
| 2 | 16 | The id of the signer's key entry, never zeros |
| 18 | 8 | The time, in seconds since 1970, big endian, 1 or more |
| 26 | 16 | The nonce, never zeros |
| 42 | 64 | SHA-512 of the whole body |
| 106 | 1 + n | The method: its length, then its bytes |
| | 1 + m | The vault's address, the Host header as sent in lower case, port included: its length, then its bytes |
| | 2 + k | The target, the path and the query as they are sent: its length (big endian), then its bytes |

The method is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`. The vault's address is the `Host` header the request is sent with, in lower case: lower-case letters, digits, dots, hyphens, colons and the brackets round an IPv6 address, 1 to 255 bytes. The port is part of it, so a request made for one vault is no use at another that the same key is paired with, even one on the same computer under the same name. The target starts with a slash and is printable ASCII with no space and no `#`, at most 2048 bytes; a space, a control character or a byte above 127 is refused, because what is signed must be what goes on the wire, and the request line cannot hold any of them. Signing and checking both refuse a record that is not whole.

**Checking.** `VerifyRequest` takes the key, the record, the signature, the clock and the allowed skew, and there is no way to check a request without saying what time it is. The order is: the record is whole, the signature, then the time, so a forged request is never reported as merely old. A request is fresh when its time is at most `requests.max_clock_skew` (60 seconds by default) before or after the clock, edges included. A signature does not say whether the request was shown before, so the vault remembers nonces (below).

**What names a request.** The hash that the audit log keeps for the request that caused an entry is SHA-512 of the label `q-coffer/v1/request-hash` and a zero byte, the signed bytes and the signature, for the same reason as the audit link: signatures are randomised, so a hash that left the signature out could be made again for another valid signature of the request.

**The vault's side.** A request to a protected address carries one header, `Q-Coffer-Auth: 1.<key id>.<time>.<nonce>.<signature>`: the version, the id of the key entry as 32 lower-case hex characters, the time as decimal digits, the nonce and the signature as unpadded URL-safe base64. Nothing else counts: a second header, a changed spelling or a request without it is refused. The vault looks up the key by that id in its own list of public keys (only a key that is there, of a kind the address accepts), builds the record from what it received itself (method, target and body as they arrived, the Host it already checked, in lower case) and checks the signature and the time. Only after both succeed does it write down the nonce, in the vault's own database in the same file as everything else, for `requests.nonce_ttl` (at least twice the skew, so a request cannot be accepted again while its time is still fresh), and it refuses a nonce it has already written down. Because the nonces are on disk, a restart gives no second chance to an old request. The list is capped (`requests.max_nonces`): when it is full of unexpired nonces the vault refuses new requests (503) instead of forgetting the oldest, because forgetting one would let it be replayed. Only a request that passed the signature check can add to the list, so an unauthenticated client cannot fill it.

**What it does not do.** A signature on a request proves the holder of the key made it; it does not say the key may do what it asks, which is the grants' and the route's business. Within the skew, anyone who can read a request on the wire could send it first; the connection is TLS 1.3, so that means someone at the end of a connection, and the same request is accepted once. A request that was signed but never sent can be sent later only while its time is fresh. The server's clock and the client's must agree within the skew, and the error says so when they do not.

## Passkeys and sessions

The owner logs in to the web app with a passkey, and the vault answers with a short session. A passkey is a key pair that a phone or a laptop makes and keeps: the private half never leaves the device and is released only after the device has checked the person (a fingerprint, a face or a PIN). The vault keeps the public half. The checking is done by `github.com/go-webauthn/webauthn`, which only `internal/passkey` may name (`task check-crypto` and the depguard rules enforce it); nothing in q-coffer implements WebAuthn itself.

**What a registration and a login ask for.** Every passkey is discoverable (the device offers the passkeys it holds for this host name, so the options of a login name no passkey and tell nobody which ones exist), needs user verification at registration and at every login, and carries no attestation (the vault does not ask who made the device, so no certificate is read and nothing is fetched: a test replaces the HTTP transports of the standard library with ones that fail and runs full ceremonies). A passkey is made for one host name, `passkeys.rp_id`, and an answer is accepted only if it says it comes from one of the web addresses in `passkeys.origins`, so a look-alike site gets nothing the vault would take. The user handle of every passkey of the owner is the owner's key entry id, which is random and names nobody.

| Algorithm | COSE number | Offered |
| --- | --- | --- |
| ML-DSA-65, ML-DSA-87, ML-DSA-44 | -49, -50, -48 | First, in this order. FIPS 204, from Go's `crypto/mldsa`. No phone makes them yet. |
| EdDSA (Ed25519) | -8 | After them |
| ES256 | -7 | After them |
| RS256 | -257 | Last, for Windows devices that offer nothing else |

An authenticator makes a key of the first algorithm it can, and the vault refuses a passkey of any algorithm that was not offered. The classical ones are not quantum-safe, and the security model says so: a passkey signs a challenge that is made for one login and is checked at once, so a future quantum computer cannot go back and forge a past login, and the vault asks for ML-DSA passkeys first so that the day phones make them, new passkeys are post-quantum without a change here.

**Steps.** A registration or a login is a step with two halves, the options the vault gives the browser and the answer the browser sends back. The vault keeps what it needs between them in memory only (`Ceremonies` in `internal/passkey`): the challenge, which is 32 random bytes, and what the options said. A step is taken out of memory exactly once, whether the answer is right or wrong, so a recorded answer cannot be sent again, and an answer to one step does not fit another (its challenge is different). A step runs out after `passkeys.ceremony_timeout` and a restart forgets them all. At most `passkeys.max_ceremonies` are kept; when the room is full the oldest login step makes way, and only when there is none the oldest registration, so somebody who starts logins over and over cannot push out a registration the owner signed for. A new registration replaces the one the same owner had begun.

**What a login checks.** The answer is for this step's challenge; comes from an allowed web address and for the host name; is signed by the registered passkey (the passkey is found by the credential id in the answer, and the user handle in it must be the owner who registered that passkey); shows that the owner was present and verified on the device; and has a flag for "may be copied to other devices" that is the same as at registration (a passkey that was not copyable cannot become one). The device's use counter must be above the one stored, or both must be zero (devices that keep a cloud account's passkeys count nothing); otherwise another device may hold a copy of the key, or the same answer was sent twice, and the login is refused as a copy. The store makes that comparison again inside the transaction that writes the new counter, so two answers that arrive together cannot both be taken. Every refusal says the same words to the client; the reason for the debug log is one of the library's short type names or a fixed phrase of this package, never anything the browser sent.

**Sessions.** A successful login is followed by a line in the audit log (`logged in with a passkey`) and only then by a session. A session token is 32 random bytes written as 43 characters of URL-safe base64, made by `NewSessionToken`; it goes to the browser once, in a cookie that is `__Host-` prefixed (HTTPS only, this host only, path `/`), `Secure`, `HttpOnly` and `SameSite=Strict`, and with a maximum age of `passkeys.session_lifetime`. The vault keeps only the session's id, the SHA-512 hash of a fixed label and the token (`SessionTokenID`), in memory: a token cannot be made from anything the vault holds, and nothing about a session is written to the vault file. `SessionTokenID` accepts one spelling of a token, as the signed-request header does. A session ends at the end of its lifetime however busy it is, after `passkeys.session_idle_timeout` without a request, when the owner logs out, when its passkey is removed, when the server restarts, and, if `passkeys.max_sessions` are in force, when it has been idle the longest and a new one is made. Both times are short on purpose (an hour and 15 minutes by default, at most a day).

**What a session is not.** It does not open a signed address, and a signature does not open a session address; a cookie is never a way to make a request that changes what the vault holds. Adding or removing a passkey needs a request signed with the owner's key (see [Request signing](#request-signing-no-bearer-tokens-for-agents)); so does everything that adds access, once it exists. A session is not an approval: break-glass reveals and "ask every time" uses need a fresh passkey answer for that one use, never a session (see [the break-glass spec](03-break-glass-spec.md)). A request with a session that changes anything must also carry an `Origin` header that is one of the allowed web addresses.

**What this does not do.** The passkey table is the server's own: someone who can write the vault file can add a passkey to it and log in with it, and gets a session that opens the session addresses and nothing else. A session never decrypts anything and signs nothing, so what it can reach is the ciphertext and the public records the server already holds. Whoever holds the file is not stopped from doing that, and the break-glass approval (Phase 8) must not rest on the passkey table alone. Passkeys are classical until devices make ML-DSA ones, as above.

## Audit chain

Each audit entry says who did what to which item, with what result, and names the entry before it by hash. The server signs each entry with ML-DSA-65 for the purpose `q-coffer/v1/audit`, with the key it made on its first start. `qcoffer audit verify` checks every number, hash and signature from the first entry.

**The entry.** An entry has a sequence number (1, 2, 3 with no gaps), the time the server made it, the actor (a kind, and the id of the actor's key entry), an action and a result (numbers from the audit package's list, never 0), the item id or zeros, the SHA-512 hash of the signed request that caused it or zeros, the link to the entry before it, and a host and a program if there are any. It has no place for a name, a note or a value: an item is its random id, and the only text is a host or a program written as in a grant (the server sees both anyway, because it checks them against the grant). A signed agent request is kept with the entry it caused: the entry holds the request's hash, so the pair cannot be swapped unnoticed (the server's store of requests is not built yet).

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | The record format, 1 |
| 1 | 1 | The kind of record, 3 (the item record is 1 and the grant 2) |
| 2 | 8 | The sequence number, big endian |
| 10 | 8 | The time, in seconds since 1970, big endian |
| 18 | 1 | The kind of actor: 1 owner, 2 agent, 3 device, 4 server |
| 19 | 16 | The actor: the id of its key entry, all zeros for the server and for no other kind |
| 35 | 2 | The action, big endian |
| 37 | 1 | The result |
| 38 | 16 | The item id, or zeros |
| 54 | 64 | The request hash, or zeros |
| 118 | 64 | The link: the hash of the entry before, all zeros in entry 1 and never in any other |
| 182 | 1 + n | The host: its length, then its bytes (0 for none) |
| | 1 + m | The program: its length, then its bytes (0 for none) |

Everything but the last two fields has a fixed size and place, and each of those is written after its own length, so a byte cannot move from the host to the program without changing the signed bytes (a test tries exactly that). Signing refuses an entry that is not whole: a number below 1 or above the largest the store can keep, a time before 1970, no action or no result, no actor kind or an unknown one, an actor id that is zero for anyone but the server or not zero for the server, a link in entry 1 or no link in a later entry, and a host or program that a grant would refuse.

**The link.** The hash that the next entry carries is SHA-512 of the label `q-coffer/v1/audit-link` and a zero byte, the signed bytes of the entry and its signature. The label keeps it from ever equalling another hash q-coffer makes of the same bytes. The signature is inside the hash on purpose: ML-DSA signatures are randomised, so one entry has many valid signatures, and a link that left the signature out would let someone swap in another valid one. With it, each entry pins the exact signature of the one before.

**What a check does.** The reader walks the log from entry 1. For each entry it checks the signature with the server's verifying key (which must come from where the reader already trusts, never from the log), that the number is one more than the entry before, and that the link equals the hash of the entry before. Any entry that was changed (any field), moved, repeated, removed from the middle or the front, or signed by another key breaks one of the three. The vault also checks the end of the log whenever something is written: the newest entry, the one before it and the first entry must all check out, and the new entry must be exactly the next in line, so a log whose end was forged does not grow past the forgery.

**What it does not say, and what covers it.** A chain cannot show how long it was meant to be, and it cannot tell the server's own history from a rewrite by someone who holds the server's key:

- Someone who removes the newest entries leaves a log that is still a good chain.
- Someone who holds the server's signing key (a compromised running server) can rewrite the log from any entry on, with every number, link and signature right.

Both are found only by a reader that kept the head, the number and hash of the newest entry, from an earlier check: if the log has fewer entries, or has the entry with another hash, it is not the log that was checked. `qcoffer audit verify` prints the head and takes it back with `--head`. A reader that never kept one gets no protection from these two, and the tool says so every time it runs without one. A log cut at its end can even be written onto again from the entry it was cut at, and checks out; only the kept head tells the two histories apart. The time in an entry is the server's word: the signature shows who said it, not that its clock was right. Not built yet: an owner-signed checkpoint of the head, so that the owner's devices keep heads for the owner and a rewrite with the server's key is found without anyone having to remember a line.

## Formats and versioning

- Every binary object starts with two bytes: a format version and an algorithm identifier. Sealed messages, signatures, signing keys, verifying keys and shares all do, and they are the objects there are so far. Both bytes are 1 today.
- The algorithm byte is scoped to the kind of object, so the same number means different things in different kinds:

  | Kind | Algorithm 1 is |
  | --- | --- |
  | Sealed message | An age v1 file for hybrid ML-KEM-768 + X25519 recipients, ChaCha20-Poly1305 payload |
  | Signature, signing key, verifying key | ML-DSA-65 (FIPS 204) |
  | Share | Shamir's secret sharing over GF(2^8) |

- The header does not say what kind of object it is, and a reader never uses it for that: it knows the kind from where it read the object, such as the column it came from. Two objects of different kinds and the same length can be mistaken for each other by a parser that checks only the header and the length: a sealed message of exactly the size of a verifying key is read as one. A verifying key therefore only ever comes from a store that is trusted, never from data that someone else can supply.
- Every reader checks the two bytes first, before the length and before any other field. Unknown versions or algorithms are refused, never guessed, and a later format that is longer or shorter is reported as one that is not known, not as damaged. Fewer than two bytes are not an object of any format.
- The two bytes are not authenticated by the object itself. They can be changed by whoever stores it, which today can only make the object unreadable. When a second algorithm of a kind is added, the reader must check that the algorithm byte agrees with what the object's body or its key says, and whatever must know that an object is the one that was stored covers all of its bytes with a signature or a hash.
- A new algorithm is added as a new version. Old data stays readable until the owner re-encrypts it, which happens automatically in the background after an upgrade.

## Rules for crypto code

- All cryptographic code lives in `internal/crypto`. Other packages call its small API: `Seal`, `Open`, `CheckSealed` (the outer shape of a sealed message, for places that hold no key), `AgeFile` (for exports), `RandomBytes` (identifiers and nonces, 1 to 1024 bytes; keys are made by their own constructors), `Sign`, `Verify`, `SignItemRecord`, `VerifyItemRecord` (the signed record of a stored item version), `SignAuditEntry`, `VerifyAuditEntry`, `AuditEntryHash` (an entry of the audit log and its link), `SignRequest`, `VerifyRequest`, `RequestHash`, `NewRequestNonce` (one signed request to the vault), `NewSessionToken`, `SessionTokenID` (a login's cookie and the id the vault keeps for it), `SignPairingRequest`, `VerifyPairingRequest`, `PairingCode`, `ValidPairingLabel`, `NewPairingNonce` (an agent's request to be paired), `SignAgentRecord`, `VerifyAgentRecord` (the owner's record of an approved agent), `Split`, `Combine`, `NewIdentity`. `task check-crypto` fails the build otherwise. The one library that checks signatures for another package is go-webauthn, named by `internal/passkey` only.
- `internal/crypto/passkeytest` is a pretend phone for tests, written from the WebAuthn standard with no code from the library the vault uses to check it. Only tests import it.
- Banned everywhere: `crypto/md5`, `crypto/sha1` (except inside the TOTP library), `crypto/des`, `crypto/rc4`, `crypto/rsa`, `crypto/dsa`, `crypto/elliptic`, and `math/rand` outside tests.
- Every function in `internal/crypto` has tests, including tampering tests (a changed byte must fail), wrong-key tests, and fuzz tests for every parser. A test keeps the last one true: every exported function that takes bytes or text must be listed in `parsers_test.go`, either with the fuzz target that feeds it and calls it, or as a function that only writes.
- Secret material is wiped from memory when no longer needed, where Go allows it. Secrets are never converted to strings for logging or errors.
