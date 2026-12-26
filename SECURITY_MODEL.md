# Security model

**These rules override every other document and every code path when they conflict.**

q-coffer keeps secrets for one person or a small team and lets their AI agents use them. This document says what it protects against, what it does not, and the rules no change may break.

## What q-coffer protects against

| Threat | Protection |
| --- | --- |
| Someone steals or breaks into the vault server or its database | The server only ever holds ciphertext, public keys, signed records and one share of the break-glass key, which alone says nothing about it (the other share is sealed to the owner). Secret values, names and notes are encrypted on the owner's device before upload. |
| A compromised server tampers with the values it stores: it makes one up, swaps two, or shows an old version | Every stored version carries an ML-DSA signature from the owner on its item, number, time and the hash of its whole value and metadata. The owner's devices and the vault check it before they use or keep a version, with a key they already trusted. A made-up, moved or changed value is refused. Hiding the newest versions of an item is not stopped by the signature: an older version is shown, with its own good signature. A device that remembers the highest version it has seen will notice (not built yet), and the audit log will show the change afterwards. |
| Traffic recorded today and decrypted by a future quantum computer | Every public-key encryption is hybrid ML-KEM-768 + X25519. Every connection uses hybrid post-quantum TLS only. Stored data uses 256-bit symmetric keys. |
| An agent, or a server, gives an agent more access than the owner chose | Every grant is signed by the owner with ML-DSA-65, and the server and the helper check it with the owner's key before a secret is handed out or used. A grant that was made by anyone else, or changed in any field (a host, a program, reveal, the expiry), is refused. Each grant has a serial, and a checker refuses one older than the newest it has seen. The vault's database refuses to store a grant that is not above the highest serial it holds for the agent and the item, but a file holder who deletes the newest grant shows the one before it, and the agent's helper does not yet remember the highest serial it has seen (not built yet); the older grant's own expiry limits that. |
| A prompt injection tells an agent to leak a key | Agents use secrets without seeing them. Values are put into requests only towards the hosts allowed for that secret, and scrubbed from any output the agent reads. |
| A request is recorded and sent again, or changed on its way | Every request that needs an identity is signed with ML-DSA-65 by the key of the agent or device that makes it, over the method, the vault's address, the target, the body, the time and a random nonce. The vault takes a request only within 60 seconds of its clock and only once: it writes each accepted nonce to its file, so a restart gives an old request no second chance. A request for one vault is no use at another. |
| An agent's config file is pushed to a public repo | Agent configs contain no secret. Each agent proves who it is with its own private key, kept in the operating system's keychain. There are no bearer API keys to leak. |
| A laptop with an unlocked session is stolen | Break-glass passwords still need a fresh phone approval. The owner can lock the vault and revoke every agent from any other device. |
| Someone else logs in as the owner, or makes the owner's browser act | The owner logs in with a passkey made for the vault's own address, checked with the owner verified on the device, for one challenge that is used once, so a look-alike site and a recorded answer are no use. A login is a short session (an hour at most, 15 minutes idle) in a cookie that only the vault's own address can set and that a page cannot read, and every request that changes something must come from the app's own address. A copied passkey is noticed by its use counter. A session opens only the screens that show what the vault already holds; adding or removing a passkey, and everything that adds access, needs the owner's signature, which no cookie can give. |
| Someone gets a copy of the folder that holds the owner's private keys (a backup, a synced folder, a copied disk) | The owner's keys are one file sealed to a key that only the operating system's keychain holds, so the folder alone opens nothing. If the keychain is locked, denied or silent, q-coffer stops with an error and never keeps the keys somewhere weaker instead; only a computer that has no keychain at all keeps them in plain files, and says so before anything is made. |
| Someone tampers with the history of who accessed what | Every entry of the audit log is signed by the server with ML-DSA and carries the hash of the entry before it, and the vault takes only the entry that is next in line. `qcoffer audit verify`, given the server's public key, finds any entry that was changed, moved, repeated or removed from the middle, and names it. It cannot find, by itself, that the newest entries were cut off, or that someone with the server's own key rewrote the log: both leave a log that is still a good chain. A reader that keeps the newest entry's number and hash from one check and passes it to the next (`--head`) finds both. |

## What q-coffer does not protect against

Be honest about these in docs, UI text and issues:

- **A fully compromised agent machine** can use whatever that agent was granted, until the grant expires or is revoked. Grants are narrow and short-lived for this reason. After revoking a grant, rotate the secret.
- **A compromised owner device while unlocked** can read everything the owner can read, except break-glass items, which also need the phone.
- **The keychain does not stop a program that runs as you.** The key that wraps the owner's keys is in your keychain, and anything that runs as your user while the keychain is unlocked can ask it for the key, as q-coffer does: on some systems it has to do nothing more than ask. A compromised owner device while unlocked is already in the list above; wrapping protects the keys from a copy of the folder, not from the computer they are used on. On a computer with no keychain at all (a server with no desktop session) the keys are two plain files, mode 0600 in a folder with mode 0700, protected by that mode alone: anyone who can read that user's files, or a backup of them, can read everything the owner can, break-glass items excepted. Moving plain keys under a keychain overwrites the old files, which does not erase them from a disk that keeps its blocks or from a backup made before.
- **Wrapped keys are tied to their keychain.** If the keychain is reset, or the folder is copied to another computer, the owner's keys cannot be opened, and q-coffer never makes a new key to put in their place, because it would not open the old file. The recovery kit still opens every secret (the command that exports them for it is not built yet), and a new vault can be started.
- **The recovery kit is the recovery key in the clear.** Whoever holds the printed page, or the file it was printed from, can read every secret, break-glass items included. The kit is written to a file that only its owner can read and the owner is told to print it and delete the file, but q-coffer cannot make a printer, a screenshot or a cloud folder forget it.
- **Losing both the passkey and the recovery kit** means the data is gone. There is no back door, by design.
- **Passkey signatures are classical today.** Approval happens in real time, so a future quantum computer cannot go back and fake a past approval. q-coffer already asks for post-quantum (ML-DSA) passkeys first and takes a classical one only when the device cannot make one, so new passkeys are post-quantum the day phones support them.
- **Whoever can write the vault file can add a passkey and log in with it.** The login opens only what the server holds anyway (ciphertext, public keys, signed records): it decrypts nothing and signs nothing. Break glass does not rest on it alone (see the rules below).
- **No independent audit yet.** Until there is one, q-coffer is not for production secrets.

## Rules that are never broken

1. **Zero knowledge.** The server never receives a plaintext secret value, name, note, or any private key. Encryption and decryption happen only on owner devices and on the agent's own machine.
2. **Post-quantum only.** Every public-key encryption uses hybrid ML-KEM-768 + X25519. There is no classical-only recipient, key exchange or fallback. TLS listeners accept only the `X25519MLKEM768` group. Signatures use ML-DSA-65.
3. **No home-made cryptography.** Only the Go standard library, age, and the vetted libraries listed in the crypto spec. All cryptographic code lives in `internal/crypto`, enforced by `task check-crypto`. No new primitives, modes or constructions.
4. **Agents never see values by default.** A secret is only ever revealed to an agent if the owner turned on "reveal" for that secret, for that agent.
5. **Agents never touch break glass.** No setting, grant, tool or API lets an agent open, list or request a break-glass item.
6. **Only the owner grants.** No code path, agent or MCP tool can create, widen or extend a grant. Agents can only ask, and the owner approves.
7. **Break glass always asks.** Every break-glass reveal needs a fresh, user-verified passkey approval, or the TOTP fallback if the owner enabled it. Never "remember this device".
8. **Everything is audited.** Every pairing, grant, use, reveal, revoke and break-glass event writes one signed audit entry. The log is append-only.
9. **Secrets never leak sideways.** No secret appears in logs, errors, crash output, URLs or the audit log. q-coffer has no telemetry and no analytics.
10. **Local by default.** The vault listens on `127.0.0.1` unless the owner turns on server mode.
11. **No real secrets in the project.** Tests and examples use obviously fake values only.

## Reporting a problem

Any way to break one of these rules is a security vulnerability. Report it privately through [SECURITY.md](SECURITY.md), not a public issue.
