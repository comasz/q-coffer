# 04 App and setup spec

> Part of q-coffer, licensed under Apache-2.0.

q-coffer should be the easiest secret manager to start using. If a step can be removed, remove it. If a choice has a safe default, make it and let people change it later.

## Install

One self-contained binary, `qcoffer`, for macOS, Linux and Windows. The web app is built into it. No database server, no runtime, no configuration file needed.

- macOS and Linux: Homebrew, or a one-line install script that checks the release signature.
- Docker: one image, one volume.
- Windows: a signed zip.

## First run: three steps

Running `qcoffer` with no arguments starts the vault on `127.0.0.1` and opens the setup page in the browser.

1. **Create your vault.** One button. The owner identity, the recovery identity and the split break-glass identity are created on this device.
2. **Add your phone.** A QR code appears. Scan it with the phone camera and approve. This registers the passkey that approves break glass, new devices and "ask every time" uses. (A passkey on the laptop itself is registered at the same time, where supported, to unlock day to day.)
3. **Save your recovery kit.** A one-page kit with the recovery key as text and as a QR code, to print or save offline. The owner confirms by scanning it back or typing four characters from it.

Then the app opens on the empty Secrets page, with **Add a secret** and **Connect an agent** buttons.

## Screens

| Screen | What it shows |
| --- | --- |
| **Secrets** | Name, allowed hosts, which agents can use it, last used. Add, edit, rotate, delete. Paste a `.env` file to import many at once. |
| **Agents** | Each paired agent: name, client, grants and their expiry, last activity. Approve pairing and access requests. Revoke. **Connect an agent** button. |
| **Break glass** | The emergency items, as in the [break-glass spec](03-break-glass-spec.md). |
| **Activity** | The audit log in plain language ("Claude Code used GITHUB_TOKEN for api.github.com, 10:42"), with filters and a **Verify** button that checks the signed chain. |
| **Settings** | Devices and passkeys, alerts, server mode, backups, the recovery kit, the version. |

Every screen works with a keyboard, fits a phone screen, and has a dark theme.

## Words used in the app

Plain language, no cryptography jargon on the main screens: "secret", "agent", "access", "expires", "break glass", "recovery kit". Details such as "ML-KEM-768 + X25519" appear under a **Security details** link on each item and in Settings.

## The CLI

The same binary, for people who prefer the terminal:

```
qcoffer                      # start the vault and open the app
qcoffer add NAME             # add a secret (value read from stdin, never from an argument)
qcoffer ls                   # list names
qcoffer run --secret NAME -- command ...
qcoffer http --secret NAME https://api.example.com/...
qcoffer mcp                  # the MCP server for agents
qcoffer import .env          # import from a .env file
qcoffer export DIR           # encrypted backup as age files
qcoffer audit verify         # check the audit chain
qcoffer lock                 # refuse all agent requests until unlocked
```

Secret values are never accepted as command-line arguments, because they would end up in shell history.

## Personal mode and server mode

- **Personal mode (default):** the vault and its agents are on one machine. It listens on `127.0.0.1` only.
- **Server mode:** for agents on other machines, or a small team. One switch in Settings, which asks for a domain name and gets a certificate automatically, or uses a certificate the owner provides. TLS accepts only hybrid post-quantum key exchange. The setup page warns that clients older than the versions listed in the docs will be refused.

The server stores the same thing in both modes: ciphertext only.

## The vault database

The vault keeps everything in one SQLite file, written by the pure Go driver `modernc.org/sqlite`. The file is created with mode 0600 in a folder with mode 0700, and a file with looser permissions is tightened when it is opened. Next to it SQLite keeps a `-wal` and a `-shm` file (write-ahead logging, so reading is not blocked by writing); they hold the same data and get the same mode, so back up the three together or only after the vault has stopped. Deleted ciphertext is overwritten, and a finished write is flushed to disk before it is reported.

**What the file can hold.** Every table is declared `STRICT` and every column is an integer or a blob. There is no text column, so there is nowhere to write a name, a note or a value in the clear: those arrive sealed (see [01-crypto-spec.md](01-crypto-spec.md#sealed-messages)) and are stored as blobs. The tests read the live schema and fail if any other column type, any view or any trigger appears, and they list every column by hand so that a new one is a decision, not an accident. The tables today:

| Table | Holds |
| --- | --- |
| `items` | An opaque random id and a creation time. The name of an item is in its sealed metadata, not here. |
| `item_versions` | The sealed value and the sealed metadata of each version of an item. Rotating adds a row; old versions stay. |
| `item_records` | The owner's signature on each version, kept with it in the same transaction. The signed bytes are not stored: they are built again from the version's own row whenever the signature is checked. |
| `public_keys` | Public keys only: an ML-DSA-65 verifying key and/or an age recipient, with a kind (owner, recovery, break glass, agent, device). A key can be stored once, so it cannot hold two roles. |

Public keys are parsed again whenever they are read, so a row that holds anything but a valid public key (a private key, a classic age recipient, a cut-off key) is reported as damaged and never returned.

**Items and versions.** An item is an opaque 16-byte id, made at random by the owner's device (`RandomBytes` in `internal/crypto`; the server never picks an id for anybody), and a list of versions numbered 1, 2, 3. A version is a sealed value and sealed metadata, which holds the name and notes. Creating an item stores it with its first version in one transaction, so there is never an item without a version. Adding a version (a rotation) keeps all the old ones. The caller says which number the new version has, because the owner will sign it together with its hash (see [Sealed messages](01-crypto-spec.md#sealed-messages)); the store takes only the number after the newest and refuses any other with a plain "this is not the next version" error, so a number is never reused and never skipped, even when two writers race for it. The store holds no key, so it cannot open a blob, but it does check, before anything is written, that the value and the metadata look like a sealed message (`CheckSealed`: the header, the first line of an age file, and a size within the limits from `limits.max_secret_bytes`, `limits.max_metadata_bytes` and `limits.max_recipients`). A plain value, a name typed into the wrong place, a signature or a key is turned away with an error that does not repeat it. The limits apply to what is written, never to what is read, so lowering a limit does not hide older data. Every row is checked again when it is read: a blob that is not a sealed message, a gap in the numbers or an item with no versions is reported as damaged. A test stores fake values, names and notes and then searches the database and its log for them, and for half of each, and finds nothing.

**Signed versions.** A sealed value does not say who sealed it or where it belongs, and the server knows every public key, so every version carries a signature from the owner on its record (see [Item records](01-crypto-spec.md#item-records): the item, the version number, the time, and the hash of the whole value and the whole metadata). Writing a version takes the owner's verifying key and refuses what the owner did not sign: no signature, a signature of another key, a record of another item or number, a changed time, value or name. Nothing is stored in that case, and the error tells the owner which of "no signature" and "the signature does not match" it was. Every read takes the owner's key too and checks the signature again before it returns a version, so a server that changed its file cannot make a reader take a value that the owner did not sign. The key must be one the reader already trusts, and never one that came from the same server. Tests play the server: it makes up a value and seals it to the owner's recipient, signs with a key of its own, moves a value or a name to another item, swaps two names, puts an old version, signature and all, where a newer one belongs, changes one bit of a blob or one second of a time, or removes a record, and each is refused when read or written. A version stored before the signatures existed has no record and is refused until the owner signs it, so a vault from a development build keeps its data and will not use it unsigned.

**What a signature does not do.** It cannot show that a version is the newest. A server that removes the newest versions of an item shows an older one, with its own good signature, as the newest, and a test shows exactly that. The number in the signed record is what a reader compares with the one it expects, so a device that remembers the highest number it has seen for each item will notice (this is not built yet); a new device with no memory does not, and the audit log is what shows the change afterwards.

**What the server learns from the file.** The random ids, when each record was made, how many versions an item has, the size of every sealed blob and how many keys there are. Nothing else: names, notes and values are inside the blobs.

**Upgrades.** The schema changes only through numbered migration files, each applied in one transaction together with the new version number, so the file is always at a whole version. A file that q-coffer did not create (checked with SQLite's `application_id`) is refused and left as it was found, and so is a vault written by a newer q-coffer: update q-coffer instead of opening it with an older one. The busy timeout, how long a call waits for a lock, is the setting `store.busy_timeout`.

## Adding another device

Settings → **Add a device** shows a QR code. Scanning it from the new device starts a pairing that the owner approves with a passkey. The owner identity is sent to the new device encrypted to a one-time key that device created.

## Import and export

- **Import:** `.env` files and simple JSON. Each value is encrypted on the device before upload. Format hints suggest allowed hosts.
- **Export:** a folder of age files plus a readable index, all encrypted. The export README explains how to decrypt with the standard `age` tool and the recovery kit, without q-coffer.
- **Backups:** an optional daily encrypted backup to a folder the owner chooses.

## Alerts

Optional. Email through the owner's SMTP server, and webhooks (Slack, Discord, ntfy, or anything that accepts JSON). Alerts never include secret values or names of break-glass items, only "A break-glass item was opened. Reason: ...".

## Updates

Releases are signed. The app checks for a new version only if the owner turns that on, and never sends anything else.
