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

1. **Create your vault.** One button. The owner identity, the recovery identity and the split break-glass identity are created on this device. From a terminal, [`qcoffer init`](#qcoffer-init) does the same.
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
qcoffer init                 # set a vault up: owner keys, recovery kit (see below)
qcoffer keys check           # open the owner keys and say how they are kept (see below)
qcoffer keys protect         # move owner keys from plain files under the keychain
qcoffer add NAME             # add a secret (value read from stdin, never from an argument)
qcoffer ls                   # list names
qcoffer run --secret NAME -- command ...
qcoffer http --secret NAME https://api.example.com/...
qcoffer mcp                  # the MCP server for agents
qcoffer import .env          # import from a .env file
qcoffer export DIR           # encrypted backup as age files
qcoffer serve                # start the vault's server (see below)
qcoffer audit verify         # check the audit chain (see below)
qcoffer lock                 # refuse all agent requests until unlocked
```

Secret values are never accepted as command-line arguments, because they would end up in shell history.

### `qcoffer init`

Sets a new vault up, once:

```
qcoffer init --vault vault.db --kit recovery-kit.html [--keys-dir DIR] [--data-dir DIR] [--config qcoffer.toml]
```

It makes three identities, and keeps the private half of each where only it belongs:

| Identity | Private half | Public half, in the vault |
| --- | --- | --- |
| **Owner**: an age hybrid identity and an ML-DSA-65 key | In `--keys-dir` (by default a folder called `owner` next to the vault): **one file, `owner-keys.wrapped`**, that only a key held by the operating system's keychain opens, or, on a computer with no keychain, two plain files: `owner-identity.key`, an age identity file, so `age -d -i owner-identity.key` opens what is sealed to the owner, and `owner-signing.key`, the 34-byte seed of the signing key. See [Where the owner's keys are kept](#where-the-owners-keys-are-kept). The folder has mode 0700 and the files 0600, each written whole or not at all and never over a file that is there. | The owner's key entry: the verifying key and the recipient |
| **Recovery**: an age hybrid identity | The recovery kit, and nowhere else. q-coffer does not keep it: it exists in memory until the kit is written. | The recovery recipient, with the owner's signature on it (see [Recipient records](01-crypto-spec.md#recipient-records)) |
| **Break glass**: an age hybrid identity | Nowhere whole. It is split in two (a threshold of 2 with 2 shares, see [Break-glass key splitting](01-crypto-spec.md#break-glass-key-splitting)) and wiped before `qcoffer init` goes on. The owner's share **D** is sealed to the owner's recipient and the server's share **S** is kept as it is, both in the vault's `breakglass_shares` table. | The break-glass recipient, with the owner's signature on it |

**The order.** Nothing is made until every place is known to be free: the kit file must not exist (its folder must, and must not be the folder of the owner's keys or of the server's keys, links followed), the keys folder must hold no owner keys and nothing of what an earlier vault had seen of itself (the `seen` folder: a new vault that started with it would find every secret of the old one missing, so the owner is told to run `qcoffer seen forget` first), the vault must hold no owner, recovery or break-glass key, and the audit log must be one the server's key can add to. The keychain is asked as well, with an entry of its own that holds nothing secret and is removed again, so that a keychain that is locked or says no is found out now, while the owner is at the screen, and not after they have printed a kit; and a computer that has no keychain at all is said so, with what happens next. Then the keys are made in memory and the kit is written. The command asks for the last `recovery.confirm_characters` (4, and never fewer, so that it cannot be passed by guessing) characters of the recovery key, as printed on the saved kit, read as ASCII letters and digits with any spaces ignored, and allows `recovery.confirm_attempts` (3) tries; **nothing is kept until a try is right**, so that a kit the owner cannot read never becomes the only way back to a vault. Only then is anything kept, in the order that loses nothing: the owner's private keys go to their folder first, because they exist nowhere else (the key that wraps them goes to the keychain before that, and is read back; each file is flushed to disk, and so is its folder, before the next step); the audit entry that says the vault was set up is written before the thing it says; the public keys, the owner's two signatures on the recovery and break-glass keys, and the two shares are written in one transaction, which refuses a setup whose signatures do not check with the owner's key it is given; and last, what was kept is read back from where it is kept (the keys from their files, the rows from the vault), the signatures are checked with the owner's key as the folder holds it, and the owner's share is opened with the saved key and put together with the server's, which must give the break-glass key whose public half is on record. If any step before the last fails, what the earlier steps made is taken back (the entry in the keychain too, also when the owner stops the command), the kit file is removed, and the audit log says the setup failed: no kit, no owner keys and no rows are left half done (an empty vault file and the server's own folder may remain). One case is never taken back: the owner's keys are the only copy, so when the vault reports an error for a setup it may have taken (a connection that broke after the commit), the vault is asked whether it holds the setup before the keys are removed; if it does, the setup is checked and kept, and if it cannot be asked the keys stay in their folder and the command says to check the vault. The last check is not stopped by a Ctrl-C that comes after the setup was kept. If only the last check fails the vault is set up and the command says it should not be used. The audit entry comes before the thing it says, so a process that is killed between the entry and the vault leaves an entry for a vault that holds no owner; the keys folder then holds keys that nothing uses, and the message of the next try says which files to remove.

**What it refuses, before anything is written**: a kit file that exists, in a folder that does not, or in the folder of the owner's keys or of the server's keys (also through a link); a folder that already holds owner keys (the keys are never replaced, because what was sealed to them could not be opened again); a vault that already has an owner, recovery or break-glass key; an audit log that the server's key cannot add to. It exits 0 when the vault was set up, 1 when it was not or when the final check failed, and 2 for a mistake in the command line. No key is ever printed or logged: the output has the fingerprints, which hold nothing secret.

The setup is the first entry of the audit log, signed by the server whose folder is `--data-dir` (made here, as for `qcoffer serve`, if it is not there: copy `server-signing.pub` away as described below). `qcoffer serve` on the same vault and folder goes on from it. The owner's saved signing key is the key that signs requests to the server as the owner.

### The recovery kit

The kit is one HTML page that opens in any browser with no network: it has no script, no link, no image file and no address in it, and says so in its `Content-Security-Policy`. It holds the recovery key as text and as a QR code (error correction level H, 41 modules a side, drawn as vector graphics so it prints sharp at any size), three short fingerprints (of the recovery key, of the owner's key and of the server's audit-log key, which hold nothing secret and tell you later which vault a kit belongs to), what the kit is for, and how to open an export with the standard `age` tool. The page is as secret as the key: the file is written with mode 0600, never over a file that is there and never through a link, and the command tells the owner to print it, keep the paper offline, and delete the file.

What the kit does: the recovery key is a recipient of every secret and every break-glass item (see [What is encrypted to whom](01-crypto-spec.md#what-is-encrypted-to-whom)), so it opens all of them with `age -d -i`. What it does not do: it does not sign you in, add agents or approve anything, because the owner's signing key is not on it. Losing the owner's keys with the kit in hand means opening an export with the kit's key and starting a new vault; losing the kit and the owner's keys together means the secrets cannot be opened again, by design. Restoring the owner from the kit (a `qcoffer recover`) is not built yet.

### Where the owner's keys are kept

The owner's two private keys are on the device that set the vault up, in `--keys-dir`. There are two ways to keep them there, and the setting `keys.storage` says which (see [the crypto spec](01-crypto-spec.md#wrapped-owner-keys) for the file):

| `keys.storage` | What it does |
| --- | --- |
| `auto` (the default) | Wraps the keys with a key held by the operating system's keychain. Only when this computer has **no keychain at all** (a server with no desktop session, a system that has none) it keeps them in two plain files, and says so before it asks the owner to print anything. |
| `keychain` | Wraps them, or refuses. Nothing is kept anywhere else. |
| `file` | Never uses the keychain: two plain files with mode 0600. |

**A keychain that is there and says no is never a reason to keep a key somewhere weaker.** A keychain that is locked, that was told not to allow access, or that does not answer within `keys.keychain_timeout` (a minute: it may be waiting for the owner to unlock it) is an error that says so and what to do: unlock it and run the command again, or set `keys.storage` to `"file"` if the owner wants plain files. `auto` falls back only for a computer that has no keychain; that decision is the owner's to make for one that has.

**What wrapping protects, and what it does not.** A copy of the keys folder alone, from a backup, a synced folder or a copied disk, opens nothing. A program that runs as the same user while the keychain is unlocked can ask the keychain for the key, as q-coffer does, so wrapping is not a protection from the owner's own computer being taken over (see the [security model](../SECURITY_MODEL.md)). The cost is that **the keys are tied to the keychain**: if it is reset, or the folder is copied to another computer, the keys cannot be opened and are not made again, because a new key would not open the old file. The recovery kit still opens every secret (see [the recovery kit](#the-recovery-kit); the export that it opens, `qcoffer export`, is not built yet), and a new vault can be started.

**`qcoffer keys check`** opens the owner's keys, says how they are kept, and prints the fingerprint of the owner key (it holds nothing secret and is the one on the recovery kit), so that the owner can see that the keys still open before they are needed. It changes nothing and never makes the folder, except that a key file that other users could read is made private, as every use of the keys does.

With `--vault` and a vault that is there, it also checks the vault against the keys: that the vault's owner key is the one in the folder (a vault of another owner is refused), and that the owner signed the recovery key and the break-glass key the vault holds, with the owner key **from the folder**, never the one in the vault. It prints the fingerprint of each, and the recovery key's is the one on the printed kit, so the owner can compare the two (a few seconds, once). A vault whose recovery or break-glass key was replaced, has no signature from the owner for it, or has a record that was changed is an error that says so and that no secret should be added to it until it is explained. If the vault file is not there it says that the two keys were not checked, and does not make one; a file that is not a vault is refused and left as it is. Opening a vault made by an older q-coffer brings it up to date, as every command that opens a vault does.

```
qcoffer keys check (--keys-dir DIR | --vault FILE) [--config qcoffer.toml]
```

**`qcoffer keys protect`** moves keys that are in plain files under the keychain, as a vault set up on a computer without one, or before this existed, may have them:

```
qcoffer keys protect (--keys-dir DIR | --vault FILE) [--config qcoffer.toml]
```

It reads the plain files, wraps the keys as `init` does, opens the wrapped file again through the keychain and checks that it holds exactly the same keys, and only then overwrites the plain files with zeros and removes them. Anything that goes wrong before that leaves the plain files as they were and takes back what it made. If it is stopped after the wrapped file exists and before the plain files are gone, the folder holds the keys twice and every command refuses to open it until `keys protect` is run again, which opens the wrapped keys, checks that each plain file left holds the same keys (or only zeros), and removes them: a plain file that holds other keys, or cannot be read, is never removed. It does nothing when `keys.storage` is `"file"`, and says so. Overwriting a file does not erase it everywhere: a disk may keep the old blocks, and a backup made before the move still holds the plain keys, so such backups should be deleted or replaced. Both commands exit 0 when they did what they were asked, 1 when they could not, and 2 for a mistake in the command line.

**`qcoffer add`** adds a secret, from the owner's own computer:

```
qcoffer add NAME --vault FILE [--note TEXT] [--exact] [--keys-dir DIR] [--config qcoffer.toml]
```

The value comes from the standard input and from nowhere else: a second word, `--value` or any other way of putting it on the command line is a mistake in the command line (exit 2), because it would stay in the shell's history and show in the list of programs. A standard input that is a terminal is refused, because what is typed would show on the screen; pipe it in (`qcoffer add NAME < file`, or `read -rs v && printf %s "$v" | qcoffer add NAME ...`). At most `limits.max_secret_bytes` bytes are read, into one buffer of that size that is erased afterwards, so an input that never ends is stopped and no copy is left behind by a buffer that grew. One line end at the very end (`\n` or `\r\n`, as `echo` and editors add) is taken off unless `--exact` is given; a value that is empty after that is refused. Nothing in the value is looked at: binary values are fine.

The name is 1 to 128 bytes of text with no control character, no invisible formatting character (zero-width and direction marks), no line or paragraph separator and no space at either end, so that what `ls` prints is always plain text and two names cannot look alike by a trick; names are compared byte for byte. The note is free text without control characters other than new lines and tabs. Both are checked before the value is read, so a mistake is found at once.

What happens: the command opens the owner's keys from their folder (as `keys check` does), checks that the vault's one owner key is the one in that folder, and takes the **recovery key only through the record the owner signed**, never from the vault's list of keys: a vault whose file somebody changed to hold a key of their own in the recovery key's place is refused with that said, and no secret is sealed to it. It then opens every name in the vault to see that the new one is not used (a name that is used is refused and the old secret is not touched; a vault that holds a secret that cannot be read refuses too, because the new name could not be checked against it), seals the value and the metadata (`{"v":1,"name":...,"note":...}` in one fixed form) each **to the owner's key and the recovery key only, never to the break-glass key**, opens what it sealed once with the owner's key to see that it comes back the same, signs the version with the owner's signing key, and hands the vault the sealed bytes. The vault checks the signature again and keeps only that. It exits 0 when the secret was kept, 1 when it was not, 2 for a mistake in the command line, and prints the item's id and who it was sealed to: `owner, recovery xxxx xxxx xxxx xxxx`, where the four groups are the fingerprint of the recovery key that is printed on the kit, so the owner can compare the two. It never prints the value or the note. Once the vault has the secret, the command writes it down in what this computer has seen of the vault (see [What this computer remembers](#what-this-computer-remembers)); if that cannot be written the secret is in the vault all the same, and the command says both, and exits 1.

Not built yet: an entry in the audit log for the add (the log is the server's, and `add` works on the file directly); a second version of a secret (rotate); and no check that stops two `add` commands that run at the same moment from adding the same name, which a personal vault does not need.

**`qcoffer ls`** lists the secrets:

```
qcoffer ls --vault FILE [--keys-dir DIR] [--config qcoffer.toml]
```

It checks the vault's owner key against the folder's, reads the newest version of every secret through the owner's verifying key from the folder (so only what the owner signed is shown), opens the sealed names with the owner's key and prints them in order, with the number of the newest version, when it was signed (UTC) and the first eight characters of the item's id. It opens no value and prints no value and no note. First it prints who new secrets are sealed to, as `add` does. A secret that does not check out (a changed value or name, another key's signature, a name that is not in the form that is written, or one sealed to somebody else) is **not hidden and does not hide the others**: the rest is listed, the problem is printed on the error output with the item's id and why, and the command exits 1. A recovery key that is not the one the owner signed is also an error (exit 1) that says new secrets cannot be sealed to this vault; the list is still printed. The command never makes a vault or a keys folder that is not there.

It also compares what the vault shows with what this computer has seen of it before, and writes down every version that is newer (see [What this computer remembers](#what-this-computer-remembers)). A secret for which the vault shows an older version than was seen, another version under a number that was seen, or nothing at all, is a problem of the same kind: it is not in the list, it is printed with its id and why, the command exits 1, and `add` takes nothing new into a vault that shows it. When this computer had seen nothing of the vault and the vault holds secrets, the list says that it took them as its starting point.

**`qcoffer serve`** starts the server:

```
qcoffer serve --vault vault.db [--data-dir DIR] [--config qcoffer.toml]
```

It listens on `server.listen` (`127.0.0.1:8443` by default) over TLS 1.3 with the hybrid key exchange only, as described in [01-crypto-spec.md](01-crypto-spec.md#transport-tls), and stops cleanly on Ctrl-C: requests that are being answered finish for up to `server.shutdown_timeout`. It makes the vault file if there is none. The API has these routes so far: `GET /v1/health`, open to anyone who can connect, which answers `{"status":"ok","api":1}`; `GET /v1/whoami`, which needs a signed request and answers which key made it (`{"key":"<id>","kind":"agent"}`); and the passkey routes of [Passkeys and sessions](#passkeys-and-sessions). Every other address answers 404 or 405 in plain language, and no answer repeats what the client sent. Slow clients are let go after `server.header_timeout`, `server.request_timeout` and `server.idle_timeout`; a request larger than `limits.max_request_bytes`, or headers larger than `server.max_header_bytes`, are refused.

**Signed requests.** Every address except the health check and the ones for logging in with a passkey needs a request that is signed by a key in the vault's list: the `Q-Coffer-Auth` header holds the id of the key, the time, a nonce and an ML-DSA-65 signature over the method, the vault's address, the target, the body, the time and the nonce (the exact layout and rules are in [01-crypto-spec.md](01-crypto-spec.md#request-signing-no-bearer-tokens-for-agents)). There is no token, cookie or password that opens such an address (the addresses that a login opens are a separate set, below, and none of them is one of these). The answers are 401 for a request that is not signed, was signed by a key the vault does not know, has a signature that does not match, is dated more than `requests.max_clock_skew` from the vault's clock (this answer says so, and is given only to a genuine signature), or is a copy of one already used; 403 for a key that is not allowed at that address (and nothing is written for it); and 503 when the vault already remembers `requests.max_nonces` unexpired requests, with a `Retry-After`. A failing request writes nothing: only a request whose signature has been checked can add its nonce to the list the vault keeps, so someone who cannot sign cannot make the file grow. The answers for an unknown key and a wrong signature are the same words. The audit log keeps the hash that names a request ([`RequestHash`](01-crypto-spec.md#request-signing-no-bearer-tokens-for-agents)) beside the entry it caused; no entry is written for the request itself, since reading who one is changes nothing. `qcoffer` clients sign with `SignHTTPRequest` in `internal/server`, which sets the header and the body together so what is signed is what is sent.

**The server's folder.** Its keys and certificate are in `--data-dir` (by default a folder called `server` next to the vault file), made with mode 0700; a folder that other users can open is refused.

| File | Holds | Keep it |
| --- | --- | --- |
| `server-signing.key` | The private key that signs the audit log (mode 0600) | Back it up. It is never printed or copied anywhere. |
| `server-signing.pub` | Its public half, as one line of text | Copy it to a place that is **not this computer**, and give it to `qcoffer audit verify` |
| `tls.key` | The private key of the TLS certificate (mode 0600), a key of its own | Never copy it |
| `tls.crt` | The server's certificate (public, PEM) | Give it to whatever connects, which trusts the server by it |

The first start makes the two keys and the certificate and says so. After that nothing is made again on its own. A key file that is damaged, or that is gone while what was made for it is still there, stops the server with a message that says what to restore, because a new key would silently break the check of the old log (and everything that trusts the old certificate). A certificate that is expired, is for another key, or lacks a name in `server.names` is refused the same way; the message says to remove `tls.crt` and `tls.key` to make new ones, and that whatever connects must be given the new certificate. A missing `tls.crt` with its key still there is simply made again.

**The audit log.** Before the server answers its first request it writes a `started` entry, and when it is stopped in an orderly way it writes `stopped` (or `stopped` with the result "it did not work" if the listener failed). If the log cannot be written, because the vault is locked by something else, because the log's end does not check out, or because the signing key is not the one that wrote it, the server does not start. A server with a freshly made key cannot go on with a log that another key wrote. A crash or a power cut leaves no `stopped` entry, which is how an unclean stop shows in the log.

**`qcoffer audit verify`** checks the audit log of a vault from its first entry and exits 0 if it checks out, 1 if it does not (or the vault or key could not be read), and 2 for a mistake in the command line:

```
qcoffer audit verify --vault vault.db --server-key-file server.pub [--head 42:<hash>] [--config qcoffer.toml]
```

It takes the server's verifying key (the public half; `--server-key TEXT` gives it on the command line) and never reads it from the vault it is checking, because someone who rewrote the log would have put their own key there. It does not create a vault that is not there, and it adds and changes no entry. When the log checks out it prints the number of entries and a line `Newest entry: 42:<hash>`. Keep that line, and pass it as `--head` next time: it is the only way to find out that the newest entries were cut off or that the whole log was rewritten by someone with the server's key, which a log cannot show about itself. Without `--head` the tool says that it could not tell. It also prints `Server key checked with: xxxx xxxx xxxx xxxx`, the short fingerprint of the key it used, which is the audit-log fingerprint on the recovery kit: the kit is on paper, so it is a record of the server's key that nobody who holds the computer or the vault can change. A log checked with a key whose fingerprint is not on the kit was not checked against the server this vault was set up with. The number of entries read at a time is the setting `audit.page_size` (500 by default).

### What this computer remembers

An ML-DSA signature shows that a version is the owner's. It cannot show that it is the newest: a vault that hides the newest versions of a secret (a restored copy, a file holder, a server that means harm) shows an older version with its own good signature, and a replaced secret's old value, which may be one that leaked, would be read as if it were current. So the owner's computer remembers the highest version it has checked of each secret, and the vault is never trusted for it.

**Where.** In a folder called `seen` inside the keys folder (`--keys-dir`, by default `owner` next to the vault), with mode 0700, next to the keys it belongs to and never in the vault: the vault is the party that can show less than it did. A folder that other users can open, or that is a link, is refused.

**What is kept.** One file for each secret, 90 bytes, named by the item's random id and the number (`<id in lower case hex>-<number>`): the format byte (1), the kind byte (1), the id, the number (8 bytes, big endian) and a digest of that version (64 bytes, [the item digest](01-crypto-spec.md#item-records)). No name, no note, no value. A file is **only ever added, never changed**: it is written whole to a file of its own, flushed, and linked into place without replacing one that is there, the folder flushed after it (the same way the keys are written). Once a newer version's file is there, the files of the older versions of that item are removed; the highest number counts, and an older file left behind changes nothing. So two commands that run at the same moment cannot lose each other's note (a version that is remembered can only go up), a power cut leaves a file whole or not there, and nothing is locked.

**What is checked.** Every version that `ls` or `add` has checked with the owner's signature is compared with what was seen of the secret: a lower number is a rollback, the same number with another digest is a fork (the owner signed two versions under one number, or the vault made one up), the same version is fine, and a higher number, or a secret not seen before, is written down. A secret that was seen and is not in the vault is reported too. Nothing of a rolled back or forked version is opened before the memory has been asked: its value is refused, and it is not listed as fine. If a version cannot be written down the command fails and says so, rather than carry on with a memory that would let an older vault pass the next time: a list that cannot be remembered is not shown. A file in the folder that is not one this program wrote, or has the wrong size, format, item or number, makes every command that needs the memory stop and name it: it is never skipped, because a skipped file is a number quietly forgotten. Names that begin with a dot (the half-written files of a command that was stopped, and what a file manager adds) are left alone. A folder of more than a million files is taken for damaged (it is a fact about the format, not a setting: the memory holds one file for each secret).

**What it does not do.** A computer that has seen nothing of the vault, because it is new, or because the memory was forgotten, takes what the vault shows as its starting point, on trust, and says so: a vault that was already rolled back at that moment is not noticed, and the audit log is what shows it afterwards. The same holds for any version that was never shown to this computer. Someone who can write the keys folder can take the memory away (delete the folder, or lower it): they already hold the owner's wrapped keys and can run commands as the owner, and the memory is not wrapped, because it holds nothing secret and wrapping would not stop them. A backup of the keys folder made before a newer version was seen restores an older memory, which is the same as a computer that saw less. A different computer with the owner's keys has a memory of its own: what one has seen is not told to the other.

**`qcoffer seen forget`** throws the memory away, for the owner who restored the vault from an older copy on purpose and knows why it is older:

```
qcoffer seen forget (--keys-dir DIR | --vault FILE)
```

It removes the files this program wrote in the folder, readable or not (it is the way out of a damaged memory), and the folder if nothing else is in it. It leaves what it did not write and says so (exit 1; a name with a dot in front, which the memory itself ignores, is left without a word), never follows a link, never touches the vault or the keys, and needs no key and no keychain. The next `ls` or `add` takes what the vault shows as its starting point, and says so. It exits 0 when it did what it was asked, 1 when it could not, and 2 for a mistake in the command line. If the vault shows less than it did and the owner did not restore it, forgetting is the wrong thing to do: nothing should be added to that vault, and no secret in it should be used.

## Passkeys and sessions

The owner logs in to the web app with a passkey (see [01-crypto-spec.md](01-crypto-spec.md#passkeys-and-sessions) for what is checked and how). Passkeys are made for the host name `passkeys.rp_id` (`localhost` by default) and used from the web addresses in `passkeys.origins` (`https://localhost:8443` by default), which must be the addresses the app is opened at; browsers do not make passkeys for an IP address, so a vault that is opened by address needs a name. Changing `rp_id` makes the passkeys that were registered unusable.

| Address | Who may call it | What it does |
| --- | --- | --- |
| `POST /v1/passkeys/begin` | The owner, signed | Starts adding a passkey. Answers `{"ceremony", "expires", "options"}`: the id of the step, when it runs out, and the options for `navigator.credentials.create`. Excludes the passkeys that exist, so a device that holds one cannot register twice. 409 when the vault already holds `passkeys.max_passkeys`. |
| `POST /v1/passkeys/finish?ceremony=ID` | The owner, signed | Checks the browser's answer (the `PublicKeyCredential` as JSON in the body) and stores the passkey. 201 with `{"id"}`; 400 if it is not a passkey this vault accepts (also written to the audit log); 409 if that credential is already stored; 410 if the step has run out or was used. |
| `GET /v1/passkeys` | A login | The passkeys: `{"passkeys":[{"id","added","last_used","backup_eligible","backup_state"}]}`. The key and the credential id are not in it, and there is no name: the vault keeps none. |
| `DELETE /v1/passkeys/ID` | The owner, signed | Removes a passkey, and ends every login made with it. Answers how many logins ended and how many passkeys are left. Removing the last one is allowed: the owner's key can add one again. |
| `POST /v1/login/begin` | Anyone who can reach the vault, from an allowed web address | Starts a login: `{"ceremony", "expires", "options"}` for `navigator.credentials.get`, naming no passkey. 409 when no passkey has been added yet. |
| `POST /v1/login/finish?ceremony=ID` | The same | Checks the answer. 200 with `{"expires","passkey"}` and the cookie; 401, always with the same words, when the answer is not accepted; 410 when the step has run out or was used; 403 from another web address. |
| `GET /v1/session` | A login | `{"passkey","started","expires"}`: which passkey the login was made with, when it began, and when it ends if nothing more happens. |
| `POST /v1/logout` | A login, from an allowed web address | Ends the login and tells the browser to drop the cookie. |

**Order of the checks.** The web address and the step come first and write nothing: a request from another address, or one for a step that is not there, changes nothing and does not use up a step. The step is then used up, whatever the answer is. The answer is checked. The device's counter is written down (a counter that did not go up is refused as a copy of the key; the check is made again inside the write, so two answers that arrive together cannot both be taken, and when two real logins overlap the one with the lower counter can be refused as a copy, and the owner just logs in again). The line for the audit log is written. Only then does the login exist, and the cookie goes out in the same answer. A login is never granted without its line, and a failed one never has a cookie. If the log cannot be written (it does not check out, or the vault is locked by something else) the answer is 503 and nothing was granted; adding and removing a passkey write their line before they change anything, and say so in the log if what they did then failed.

**What the audit log holds.** `added a passkey` and `removed a passkey` (the owner's key entry as actor, the passkey's id as the item, the hash of the signed request), and `logged in with a passkey` with the result done or refused. A refused login is written only for a passkey the vault knows, and at most `passkeys.max_failed_logins` of them in each `passkeys.failed_login_window`: anybody who can reach the vault can make a login fail, so past the limit the failures are refused all the same and leave no line, rather than let them fill the log. Nothing locks the owner out: the limit protects the log, not the login. A login by a passkey the vault does not know writes nothing. No entry holds a name, a credential id, a key, a challenge or a token.

**The cookie.** `__Host-qcoffer-session`, `Secure`, `HttpOnly`, `SameSite=Strict`, path `/`, no domain, a maximum age of `passkeys.session_lifetime`. The token is in the cookie only, never in a body, a URL or a log. A request must have exactly one cookie of that name. Two are refused, because nothing says which the browser meant. A request that changes something (any method but GET and HEAD) is refused with 403 unless it has exactly one `Origin` header that is one of `passkeys.origins`, which a page on any other site cannot make the owner's browser send; no answer carries a CORS header, so no other site's page can read one either.

**What a login opens.** The addresses marked "A login" above, and nothing that adds to what the vault holds or what anyone may do. It does not open a signed address (`GET /v1/whoami` with a good cookie is 401), and a signature does not open a login address. Everything that adds access, such as a new passkey, a grant or a pairing, needs a request signed with the owner's key. A login is not an approval: break-glass reveals and "ask every time" uses will need a fresh passkey answer of their own.

**Memory.** Steps and logins are kept in memory and never written to the vault file: `passkeys.max_ceremonies` steps and `passkeys.max_sessions` logins at most, each for the time the settings give, and all of them are forgotten when the server stops. `qcoffer serve` with a restart logs the owner out.

**What it does not do.** A browser must be able to open the app. That needs a certificate that it trusts, and the vault's own certificate is ML-DSA, which browsers cannot check yet: how the app reaches the vault is decided with the web app (see [Transport](01-crypto-spec.md#transport-tls)). This part is the vault's side of it, and it is tested with a pretend phone, not a browser. The owner's key that signs the requests above comes from [`qcoffer init`](#qcoffer-init). Naming a passkey ("work phone") would need a name that only the owner can read, sealed like every other name, and is not built.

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
| `grants` | The owner's grants, one row per grant ever made, never edited. The columns are the fields of the grant (the agent as the hash of its key, the item, the serial, when it was made and when it ends, three flags, the allowed hosts and programs as two blobs) and the owner's signature. The signed bytes are not stored: they are built again from the columns whenever the signature is checked. |
| `audit_entries` | The audit log: one row for each thing that happened, signed by the server and linked to the row before it. The columns are the fields of the entry (number, time, actor kind and id, action, result, item id, request hash, link, host, program) and the server's signature. No names, notes or values; no foreign keys, so the log goes on saying what happened to an item after it is gone. |
| `request_nonces` | The nonce of every signed request the vault accepted, with the id of the key and the time it may be forgotten (see [01-crypto-spec.md](01-crypto-spec.md#request-signing-no-bearer-tokens-for-agents)). Nothing else about the request: no method, path, body or signature. Rows that have expired are deleted by the next request. |
| `passkeys` | The owner's passkeys, public half only: the vault's id, the owner key entry that registered it, the credential id the device gave it, its public key, the device's use counter, two flags (it may be copied to other devices; it has been) and when it was added and last used. No name, no label, no key a device holds. |
| `recipient_records` | The owner's signature on which public key the recovery role and the break-glass role seal to: the role, a serial, the id of the key's entry in `public_keys` and the signature. The signed bytes are not stored: they are built again from these columns and from the key itself whenever the signature is checked, so a key that was swapped in `public_keys` no longer matches. Never edited: a new key for a role would be a new row with a higher serial. |
| `breakglass_shares` | The two shares of the break-glass key: the owner's (a sealed message that only the owner's identity opens) and the server's (the share as it is: the server keeps it in the clear because it has to hand it out, sealed for one device, once the owner approves, which is not built yet). One row for each holder of each key. Neither alone says anything about the key. |
| `public_keys` | Public keys only: an ML-DSA-65 verifying key and/or an age recipient, with a kind (owner, recovery, break glass, agent, device). A key can be stored once, so it cannot hold two roles. The rows are not trusted on their own: whoever can write the file can add or change one, so the owner's device takes the recovery and break-glass keys only through `recipient_records`. |

Public keys are parsed again whenever they are read, so a row that holds anything but a valid public key (a private key, a classic age recipient, a cut-off key) is reported as damaged and never returned.

**Items and versions.** An item is an opaque 16-byte id, made at random by the owner's device (`RandomBytes` in `internal/crypto`; the server never picks an id for anybody), and a list of versions numbered 1, 2, 3. A version is a sealed value and sealed metadata, which holds the name and notes. Creating an item stores it with its first version in one transaction, so there is never an item without a version. Adding a version (a rotation) keeps all the old ones. The caller says which number the new version has, because the owner will sign it together with its hash (see [Sealed messages](01-crypto-spec.md#sealed-messages)); the store takes only the number after the newest and refuses any other with a plain "this is not the next version" error, so a number is never reused and never skipped, even when two writers race for it. The store holds no key, so it cannot open a blob, but it does check, before anything is written, that the value and the metadata look like a sealed message (`CheckSealed`: the header, the first line of an age file, and a size within the limits from `limits.max_secret_bytes`, `limits.max_metadata_bytes` and `limits.max_recipients`). A plain value, a name typed into the wrong place, a signature or a key is turned away with an error that does not repeat it. The limits apply to what is written, never to what is read, so lowering a limit does not hide older data. Every row is checked again when it is read: a blob that is not a sealed message, a gap in the numbers or an item with no versions is reported as damaged. A test stores fake values, names and notes and then searches the database and its log for them, and for half of each, and finds nothing.

**Signed versions.** A sealed value does not say who sealed it or where it belongs, and the server knows every public key, so every version carries a signature from the owner on its record (see [Item records](01-crypto-spec.md#item-records): the item, the version number, the time, and the hash of the whole value and the whole metadata). Writing a version takes the owner's verifying key and refuses what the owner did not sign: no signature, a signature of another key, a record of another item or number, a changed time, value or name. Nothing is stored in that case, and the error tells the owner which of "no signature" and "the signature does not match" it was. Every read takes the owner's key too and checks the signature again before it returns a version, so a server that changed its file cannot make a reader take a value that the owner did not sign. The key must be one the reader already trusts, and never one that came from the same server. Tests play the server: it makes up a value and seals it to the owner's recipient, signs with a key of its own, moves a value or a name to another item, swaps two names, puts an old version, signature and all, where a newer one belongs, changes one bit of a blob or one second of a time, or removes a record, and each is refused when read or written. A version stored before the signatures existed has no record and is refused until the owner signs it, so a vault from a development build keeps its data and will not use it unsigned.

**Stored grants.** The owner's device makes and signs a grant (see [Grants](02-agent-access-spec.md#grants)) and the vault keeps it. The row of the **highest serial** for an agent and an item is the current grant; the rows below it stay as history and are never read as current. Writing takes the owner's verifying key and refuses what the owner did not sign (no signature, another key, the agent's own key, any field changed), a grant that is not whole, an item that is not in the vault, and any serial that is not above the highest stored for the same agent and item. That last rule is what makes a newer grant replace an older one for good: whoever holds the file can no longer put back a grant the owner has since narrowed or ended, by writing it again, and two writers racing for one serial have exactly one winner. A serial may skip numbers. Nothing is stored when a grant is refused. Reading takes the owner's key too and checks the signature of the current grant every time (`CurrentGrant`, `CurrentGrants` for all the grants of one agent, one per item, and `NewestSerial` for the number the checker passes to `Authorize`). If the newest row is forged or damaged the answer is the error, never the older grant under it, which would give the agent back what the owner replaced. Hosts and programs are kept as blobs, written as a count and then each entry with its length, and read by a strict parser (no byte left over, 1 to 255 bytes an entry, at most 64 entries) that is fuzzed against a second reading of the format. A row that no grant could have made, a stray flag bit, a negative time, a cut list, a host in capitals, is reported as damaged. The store does not look at the clock: a grant that has run out, or one that takes all access away, is stored and returned like any other, and `Checker.Authorize` is what refuses it, given the time. Tests play the server: it writes a grant of its own with the next serial and a key of its own, changes each column in turn, copies a grant to another agent or another item, damages the newest row, and each is refused; one older serial after a newer one, and the same serial twice, are refused.

**The audit log.** The server signs one entry for everything that matters and keeps them in order (see [Audit chain](01-crypto-spec.md#audit-chain)). The store takes only the entry that is next in line: its number is one more than the newest entry's and its link is that entry's hash, so two writers racing for one number have exactly one winner and the loser reads the end again and signs again. Before it adds anything the store checks the end of the log, the newest entry, the one before it and the first entry, and refuses to write onto a log that does not check out, so a forged end does not grow; the whole log is checked when it is read (`AuditEntries`, a page at a time, each entry's signature, number and link, and the first one against the head the reader already holds). There is no way to change or remove an entry through the store and no trigger that stops someone who holds the file: an entry that was changed, removed, moved or added breaks the chain, and the error names the entry. The log writer (`Log.Append`) is meant to be called before the server does what an entry says, so that an action that has to be audited is refused when the log cannot be written; the server that calls it is not built yet. If the server's key is lost, the log can still be read and checked with the public key, but nothing can be added to it. Tests play someone who holds the file: every column changed in turn on the first, a middle and the newest entry, entries removed from the front, the middle and the end, renumbered, swapped, copied, and added with another key, rows no entry could be (a number or a kind that wraps around to a good one, a byte too many), and a rewrite by someone with the server's key. `qcoffer audit verify` runs the check from the command line.

**What a signature does not do.** It cannot show that a version is the newest. A server that removes the newest versions of an item shows an older one, with its own good signature, as the newest, and a test shows exactly that. The number in the signed record is what a reader compares with the one it expects, so a device that remembers the highest number it has seen for each item notices ([What this computer remembers](#what-this-computer-remembers)); a new device with no memory does not, and the audit log is what shows the change afterwards. The same holds for grants: a file holder who removes the newest grant of an agent and an item, say the one that took access away, makes the one before it the current grant, still with its own good signature, and a test shows exactly that. The vault cannot remember a row that is gone from its file, so the agent's helper keeps its own highest serial per item (not built yet, see [the agent access spec](02-agent-access-spec.md#how-a-grant-is-signed-and-checked)) and the audit log shows the change afterwards.

**What the server learns from the file.** The random ids, when each record was made, how many versions an item has, the size of every sealed blob and how many keys there are. From the audit log it also learns, because it writes it, who did what to which item and when, and the host or program of each use, but never a name, a note or a value. Grants are the one place where it reads more, because it has to check them before it hands out a secret: which agent (the hash of its key) holds a grant for which item, the hosts and programs the grant names, whether it allows reveal or asks every time, when it was made and when it ends, and how many grants the owner has made. From the break-glass setup it learns that there is a break-glass key, the public half of it and of the recovery key, and the server's share, which alone says nothing about the key (the other share is sealed to the owner). From the passkeys it learns that the owner has them, how many, when each was added and last used, and whether each may be copied between devices; it holds the credential ids and public keys, which are not secret. Nothing else: names, notes and values are inside the blobs, and a grant names no item by anything but its random id.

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
