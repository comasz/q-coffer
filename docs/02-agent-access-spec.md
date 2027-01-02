# 02 Agent access spec

> Part of q-coffer, licensed under Apache-2.0.

How AI agents get to use secrets, simply and safely. The guiding idea: **agents use secrets, they do not see them.**

## The agent helper

The agent helper is the `qcoffer` binary running next to the agent, on the same machine, as a separate process. It holds the agent's identity, talks to the vault, decrypts locally, and does the work that needs the secret. The model only ever sees names and results.

It runs in two ways:

- **MCP server** (`qcoffer mcp`), over stdio, for Claude, Cursor, VS Code and any other MCP client.
- **CLI** (`qcoffer run`, `qcoffer http`), for scripts and agents without MCP.

## Pairing a new agent

1. The owner clicks **Connect an agent** in the app and picks a client (see one-click connectors below), or the helper is started by hand.
2. On first start, the helper creates the agent identity (age hybrid identity and ML-DSA-65 key) and stores it in the OS keychain.
3. The helper shows a six-digit pairing code and a name ("Claude Code on MacBook").
4. The app shows a pairing request with the same code. The owner checks the code, names the agent and ticks which secrets it may use.
5. The owner's device re-encrypts the ticked secrets to the agent and signs the grants. The agent is ready.

Pairing requests expire after 10 minutes. A pairing code is never reused.

**What is built so far.** The request that the helper signs and the record that the owner signs to approve an agent are defined and tested ([Pairing records](01-crypto-spec.md#pairing-records)); the vault keeps an approved agent only with the owner's signature and reads it back checked ("Stored agents" in [the vault database](04-app-spec.md#the-vault-database)); the vault's addresses for taking a request, asking after it, listing what waits and approving or denying are built, with their limits and their lines in the audit log ([Agent pairing addresses](04-app-spec.md#agent-pairing-addresses)); and the vault holds the requests that are waiting, in memory, in `internal/pairing`:

- it takes a request only if it is whole, signed by the key it names and dated within `requests.max_clock_skew`, which shows that the sender holds the key and nothing else;
- it keeps at most `pairing.max_pending` requests that wait for an answer or are being answered, each for `pairing.expiry`; a request that is answered takes no place, and stays for the agent to read the answer for a little while, as no more than its id, its code and its answer;
- it refuses a request whose code is the same as one it still keeps, and a request that it has forgotten cannot be sent again, so a code is never shown twice;
- it never drops a request that is waiting to make room for another: when it is full it refuses the new one, so somebody who sends requests cannot push out the one the owner is about to approve. They can fill the room, which is why the address that takes requests has a limit of its own, put in front of the check of the signature (`pairing.max_new_requests` in each `pairing.rate_window`, for the whole vault, so somebody who uses it up also keeps real agents from asking for the rest of the window, and a limit for each source is not built), and why the owner denies what they do not know, which frees the place at once;
- a request is claimed by whoever is answering it, and is then approved or given back, so one request never gets both an approval and a denial; a claim is a lease of a minute, so one that is never finished does not hold a place for ever, it belongs to whoever made it (a caller that is slow cannot give back or approve a request that somebody else has claimed since), and a request given back is kept for at least another minute.

The agent's side is built too, in `internal/agentclient` and `qcoffer agent pair` ([the command](04-app-spec.md#qcoffer-agent-pair)):

- The agent's keys have a folder of their own, with the two ways of keeping them that the owner's have and other names: `agent-keys.wrapped`, wrapped with a key in the keychain (an account that starts with `agent-keys-`), or `agent-identity.key` and `agent-signing.key` in private files where there is no keychain. A folder of one role is refused by the code of the other, so an agent's keys are never used as the owner's. Everything that was typed is checked before a key is made or the keychain is asked.
- The request is written down in the folder (`pairing-request`: the time, the nonce and the label; no key, no signature) before it is sent. A run that is stopped (Ctrl-C, or out of time) and run again asks the vault about the same request and shows the same code and fingerprint; if the vault says it does not know it (it was restarted, or forgot it), a new request is made. Asking for another label gives up the old request.
- The agent works the code out from the request it signed and shows it with the fingerprint of its own signing key and its label, on a line of its own, since the label is the one thing the agent chose freely and proves nothing. It shows nothing the vault said: what the vault writes is read in one strict form and every error is in the agent's own words. It reads at most `agent.max_response_bytes` of an answer, follows no redirect, uses no proxy, trusts the one certificate it was given (`--server-cert`) and nothing else, and speaks TLS 1.3 with X25519MLKEM768 only.
- It asks how the request stands after `agent.poll_interval`, then less often, up to `agent.poll_max_interval`; it obeys the vault's `Retry-After` up to a minute, stops after three calls in a row that fail, and waits at most `agent.max_wait` in one run.
- It believes an approval only when all of these hold. The key that the vault names as the owner's has the fingerprint that the person setting the agent up typed (`--owner-fingerprint`: the owner key's fingerprint from the recovery kit, which the owner gives them by some way that is not this vault; 16 hex digits, or all 128 for more care). The owner's signature of the record checks with that key, for the id of this request, the agent's own two keys and the sealed label as it was sent. The time in it is within five minutes of the request and of now. An approval that fails a check is not paired: the agent says which, and keeps the request, so that the command can be run again with the right fingerprint. Only then does it write `paired` (the owner's key, the vault's address and certificate, the id of its key entry, which is the request's id, and the time) and forget the request. The owner's key is never taken from the vault on trust, and there is no trust on first use. An owner who denies ends the pairing: the request is forgotten, the keys are kept.
- What this does not do. The fingerprint from the kit is 16 hex digits, 64 bits of a SHA-512 hash: nobody can make a key with a given fingerprint, and a full one is stronger still. Somebody who can write the agent's folder can change what the agent was paired with (and, in plain files, can read its keys): the folder is the user's, and its mode is checked. The six-digit code can be matched by somebody who tries a million requests, which is why the fingerprint is shown too. What the agent does with its pairing (asking for secrets, re-encrypting to it) is the part below.

The owner's commands (`qcoffer agents pending`, `approve` and `deny`), and re-encrypting the ticked secrets to the agent with the grants, are not built yet, so the owner cannot answer a request with a command today: the vault's addresses for it are there, and the tests answer with an owner's device made by hand.

## Grants

A grant says: *this agent may use this secret, this way, until this time.* It is signed by the owner with ML-DSA-65 and checked by both the server and the helper.

| Field | Meaning | Default |
| --- | --- | --- |
| Agent and secret | Who may use what | Ticked by the owner |
| Expires | When the grant ends | 8 hours. Choices: 1 hour, 8 hours, 7 days, 30 days, no expiry (with a warning) |
| Allowed hosts | HTTPS hosts the secret may be sent to | Suggested from the secret's format, for example `api.github.com` for a GitHub token |
| Allowed commands | Programs the secret may be given to as an environment variable | Empty |
| Reveal | The agent may read the value itself | Off |
| Ask every time | Each use needs a phone approval from the owner | Off. Suggested for production and payment keys |

Only the owner creates, widens, extends or renews a grant. An agent can only **ask**, with `request_access`, and the request appears in the app with a QR code to approve from the phone.

### How a grant is signed and checked

The owner's device signs the grant with the owner's ML-DSA-65 key ([the signed bytes](01-crypto-spec.md#grant-records)). The agent in it is named by the hash of its signing key, and the item by its id. Every grant has a **serial**, 1 for the first grant an agent gets for an item and one more for each replacement, which is how the owner changes a grant: a new, signed grant with a higher serial. Nothing edits a grant, and nothing but the owner's key can make one that is accepted.

Before the server hands out a secret, and again before the helper uses it, the grant is checked, in this order:

1. It is the owner's, whole and in time. The owner's key comes from where the checker already trusts it, never from the grant. A grant at or after its end second is expired; one dated further ahead than the allowed clock difference is not yet in force.
2. It was made for this agent (the key that signed the request) and for this item.
3. It is not older than the newest grant the checker has seen for the agent and the item. A checker that remembers nothing cannot tell, so the server and the helper each need to keep the highest serial they have seen. The check takes that number. The vault's database keeps every grant and refuses to store one that is not above the highest serial it holds for the pair, so the server has the number (`NewestSerial`; see [the vault database](04-app-spec.md#the-vault-database)); the helper's own memory is not built yet, so until then a helper that is shown an older grant that has not expired still accepts it.
4. It allows this use: for HTTP, the host is on the list; for running a program, the program is on the list; for reveal, reveal is on.

A host is compared after only the letters A to Z are lower-cased. A port, a trailing dot, a wildcard, a longer or shorter name, and look-alike letters (the Kelvin sign, a Cyrillic "e") are all different hosts and are refused. A program is compared exactly: a bare name never matches a path and a path never matches another. Hosts and programs are separate permissions: a secret that may go to a host may not be given to a program, reveal opens neither, and no combination of the other fields allows reveal.

"Ask every time" is signed in the grant, but a check cannot ask anyone. It tells the caller that this use needs a fresh approval, and the caller must not go ahead without one.

The settings `grants.default_expiry`, `grants.max_expiry`, `grants.max_hosts` and `grants.max_commands` limit what the owner's device makes. "No expiry" is a choice of its own and a grant with its expiry left out is refused, never read as "forever". What a device accepts is what was signed, so lowering a limit does not void an earlier grant.

**A removed secret has no grants.** The owner's removal of a secret ([Item records](01-crypto-spec.md#item-records)) is the last version of the item, and the vault stores no grant that allows anything (a host, a program or reveal) for an item whose newest version is a removal. A grant that allows nothing is still stored, so that the owner can end an agent's access to a removed item, and revoking an agent can go through all its grants alike. The grants made before the removal are not withdrawn by it, so every checker that reads an item's newest version before it hands out or uses a value, the server and the helper, must refuse every use if that version is a removal, whatever grants for the item exist. That check is part of the server's and the helper's side, which is not built yet.

What a grant cannot do: a stolen copy is as good as the original for the agent it names until it ends or a newer grant replaces it (and only a checker that has seen the newer one knows). Revoking therefore also removes the agent's access to the ciphertext, and the secret should be rotated.

## Ways to use a secret

### 1. HTTP with the secret added (preferred)

The agent asks the helper to make an HTTPS request and names the secret to use, for example as a bearer token or a header. The helper:

- refuses if the host is not in the grant's allowed hosts, or if the URL is not HTTPS;
- adds the secret, makes the request with hybrid post-quantum TLS when the server supports it, and records which key exchange was used;
- scrubs the secret from the response before returning it;
- writes an audit entry.

Binding a secret to its hosts is the main defence against prompt injection: an injected instruction cannot send the GitHub token anywhere except GitHub.

### 2. Run a command with the secret

`qcoffer run --secret GITHUB_TOKEN -- gh pr list` starts the command with the secret in its environment, only if the program is in the grant's allowed commands. Output is scrubbed before the agent sees it. This is weaker than HTTP mode, because the program could send the secret anywhere, and the app says so when allowing a command.

### 3. Reveal

Only if the owner turned on reveal for this secret and this agent. The value goes into the model's context, so the app warns that it may end up in transcripts.

## Scrubbing output

Before any output reaches the agent, the helper replaces every secret it handled in that call with `[q-coffer:NAME]`. It matches the exact value and its common encodings: base64, URL encoding, hex, and JSON escaping. Scrubbing is a safety net, not the main defence.

## MCP server

Tools, all with plain descriptions written for the model:

| Tool | What it does |
| --- | --- |
| `list_secrets` | Names, descriptions and allowed uses of the secrets this agent holds grants for. Never values. |
| `http_request` | Makes an HTTPS request with a named secret added (mode 1). |
| `run_with_secrets` | Runs an allowed command with named secrets in its environment (mode 2). |
| `reveal_secret` | Returns a value, only where reveal is on (mode 3). |
| `request_access` | Asks the owner for a new or longer grant, with a reason. |

There is no tool to create, change or delete secrets or grants, and no tool that can see break-glass items. Every tool call writes an audit entry. Tool results never include a secret value except from `reveal_secret`.

Remote MCP (streamable HTTP with OAuth 2.1, as the MCP specification defines) comes later, for agents that run in the cloud. Until then, remote agents run the helper on their own machine and talk to a vault in server mode.

## One-click connectors

The **Connect an agent** screen has one button per client:

| Client | How |
| --- | --- |
| Claude Desktop | Downloads a signed MCP Bundle (`.mcpb`). Opening it installs the helper. |
| Claude Code | Shows one command to copy: `claude mcp add q-coffer -- qcoffer mcp` |
| Cursor and VS Code | Install links that open the editor with the server filled in |
| Anything else | The standard MCP JSON snippet, and the CLI commands |

None of these puts a secret or token in a config file. The config only says how to start `qcoffer mcp`.

## Asking every time

For grants with "ask every time", each use pauses and the owner gets a request in the app, with a QR code to scan with their phone (passkey). The use goes ahead only after approval, and times out after 2 minutes.

## Stopping an agent

- **Revoke an agent:** removes all its grants, re-encrypts its secrets without it, and refuses all its requests. The app then lists the secrets it held, with a **rotate** reminder.
- **Lock the vault:** one button that refuses every agent request until the owner unlocks it again with a passkey.

## Secret format hints

When a secret is added, q-coffer recognises common formats from their prefix and suggests the allowed host and a name. For example: `ghp_` and `github_pat_` → `api.github.com`; `sk-ant-` → `api.anthropic.com`; `sk-` → `api.openai.com`; `xoxb-` → `slack.com`. These are suggestions, and the owner can change them. The hint table is a settings file, not code.
