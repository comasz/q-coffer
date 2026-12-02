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
