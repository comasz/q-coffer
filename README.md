# q-coffer

End-to-end, quantum-safe secret storage for people and their AI agents.

Setup is one click. Agents use your keys without ever seeing them. Break-glass passwords open only after you scan a QR code with your phone.

> **Status: early development. Nothing is usable yet.** The [`docs/`](docs/) folder describes the whole system, and the [development guide](docs/development.md) sets the build order. Until q-coffer has had an independent security review, do not trust it with secrets you cannot afford to lose or leak.

## Why

- **AI agents need keys.** Today those keys sit in config files, environment variables and chat transcripts. A prompt injection, a shared screen or a pushed config file is enough to leak them.
- **Today's encryption has an expiry date.** Data protected by classical public-key cryptography can be recorded now and decrypted later, once quantum computers are large enough ("harvest now, decrypt later"). Secrets often live for years, so they need protecting now.
- **Secret managers are hard to set up.** Most are built for platform teams. q-coffer is built so one person can be running safely in a minute.

## What it does

- **Quantum-safe from end to end.** Every secret is encrypted on your own device, with hybrid post-quantum encryption (ML-KEM-768 + X25519), before it goes anywhere. The q-coffer server stores only ciphertext. It cannot read your secrets, their names or your notes. Grants and the audit log are signed with ML-DSA. Connections use hybrid post-quantum TLS only.
- **Made for AI agents.** Connect Claude, Cursor, VS Code or any MCP client in one click. Agents *use* secrets without *seeing* them: q-coffer puts the key into the API request or command at the last moment, only towards the hosts you allowed, and scrubs it from the output. Each agent has its own key and gets only the secrets you tick, for as long as you allow.
- **Break glass, with your phone.** Emergency passwords live in their own section. Every reveal needs a fresh QR scan with your phone and Face ID or fingerprint. You can add a second approver or a waiting period. Every reveal alerts you and marks the password for rotation. Agents can never open them.
- **One click to set up.** Start the app, scan a QR code with your phone, save your recovery kit. Done.
- **No lock-in.** Secrets are stored in the open [age](https://age-encryption.org) format. With your recovery kit and the standard `age` tool, you can decrypt an export without q-coffer.

## How it works

```
 You, in the browser or CLI ──── scan QR with your phone ──▶ approve
        │  encrypts on your device (ML-KEM-768 + X25519)
        ▼
 ┌──────────────────────┐
 │  q-coffer vault      │  stores ciphertext only, signs an audit log (ML-DSA)
 │  (your laptop or a   │  hybrid post-quantum TLS only
 │   small server)      │
 └──────────┬───────────┘
            ▼
 Agent helper, next to the agent (MCP or CLI)
   decrypts locally with the agent's own key
   → puts the secret into the request or command
   → scrubs it from the output, so the model never sees it
```

## Deliberately small

q-coffer stores secrets and lets people and agents use them safely. It does not issue certificates, mint dynamic database credentials, run as a cluster or connect to enterprise directories. Each of those would add complexity without making your secrets safer or easier to use.

## Built on standard, reviewed cryptography

- ML-KEM, ML-DSA and the X-Wing hybrid KEM from the Go standard library.
- [age](https://github.com/FiloSottile/age) v1.3 post-quantum recipients for everything that is encrypted.
- Shamir secret sharing from [OpenBao](https://openbao.org)'s SDK, to split break-glass keys. It is information-theoretically secure, so quantum computers gain nothing against it.
- Passkeys (WebAuthn) for login and approvals, including the cross-device QR flow built into every modern phone, with post-quantum (ML-DSA) passkeys preferred as soon as a device can make one.

No home-made cryptography. See the [crypto spec](docs/01-crypto-spec.md) for every algorithm and why it was chosen.

## Documentation

| Doc | What it covers |
| --- | --- |
| [Security model](SECURITY_MODEL.md) | What q-coffer protects against, what it does not, and the rules that are never broken |
| [Development guide](docs/development.md) | Build order, rules every change follows, code layout |
| [01 Crypto spec](docs/01-crypto-spec.md) | Algorithms, identities, the key hierarchy, formats |
| [02 Agent access spec](docs/02-agent-access-spec.md) | Pairing, grants, use-without-seeing, the MCP server, one-click connectors |
| [03 Break-glass spec](docs/03-break-glass-spec.md) | Emergency passwords, phone QR approval, split keys, delays and second approvers |
| [04 App and setup spec](docs/04-app-spec.md) | One-click setup, the screens, import and export, server mode |
| [05 Dev tooling](docs/05-dev-tooling.md) | Task runner and CI checks |

## Contributing

Contributions are welcome under the terms in [CONTRIBUTING.md](CONTRIBUTING.md), including the Developer Certificate of Origin sign-off. Please read the [Code of Conduct](CODE_OF_CONDUCT.md). Report security problems through [SECURITY.md](SECURITY.md), never in a public issue.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

Names of products, AI assistants and projects are used only to describe compatibility. They are trademarks of their owners, and this project is not affiliated with or endorsed by any of them.
