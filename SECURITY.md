# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's **Report a vulnerability** button on this repository's Security tab. Do not open a public issue, and never include real secrets, keys or tokens in a report.

You should get a first reply within 7 days. Please give the maintainers reasonable time to fix the problem before disclosing it publicly.

## In scope

- Any way to break a rule in the [security model](SECURITY_MODEL.md).
- Any way for the server, or anyone who controls it, to read a secret value, name, note or private key.
- Any way to make q-coffer encrypt, sign or connect without post-quantum protection.
- Any way for an agent to see a value it should only use, send a secret to a host outside its grant, create or widen a grant, or reach a break-glass item.
- Any way to open a break-glass item without a fresh approval.
- Any way to change the audit log without `qcoffer audit verify` noticing.
- Leaks of secrets through logs, errors, output scrubbing gaps, the web app or the API.

## Supported versions

Until version 1.0, only the latest release and the main branch receive fixes. q-coffer has not had an independent security review yet.

## Hardening checklist for self-hosters

- Keep personal mode (listening on `127.0.0.1`) unless agents on other machines need the vault.
- In server mode, put the vault behind your own firewall or a private network, and keep the host updated.
- Store the recovery kit offline. Anyone with it can open everything.
- Use short grant expiry times and turn on "ask every time" for production and payment keys.
- Run a break-glass drill when the app suggests it.
- Apply updates promptly.
