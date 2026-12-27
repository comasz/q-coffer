# 03 Break-glass spec

> Part of q-coffer, licensed under Apache-2.0.

Break-glass passwords are for emergencies: the root account, the domain registrar, the admin account that still works when single sign-on is down. They should be hard to open by accident, easy to open in a real emergency, and loud when opened.

## What the owner sees

A **Break glass** section, separate from normal secrets, with a red header. Each item shows its name, when it was last opened, and whether it needs rotating. Values are never shown on this page.

## Opening an item

1. The owner clicks **Open** on an item and gives a short reason ("SSO outage").
2. The app shows a QR code. The owner scans it with their phone camera and approves with Face ID or fingerprint. This is the standard passkey cross-device flow built into iOS and Android. No app to install.
3. If the item has a **waiting period**, a countdown starts and alerts go out. The owner (or anyone with access to the alert) can cancel during the wait.
4. If the item needs a **second approver**, they get an alert and approve with their own passkey, in the same way.
5. The value is shown once, with a copy button and a 60-second countdown, then hidden again.
6. The item is marked **Rotate me** until the owner confirms the password was changed.

Every step writes a signed audit entry, including cancelled and failed attempts.

## How the approval protects the key

The break-glass key is split. Approval releases the server's share, encrypted only to the requesting device for this one request. See the [crypto spec](01-crypto-spec.md#break-glass-key-splitting) for details.

- Stealing the laptop is not enough: the server's share needs the phone.
- Stealing the server is not enough: it only has one share.
- Phishing the approval is hard: passkeys only answer the real q-coffer site.

## Rules

- Every reveal needs a fresh passkey approval with user verification. No "remember this device", no session reuse.
- Agents can never list, open or request break-glass items.
- Five failed approvals in an hour lock the section for an hour, and alert the owner.
- Break-glass items are never included in agent grants, the MCP server, or the CLI's `run` and `http` commands.

## Settings per item

| Setting | Choices | Default |
| --- | --- | --- |
| Waiting period | None, 5 minutes, 1 hour, 24 hours | None |
| Second approver | None, or a person with their own passkey | None |
| Alerts | Email (SMTP), webhook (works with Slack, Discord, ntfy and others) | Every channel the owner set up |
| Show for | 30, 60 or 120 seconds | 60 seconds |

## TOTP fallback

For owners without a passkey-capable phone, an authenticator app can be used instead. Setup shows a QR code to scan with the authenticator app, and the server checks the six-digit code before releasing its share. It is off by default, and the app explains that codes can be phished, unlike passkeys.

## Drills

Break glass only helps if it works when needed. Every 90 days, the app suggests a drill: open a test item through the full flow, including the second approver and the alerts. The result is recorded in the audit log.

## Recovery kit

The recovery kit can always open break-glass items directly. It is the last resort if the phone, the passkey and the server are all gone. The kit is printed during setup and should be stored offline, for example in a safe. What is on it, and what it can and cannot do, is in [the app spec](04-app-spec.md#the-recovery-kit); it is the one place the recovery key is kept, so a break-glass item that was sealed to the break-glass identity and the recovery identity only can be opened from the kit alone. The owner's device seals to those two keys only after it has checked the owner's signature on each ([Recipient records](01-crypto-spec.md#recipient-records)), so that someone who can write the vault file cannot put a key of their own in the place of either.
