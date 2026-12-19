# Android and external mail (IMAP/SMTP gateway)

**Date:** 2026-12-19

## 1. The gateway

`python -m inbox serve` starts three surfaces on the same store:

| Surface | Default | Notes |
|---|---|---|
| Web console + JSON API + SSE | `http://127.0.0.1:8090/` | browser / agents |
| **IMAP4rev1** | `127.0.0.1:1143` | standard mail clients read INBOX (latest message per thread) |
| **SMTP** | `127.0.0.1:1025` | standard mail clients send into the compose path |

Flags: `--host 0.0.0.0` to expose on the LAN, `--imap-port 0` / `--smtp-port 0` to disable,
`--no-mailgw` to disable both.

**Security:** the gateway is a LAN development surface — LOGIN accepts any non-empty
user/password and there is no TLS. Use it on localhost or a trusted LAN only.

## 2. Connect a phone (K-9 Mail / Thunderbird for Android)

1. On the laptop/server run: `python -m inbox serve --host 0.0.0.0 --db inbox.db`
2. Find the machine's LAN IP (`ipconfig` / `ip addr`).
3. In K-9 Mail → Add account → **Manual setup** → IMAP:
   - Server: `<LAN-IP>`, Port `1143`, security: **None**, username `operator@acme.mimp`,
     password any non-empty value (e.g. `dev`).
   - SMTP: `<LAN-IP>`, Port `1025`, security: **None**, same credentials.
4. Inbox shows the six demo threads (or your persisted DB); sending creates a thread in Sent.

Tested automatically with `imaplib` and `smtplib` (`tests/test_inbox_mailgw.py`).

## 3. What is still needed for real internet mail

- A public domain with MX, SPF, DKIM, DMARC and a reachable SMTP relay — out of scope for
  a laptop demo. Options: run **chatmail/relay** (MIT) or a **Stalwart** sidecar (AGPL,
  binary only) and bridge it to Inbox.
- Autocrypt/OpenPGP interop is parsed in `postboxd/email_interop.py`; signature
  verification needs the optional `pgp` extra.
- A dedicated Android app (APK) is not built: the gateway lets existing clients work today.
  A future Kotlin/Compose wrapper (reference: Thunderbird for Android / K-9, Apache-2.0)
  would embed the web console or talk IMAP directly.

## 4. Repos referenced

| Need | Repo | Licence |
|---|---|---|
| Android mail client | `thunderbird/thunderbird-android` (K-9 Mail) | Apache-2.0 |
| E2E email relay | `chatmail/relay` | MIT |
| E2E email core (interop) | `chatmail/core` | MPL-2.0 |
| Autocrypt spec | `autocrypt/autocrypt` | CC0 |
