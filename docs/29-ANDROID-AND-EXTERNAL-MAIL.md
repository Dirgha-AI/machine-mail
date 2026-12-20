# Android, desktop and external mail clients (IMAP/SMTP gateway)

**Date:** 2026-12-19 (updated 2026-12-21 for durable UIDs, seven mailboxes, flags, SEARCH and IDLE)

The gateway is a protocol-level surface: it speaks standard IMAP4rev1 and SMTP so
existing mail clients work. Tests use real stdlib clients and scripted protocol
sessions; **a physical K-9 Mail on Android device was verified on 2026-12-21**
(INBOX synced over Tailscale with the self-signed cert trusted, Sent listed,
unread state shown). Thunderbird desktop has not been run.
That distinction is kept everywhere below.

## 1. Surfaces

`python -m inbox serve` starts three surfaces on the same store:

| Surface | Default | Notes |
|---|---|---|
| Web console + JSON API + SSE | `http://127.0.0.1:8090/` | browser / agents / installable PWA |
| **IMAP4rev1** | `127.0.0.1:1143` | seven mailboxes: `INBOX`, `Sent` (`\Sent`), `Drafts` (`\Drafts`), `Trash` (`\Trash`), `Archive` (`\Archive`), `Priority`, `Quarantine`; durable per-message UIDs (`UIDVALIDITY=3`, monotonic `UIDNEXT`, never reused); per-message flags, `STORE`/`EXPUNGE`/`CLOSE`, `SEARCH`/`UID SEARCH`, `APPEND` per mailbox, real `IDLE` push |
| **SMTP submission** | `127.0.0.1:1025` | clients send into the compose path |

Flags: `--host 0.0.0.0` to expose on the LAN, `--imap-port 0` / `--smtp-port 0`
to disable one, `--no-mailgw` to disable both.

## 2. TLS and app passwords

The gateway **refuses cleartext credentials by default**. Credentials are only
accepted after STARTTLS (default) or on an implicit-TLS port. SASL `PLAIN` and
`LOGIN` are advertised and accepted only on the protected connection.

```bash
# 1. A certificate. Self-signed is fine for a LAN; clients will warn once.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=inbox.local"

# 2. Durable state (app passwords live in the same SQLite DB as the Inbox).
python -m inbox serve --db inbox.db --tls-cert cert.pem --tls-key key.pem

# 3. One app password per device (the secret is printed once, never stored).
python -m inbox app-password create --db inbox.db \
  --user laptop@dirgha.mail --label "K-9 on Pixel" \
  --scope imap,smtp --ttl-days 90
```

- Secrets are stored as salted **PBKDF2-HMAC-SHA256 hashes**; the database only
  ever holds the hash, scopes, label, timestamps and an optional expiry.
- Scopes: `imap` (read/append), `smtp` (submission). A device that should only
  read gets `--scope imap`.
- `app-password list [--user ...] [--json]` shows metadata (never the secret);
  `app-password revoke <id>` disables a lost device immediately.
- Failed logins are counted per `(scope, username)`; after 5 failures the
  account is locked for 5 minutes, and a correct password is rejected too
  until the lock expires.
- `--implicit-tls` uses TLS from the first byte instead of STARTTLS.
- **Cleartext is an explicit dev-only opt-in:** `--allow-cleartext-mailgw`
  (and `--mailgw-dev-login` for any non-empty password). Never combine those
  with `--host 0.0.0.0` on an untrusted network.

Self-signed certificates: accept the client warning, or import `cert.pem`
into the device's trust store. Clients must use "normal password" /
"plain" authentication (there is no OAuth).

## 3. K-9 Mail / Thunderbird for Android

Manual setup (the client walks the same fields):

| Field | Incoming (IMAP) | Outgoing (SMTP) |
|---|---|---|
| Server | LAN IP of the machine running Inbox | same |
| Port | `1143` | `1025` |
| Security | **STARTTLS** (or TLS/SSL with `--implicit-tls`) | **STARTTLS** |
| Username | `laptop@dirgha.mail` | same |
| Authentication | Normal password | Normal password |
| Password | app password with `imap` scope | app password with `smtp` scope |

In K-9: **Add account → Manual setup**; accept the certificate warning for a
self-signed cert. The device must be on the same network as the server.

### 60-second K-9 demo (`k9-setup`)

One command prepares everything for a phone on the same Wi-Fi:

```bash
python -m inbox k9-setup --self-check
```

What it does:

- creates (or reuses) a scoped `imap`+`smtp` app password for
  `phone@dirgha.mail` in `inbox-k9-demo.db` (the same `--db` `serve` reads).
  The gateway stores only the hash, so the throwaway demo secret is kept in
  `inbox-k9-demo.db.k9-secret.json` (mode 0600) to print the same password on
  re-runs; `--rotate` creates a fresh one. Delete the sidecar after the demo.
- generates a throwaway self-signed P-256 certificate (`inbox-k9-cert.pem` /
  `inbox-k9-key.pem`) using only the standard library — no `openssl` on PATH
  is required;
- probes candidate ports by binding and skips reserved or in-use ones:
  IMAP `1143` → `11430` → `14660`, SMTP `1025` → `14670` → `15870`. On
  Windows, Hyper-V excluded ranges commonly swallow `1025`; the chosen ports
  and the skipped ones are printed on the card;
- prints a copy-paste **"K-9 Mail manual setup"** card: IMAPS server
  `host:port`, SMTP server `host:port`, username, the generated app password,
  security = TLS (accept the self-signed certificate warning on first
  connect), and the exact `serve` command to run;
- with `--self-check`, starts both TLS gateways on the chosen ports, completes
  a TLS handshake and logs in with the app password (IMAP `LOGIN` / SMTP
  `AUTH PLAIN`), then stops them again.

Defaults: implicit TLS (K-9 security **SSL/TLS**); pass `--starttls` to use
STARTTLS instead. `--host` defaults to `0.0.0.0` so a phone on the LAN can
connect, and the card advertises the detected LAN IP (`--advertise-host`
overrides it, `--host 127.0.0.1` is loopback-only). Other flags:
`--imap-port` / `--smtp-port` (preferred port, still falls back if blocked),
`--db`, `--cert`, `--key`, `--ttl-days` (default 7), `--web-port`, `--label`.

Then start the server with the `serve` command printed at the bottom of the
card and enter the card's values in K-9 (**Add account → Manual setup →
IMAP**). The `--self-check` gateways stop before the command exits, so the
ports are free for `serve`. Allow inbound TCP on the chosen IMAP/SMTP ports
through the host firewall when prompted.

## 4. Thunderbird (desktop)

Account settings → **Server Settings** and **Outgoing Server (SMTP)** use the
same values as the table above (server, port `1143`/`1025`, STARTTLS, normal
password, app password). `LIST` advertises seven mailboxes with RFC 6154
special-use attributes: `INBOX`, `Sent` (`\Sent`), `Drafts` (`\Drafts`),
`Trash` (`\Trash`), `Archive` (`\Archive`), `Priority` and `Quarantine`
(Queue views derive from thread fields; a thread can appear in INBOX and a
cross-cutting view). Every message has its own durable UID: UIDs are persisted,
`UIDVALIDITY` is 3, `UIDNEXT` is monotonic and UIDs are never reused after
expunge or trash. Per-message flags `\Seen`, `\Answered`, `\Flagged` and
`\Deleted` persist (new mail arrives UNSEEN; a non-PEEK read sets `\Seen`);
`STORE` supports `FLAGS`, `+FLAGS`, `-FLAGS` with `.SILENT`, `EXPUNGE` removes
`\Deleted` messages and `CLOSE` selects no mailbox without expunging. `SEARCH`
and `UID SEARCH` evaluate RFC 3501 criteria (`ALL`, `SEEN`/`UNSEEN`,
`ANSWERED`/`UNANSWERED`, `FLAGGED`/`UNFLAGGED`, `DELETED`/`UNDELETED`,
`DRAFT`/`UNDRAFT`, `FROM`/`TO`/`SUBJECT`/`BODY`/`TEXT`/`HEADER`,
`SINCE`/`BEFORE`/`ON`, `LARGER`/`SMALLER`, `UID`, `KEYWORD`/`UNKEYWORD`,
`NOT`, `OR`, groups and literals). `IDLE` is a real push: a client gets
`* n EXISTS` when new mail arrives in the selected mailbox (30-minute cap).
`APPEND` honours the target mailbox (Sent, Drafts, Trash, Archive, Priority,
Quarantine or INBOX). SMTP `DATA` is parsed as real RFC 5322 (decoded
`From`/`To` addr-spec, RFC 2047 subject, quoted-printable/base64 UTF-8 body,
HTML stripped) and submitted through the same compose path: a local
`@dirgha.mail` recipient lands in `INBOX`, an external recipient in `Sent`,
and an identical resubmit within 10 s is deduplicated. Per-user mailbox
isolation remains future work (ROADMAP M1.1).

## 5. What has actually been tested

Covered by `tests/test_mailgw_tls_auth.py`, `tests/test_inbox_mailgw.py`,
`tests/test_mailauth.py`, `tests/test_mailgw_k9_compat.py`,
`tests/test_mailgw_k9_reply.py`, `tests/test_mailgw_k9_sent.py`,
`tests/test_mailgw_folders_uids.py` and `tests/test_mailgw_search_idle.py`
(protocol level, real stdlib clients):

- cleartext login refused before STARTTLS on IMAP and SMTP; capability hides
  `AUTH=PLAIN` and shows `LOGINDISABLED`;
- STARTTLS and implicit TLS with a real (test-generated) certificate;
- app-password create / verify / scope / expiry / revoke / persistence and
  lockout (including "right password rejected while locked");
- SASL `PLAIN` and `LOGIN` on both protocols;
- a scripted client session: IMAP `CAPABILITY → STARTTLS → AUTHENTICATE PLAIN
  → SELECT → UID SEARCH → UID FETCH → IDLE/DONE → APPEND → LOGOUT`, and SMTP
  `EHLO → STARTTLS → EHLO → AUTH PLAIN → MAIL → RCPT → DATA → QUIT`;
- per-message IMAP view and Sent mailbox (`tests/test_mailgw_k9_sent.py`,
  `tests/test_mailgw_k9_reply.py`): every message exposed as its own UID in
  chronological order; `LIST` advertises `Sent` with `\Sent`; mailbox-scoped
  `SELECT`/`STATUS`/`FETCH`/`SEARCH`/`STORE`; `APPEND` into `Sent` without an
  `INBOX` duplicate; a live reply appears as a new UID at the end;
- SMTP `DATA` parsed as RFC 5322 (`tests/test_mailgw_k9_reply.py`): RFC 2047
  subject, quoted-printable/base64 UTF-8 bodies, decoded `From`/`To` addr-spec,
  `RCPT TO` fallback when `To` is missing, and HTML-only bodies stripped;
- durable UIDs, folders, flags, SEARCH and IDLE
  (`tests/test_mailgw_folders_uids.py`, `tests/test_mailgw_search_idle.py`):
  seven mailboxes in `LIST` with special-use attributes; `UIDVALIDITY=3`,
  monotonic `UIDNEXT` and no UID reuse after expunge/trash; per-message
  `\Seen`/`\Answered`/`\Flagged`/`\Deleted` with `STORE` +/- and `.SILENT`;
  `EXPUNGE`/`CLOSE`; non-PEEK read sets `\Seen`; `SEARCH`/`UID SEARCH`
  criteria, `NOT`/`OR`/groups/literals and unknown criteria rejected;
  `APPEND` to each mailbox; real `IDLE` delivering `* n EXISTS` on new mail
  in the selected mailbox;
- K-9 wire compatibility (`tests/test_mailgw_k9_compat.py`): `STATUS`, `ID`,
  `NAMESPACE`, `CAPABILITY` special-use, `SELECT` flags, `ENVELOPE`,
  `BODYSTRUCTURE` and header-field fetches;
- PWA manifest, icons and service-worker cache boundary
  (`tests/test_pwa_manifest.py`);
- the `k9-setup` helper (`tests/test_k9_setup.py`): blocked-port fallback
  (simulated 1025 exclusion), real busy-port bind detection, app-password
  create/verify/reuse/rotate/revoke through SQLite, setup-card contents, and
  the TLS self-check for both implicit TLS and STARTTLS with the generated
  pure-stdlib certificate.

**Device-verified (2026-12-21):** K-9 Mail on Android (Samsung) connected over
Tailscale, trusted the self-signed certificate (installed as a user CA), synced
the INBOX, saw the Sent folder advertised via `\Sent`, showed unread state
from the per-message flags, and replies sent from K-9 appeared as new UIDs. The
K-9 compatibility patch in `inbox/mailgw.py` adds `STATUS`, `ID`, `NAMESPACE`,
`ENVELOPE`, `BODYSTRUCTURE` and header-field fetches; the follow-up fixes
expose every message as its own durable UID, parse SMTP `DATA` as RFC 5322 so
decoded headers and bodies reach the store, and let `APPEND` target each
mailbox (including `Sent`) without an INBOX duplicate. **Not tested:** Thunderbird desktop. The deterministic settings card is
`docs/screenshots/mailgw-settings-card.html`; rendering it to a PNG is an open
manual step.

## 6. Android PWA / wrapper

The web console is installable: `/manifest.webmanifest`, `/sw.js` (cache
`inbox-shell-v3`), and the DakYak mascot PNG icons `/icon-192.png`,
`/icon-512.png` and `/icon-512-maskable.png` are served by `inbox/server.py`
(`inbox/pwa.py`). Console UI icons are Phosphor (MIT), vendored inline in
`inbox/ui.py`.

- **Install:** open the console in Chrome on Android → menu → *Install app* /
  *Add to Home screen*. Installation and service workers require a **secure
  context**: `https://` or `localhost`. Over a plain-HTTP LAN address the
  console still works, but Chrome will not install it and the worker will not
  register.
- **Offline read-cache boundary:** the service worker caches the **app shell
  only** (HTML, manifest, icons). It never caches `/api/*` responses, SSE, or
  any non-GET request. Offline you get the shell plus an explicit "Offline"
  notice - never stale mail content on the device. Composing/sending always
  needs the network.
- **No background push:** there is no FCM/APNs integration, so new mail is only
  fetched while the app is open. A native wrapper (WebView/TWA) would be the
  next step; it is not built here.

## 7. iOS

- **PWA:** Safari → Share → *Add to Home Screen* works (iOS 16.4+ supports
  service workers and web push for home-screen web apps). The apple-specific
  meta tags are in `inbox/ui.py`, so it opens standalone. There is no install
  prompt API and no background sync; web push is not implemented by this app
  (no push service/server keys), so treat it as a foreground-only viewer.
- **Mail client:** the built-in Mail app or any IMAP client can use the gateway
  with the same server/port/STARTTLS/app-password settings. K-9 is Android-only.
- No iOS app or App Store package is built.

## 8. What is still needed for real internet mail

- A public domain with MX, SPF, DKIM, DMARC and a reachable SMTP relay - out of
  scope for a local demo. Options: run **chatmail/relay** (MIT) or a
  **Stalwart** sidecar (AGPL, binary only) and bridge it to Inbox.
- A publicly trusted certificate (ACME) instead of a self-signed one, and a
  reverse proxy for the HTTP console.
- Autocrypt/OpenPGP interop is parsed in `postboxd/email_interop.py`; signature
  verification needs the optional `pgp` extra.
- A dedicated Android app (APK) is not built: the gateway plus the PWA cover
  today's clients. A Kotlin/Compose wrapper could embed the console or talk IMAP
  directly.

## 9. Repos referenced

| Need | Repo | Licence |
|---|---|---|
| Android mail client | `thunderbird/thunderbird-android` (K-9 Mail) | Apache-2.0 |
| Desktop mail client | `thunderbird/thunderbird` | MPL-2.0 |
| E2E email relay | `chatmail/relay` | MIT |
| E2E email core (interop) | `chatmail/core` | MPL-2.0 |
| Autocrypt spec | `autocrypt/autocrypt` | CC0 |
