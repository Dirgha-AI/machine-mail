# 40 — Feature gaps, effort estimates and open-source options

**Applies to:** Machine Mail v0.1.1 (research preview, 2026-12-21).
**Purpose:** state plainly what email features Machine Mail lacks today, roughly what each would cost one engineer, and which open-source mail projects can be reused — under what licences and with what architectural fit.

**Effort scale (one engineer):** **S** = under 1 week, **M** = 2–4 weeks, **L** = more than 1 month. Estimates are planning aids, not commitments; the plan of record is [ROADMAP.md](../ROADMAP.md).

**Update — delivered on main after v0.1.1.** Sections 1 and 2 below describe the v0.1.1 baseline and the §2 table is kept as written. Since v0.1.1, `main` has closed: durable per-message IMAP UIDs (row 1; persisted `next_uid`, `UIDVALIDITY=3`, monotonic `UIDNEXT`, never reused); seven-mailbox folder map with RFC 6154 special-use flags (row 3); per-message flags with `STORE`/`EXPUNGE` (row 4); real `IDLE` push driven by the store (row 5); `SEARCH`/`UID SEARCH` criteria (row 6); SQLite FTS5 ranked search at `GET /api/search?q=` (row 15); optional browser console password login with CSRF tokens and security headers (row 16, no per-route roles/OIDC/2FA yet); `scripts/backup_restore.py` backup/verify/restore/inspect (row 25, schema migration runner still open); Prometheus text `GET /metrics` (row 26, structured logs still open). The budget and public-doc neutrality gates (`scripts/check_budgets.py`, `scripts/check_docs_neutral.py`) now run in CI. Still open or in progress: per-user mailbox isolation (row 2); MIME multipart round-trips (row 7) and outbound SMTP relay/DKIM plus inbound MX/SPF/DKIM/DMARC (rows 8, 9, 21) are in progress, not shipped; drafts/outbox/undo (10–11), HTML sanitising (12), contacts (13), rules (14), roles/OIDC/2FA (16–18), push/native app (19–20), quotas (24).

**Sources verified 2026-12-21.** Licence identifiers, star counts and last-push dates were read from the unauthenticated GitHub API (`https://api.github.com/repos/<owner>/<repo>` and the repository licence endpoint), and licence files were fetched from `raw.githubusercontent.com`. Where GitHub reports `NOASSERTION` or no licence, the repository's own licence file is quoted instead. This is a factual survey, not legal advice.

---

## 1. Where Machine Mail stands today

- **Shape.** Python 3.11+ standard library only, no runtime dependencies. One process (`python -m inbox serve`) serves the web console, JSON API, SSE stream and the IMAP/SMTP gateway, loopback-bound by default. Optional extras (`crypto`, `pgp`, `iroh`, `serial`) are lazy-imported and never required.
- **Core rail.** `did:key` identity, NIP-44 v2 / NIP-59 sealed mail over Nostr relays, an agent-safe gate, swarm triage, Paid Inbox and a 24-tool MCP server (stdio and `POST /mcp`).
- **Console (`inbox/ui.py`, single-file HTML/CSS/JS PWA).** Folders (inbox, priority, quarantined, sent, archive, trash), search operators (`from:`, `label:`, `is:`, `has:`) evaluated in memory, labels, stars, bulk actions, reply threading, content-addressed attachments (8 MiB cap), SSE live updates, light/dark themes and a mobile layout. "Undo send" is a 6-second client toast that moves an already-sent thread to Trash — there is no server-side delay or outbound queue.
- **Persistence (`inbox/persistence.py`).** SQLite (WAL) holding one JSON snapshot in a `kv` table, a `blobs` table for attachments and a `meta` table (`schema_version` 1). There is no FTS5 virtual table in `inbox/` today (search of `inbox/*.py`, 2026-12-21); `SECURITY.md` mentions FTS5, so the two statements should be reconciled.
- **IMAP gateway (`inbox/mailgw.py`).** IMAP4rev1 with STARTTLS or implicit TLS required before credentials; scoped PBKDF2 app passwords with lockout. `LIST` returns only `INBOX` and `Sent` (`\Sent`). `SELECT`/`STATUS`/`FETCH`/`SEARCH`/`STORE`/`APPEND`/`IDLE`/`EXPUNGE` are accepted. `UIDVALIDITY` is the constant 2 and UIDs are positional (1..N in chronological order). Flags return `\Seen` plus `\Flagged` when starred; `STORE` persists only `\Flagged`; `SEARCH` ignores criteria and returns every index; `IDLE` reads one line expecting `DONE`; `EXPUNGE` is a no-op; `BODYSTRUCTURE` is a minimal single-part description of the rendered text and attachments are flattened into it. Device-verified with K-9 Mail on Android (2026-12-21); Thunderbird desktop has not been run. See [29-ANDROID-AND-EXTERNAL-MAIL.md](29-ANDROID-AND-EXTERNAL-MAIL.md).
- **SMTP submission.** Local delivery only: a local `@dirgha.mail` recipient lands in INBOX, an external recipient is stored in the local Sent folder. No outbound relay, MX listener, SPF/DKIM/DMARC verification, DKIM signing, queue or bounce handling.
- **JMAP.** `postboxd/bridges.py` ships a loopback JMAP/REST bridge for the MIMP mesh; the Inbox console and `inbox/mailgw.py` do not expose JMAP.
- **Console auth.** `INBOX_AUTH_KEYS` signed requests protect API/MCP clients only. The console HTML shell, SSE stream and browser POSTs are not behind session auth or CSRF tokens (see [SECURITY.md](../SECURITY.md), ROADMAP M0.2). Keep the console off the public internet until M0.2 lands.

---

## 2. Feature gaps

Status is what the v0.1.1 code does today. "Roadmap" names the milestone in [ROADMAP.md](../ROADMAP.md) that covers the item, where one exists.

| # | Feature | Status today | Why it matters | Effort | Roadmap / notes |
|---|---|---|---|---|---|
| 1 | Durable, stable IMAP UIDs | Positional UIDs (`1..N`) per mailbox; `UIDVALIDITY=2` is a constant; `UIDNEXT = len+1` | Any insert, delete or reorder shifts UIDs; clients re-download or mis-thread mail and cannot cache | M | Part of M1.1 (3–4 EW for the milestone) |
| 2 | Per-user mailbox isolation | Gateway authenticates per-device app passwords, then exposes the same shared INBOX/Sent to every user | Two people or devices on one server see each other's mail; no tenancy boundary | M | Part of M1.1; per-account scoping by app-password identity |
| 3 | Full folders over IMAP | Only `INBOX` and `Sent` (`\Sent`); `LIST` is hard-coded. Priority, Quarantine, Archive, Trash, Drafts and Junk are not exposed, though the console has several of these views | Clients cannot file, archive or delete; K-9/Thunderbird folder sync is incomplete | M | Part of M1.1 (names Priority, Quarantine, Archive, Trash; add Drafts, Junk) |
| 4 | Flags persistence | `FLAGS` always returns `\Seen` (plus `\Flagged` when starred); `\Answered`, `\Deleted`, `\Draft` are advertised in `PERMANENTFLAGS` but not stored; `STORE` maps only `\Flagged`; `EXPUNGE` is a no-op; the console has no unread state | Read/unread, reply/forward and delete state do not survive a sync; clients show wrong counts | M | Part of M1.1; needs store fields plus console unread state |
| 5 | IDLE push | `IDLE` sends `+ idling`, reads one line and expects `DONE`; no server-initiated `EXISTS`/`EXPUNGE`/`FETCH` updates | Clients poll and new mail arrives late; battery and server load rise | S | Part of M1.1; the store already has an SSE subscribe hook to drive it |
| 6 | SEARCH criteria | `SEARCH` / `UID SEARCH` ignore all criteria and return every index | Client-side filters, "unread", "from", date and header search silently return everything | S | Part of M1.1; one predicate evaluator covers most criteria |
| 7 | MIME multipart and attachments over SMTP + IMAP | SMTP `DATA` extracts one text part (HTML stripped); attachments are dropped. Outbound compose stores text plus attachment hashes. IMAP renders single-part text with attachments flattened into the body | Real mail with PDFs, inline images or alternative parts is corrupted or unreadable; sent mail loses attachments | M | Not explicitly on the roadmap; stdlib `email` covers MIME parse/build |
| 8 | Outbound internet email | External recipients are written to local Sent; no SMTP client, relay, retry queue or DKIM signing | Cannot send to internet addresses without an external bridge | M | M1.2 (3–5 EW) covers outbound relay and retries; relay + DKIM alone is S–M |
| 9 | Inbound MX and spam/phishing filters | No MX/SMTP ingress on port 25; no SPF, DKIM, DMARC or ARC verification; no Rspamd or equivalent | Cannot receive internet mail or separate spoofed mail from legitimate mail | L | M1.2 (MX ingress, SPF/DKIM/DMARC, quarantine reason codes); Rspamd can be an optional sidecar |
| 10 | Drafts, outbox, scheduled send | None | Users cannot save a draft or defer sending | M | Not on the roadmap; needs a message-state model |
| 11 | Server-side undo send | Console toast trashes the thread within 6 s of a local send; nothing holds an outbound message | Once a real relay exists, undo must hold the message server-side; today it only hides a local copy | M | Not on the roadmap; depends on an outbound queue |
| 12 | HTML compose and sanitised rendering | Compose is plain text; inbound HTML is stripped to text; no sanitiser | Sending rich mail and safely viewing HTML mail are expected by human correspondents | M | Not on the roadmap; sanitising is a security-sensitive subsystem |
| 13 | Contacts and autocomplete | No contacts store or recipient autocomplete in the console; the To field is free text | Manual addressing, higher typo and mis-delivery risk | S | Not on the roadmap; `postboxd/address_book.py` exists but is not wired to the console |
| 14 | Rules, filters, Sieve | None; triage is a deterministic built-in classifier; no ManageSieve | Users cannot route, label or auto-file mail by their own rules | L | Not on the roadmap |
| 15 | Full-text search (FTS) | Console search scans the in-memory thread list with substring match and four operators; no FTS index | Search cost grows with mailbox size; no body ranking, dates or attachment text | S | Not on the roadmap; SQLite FTS5 ships with stdlib `sqlite3` |
| 16 | Console session auth and CSRF | `INBOX_AUTH_KEYS` signed requests cover API/MCP; the HTML shell, SSE and browser POSTs are unauthenticated; no CSRF tokens | The console cannot be exposed beyond loopback without risk | M | M0.2 (2–3 EW): signed-challenge login, HttpOnly cookie, CSRF on mutating routes, per-route roles |
| 17 | OAuth2/OIDC and 2FA | IMAP/SMTP accept normal passwords only (app passwords); no OIDC header mode or TOTP for the console | Enterprise clients expect OAuth; public deployments need a second factor | M | M0.2 mentions reverse-proxy OIDC/mTLS header mode; 2FA not on the roadmap |
| 18 | Per-tenant multi-user admin | One shared store; API-key roles (viewer/approver/admin) only; no tenant or user administration | Teams and hosting providers need isolated users, quotas and admin UI | L | Not on the roadmap |
| 19 | Push notifications (mobile) | None; the service worker caches the shell only and never handles push; mail is fetched while the app is open | Phone users miss time-sensitive mail | M | Part of M2.1 (Android client, 4–6 EW) |
| 20 | Native mobile app | No APK or iOS app; installable PWA plus K-9 over the IMAP gateway | App-store distribution, background sync and device-key storage | L | M2.1 (4–6 EW) |
| 21 | Bounce and DSN handling | None | Outbound mail silently fails; senders never learn about invalid recipients | M | M1.2 (outbound queue retries and reports bounces) |
| 22 | Per-sender rate limiting | HTTP per-IP token bucket and gateway login lockout exist; no per-sender or per-domain mail rate limits | Abuse and reputation damage once a relay is connected | S | M1.2 (per-domain rate limits), M3.2 (rate limiting) |
| 23 | Calendar and invites | None (no iTIP/iMIP, CalDAV or invitation parsing) | Meeting invites and RSVP are common human-mail traffic | L | Not on the roadmap |
| 24 | Quotas | No per-mailbox or global disk quota; only the 8 MiB attachment cap | One mailbox can fill the disk | M | Not on the roadmap; SECURITY.md lists no global disk quota |
| 25 | Backup, restore and migration tooling | SQLite file copy; `schema_version` 1 with no migration runner; snapshot is one JSON document | Upgrades and disaster recovery are manual | S | M5.2 (2–3 EW) for schema migration tooling; a documented backup/restore script is S |
| 26 | Metrics and observability | `GET /healthz`, `GET /api/metrics` counters, events table; no Prometheus/OpenTelemetry, structured logs or alerting | Operators cannot see queue depth, errors or latency trends | S | Not on the roadmap |

---

## 3. Open-source landscape and licence matrix

**How to read the "Use" column**

- **Copy** — MIT, Apache-2.0 or BSD-style licence: code may be copied into Machine Mail (MIT OR Apache-2.0) with the copyright and licence notice kept and an entry appended to [NOTICE](../NOTICE).
- **Ideas** — read for design and protocol behaviour only; no code is copied.
- **Sidecar** — run as a separate process or container and talk over a wire protocol (SMTP, IMAP, JMAP, HTTP, Milter). No source enters this repository.
- **Copyleft (GPL-3.0, AGPL-3.0, LGPL-2.1, EUPL-1.2, EPL-2.0, MPL-2.0)** — cannot be copied into an MIT/Apache repository. Interoperate at arm's length as a separate process, or list it as an optional external dependency that the user installs separately with its own licence notice. AGPL additionally requires source disclosure for modified versions offered as a network service. MPL and LGPL allow file-level or library-level reuse under their own terms, which is still not "drop into a permissively licensed repo".
- **No licence** — all rights reserved; do not copy.

### 3a. IMAP / SMTP / JMAP engines and deployment stacks

| Project | Repo | SPDX licence (verified) | Stack | Stars / last push | Use |
|---|---|---|---|---|---|
| Cyrus IMAP | `cyrusimap/cyrus-imapd` | Cyrus IMAP licence, BSD-style with CMU notice clauses (`COPYING`; GitHub `NOASSERTION`) | C | 658 / 2026-12-16 | Sidecar (IMAP/JMAP/CalDAV/CardDAV); Ideas |
| Dovecot | `dovecot/core` | MIT for `src/lib`, `src/auth`, `src/lib-sql`; LGPL-2.1 for the rest (`COPYING`; GitHub `NOASSERTION`) | C | 1,312 / 2026-12-11 | Sidecar; MIT parts Copy with notice, LGPL parts Sidecar only |
| Stalwart | `stalwartlabs/stalwart` | AGPL-3.0 core (about 85%) plus enterprise parts under `LicenseRef-SEL` (`LICENSES/`, README) | Rust | 17,040 / 2026-12-16 | Sidecar only; no code copying |
| Apache James | `apache/james-project` | Apache-2.0 | Java | 1,056 / 2026-12-19 | Copy with NOTICE; too heavy to embed, so Ideas |
| WildDuck | `zone-eu/wildduck` | EUPL-1.2 | JavaScript (Node, MongoDB) | 2,114 / 2026-12-20 | Sidecar only (copyleft) |
| maddy | `foxcpp/maddy` | GPL-3.0 | Go | 6,147 / 2026-12-17 | Sidecar only |
| Postfix | `vdukhovni/postfix` (mirror; home postfix.org) | EPL-2.0 OR IPL-1.0 (`postfix.org`; GitHub mirror `NOASSERTION`) | C | 591 / 2026-12-14 | Sidecar only |
| docker-mailserver | `docker-mailserver/docker-mailserver` | MIT | Shell, Docker | 19,812 / 2026-12-20 | Copy compose/config with notice; Ideas for an optional mail-host profile |
| Mailu | `Mailu/Mailu` | MIT (`LICENSE.md`; GitHub `NOASSERTION`) | Python, Docker | 7,695 / 2026-12-20 | Copy compose/config with notice; Ideas |
| mailcow | `mailcow/mailcow-dockerized` | GPL-3.0 | PHP, Docker | 13,956 / 2026-12-20 | Sidecar/deployment alternative only |
| chatmail relay | `chatmail/relay` | MIT | Python, Docker | 503 / 2026-12-19 | Copy with notice; Ideas for relay deployment |
| Rspamd | `rspamd/rspamd` | Apache-2.0 (`LICENSE.md`; GitHub `NOASSERTION`) | C, Lua | 2,585 / 2026-12-19 | Sidecar (spam, DKIM, DMARC) |

### 3b. Webmail UIs and clients

| Project | Repo | SPDX licence (verified) | Stack | Stars / last push | Use |
|---|---|---|---|---|---|
| Roundcube | `roundcube/roundcubemail` | GPL-3.0 | PHP | 7,344 / 2026-12-20 | Sidecar only (external webmail against IMAP) |
| SnappyMail | `the-djmaze/snappymail` | AGPL-3.0 | PHP | 1,793 / 2026-12-17 | Sidecar only |
| RainLoop | `RainLoop/rainloop-webmail` | MIT | PHP | 4,105 / 2024-08-20 (archived) | Copy with notice, but unmaintained: not recommended |
| Cypht | `cypht-org/cypht` | LGPL-2.1 | PHP, JS | 1,848 / 2026-12-18 | Sidecar only |
| Nextcloud Mail | `nextcloud/mail` | AGPL-3.0 | JavaScript, PHP (Nextcloud app) | 1,067 / 2026-12-20 | Sidecar only; needs Nextcloud |
| Thunderbird desktop | `thunderbird/thunderbird-desktop` | MPL-2.0 (per Mozilla; GitHub API reports no single SPDX id) | C++, JavaScript (Gecko) | 292 / 2026-12-20 | Ideas; desktop client, not a web UI |
| Thunderbird for Android (K-9) | `thunderbird/thunderbird-android` | Apache-2.0 | Kotlin | 14,426 / 2026-12-18 | Client reference; Copy individual snippets with notice |
| Mailpit | `axllent/mailpit` | MIT | Go | 11,241 / 2026-12-16 | Sidecar (dev SMTP capture and API); Copy with notice |
| Mail-0 / Zero | `Mail-0/Zero` | MIT | TypeScript: Next.js, React, Tailwind, shadcn, Drizzle, PostgreSQL, Better Auth | 10,933 / 2026-11-15 | Copy with notice; separate app, see section 5 |
| Appwrite (Messaging/email) | `appwrite/appwrite` | BSD-3-Clause | TypeScript monorepo, Docker stack | 59,109 / 2026-12-20 | Not an inbox UI: an email *sending* API over SMTP/providers; Ideas or external service |
| sagittarius | `SwordfishTrumpet/sagittarius` | MIT | TypeScript: React 19, Tailwind 4, Vite 8; frontend-only JMAP client | 0 / 2026-08-28 | Copy with notice as a separate optional SPA; small and unproven |
| mail-view | `R44VC0RP/mail-view` | No licence file found (GitHub API licence empty; `LICENSE*`/`COPYING` return 404) | React, Vite, TypeScript | 4 / 2026-10-15 | Ideas only; all rights reserved, do not copy |
| shadcn/ui (Mail example) | `shadcn-ui/ui` | MIT (`LICENSE.md`) | React, Tailwind, Next.js registry | 131,123 / 2026-12-19 | Copy components with notice; the Mail example is no longer in `main` (section 5) |

### 3c. Mail libraries and adjacent tools

| Project | Repo | SPDX licence (verified) | Stack | Stars / last push | Use |
|---|---|---|---|---|---|
| listmonk | `knadh/listmonk` | AGPL-3.0 | Go, PostgreSQL | 24,779 / 2026-12-19 | Sidecar only; newsletter/campaign manager, not an inbox |
| Postal | `postalserver/postal` | MIT | Ruby | 17,045 / 2026-12-18 | Copy with notice or Sidecar; outbound delivery platform with SMTP, DKIM, bounces and webhooks |
| chatmail core | `chatmail/core` | MPL-2.0 | Rust | not re-verified here | Ideas; E2E mail core (per [docs/29](29-ANDROID-AND-EXTERNAL-MAIL.md)) |

---

## 4. Why not just port features quickly?

1. **Stack mismatch.** Machine Mail is a single-file stdlib Python process at `127.0.0.1` with no runtime dependencies. The polished mail projects are full stacks: Node/Next.js plus PostgreSQL (Zero), PHP plus a database (Roundcube, SnappyMail), Go or Rust services with their own storage (maddy, Stalwart, Mailpit), or Java (James). Porting a feature usually means porting a framework, a schema and a build pipeline, not a function.
2. **Zero-dependency constraint.** `pyproject.toml` declares no runtime dependencies and the README markets that as a feature. Every borrowed component that needs npm, a bundler, a database or a broker turns the default install into a multi-container deployment.
3. **Security surface of stitched code.** Auth, HTML sanitising, MIME parsing and IMAP state machines are exactly where mail products get exploited. Copied code arrives without this repository's tests and threat model; a stitched parser can be worse than a small, well-tested one.
4. **Test and CI parity.** The suite is 1,509 test functions across 104 modules with a claim-evidence map. Borrowed code without equivalent tests weakens that gate and the "no claim without a reproducible command" rule.
5. **Licence and attribution burden.** Copyleft code (GPL, AGPL, LGPL, EUPL, EPL, MPL) cannot be copied into an MIT/Apache repository. Permissive code still needs notices in [NOTICE](../NOTICE) and provenance tracking.
6. **Maintenance drift.** A fork of a fast-moving upstream diverges within months and inherits none of its security fixes unless someone tracks them.
7. **Public-facing hygiene.** Releases and docs should describe standards and behaviour, not name other products as templates or comparisons. External project names belong in research notes such as this one.

### Recommended integration paths (fastest and safest first)

| Order | Path | What it delivers | Effort |
|---|---|---|---|
| a | Outbound SMTP relay config plus DKIM signing | Real sending through an existing relay (Postal, a provider, or an MTA on the same host); DKIM key and selector in config; stdlib `smtplib` + `email` | S–M |
| b | Durable UID allocator and folder map in `inbox/mailgw.py` and the store | Monotonic per-mailbox UIDs, per-mailbox `UIDVALIDITY`, `UIDNEXT`, folder registry shared by console and IMAP | M |
| c | Per-user mailbox isolation | Scope mailbox reads and writes to the app-password identity; owner column on threads | M |
| d | Optional IMAP/JMAP backend deployment mode | Run Dovecot, Cyrus or Stalwart beside Machine Mail behind a compose profile or documented recipe; no code copying, protocols only; fastest route to full IMAP/JMAP (S–M for docs and compose, L for deep parity) | S–M to L |
| e | Console session auth and CSRF (M0.2) | Signed-challenge login, HttpOnly cookie, CSRF tokens, per-route roles, login rate limit | M |
| f | MIME multipart outbound and inbound | Build and parse multipart with stdlib `email`; keep attachments in the existing blob store and expose real parts over IMAP | M |
| g | Full-text search with SQLite FTS5 | FTS5 virtual table maintained beside the snapshot; ranked search with filters | S |
| h | Inbound authentication checks | SPF/DKIM/DMARC verification via a pure-Python DNS path or an optional Rspamd sidecar; reason codes in Quarantine | M |

**Two-week quick wins:** (1) FTS5 search index beside the snapshot (g, S); (2) IMAP `SEARCH` criteria evaluator and real `IDLE` wake-up driven by the existing store subscription (gaps 5–6, S each); (3) outbound relay setting plus DKIM signing (a, S–M); (4) documented backup/restore script and a Prometheus-style `/metrics` text endpoint (gaps 25–26, S); (5) optional-backend recipe: a compose profile with Dovecot or Stalwart and a short protocol-only integration note (d, S for docs).

**Six-week list:** (1) M0.2 console session auth and CSRF (e, M); (2) durable UIDs, folder map and flag persistence in the store and gateway (b, M); (3) per-user mailbox isolation (c, M); (4) MIME multipart outbound with attachments (f, M); (5) inbound SPF/DKIM/DMARC verification or Rspamd sidecar wiring (h, M).

---

## 5. Forkable inbox UI options

The honest answer first: **no responsive MIT/Apache/BSD inbox UI was found that can be dropped into the zero-dependency single-file `inbox/ui.py`**. The permissively licensed ones are React/Next.js/Tailwind applications that need npm, a build step, a backend API and usually a database. The in-repo console is already responsive (mobile layout, PWA manifest, shell-only service worker).

| Repo | SPDX licence (verified) | Stack | Responsive | Feature depth | Stars / last activity | Fork into stdlib `inbox/ui.py`? |
|---|---|---|---|---|---|---|
| `Mail-0/Zero` | MIT | Next.js, React, TypeScript, Tailwind, shadcn, Drizzle, PostgreSQL, Better Auth | Yes (app layout) | Full mail app: multi-account, AI agents, labels, drafts; self-host needs pnpm, Docker and Postgres | 10,933 / 2026-11-15 | No. Needs Node, Postgres and its own API; possible only as a separate optional SPA |
| `SwordfishTrumpet/sagittarius` | MIT | React 19, Tailwind 4, Vite 8 | Yes (stated in README) | Frontend-only JMAP client (RFC 8620/8621); needs a JMAP server, which the Inbox gateway is not | 0 / 2026-08-28 | No. Separate SPA at best; unproven (0 stars) |
| `R44VC0RP/mail-view` | None found (all rights reserved) | React, Vite, TypeScript | Not verified | Two UI recreations with demo data | 4 / 2026-10-15 | No. No licence: design reference only, do not copy |
| `shadcn-ui/ui` Mail example | MIT (repo) | React, Tailwind, Next.js; Jotai state in the original example | Yes (original example had a mobile notice) | Static demo data (accounts, mails), list/display panes | 131,123 / 2026-12-19 | No. Lived at `apps/www/app/(app)/examples/mail`; a recursive tree scan of `main` on 2026-12-21 found no path containing "mail". Verify a pinned commit; components are MIT with notice |
| `roundcube/roundcubemail` | GPL-3.0 | PHP | Yes | Full webmail over IMAP | 7,344 / 2026-12-20 | No (copyleft). Optional external webmail against a real IMAP backend |
| `the-djmaze/snappymail` | AGPL-3.0 | PHP | Yes | Full webmail over IMAP | 1,793 / 2026-12-17 | No (copyleft). Sidecar only |
| `RainLoop/rainloop-webmail` | MIT | PHP | Yes | Full webmail over IMAP | 4,105 / 2024-08-20 (archived) | No. Unmaintained; not recommended even though MIT |
| `cypht-org/cypht` | LGPL-2.1 | PHP, JS | Yes | Multi-account webmail aggregator | 1,848 / 2026-12-18 | No (LGPL). Sidecar only |
| `nextcloud/mail` | AGPL-3.0 | JavaScript, PHP | Yes | Mail app inside Nextcloud | 1,067 / 2026-12-20 | No (AGPL). Requires Nextcloud |
| `axllent/mailpit` | MIT | Go | Yes | Developer mail catcher with a web UI and API, not an inbox | 11,241 / 2026-12-16 | No. Useful as a dev sidecar, not a console |
| `appwrite/appwrite` | BSD-3-Clause | TypeScript monorepo | Console yes, inbox no | Email sending/messaging API, not a mailbox UI | 59,109 / 2026-12-20 | No. Wrong category |

**Realistic uses of these projects**

1. **Design reference.** Read layout, keyboard shortcuts, list density and empty/error states from Zero, sagittarius or the archived shadcn Mail example; implement ideas in `inbox/ui.py` in plain HTML/CSS/JS.
2. **Optional separate web client.** Ship a static build or container as a second, opt-in front end that talks to the Machine Mail HTTP API or MCP. It stays outside the zero-dependency default install and carries its own licence notice.
3. **Fork a permissive template as an optional SPA.** `Mail-0/Zero` (MIT) or `sagittarius` (MIT) can be forked and skinned with attribution, provided the deployment documents Node/pnpm/Postgres and the project does not present it as part of the stdlib console. `mail-view` cannot be forked without a licence.
4. **External webmail over a real IMAP backend.** Roundcube or SnappyMail can be offered as an optional sidecar once the IMAP gateway (or a Dovecot/Cyrus sidecar) has durable UIDs and folders — not before.

---

## 6. Conclusion

Machine Mail's gap list is ordinary for a v0.1.1 protocol preview: the agent rail (identity, sealed envelopes, gate, MCP) is the differentiator, while the human-mail conveniences (durable IMAP state, MIME, outbound relay, console auth, search) are the work ahead. The cheapest real progress comes from finishing the small server-side items (FTS5, SEARCH, IDLE, relay plus DKIM, backup/metrics), then the M0.2 auth milestone and M1.1 mailbox work. For full IMAP/JMAP parity, running a mature engine beside Machine Mail as an optional backend is faster and safer than porting one. For UI, the in-repo responsive console remains the default; permissive React templates are useful as design references or as a separate optional SPA, not as a drop-in replacement.

**Links**

- Standards: [RFC 3501](https://www.rfc-editor.org/rfc/rfc3501.html) (IMAP4rev1), [RFC 9051](https://www.rfc-editor.org/rfc/rfc9051.html) (IMAP4rev2), [RFC 6154](https://www.rfc-editor.org/rfc/rfc6154.html) (special-use mailboxes), [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html) (SMTP), [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html) (message format), [RFC 6409](https://www.rfc-editor.org/rfc/rfc6409.html) (submission), [RFC 8620](https://www.rfc-editor.org/rfc/rfc8620.html) and [RFC 8621](https://www.rfc-editor.org/rfc/rfc8621.html) (JMAP), [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) (MLS), [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html) (SPF), [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html) (DKIM), [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489.html) (DMARC), [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html) (ARC), [SQLite FTS5](https://sqlite.org/fts5.html).
- Repository: [ROADMAP.md](../ROADMAP.md), [SECURITY.md](../SECURITY.md), [NOTICE](../NOTICE), [README.md](../README.md), [docs/29-ANDROID-AND-EXTERNAL-MAIL.md](29-ANDROID-AND-EXTERNAL-MAIL.md).
- Licence texts: [Postfix IPL 1.0](https://www.postfix.org/IBM-Public-License-1.0.txt), [Cyrus COPYING](https://github.com/cyrusimap/cyrus-imapd/blob/master/COPYING), [Dovecot COPYING](https://github.com/dovecot/core/blob/main/COPYING), [Mailu LICENSE.md](https://github.com/Mailu/Mailu/blob/master/LICENSE.md), [Stalwart LICENSES](https://github.com/stalwartlabs/stalwart/tree/main/LICENSES), [shadcn/ui LICENSE.md](https://github.com/shadcn-ui/ui/blob/main/LICENSE.md).
- Projects (all under `https://github.com/`): `cyrusimap/cyrus-imapd`, `dovecot/core`, `stalwartlabs/stalwart`, `apache/james-project`, `zone-eu/wildduck`, `foxcpp/maddy`, `vdukhovni/postfix`, `docker-mailserver/docker-mailserver`, `Mailu/Mailu`, `mailcow/mailcow-dockerized`, `chatmail/relay`, `rspamd/rspamd`, `roundcube/roundcubemail`, `the-djmaze/snappymail`, `RainLoop/rainloop-webmail`, `cypht-org/cypht`, `nextcloud/mail`, `thunderbird/thunderbird-desktop`, `thunderbird/thunderbird-android`, `axllent/mailpit`, `Mail-0/Zero`, `appwrite/appwrite`, `SwordfishTrumpet/sagittarius`, `R44VC0RP/mail-view`, `shadcn-ui/ui`, `knadh/listmonk`, `postalserver/postal`.

**URL checks (2026-12-21).** All links above returned HTTP 200 except: `https://ui.shadcn.com/examples/mail` (404; the v3 docs page `https://v3.shadcn.com/examples/mail` returned 200), `https://github.com/shadcn-ui/ui/tree/main/apps/www/app/(app)/examples/mail` (404; path removed from `main`), `https://github.com/thunderbird/thunderbird` (404; the official repository is `thunderbird/thunderbird-desktop`), and `https://www.postfix.org/license.html` (404; licence text is linked above). GitHub API lookups for `listmonk/listmonk`, `jmap/jmap-server` and `thunderbird/thunderbird` returned 404; the correct repositories are `knadh/listmonk`, `stalwartlabs/jmap-server` and `thunderbird/thunderbird-desktop`. Licence-file lookups for `R44VC0RP/mail-view` (`LICENSE*`, `COPYING`) all returned 404, which is why it is treated as having no licence.
