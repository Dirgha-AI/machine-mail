# 41 — Final gap analysis against the open-source shortlist

**Applies to:** Machine Mail main branch, waves R1–R6 on `main` (2026-12-21, unreleased after the v0.1.1 tag).
**Purpose:** close out [40-FEATURE-GAPS-AND-OPEN-SOURCE.md](40-FEATURE-GAPS-AND-OPEN-SOURCE.md) with a final, verified check of every shortlisted open-source repo: what it has, what Machine Mail still lacks after waves R1–R6, and what to build, integrate or refuse next.
**Effort scale (one engineer):** **S** = under 1 week, **M** = 2–4 weeks, **L** = more than 1 month. Planning aids, not commitments; the plan of record is [ROADMAP.md](../ROADMAP.md).

**Sources verified 2026-12-21.** Licences, stacks, star counts, last-push dates and archived status were read from the unauthenticated GitHub API (`https://api.github.com/repos/<owner>/<repo>`); licence files for every repo whose API licence is `NOASSERTION` or null were fetched from `raw.githubusercontent.com` and are quoted in section 8. This is a factual survey, not legal advice.

---

## 1. Status since docs/40

Waves R1–R6 are on `main` (2026-12-21, unreleased after v0.1.1). In alphabetical order of the gaps they close:

- **R1:** SQLite FTS5 ranked search (`inbox/fts.py`, `GET /api/search`); Prometheus text `GET /metrics`; IMAP `SEARCH`/`UID SEARCH` criteria and real `IDLE` push; `scripts/backup_restore.py`.
- **R2:** durable per-message UIDs (`UIDVALIDITY=3`, monotonic `UIDNEXT`, never reused); seven-mailbox folder map with RFC 6154 special-use flags; per-message flags with `STORE`/`EXPUNGE` and console unread rows; optional console session login with CSRF tokens, lockout and security headers; budget and public-doc neutrality CI gates.
- **R3:** outbound SMTP relay with DKIM signing and a persisted outbox (`inbox/outbound.py`); MIME multipart round-trips with real `BODYSTRUCTURE` over SMTP and IMAP; read-only JMAP subset (`inbox/jmap.py`: `Mailbox/get`, `Email/query`, `Email/get`, `Thread/get`, `Identity/get`).
- **R4:** per-user mailbox isolation (account-scoped mailboxes, cross-user FETCH/SEARCH/APPEND refused); rate limits, quotas and `GET /api/usage`; console FTS search integration and a delivery-status pill.
- **R5:** `inbox/inbound.py` (stdlib SPF, DKIM verification and DMARC alignment with an injectable DNS resolver) wired into the SMTP path behind `INBOX_INBOUND_VERIFY=1`; `inbox/notify.py` (signed new-mail webhook); MCP prompts and resources; reverse-proxy/OIDC-style header auth (`INBOX_PROXY_AUTH=1`) and console roles — TOTP 2FA is still absent; `packaging/` (systemd, launchd, Windows service units, `install.sh`) and `flake.nix`.
- **R6:** `inbox/mx.py` — unauthenticated receive-only SMTP MX listener (`INBOX_MX_PORT`, local recipients only, 25 MiB cap, no AUTH/relay/STARTTLS) with inbound verification and quarantine; `inbox/htmlsanitize.py` — allowlist HTML sanitiser and console rendering of sanitised `html_safe` bodies (remote images, styles, scripts dropped; no HTML compose); `inbox/migrations.py` + `scripts/migrate.py` — schema version 2, forward 0→1→2 migrations, `schema_history`, refusal of newer snapshots, store auto-migration; K-9 IMAP fixes (RFC 3501 §6.4.8 sequence-set keys in `UID SEARCH`, `EXAMINE` `[READ-ONLY]`, `INBOX_IMAP_UIDVALIDITY` override); matching tests.

Test inventory counted on disk 2026-12-21: **1,616 test functions across 107 modules** (50 modules importing `inbox`, 807 functions); at the v0.1.1 tag: 1,150 functions across 88 modules.

**Repo fact drift vs docs/40 (all as of 2026-12-21):** no licence changed on any shortlisted repo. Star counts drifted by single digits. Newly verified: `chatmail/core` is MPL-2.0 (licence file read directly; 960 stars, last push 2026-12-20), which docs/40 had left unverified. `stalwartlabs/jmap-server` (AGPL-3.0) is archived since 2024-10-08 and superseded by the Stalwart monorepo. `RainLoop` remains archived and MIT. `SwordfishTrumpet/sagittarius` is richer than docs/40 described (v1.2.0: drafts, undo, offline, multi-account, Sieve filter UI, keyboard-first UX) but still 0 stars and frontend-only.

---

## 2. Per-repo findings

Licence is the verified SPDX id, or the licence file's terms where GitHub reports `NOASSERTION`/none. Stars and last push are as of 2026-12-21. "What Machine Mail lacks" lists only items that are still missing or partial after R1–R5.

### 2a. Engines and servers

| Repo | Licence | Stack | Stars / last push | What Machine Mail lacks | Action |
|---|---|---|---|---|---|
| cyrusimap/cyrus-imapd | BSD-style CMU licence (`COPYING`) | C | 658 / 2026-12-16 | Full IMAP4rev2, ACLs on mailboxes, JMAP write side, CalDAV/CardDAV, quotas on hierarchies, Murder replication | Sidecar (IMAP/JMAP/CalDAV) + design reference |
| dovecot/core | MIT (`src/lib`, `src/auth`, `src/lib-sql`) + LGPL-2.1 (rest) | C | 1,312 / 2026-12-11 | POP3, Sieve + ManageSieve, ACLs, shared namespaces, master auth processes, full IMAP4rev2 | Sidecar (IMAP/Sieve backend); MIT parts copy-eligible in theory, C code not worth porting |
| stalwartlabs/stalwart | AGPL-3.0 core + enterprise terms (`LICENSES/`) | Rust | 17,043 / 2026-12-16 | JMAP write + push, Sieve incl. JMAP Sieve (RFC 9661), OIDC/OAuth2/TOTP, MTA-STS/DANE/TLS-RPT, ARC, CalDAV/CardDAV/WebDAV, full admin console | Sidecar only; no code copying |
| apache/james-project | Apache-2.0 | Java | 1,056 / 2026-12-19 | JMAP write, Mailet filtering pipeline, distributed storage backends | Design reference (Apache-2.0, but a JVM platform) |
| zone-eu/wildduck | EUPL-1.2 | Node, MongoDB | 2,114 / 2026-12-20 | REST mail API at scale, 2FA, Gmail-style labels, push | Sidecar only (copyleft) |
| foxcpp/maddy | GPL-3.0 | Go | 6,147 / 2026-12-17 | MX listener plus DKIM/SPF/DMARC/DANE/MTA-STS in one daemon | Sidecar only; MX/DMARC behaviour is a design reference for `inbox/inbound.py` |
| vdukhovni/postfix (mirror) | EPL-2.0 OR IPL-1.0 (postfix.org) | C | 591 / 2026-12-14 | Mature queue/retry/DSN machinery, per-domain rate controls | Sidecar only |
| docker-mailserver/docker-mailserver | MIT | Shell, Docker | 19,813 / 2026-12-21 | Full mail-host recipe (Postfix/Dovecot/Rspamd wiring, Sieve, Fail2ban, quotas) | Copy compose/config patterns with notice; recipe reference |
| Mailu/Mailu | MIT (`LICENSE.md`) | Python, Docker | 7,696 / 2026-12-20 | Web admin UI, autoconfig/autodiscover endpoints, Sieve filters in webmail | Copy config patterns with notice; design reference (same-language, MIT, but a full image stack) |
| mailcow/mailcow-dockerized | GPL-3.0 | PHP, Docker | 13,956 / 2026-12-20 | Admin UI (domains, mailboxes, DKIM keys, Rspamd tuning), SOGo calendar/contacts | Sidecar/deployment alternative only |
| chatmail/relay | MIT | Python, Docker | 503 / 2026-12-19 | Hardened relay deployment (DKIM, TLS policy, zero-state retention, push) | Copy/adapt scripts and policy patterns with notice; same-language MIT reference |
| rspamd/rspamd | Apache-2.0 (`LICENSE.md`) | C, Lua | 2,586 / 2026-12-19 | Bayesian/regex/url-blocklist scoring, DKIM signing/ARC, Milter protocol | Sidecar (spam filter) via an arm's-length HTTP hook |

### 2b. Webmail and inbox UIs

| Repo | Licence | Stack | Stars / last push | What Machine Mail lacks | Action |
|---|---|---|---|---|---|
| roundcube/roundcubemail | GPL-3.0 | PHP | 7,344 / 2026-12-20 | HTML compose, sanitised HTML render, address book, Sieve plugin, PGP plugin, plugin ecosystem | Sidecar only; design reference |
| the-djmaze/snappymail | AGPL-3.0 | PHP | 1,793 / 2026-12-17 | Contacts, Sieve UI, OpenPGP, themes | Sidecar only |
| RainLoop/rainloop-webmail | MIT (archived) | PHP | 4,105 / 2024-08-20 | — | Skip: unmaintained |
| cypht-org/cypht | LGPL-2.1 | PHP, JS | 1,848 / 2026-12-18 | Multi-account aggregation, JMAP client support | Sidecar only |
| nextcloud/mail | AGPL-3.0 | JS, PHP | 1,068 / 2026-12-20 | Calendar/contacts integration, AI assist, OAuth | n/a for our scope (needs Nextcloud); sidecar only |
| thunderbird/thunderbird-desktop | MPL-2.0 (per Mozilla; API reports none) | C++, JS | 292 / 2026-12-20 | Desktop client conformance (Calendar, OpenPGP, OAuth) — an interop target, not a server feature | Interop target + design reference |
| thunderbird/thunderbird-android | Apache-2.0 | Kotlin | 14,427 / 2026-12-18 | Reference client for push, OAuth2, multi-account, offline queue | Design reference; individual snippets copy with notice |
| axllent/mailpit | MIT | Go | 11,244 / 2026-12-16 | Dev SMTP capture UI, REST API, release-to-relay, chaos testing | Optional dev/test sidecar; no copying needed |
| Mail-0/Zero | MIT | TypeScript (Next.js, React, Postgres) | 10,934 / 2026-11-15 | Rich compose UX, labels, AI agent hooks, OAuth, push | Design reference; optional separate SPA at most |
| appwrite/appwrite | BSD-3-Clause | TypeScript monorepo | 59,110 / 2026-12-21 | Not an inbox UI (a sending/messaging API platform) | n/a for our scope |
| SwordfishTrumpet/sagittarius | MIT | TypeScript (React, Vite) | 0 / 2026-08-28 | JMAP client UX: drafts, undo, offline, keyboard-first, sanitised render, Sieve filter UI | Design reference (MIT, but 0 stars — unproven) |
| R44VC0RP/mail-view | None found (all rights reserved) | React, Vite | 4 / 2026-10-15 | UI layout ideas only | Design reference only; do not copy |
| shadcn-ui/ui | MIT (`LICENSE.md`) | React, Tailwind | 131,132 / 2026-12-19 | Component patterns; the Mail example is no longer in `main` | Design reference; pin a commit before using anything |

### 2c. Tools

| Repo | Licence | Stack | Stars / last push | What Machine Mail lacks | Action |
|---|---|---|---|---|---|
| knadh/listmonk | AGPL-3.0 | Go, PostgreSQL | 24,779 / 2026-12-19 | Newsletter/campaign/list management | n/a for our scope (sidecar only if ever) |
| postalserver/postal | MIT | Ruby | 17,045 / 2026-12-18 | Outbound delivery platform: per-organisation credentials, IP pools, bounce endpoints, delivery webhooks, tracking | Sidecar (outbound relay target); bounce/webhook design reference |
| chatmail/core | MPL-2.0 (`LICENSE`) | Rust | 960 / 2026-12-20 | End-to-end encrypted internet mail (OpenPGP/Autocrypt), JSON-RPC client API, mobile push | Design reference (MPL-2.0, file-level reuse possible in theory; Rust) |

`stalwartlabs/jmap-server` (AGPL-3.0, archived 2024-10-08) is superseded by the Stalwart monorepo and drops off the shortlist.

---

## 3. Consolidated final gap register

Merged and deduplicated across all repos; mapped to the roadmap epics (E0–E10). "Status" reflects waves R1–R6 on `main` as of 2026-12-21.

| ID | Gap | Evidence repos | Priority | Effort | Action | Epic | Status after R1–R6 |
|---|---|---|---|---|---|---|---|
| F1 | Inbound internet mail: MX listener and wiring of the SPF/DKIM/DMARC module into the SMTP path | maddy, chatmail/relay, docker-mailserver, Mailu | P0 | M | Build from RFCs | E4 | Closed (R6): opt-in receive-only MX listener (`inbox/mx.py`, `INBOX_MX_PORT`, cleartext, no STARTTLS/DKIM signing) + opt-in SPF/DKIM/DMARC verification/quarantine |
| F2 | Sanitised HTML rendering of inbound mail plus HTML compose | Roundcube, SnappyMail, Zero, sagittarius | P0 | M | Build from specs (allowlist parser) | E3 | Partial: allowlist sanitiser + sanitised console rendering (R6); HTML compose open |
| F3 | Schema migration runner (schema 1 databases) | every engine | P0 | S–M | Build | E9 | Closed (R6): `inbox/migrations.py` (`SCHEMA_VERSION=2`, forward 0→1→2) + `scripts/migrate.py` + store auto-migration |
| F4 | Bounce/DSN parsing and outbound delivery events | Postal, Postfix, chatmail/relay | P1 | M | Build; Postal patterns as design reference | E4 | Partial: outbound queue retries, no DSN parse |
| F5 | Per-sender/per-domain outbound mail rate limits | Postal, Postfix | P1 | S | Build | E4 | Partial: HTTP/compose limits and quotas shipped; mail-level limits open |
| F6 | Drafts autosave/restore, scheduled send, server-side undo hold | sagittarius, Zero, Thunderbird | P1 | M | Build | E3 | Partial: Drafts folder and persisted outbox shipped; no autosave, scheduling or hold |
| F7 | Contacts store, autocomplete, vCard import/export | Roundcube, SnappyMail | P1 | S | Build | E3 | Open |
| F8 | User rules and filters (Sieve semantics, optional ManageSieve) | Dovecot, Roundcube, SnappyMail, Stalwart | P1 | M–L | Build from RFC 5228/5804; no code copying | E3 | Open |
| F9 | Console per-route roles and an account admin surface (passwords, sessions, revoke) | Stalwart, mailcow, Mailu | P1 | M | Build | E2 | Partial: session login/CSRF, signed-key roles and the R5 proxy-header role mapping landed; account admin surface open |
| F10 | Reverse-proxy/OIDC header auth and TOTP 2FA | Stalwart, Zero, Thunderbird | P1 | M | Build (RFC 6238) | E2 | Partial: proxy/OIDC header auth landed in the R5 tree behind `INBOX_PROXY_AUTH=1`; TOTP 2FA open |
| F11 | Optional spam-filter sidecar contract (arm's-length HTTP hook) | Rspamd | P1 | M | Integrate as sidecar; no source enters the repo | E4 | Open |
| F12 | Structured logs with secret redaction | every engine | P1 | S | Build | E9 | Open (`/metrics` shipped) |
| F13 | JMAP write side (`Email/set`, `EmailSubmission`, push events) | Stalwart, Cyrus, James, sagittarius | P2 | M–L | Build | E3 | Partial: read-only subset shipped |
| F14 | Web push notifications (VAPID) for the PWA | Zero, Thunderbird for Android | P2 | M | Build (RFC 8030) | E6 | Open |
| F15 | Native Android client | Thunderbird for Android | P2 | L | Build; Apache-2.0 client snippets eligible with notice | E6 | Open |
| F16 | ARC verification/sealing for forwarded legacy mail | Rspamd, Stalwart, maddy | P2 | S–M | Build from RFC 8617 | E4 | Open |
| F17 | MTA-STS, DANE and TLS-RPT transport security | maddy, Stalwart, Postfix | P2 | S–M | Build from RFCs 8461/7672/8460 | E4 | Open |
| F18 | End-to-end encrypted legacy mail (OpenPGP/Autocrypt) | chatmail/core | P2 | M–L | Design reference; build on the optional `pgp` extra | E4/E8 | Open |
| F19 | Client auto-configuration endpoints (autoconfig/autodiscover) | Mailu | P2 | S | Build | E4 | Partial: `inbox k9-setup` card covers setup; no hosted endpoints |
| F20 | Calendar and invitations (iMIP/iTIP, CalDAV) | Cyrus, mailcow (SOGo), Nextcloud Mail | P2 | L | Stretch; not scheduled in the 24-week plan | — | Open |

Totals: **3 P0, 9 P1, 8 P2**.

---

## 4. Old gap table G1–G26: status map

From [40-FEATURE-GAPS-AND-OPEN-SOURCE.md](40-FEATURE-GAPS-AND-OPEN-SOURCE.md) §2. Closed = shipped on `main` (R1–R4); partial = some sub-items shipped or R5 work present but uncommitted; open = not started.

| Old gap | Status | Notes |
|---|---|---|
| G1 durable IMAP UIDs | Closed | R2 |
| G2 per-user mailbox isolation | Closed | R4 |
| G3 full folders over IMAP | Closed | R2; seven mailboxes (Junk not exposed, deliberate) |
| G4 flags persistence | Closed | R2 server side + console unread rows |
| G5 IDLE push | Closed | R1 |
| G6 SEARCH criteria | Closed | R1 |
| G7 MIME multipart and attachments | Closed | R3 |
| G8 outbound internet email | Closed | R3 relay + DKIM + persisted outbox (retry/bounce = G21) |
| G9 inbound MX and spam/phishing filters | Closed | R5 verification + R6 receive-only MX listener (`inbox/mx.py`); optional filter sidecar open (F11) |
| G10 drafts, outbox, scheduled send | Partial | Drafts folder + outbox shipped; no autosave or scheduling (F6) |
| G11 server-side undo send | Open | Client toast only (F6) |
| G12 HTML compose and sanitised rendering | Partial | R6 allowlist sanitiser + sanitised console rendering; HTML compose open (F2) |
| G13 contacts and autocomplete | Open | F7 |
| G14 rules, filters, Sieve | Open | F8 |
| G15 full-text search | Closed | R1 FTS5 |
| G16 console session auth and CSRF | Closed | R1/R2 (per-route console roles remain, F9) |
| G17 OAuth2/OIDC and 2FA | Partial | Reverse-proxy/OIDC header auth in the R5 tree; TOTP 2FA open (F10) |
| G18 per-tenant multi-user admin | Partial | R4 isolation; no admin surface (F9) |
| G19 push notifications (mobile) | Open | F14 |
| G20 native mobile app | Open | F15 |
| G21 bounce and DSN handling | Partial | Queue retries shipped; no DSN parse (F4) |
| G22 per-sender rate limiting | Partial | HTTP/gateway limits + quotas shipped; mail-level limits open (F5) |
| G23 calendar and invites | Open | F20 (stretch) |
| G24 quotas | Closed | R4 quotas + `/api/usage` |
| G25 backup, restore, migration | Closed | Backup/restore (R1) + migration runner (R6) |
| G26 metrics and observability | Partial | `/metrics` closed (R1); structured logs open (F12) |

**Totals: 13 closed, 7 partial, 6 open.** Every closed row has tests and a CHANGELOG entry on `main`; every partial row names its open remainder in section 3.

---

## 5. What to do next

### 5.1 Top five to build (in order)

1. **Contacts and autocomplete (F7).** Contacts table in `inbox/store.py`, `GET/POST /api/contacts` in `inbox/server.py`, console autocomplete in `inbox/ui.py`, vCard import/export. Acceptance: contact CRUD + autocomplete e2e; vCard round-trip test.
2. **Bounce/DSN handling and delivery events (F4).** Parse DSN reports from the relay into bounce notices on the thread; emit delivery-status events on the existing webhook envelope. Acceptance: DSN fixture creates a bounce notice; queue survives restart; fake-clock backoff test.
3. **Per-sender/per-domain outbound mail limits (F5) and HTML compose (F2 remainder).** Mail-level sending limits on the outbound relay; a compose body editor that produces sanitised HTML for outbound MIME.
4. **Account admin surface and 2FA (F9/F10 remainder).** Console account admin (passwords, sessions, revoke) and TOTP 2FA; built-in OIDC login flow.
5. **Drafts autosave, scheduled send and server-side undo hold (F6).** Acceptance: autosave round-trip; scheduled send survives restart; undo hold is replay-safe.

Closed in R6 (no longer on this list): MX listener (F1), sanitised HTML rendering (F2 rendering half), schema migration runner (F3).

### 5.2 Top five to integrate at arm's length

1. **Rspamd** (Apache-2.0) as an optional spam-filter sidecar behind an HTTP hook with a local fallback (E4-05; F11).
2. **Dovecot** (MIT/LGPL-2.1) or **Cyrus** as an optional full IMAP backend via a documented compose profile — protocols only, no source in this repo (E9-05).
3. **Stalwart** (AGPL-3.0) as an optional all-in-one engine sidecar for operators who want JMAP/CalDAV parity — separate process, its own licence, never bundled.
4. **Mailpit** (MIT) as a dev/test capture target for relay and MIME round-trip tests in CI.
5. **Postal** or **chatmail/relay** (both MIT) as the configured outbound relay host for deployments without their own MTA.

---

## 6. Do-not-copy list

Code from these must not enter this MIT OR Apache-2.0 repository; interoperate at arm's length only, or list as a user-installed optional dependency:

| Project | Licence | Reason |
|---|---|---|
| Stalwart | AGPL-3.0 core | Strong copyleft; network-service source disclosure would force relicensing |
| SnappyMail, listmonk, Nextcloud Mail | AGPL-3.0 | Same |
| Roundcube, maddy, mailcow | GPL-3.0 | Copyleft; no relicensing path |
| WildDuck | EUPL-1.2 | European copyleft; incompatible with permissive relicensing |
| Cypht | LGPL-2.1 | Library-level copyleft; not drop-in for this repo |
| Postfix | EPL-2.0 OR IPL-1.0 | Permissive-ish but not MIT/Apache; C; sidecar only |
| Cyrus IMAP | BSD-style CMU terms | Permissive family but non-standard notices and C code; design reference only |
| Thunderbird desktop | MPL-2.0 | File-level copyleft; keep as an interop target |
| chatmail/core | MPL-2.0 | File-level copyleft if copied; design reference is the safe use |
| R44VC0RP/mail-view | No licence found | All rights reserved; nothing may be copied |
| RainLoop | MIT but archived | Unmaintained since 2024; copying inherits dead code |

Permissively licensed and copy-eligible with a [NOTICE](../NOTICE) entry: docker-mailserver, Mailu, chatmail/relay, Mailpit, Postal, Mail-0/Zero, sagittarius, shadcn-ui, thunderbird-android (Apache-2.0, snippet-level), Appwrite (BSD-3-Clause, wrong category). None of them is Python-and-stdlib except chatmail/relay (deployment scripts) and parts of Mailu; see section 7.

---

## 7. Borrow feasibility

Nothing drops in directly. The shortlist is C (Cyrus, Dovecot, Postfix, Rspamd), Rust (Stalwart, chatmail/core), Go (maddy, Mailpit, listmonk), Java (James), PHP (Roundcube, SnappyMail, Cypht, mailcow), Ruby (Postal), Kotlin (Thunderbird for Android) and TypeScript (Zero, sagittarius, shadcn-ui, Appwrite) — while Machine Mail is stdlib-only Python 3.11+ with `dependencies = []`. Porting a feature means porting a framework, a schema and a build pipeline, not a function; copied parsers also arrive without this repository's 1,424-test suite and threat model, which is the opposite of what the security-sensitive paths (auth, MIME, HTML, IMAP state) need.

What is realistically worth borrowing:

1. **RFC test vectors.** SPF (RFC 7208 examples), DKIM (RFC 6376 samples), DMARC test cases and RFC 3501 SEARCH edge cases become fixture tables for `inbox/inbound.py` and `inbox/mailgw.py` — pure data, no licence question, and they harden exactly the code that landed in R5.
2. **Sieve semantics (RFC 5228/5804).** Dovecot's and Stalwart's filter grammars are design references for a small rules engine; the RFCs carry the semantics, so no copyleft code is needed.
3. **JMAP filter grammar (RFC 8621 `Email/query`).** The shipped read-only subset can grow the write side against the RFC; sagittarius (MIT) documents the client-side operator surface worth supporting.
4. **HTML sanitiser allowlist approach.** Roundcube/SnappyMail sanitiser behaviours (which tags and attributes survive, how URLs are filtered) are a checklist for the `inbox/sanitize.py` corpus in F2; the implementation stays stdlib.
5. **Same-language MIT code: chatmail/relay and Mailu.** chatmail/relay's relay policy, DKIM/TLS enforcement and pytest fixtures are Python under MIT and can be adapted with a NOTICE entry. Mailu's Python service code is MIT but assumes the full Docker stack; its autoconfig endpoint and admin-model patterns are the useful part.
6. **Deployment recipes.** docker-mailserver and Mailu compose/config patterns (Rspamd wiring, Fail2ban, quota knobs) translate into the optional mail-host profile and the [31-TRANSPORT-LICENSE-BOUNDARY.md](31-TRANSPORT-LICENSE-BOUNDARY.md) sidecar contract.

---

## 8. Sources

All URLs below returned HTTP 200 on 2026-12-21 (58 checked, 0 failures; method: unauthenticated GET, redirects followed). `https://www.postfix.org/license.html` still returns 404 — the licence text is the IBM Public License link. The shadcn Mail example paths in docs/40 remain removed from `main` (404); pin a commit if any component is ever used.

- Repositories (all under `https://github.com/`): `cyrusimap/cyrus-imapd`, `dovecot/core`, `stalwartlabs/stalwart`, `apache/james-project`, `zone-eu/wildduck`, `foxcpp/maddy`, `vdukhovni/postfix`, `docker-mailserver/docker-mailserver`, `Mailu/Mailu`, `mailcow/mailcow-dockerized`, `chatmail/relay`, `rspamd/rspamd`, `roundcube/roundcubemail`, `the-djmaze/snappymail`, `RainLoop/rainloop-webmail`, `cypht-org/cypht`, `nextcloud/mail`, `thunderbird/thunderbird-desktop`, `thunderbird/thunderbird-android`, `axllent/mailpit`, `Mail-0/Zero`, `appwrite/appwrite`, `SwordfishTrumpet/sagittarius`, `R44VC0RP/mail-view`, `shadcn-ui/ui`, `knadh/listmonk`, `postalserver/postal`, `chatmail/core`, `stalwartlabs/jmap-server` (archived).
- Licence files: [Dovecot COPYING](https://raw.githubusercontent.com/dovecot/core/main/COPYING), [Mailu LICENSE.md](https://raw.githubusercontent.com/Mailu/Mailu/master/LICENSE.md), [Rspamd LICENSE.md](https://raw.githubusercontent.com/rspamd/rspamd/master/LICENSE.md), [Cyrus COPYING](https://raw.githubusercontent.com/cyrusimap/cyrus-imapd/master/COPYING), [chatmail/core LICENSE](https://raw.githubusercontent.com/chatmail/core/main/LICENSE), [Stalwart LICENSES](https://github.com/stalwartlabs/stalwart/tree/main/LICENSES), [shadcn-ui LICENSE.md](https://github.com/shadcn-ui/ui/blob/main/LICENSE.md), [Postfix IBM Public License](https://www.postfix.org/IBM-Public-License-1.0.txt).
- Standards: [RFC 3501](https://www.rfc-editor.org/rfc/rfc3501.html), [RFC 9051](https://www.rfc-editor.org/rfc/rfc9051.html), [RFC 6154](https://www.rfc-editor.org/rfc/rfc6154.html), [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html), [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html), [RFC 6409](https://www.rfc-editor.org/rfc/rfc6409.html), [RFC 8620](https://www.rfc-editor.org/rfc/rfc8620.html), [RFC 8621](https://www.rfc-editor.org/rfc/rfc8621.html), [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html), [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html), [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489.html), [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html), [RFC 5228](https://www.rfc-editor.org/rfc/rfc5228.html), [RFC 5804](https://www.rfc-editor.org/rfc/rfc5804.html), [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html), [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461.html), [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460.html), [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672.html), [RFC 8030](https://www.rfc-editor.org/rfc/rfc8030.html), [SQLite FTS5](https://sqlite.org/fts5.html).
- Project docs: [docs.wildduck.email](https://docs.wildduck.email/), [stalw.art](https://stalw.art/).
- Internal: [40-FEATURE-GAPS-AND-OPEN-SOURCE.md](40-FEATURE-GAPS-AND-OPEN-SOURCE.md), [ROADMAP.md](../ROADMAP.md), [29-ANDROID-AND-EXTERNAL-MAIL.md](29-ANDROID-AND-EXTERNAL-MAIL.md), [31-TRANSPORT-LICENSE-BOUNDARY.md](31-TRANSPORT-LICENSE-BOUNDARY.md), [SECURITY.md](../SECURITY.md), [NOTICE](../NOTICE), [README.md](../README.md).
