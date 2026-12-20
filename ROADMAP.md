# ROADMAP — Machine Mail (v0.1.1 → v1.0.0)

**Status:** research preview (`v0.1.1`). This is a plan; nothing below is done
until the code, tests and [claim-evidence map](docs/claim-evidence-map.tsv) say
so. Effort is a planning aid for one engineer — **S** = ≤ 5 days, **M** =
10–20 days, **L** = > 20 days — not a commitment.

**Traceability:** `G1`–`G26` are the numbered feature-gap rows in
[docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md](docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md)
§2; integration paths `a`–`h` are that document's §4 ordering; `M0.1`–`M5.2`
are the milestones of the previous revision of this roadmap, now folded into
the epics below.

**Status update (post-v0.1.1 main):** shipped since v0.1.1 — E0 budget harness
(`scripts/check_budgets.py`), public-doc neutrality gate
(`scripts/check_docs_neutral.py`) and SBOM/double-build checks; E2 optional
console password login, session cookie, login throttle, CSRF tokens and
security headers (per-route roles, OIDC and TOTP 2FA remain open); E3 durable
per-message UIDs (`UIDVALIDITY=3`), seven-mailbox folder map with RFC 6154
special-use flags, per-message flags with `STORE`/`EXPUNGE`, real `IDLE` push
and `SEARCH`/`UID SEARCH` criteria; E9 FTS5 ranked search (`inbox/fts.py`),
Prometheus text `GET /metrics` and `scripts/backup_restore.py`. In progress:
outbound relay + DKIM and MIME multipart. Still open: per-user mailbox
isolation, roles/OIDC/2FA, schema migration runner, structured logs. Task rows
below marked **shipped** or **partial** reflect what is on `main`; the plan
itself is unchanged.

---

## 1. North star and the definition of parity

Machine Mail is a sovereign inbox stack for machines and AI agents:
device-rooted `did:key` identity, sealed envelopes over open Nostr relays, an
agent-safe gate, and local SMTP/IMAP/MCP surfaces — light enough to run on any
spare machine (measured 2026-12-21: ~27 MB working set, ~1.3 s to first healthy
response, zero runtime dependencies) and safe enough to expose beyond loopback
once the security epics land. The north star is an inbox a mainstream mail
user would call complete, that agent platforms can use as a first-class mail
runtime, and that an operator can run cheaply, observe, back up and trust.

Parity does not mean cloning a webmail suite. It means closing the concrete
gaps in [docs/40](docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md) until standard
clients, standard agents and standard operations work against Machine Mail
without workarounds — while the zero-dependency, loopback-first,
gate-enforced core stays intact and every heavy piece stays optional.

**Parity means:**

- **(a) Mail-client parity** (E3, E4, E9): IMAP4rev1 essentials with the
  IMAP4rev2 deltas where cheap (durable UIDs, UIDVALIDITY/UIDNEXT, folders,
  flags, STORE/EXPUNGE, IDLE, full SEARCH); SMTP submission with an outbound
  relay and DKIM; a loopback JMAP subset (optional); MIME multipart and
  attachment round-trips; Drafts/Outbox/Sent with server-side undo; FTS
  search; contacts with autocomplete; user rules (G1–G15).
- **(b) Agent-mail parity** (E5, E8): MCP tool parity with the live HTTP
  bridge, resources and prompts; compose/reply from every ingress; new-mail
  triggers, persistent sessions and the shipped
  [skill](skills/machine-mail/SKILL.md); SDK/client compatibility; A2A agent
  card and ACP bridge with published interop fixtures.
- **(c) Trust and safety parity** (E1, E2): `did:key` identity with a native
  constant-time crypto backend; the capability gate and quarantine policies;
  postage bonds; audit-ready logs; a key-transparency witness path; console
  session auth, CSRF, roles and 2FA; an external audit before any "secure"
  claim.
- **(d) Operability parity** (E0, E9, E10): pipx/wheel, Docker, systemd,
  launchd and Nix channels; backup/restore and schema migrations; `/metrics`
  and structured logs; quotas; reproducible signed releases with an SBOM and
  immutable tags.

## 2. Engineering principles and budgets (non-negotiables)

| Budget | Limit | Enforced by | Why it keeps Machine Mail light, fast, secure |
|---|---|---|---|
| Runtime dependencies | 0 — `dependencies = []`, Python 3.11+ stdlib only; optional extras (`crypto`, `pgp`, `iroh`, `serial`) lazy-imported, never at module load | CI audit gate; socket-blocked import tests ([docs/17](docs/17-ADR-OPTIONAL-EXTRAS.md)) | Supply chain and attack surface stay at stdlib size |
| Console | One inline file (`inbox/ui.py`): no CDN, no web fonts, no external assets, monochrome | UI tests + audit gate | No third-party script can enter the trusted page; PWA works offline |
| Startup | < 2 s to first healthy response (measured ~1.3 s) | Budget harness (E0-04) | "Runs on any spare machine" stays true as features land |
| Working set | < 35 MB idle (measured ~27 MB) | Budget harness | A free 512 MB VM stays comfortable |
| Loopback SMTP | Median < 300 ms per transaction | Budget harness | Local agents and clients feel instant |
| Import-time network | Zero sockets opened on import or CLI startup | Socket-blocked tests | No phone-home, no covert channel, deterministic CI |
| Accessibility | WCAG AA contrast in both themes; full keyboard path; no horizontal overflow at 390 px | UI tests + contrast checks | The console stays usable on phones and with assistive tech |
| Evidence | Every milestone ships tests plus a claim-map entry; no claim without a reproducible command | `scripts/check_claim_map.py` + CI | Honest claims survive review |
| Compatibility | Ubuntu Python 3.11/3.12/3.13; Windows 3.12 | CI matrix | No silent platform regressions |
| Release integrity | Published tags immutable; fixes land in a new PATCH; reproducible builds; SBOM per release | `scripts/release-dry-run.py`, [RELEASE.md](RELEASE.md), [docs/34](docs/34-REPRODUCIBLE-BUILDS.md) | Users can verify what they run |
| Optional surfaces | Legacy bridge, JMAP, live payments, spam-filter sidecar: off by default behind explicit flags | Config tests | The default install never gains a port, a dependency or a money path |

These budgets are why the plan can chase parity without becoming a heavy
stack: every epic adds behaviour behind the same one-process, one-file console
and stdlib-only core, and the harness re-measures each sprint so a regression
is caught the week it lands, not at release time.

## 3. Epic map

| ID | Epic | Outcome | Closes | Tier | Size (EW) | Depends on |
|---|---|---|---|---|---|---|
| E0 | Release & baseline hygiene | Gates, budgets, SBOM and clean public docs locked before feature work | docs/40 §4/§6; M5.2 (partial) | P0 | ~1 (near done) | — |
| E1 | Security & crypto hardening | Native constant-time backend, real attestation/CA, audit readiness, witness path | M0.1, M0.3, M0.4; SECURITY limits 1, 6, 11, 12 | P0 | 7–9 + audit calendar | — |
| E2 | Console & account security | Console safe beyond loopback: sessions, CSRF, roles, 2FA, proxy/OIDC mode | M0.2; G16, G17; SECURITY limit 8 | P0 | 4–5 | E1 |
| E3 | Store & IMAP/SMTP parity engine | The gateway is a real mailbox: UIDs, folders, flags, IDLE, SEARCH, MIME, drafts, rules, JMAP subset | M1.1; G1–G7, G10–G15; paths b, c, f, g | P0 | 10–13 | E2, E1 |
| E4 | Legacy internet mail bridge | Optional two-way internet mail: MX ingress, SPF/DKIM/DMARC, DKIM signing, bounces, rate limits | M1.2; G8, G9, G21, G22; paths a, h | P1 | 5–7 | E3, domain + MX control |
| E5 | Agent runtime & integrations | Triggers, webhooks, MCP parity, SDK/clients, skill distribution, recipes | [docs/39](docs/39-MAIL-TRIGGERS.md), [docs/31-AGENT-TOOLING.md](docs/31-AGENT-TOOLING.md) | P1 | 4–6 | E2, E3 |
| E6 | Mobile & sync | First-class Android client, PWA push, offline queue, background Nostr sync, mesh transports tested | M2.1, M2.2; G19, G20 | P2 | 6–8 | E1-06, E3 |
| E7 | Payments & Paid Inbox production rails | Real money behind flags: webhooks, refund-on-reply, reconciliation, disputes, anti-Sybil | M3.1, M3.2; README payment caveats | P2 | 7–10 | E1, E9; audit for live mode |
| E8 | Standards, groups & interop | MLS via the sidecar, conformance runner, MIMP/NIP fixtures, A2A/ACP interop | M4.1, M4.2; SECURITY limits 2, 12 | P2 | 5–7 | E3 |
| E9 | Packaging, observability & operations | One-command installs, migrations, backup, metrics, quotas, signed reproducible releases | M5.1, M5.2; G15, G24, G25, G26; paths d, g | P1 | 5–6 | E0 |
| E10 | Docs, community & ecosystem | Current public docs, tutorials, example agents, published conformance suite | docs/40 §7 hygiene | P2 | 3–4 | — |

Total rough effort: ~55–75 engineer-weeks plus audit calendar time. With the
lane model below this is 24 weeks at 2–3 concurrent lanes; the sprint plan
assumes that.

## 4. Sprint plan (24 weeks, 12 two-week sprints)

Every sprint preserves the budgets the same way: no new runtime dependencies;
optional extras behind flags; the budget harness re-measured before the exit
gate; a threat-model note for security-relevant tasks; full suite green in CI
(laptops run targeted tests and light measurements only). Tasks that span
sprints are marked `(start)`/`(close)`.

| Sprint | Weeks | Theme | Key deliverables | Gate |
|---|---|---|---|---|
| S0 | 1–2 | Baseline & gates | Release automation, SBOM, budget harness, doc checker | All gates green; baseline budgets recorded |
| S1 | 3–4 | Quick wins I | IMAP SEARCH + IDLE, FTS5, console session auth + CSRF, backup/restore, `/metrics` | New tests; budgets re-measured |
| S2 | 5–6 | Quick wins II | Durable UIDs + folder map, outbound relay + DKIM, sidecar recipe | UID stability; DKIM verifies; auth-enabled trigger |
| S3 | 7–8 | Mailbox state & tenancy | Flags/STORE/EXPUNGE, per-user isolation, MIME round-trip, OIDC mode, crypto fail-closed | IMAP conformance suite extended |
| S4 | 9–10 | Compose completeness & legacy start | Drafts/outbox/undo, contacts, rules, sanitised HTML, TOTP, MX ingress start | Draft/undo state tests; sanitizer corpus blocked |
| S5 | 11–12 | JMAP subset & operations | JMAP core, migrations, quotas, SPF/DKIM/DMARC, new-mail webhook, audit freeze | JMAP subset conformance; upgrade from schema 1 |
| S6 | 13–14 | Legacy bridge & agent runtime | Bounce/DSN, rate limits, spam sidecar, quarantine policy, MCP parity, SDK | DMARC-fail → Quarantine with reason; MCP matrix |
| S7 | 15–16 | Interop & mobile foundation | Conformance runner, PWA push, Android start, skill distribution, audit engagement | One-command conformance; audit scope frozen |
| S8 | 17–18 | Mobile & groups | Signed APK, background Nostr sync, attestation/CA, MLS hardening, A2A/ACP | APK + digests in CI; MLS interop vectors |
| S9 | 19–20 | Payments & mobile parity | Live rails behind flags, refund-on-reply, ledger, disputes, anti-Sybil | Sandbox rails; ledger invariant; no double settle |
| S10 | 21–22 | Packaging & observability | pipx/wheel, Docker, systemd/Nix, signed releases, structured logs | Identical build digests; one-command installs |
| S11 | 23–24 | Audit close & v1.0.0 readiness | Finding fixes, payment compliance, fixtures publication, docs refresh | Audit report linked; claim map fully green |

### S0 (weeks 1–2) — Baseline and gates
**Goal/Lanes:** lock release hygiene and measurable budgets before feature work. Lanes: D (release/CI), C (doc checker).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E0-01 | Release checklist automation | S | One command runs version sync + dry-run + SBOM + claim-map + licence + metadata gates; nonzero exit on drift | — |
| E0-02 | SBOM refresh + double-build check | S | SBOM matches `pyproject.toml` extras; two clean builds produce identical digests | — |
| E0-03 | Public-doc honesty pass | S | No unverified claim in README/SECURITY/AGENTS/CHANGELOG; claim-map row for every public claim | — |
| E0-04 | Budget harness **shipped** | S | `scripts/` measures startup, RSS, SMTP latency, 390 px overflow, contrast; evidence file; CI job | — |
| E0-05 | CI matrix + audit-gate pinning | S | Matrix green on Ubuntu 3.11–3.13 + Windows 3.12; `dependencies = []` asserted | — |
| E10-05 | Docs link + neutrality checker **shipped** | S | CI resolves every relative link in public docs; rejects banned terms and named third-party products | — |
**Exit gate:** all release gates green on `main`; baseline budget numbers recorded; checker green on every public doc.

### S1 (weeks 3–4) — Quick wins I: search, IMAP push, console auth
**Goal/Lanes:** the first half of the [docs/40](docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md) two-week quick-win list plus the console auth that everything remote depends on. Lanes: A (gateway/store/FTS), B (auth), D (ops).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E3-03 | IMAP SEARCH criteria + real IDLE push **shipped** | S | Per-criterion table tests; UID SEARCH parity; unknown criteria → BAD; idle client gets `EXISTS` within 1 s via the store subscription | — |
| E9-04 | FTS5 index + ranked search **shipped** | S | FTS5 table beside the snapshot; ranked results with existing operators as filters; fallback when FTS5 is absent | — |
| E2-01 | Console session login **shipped** (password session, lockout, headers; roles in E2-02) | M | Signed challenge → short-lived HttpOnly cookie; unauthenticated `/` and `/api/events` blocked when enabled; login→read→approve→logout e2e; login lockout + security headers tested | — |
| E2-02 | CSRF + per-route roles **partial** (CSRF shipped; per-route roles open) | M | CSRF-less POST rejected; viewer/approver/admin enforced on HTML shell, SSE and forms; role matrix tests | E2-01 |
| E9-01 | Backup/restore script + drill **shipped** | S | Backup → wipe → restore produces an identical state hash (WAL-safe); drill documented | — |
| E9-02 | Prometheus-style `/metrics` **partial** (`/metrics` shipped; structured logs in S10) | S | Text-format counters/gauges (threads, queue depth, connections, auth failures); format-check test; no new deps | — |
**Exit gate:** new tests green; budget harness re-run; threat-model note for the auth change.

### S2 (weeks 5–6) — Quick wins II: durable mailbox, outbound relay
**Goal/Lanes:** finish the docs/40 two-week list; start the native crypto backend. Lanes: A (mailbox/relay), C (trigger), D (recipe), E (crypto).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E3-01 | Durable UID allocator **shipped** | M | UIDs stable across insert/delete/reorder; per-mailbox UIDVALIDITY; UIDNEXT correct; no reuse after expunge | — |
| E3-02 | Folder map + special-use **shipped** (7 mailboxes; Junk not exposed) | M | LIST/LSUB expose INBOX, Sent, Drafts, Trash, Archive, Junk, Priority, Quarantine with RFC 6154 flags; counts match the store; console and IMAP share the registry | E3-01 |
| E4-01 | Outbound relay + DKIM signing **in progress** (not shipped) | S–M | External recipients routed via the configured relay (off unless configured); signature verifies against the published key on a local capture server | — |
| E9-05 | Optional engine sidecar recipe | S | Compose profile + protocol-only integration note for running an external IMAP/JMAP engine beside Machine Mail; licence boundary documented | — |
| E5-01 | Trigger + MCP bridge under auth | S | `scripts/mail_trigger.py` and `inbox mcp --api` complete an e2e cycle with `INBOX_AUTH_KEYS` set | E2-02 |
| E1-01 | Native constant-time crypto backend | M (start) | NIP-44 v2, BIP-340, `did:key`, NIP-59 vectors pass on both backends; lazy import; absence of extras still works | — |
**Exit gate:** UID stability suite green; DKIM verification captured in tests; auth-enabled trigger e2e; crypto vectors green on both backends.

### S3 (weeks 7–8) — Mailbox state and tenancy
**Goal/Lanes:** flags, isolation and MIME make the gateway a real mailbox for two devices and two people. Lanes: A (store/gateway), B (proxy auth, SSE), E (crypto closure).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E1-01 | Native crypto backend | M (close) | Vectors on both backends; timing-variance smoke on the native path; pure-Python stays dev-only fallback | — |
| E1-02 | Fail-closed gate + threat-model delta | S | `DIMP_REQUIRE_NATIVE_CRYPTO=1` refuses startup without the native backend (subprocess test); docs/31 documents the residual-risk delta | E1-01 |
| E3-04 | Flag persistence + STORE/EXPUNGE **shipped** (flags/STORE/EXPUNGE; console unread state open) | M | `\Seen`/`\Answered`/`\Flagged`/`\Deleted`/`\Draft` persist; STORE +/-/replace; EXPUNGE removes `\Deleted`; console unread state | E3-01 |
| E3-05 | Per-user mailbox isolation | M | Two app-password users cannot FETCH/SEARCH/APPEND each other's mail; per-user folders; account column on threads | E3-02 |
| E3-06 | MIME multipart + attachments | M | Fixtures (PDF, inline image, alternative parts) round-trip SMTP → IMAP and compose → IMAP with real BODYSTRUCTURE; 8 MiB cap enforced | E3-02 |
| E2-03 | Reverse-proxy / OIDC header mode | M | Trusted-proxy allowlist; spoofed headers from untrusted peers ignored; role mapping; proxy fixture e2e | E2-02 |
| E2-05 | Authenticated SSE + MCP bridge | S | EventSource auth via short-lived ticket; unauthenticated SSE 401; MCP bridge e2e with auth on | E2-02 |
**Exit gate:** extended IMAP conformance suite (folders, UID fetch, flags, IDLE, APPEND) green; isolation tests; scripted desktop-client manual check added to [docs/29](docs/29-ANDROID-AND-EXTERNAL-MAIL.md); budgets re-measured.

### S4 (weeks 9–10) — Compose completeness and legacy ingress start
**Goal/Lanes:** drafts, outbox, undo, contacts, rules and safe HTML close the human compose loop; MX ingress begins. Lanes: A (compose/rules/ingress), B (2FA, admin), E (witness).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E3-07 | Drafts, outbox, scheduled send, undo | M | Draft autosave/restore; scheduled send fires at the configured time (fake clock); undo within the hold window cancels the relay handoff | E3-06, E4-01 |
| E3-08 | Contacts, autocomplete and user rules | M | Contacts API + console autocomplete; minimal vCard import/export; rules (header/subject/from/to contains, size, has-attachment) apply on every ingress path with dry-run listing | E3-04 |
| E3-09 | Sanitised HTML render + compose | M | XSS corpus blocked; remote content off by default with opt-in proxy; outbound multipart/alternative; plain-text fallback | E3-06 |
| E2-04 | TOTP 2FA for the console | S–M | RFC 6238 vectors; replay rejected; recovery codes; disable requires a fresh login | E2-01 |
| E2-06 | Account admin surface | S | App-password and session list with revoke; revocation invalidates gateway and console sessions; audit log entries | E2-01 |
| E1-03 | Key-transparency witness guide | S | Witness operator runbook (checkpoint cosign, split-view alert); two-witness test with no network by default | — |
| E4-02 | MX ingress + SPF/DKIM/DMARC | M (start) | Port-25 listener off by default; injected-resolver fixtures pass/fail correctly; reason codes recorded | E3-05 |
**Exit gate:** draft/outbox/undo state tests; sanitizer corpus blocked in tests; rules tests; 2FA vectors; security review for the sanitizer (security-sensitive subsystem).

### S5 (weeks 11–12) — JMAP subset, migrations and inbound verification
**Goal/Lanes:** optional JMAP, durable operations; the docs/40 six-week list completes. Lanes: A (JMAP/ingress/quotas), B (webhook), D (migrations), E (audit, secrets).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E3-10 | JMAP subset (optional module) | M–L | Session, Mailbox, Email/query, Email/get, Email/set, Identity, EmailSubmission; disabled unless flagged; conformance fixtures; no new deps | E3-04 |
| E4-02 | Inbound verification | M (close) | DMARC-fail fixture lands in Quarantine with a reason code; SPF/DKIM pass fixtures; no network in tests | — |
| E9-03 | Schema migration runner | S–M | Automatic upgrade from a v0.1.1 schema-1 database; idempotent; failure rolls back to the backup copy | E9-01 |
| E9-06 | Quotas | M | Per-mailbox and global disk quotas; clear over-quota errors; quota gauge in `/metrics` | E9-03 |
| E5-02 | New-mail webhook + ingress events | S–M | HMAC-SHA256-signed POST, backoff retry (fake clock), dead-letter, SSRF guard; fires for mail arriving via console, IMAP, SMTP, MCP and MIMP import | E2-02 |
| E1-04 | Audit readiness package | S | [docs/32-AUDIT-RFP.md](docs/32-AUDIT-RFP.md) refreshed; scope frozen at a tagged commit; evidence bundle indexed; secrets-at-rest review included | E1-01 |
| E8-07 | PQ / forward-secrecy status note | S | [docs/31-FORWARD-SECRECY-AND-PQ.md](docs/31-FORWARD-SECRECY-AND-PQ.md) states hybrid KEM status honestly; claim-map row | — |
**Exit gate:** JMAP subset conformance green; migration upgrade test from a real v0.1.1 database; webhook signature and SSRF tests; audit tag frozen and immutable.

### S6 (weeks 13–14) — Legacy bridge completion and agent runtime
**Goal/Lanes:** outbound reliability (bounces, limits), inbound filtering, MCP parity for agent platforms. Lanes: A (bridge), C (MCP/SDK/JMAP polish).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E4-03 | Outbound retry queue + bounce/DSN | M | Persistent queue with exponential backoff (fake clock); DSN parse creates a bounce notice; queue survives restart | E4-01 |
| E4-04 | Per-sender / per-domain rate limits | S | Token buckets on outbound per domain and inbound per sender/IP; 4xx tempfail semantics | E4-03 |
| E4-05 | Optional spam-filter sidecar | M | Arm's-length HTTP hook to an external filter ([docs/31](docs/31-TRANSPORT-LICENSE-BOUNDARY.md) boundary); absent sidecar falls back to local checks; mock contract tests | E4-02 |
| E4-06 | Quarantine policy for legacy senders | S | Non-`did:key` senders are never auto-verified; the gate refuses their intents; reason shown in the console | E4-02 |
| E5-03 | MCP parity: resources, prompts, scopes, receipts | M | `inbox://` resources (thread, policy), triage/reply prompts, readOnly/destructive annotations, cursor pagination, structured errors; roles/scopes and signed receipts on `POST /mcp`; 24 tools unchanged | E2-02 |
| E5-04 | SDK / client compatibility | M | Stdlib Python client + published JSON schema; MCP smoke tests for common agent client config shapes; SSE reconnect semantics | E5-03 |
| E8-06 | JMAP conformance polish | S–M | JMAP subset verified against an external client fixture; gaps documented | E3-10 |
**Exit gate:** full bridge loop documented on a test domain (off by default asserted in tests); MCP compatibility matrix recorded; budgets re-measured.

### S7 (weeks 15–16) — Interop, mobile foundation, audit engagement
**Goal/Lanes:** publishable conformance, PWA push, Android groundwork, audit starts. Lanes: C (runner, skill, recipes), B (PWA), M (Android), E (audit, external).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E8-01 | Conformance runner | M | One command checks MIMP, MCP tools, A2A card and ACP bridge against a running server; JSON + text report; third-party reproducible | E3-04 |
| E6-01 | PWA push + offline queue | M | Service-worker push subscription and notification click-through; offline compose queue replays on reconnect; supported mobile paths documented; no external assets | E2-05 |
| E6-02 | Android thin client foundation | L (start) | Kotlin/Compose shell; Android Keystore device key; sync over the E3 gateway or HTTP API; debug APK builds | E3-05 |
| E5-05 | Skill distribution + llms.txt sync | S | Skill tool list matches MCP `tools/list` (CI check); versioned skill package; install snippet verified | E5-03 |
| E5-06 | Orchestrator / session recipes | S | systemd timer, launchd, Task Scheduler, container sidecar and multi-agent routing recipes; state file in the data dir; docs updated | E5-01 |
| E1-05 | External audit | L (start, calendar) | Engagement signed at the frozen scope/tag; findings triaged as they arrive | E1-04 |
| E4-07 | Bridge deployment runbook | S | Domain/DNS/PTR/TLS steps reproducible; full inbound-outbound loop on a test domain; off-by-default asserted in tests | E4-03 |
**Exit gate:** conformance runner reproducible by a third party; PWA push tests green; audit engaged.

### S8 (weeks 17–18) — Mobile client and group messaging
**Goal/Lanes:** signed Android client with background sync; MLS hardened behind the sidecar. Lanes: M (mobile), E (attestation, MLS), C (ACP fixtures).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E6-02 | Android thin client | L (close) | Folder/flag sync verified against the gateway; Keystore-backed device key; offline queue replay; instrumentation tests | E3-04 |
| E6-03 | Background Nostr sync + push wake | M | WorkManager gift-wrap fetch on schedule; notification on new mail; battery-budget note; mock-relay tests | E6-02 |
| E6-04 | Signed APK release pipeline | S–M | Reproducible build; release APK + SHA-256 digest in CI; tag immutability respected | E6-02 |
| E1-06 | Real attestation + CA provisioning | M | TPM 2.0 quote fixtures (Linux), Android Keystore/attestation chain; demo factory CA demoted to tests only; unverifiable devices labelled `UNVERIFIED` | E1-01 |
| E8-02 | MLS RFC 9420 sidecar hardening | M | Key rotation, removal, revocation and out-of-order commit test matrix; interop vectors pass; groups migrate off the in-process ratchet; absent-sidecar failure modes documented | — |
| E8-03 | A2A / ACP interop fixtures | S–M | Agent card served over HTTP and validated; ACP session handshake against a fixture peer | E8-01 |
**Exit gate:** debug + release APK artifacts in CI with digests; MLS interop vectors green; attestation fixtures green; budgets re-measured.

### S9 (weeks 19–20) — Payments production rails and mobile parity
**Goal/Lanes:** real money safely behind flags; mobile feature parity. Lanes: P (payments), M (mobile).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E7-01 | Live provider webhooks behind flags | M | Sandbox integration per enabled rail; constant-time signature verify; double-settlement rejected; live mode refuses to start with missing keys; kill switch per rail; escrow/webhook series in `/metrics` | E1-04 |
| E7-02 | Refund-on-reply / slash in the reply path | S–M | A reply via console, IMAP or MCP moves escrow per policy; idempotent per thread; no double refund | E3-07 |
| E7-03 | Treasury ledger + reconciliation | M | Randomized property test: escrow = priority + refunded + slashed + fees; exportable statements | E7-01 |
| E7-04 | Disputes / appeals state machine | S–M | Open → evidence → decision → settle with timeouts; every transition audit-logged | E7-03 |
| E7-05 | Anti-Sybil reputation decay | S–M | Simulation shows bounded sybil gain with documented decay parameters; per-DID admission thresholds | — |
| E6-05 | Keystore attestation + labelling | S | Device key bound to the attestation chain from E1-06; software fallback labelled in the UI | E1-06 |
| E6-06 | Mobile UX parity | S–M | Folders, flags, FTS search, drafts/outbox in the app; 390 px accessibility checks | E6-02, E9-04 |
| E6-07 | Mesh transports tested | M | Loopback round-trip tests with loss/reordering injection for BLE, LoRa and Iroh extras; capability registry reports honestly | — |
**Exit gate:** sandbox rails green; ledger invariant holds under property tests; no real funds in CI (asserted); mobile parity tests green.

### S10 (weeks 21–22) — Packaging and observability
**Goal/Lanes:** one-command installs on every channel; verified reproducible releases. Lanes: D (packaging/CI), P (payment ops), C (guides).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E9-07 | Install channels: pipx/wheel, Docker, systemd/Nix | M–L | Fresh-machine one-command install per channel (pipx, multi-arch container, service units, flake); non-root, healthcheck; smoke each; `dependencies = []` unchanged | E0-01 |
| E9-08 | Signed reproducible releases | S–M | Two clean builds identical digests; tag signature verifies; artifact checksums published with the SBOM | E0-02 |
| E9-02 | Structured logs (observability close) | S | Optional JSON logs with secret redaction (test); slow-request warnings; payment series complete | E9-02 (S1), E7-01 |
| E7-06 | Postage bonds on live rails | M | Test-mint Cashu bond lifecycle; optional LND HODL path behind an extra; graceful absence; no real funds in CI | E7-01 |
| E10-04 | Contributing, release and migration guides | S | [CONTRIBUTING.md](CONTRIBUTING.md) documents lane/task conventions; [RELEASE.md](RELEASE.md) covers new artifacts; upgrade notes per schema/config change | E9-03 |
**Exit gate:** one-command install proven per channel; identical digests and a verifying tag signature; log redaction test green.

### S11 (weeks 23–24) — Audit close and v1.0.0 readiness
**Goal/Lanes:** every audit finding dispositioned; docs and ecosystem artifacts current; the tree is ready to cut v1.0.0. Lanes: E (audit/payment compliance), C (fixtures, docs).

| Task | Title | Effort | Acceptance / evidence | Deps |
|---|---|---|---|---|
| E1-05 | Audit findings disposition | M (close) | Report published and linked from [SECURITY.md](SECURITY.md); every finding has a fix commit (new PATCH release) or a documented accepted risk | E1-04 |
| E7-07 | x402 / fiat checkout hardening + compliance note | M | Replay protection and HMAC verification tests; TLS verified; [docs/26](docs/26-PAID-INBOX.md) and [docs/31](docs/31-PAYMENTS-AND-SETTLEMENT.md) updated; no custody claim; compliance checklist reviewed before any live mode | E7-01 |
| E8-04 | MIMP / NIP conformance fixtures published | S–M | Vectors + runner published; an external client passes them; README links the suite | E8-01 |
| E8-05 | NIP-59 third-party wire interop | S–M | Interop test against an independent client implementation or published vectors; SECURITY limitation 12 retired | — |
| E10-01 | Public docs refresh | S | README/AGENTS/docs match shipped features; closed caveats pruned; every link resolves | E10-05 |
| E10-02 | Tutorials + example agents | S–M | Quickstart, reply-bot, webhook receiver and client-setup examples run in CI smoke | E5-04 |
| E10-03 | Conformance suite publication | S | Runner, vectors and instructions published and versioned; reproducible by a third party | E8-01 |
**Exit gate:** audit report public and linked; no open P0 finding; all budgets re-measured and green; claim map fully green; v1.0.0 release dry-run passes. v1.0.0 is cut only after the external audit is complete.

## 5. Task backlog by epic

`G#` = [docs/40](docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md) §2 gap row; `path`
= docs/40 §4 integration path; `M#` = old milestone. The Sprint column gives
the carrying sprint(s); `—` = stretch, not scheduled inside the 24 weeks.
### E0 — Release & baseline hygiene (P0, ~1 EW, near done)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E0-01 | Release checklist automation | S | One command runs all release gates; nonzero exit on drift | — · RELEASE.md | S0 |
| E0-02 | SBOM + double-build reproducibility | S | SBOM matches extras; two clean builds identical digests | — · M5.2 partial | S0 |
| E0-03 | Public-doc honesty pass | S | No unverified public claim; claim-map row per claim | — · docs/40 §6 | S0 |
| E0-04 | Budget harness **shipped** | S | Startup/RSS/SMTP/390 px/contrast measured; evidence file; CI job | — · §2 budgets | S0 |
| E0-05 | CI matrix + audit-gate pinning | S | Matrix green; `dependencies = []` and import hygiene asserted | — · docs/18 | S0 |
### E1 — Security & crypto hardening (P0, 7–9 EW + audit calendar)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E1-01 | Native constant-time backend | M | All NIP-44 v2, BIP-340, `did:key`, NIP-59 vectors pass on native and pure-Python; lazy import; pure-Python demoted to dev-only fallback | — · M0.1, docs/17 | S2–S3 |
| E1-02 | Fail-closed gate + threat-model delta | S | `DIMP_REQUIRE_NATIVE_CRYPTO=1` exits nonzero without the native backend; docs/31 documents the residual risk | E1-01 · M0.1 | S3 |
| E1-03 | Key-transparency witness guide | S | Two-witness cosign test; split-view alert; runbook; no network by default | — · SECURITY limit 12 | S4 |
| E1-04 | Audit readiness package | S | RFP refreshed; scope frozen at a tag; evidence bundle indexed; secrets-at-rest review (no secret readable with `MIMP_STATE_KEY` set) | E1-01 · M0.4, limits 7/13 | S5 |
| E1-05 | External audit + disposition | L | Published report linked from SECURITY.md; every finding fixed in a PATCH or accepted in writing | E1-04 · M0.4 | S7–S11 |
| E1-06 | Real attestation + CA provisioning | M | TPM quote fixtures; Android Keystore chain; demo CA demoted to tests; `UNVERIFIED` labelling | E1-01 · M0.3, limit 1 | S8 |
### E2 — Console & account security (P0, 4–5 EW)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E2-01 | Session login + lockout + headers **shipped** (roles in E2-02) | M | Signed challenge → short-lived HttpOnly cookie; unauthenticated `/` and `/api/events` blocked; login→read→approve→logout e2e; lockout and security-header tests | — · M0.2, G16 | S1 |
| E2-02 | CSRF + per-route roles **partial** (CSRF shipped; roles open) | M | CSRF-less POST 403; viewer/approver/admin on HTML, SSE and forms; role matrix tests | E2-01 · M0.2, G16 | S1 |
| E2-03 | Reverse-proxy / OIDC header mode | M | Trusted-proxy allowlist; spoofed headers ignored; role mapping; proxy fixture e2e | E2-02 · M0.2, G17 | S3 |
| E2-04 | TOTP 2FA | S–M | RFC 6238 vectors; replay rejected; recovery codes; fresh login to disable | E2-01 · G17 | S4 |
| E2-05 | Authenticated SSE + MCP bridge | S | SSE behind a short-lived ticket; trigger and MCP bridge pass with auth on | E2-02 · limit 8, docs/39 | S3 |
| E2-06 | Account admin surface | S | App-password/session list with revoke; revocation kills gateway + console sessions; audit log | E2-01 · M0.2 | S4 |
### E3 — Store & IMAP/SMTP parity engine (P0, 10–13 EW)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E3-01 | Durable UID allocator **shipped** | M | UIDs stable across insert/delete/reorder; per-mailbox UIDVALIDITY; UIDNEXT; no reuse after expunge | — · M1.1, G1, path b | S2 |
| E3-02 | Folder map + special-use **shipped** (7 mailboxes; Junk not exposed) | M | All folders listed with RFC 6154 flags; counts match the store; shared registry | E3-01 · M1.1, G3, path b | S2 |
| E3-03 | SEARCH criteria + real IDLE push **shipped** | S | Per-criterion tests; UID SEARCH parity; unknown → BAD; `EXISTS` within 1 s; clean DONE | — · M1.1, G5–G6, path g | S1 |
| E3-04 | Flag persistence + STORE/EXPUNGE **shipped** (console unread state open) | M | System flags persist; STORE semantics; EXPUNGE removes `\Deleted`; console unread state | E3-01 · M1.1, G4 | S3 |
| E3-05 | Per-user mailbox isolation | M | Cross-user FETCH/SEARCH/APPEND refused; per-user folders; account column on threads | E3-02 · M1.1, G2, path c | S3 |
| E3-06 | MIME multipart + attachments | M | Fixture round-trips SMTP→IMAP and compose→IMAP; real BODYSTRUCTURE; blob-store attachments; size cap | E3-02 · G7, path f | S3 |
| E3-07 | Drafts/outbox/scheduled send/undo | M | State model tested; scheduled send fires (fake clock); undo cancels before relay handoff | E3-06, E4-01 · G10–G11 | S4 |
| E3-08 | Contacts, autocomplete and user rules | M | Contacts API + autocomplete; vCard import/export; rules apply on all ingress paths; dry-run listing | E3-04 · G13–G14 | S4 |
| E3-09 | Sanitised HTML render + compose | M | XSS corpus blocked; remote content off by default; outbound alternative parts | E3-06 · G12 | S4 |
| E3-10 | JMAP subset (optional) | M–L | Session/Mailbox/Email core + submission; flag-gated; conformance fixtures; zero new deps | E3-04 · docs/40 §1, path d | S5 |
### E4 — Legacy internet mail bridge (P1, 5–7 EW; off by default)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E4-01 | Outbound relay + DKIM signing **in progress** | S–M | Relay off unless configured; DKIM verifies on a capture server; missing config keeps Sent-only behaviour | — · M1.2, G8, path a | S2 |
| E4-02 | MX ingress + SPF/DKIM/DMARC | M | Injected-resolver fixtures; DMARC-fail → Quarantine with reason; listener off by default | E3-05 · M1.2, G9, path h | S4–S5 |
| E4-03 | Retry queue + bounce/DSN | M | Backoff schedule (fake clock); DSN → bounce notice; queue survives restart | E4-01 · M1.2, G21 | S6 |
| E4-04 | Per-sender/domain rate limits | S | Buckets both directions; tempfail semantics | E4-03 · M1.2, G22 | S6 |
| E4-05 | Optional spam-filter sidecar | M | External filter over a wire protocol only; no source copied; local fallback; contract tests | E4-02 · G9, path h | S6 |
| E4-06 | Quarantine policy for legacy senders | S | Non-`did_key` never auto-verified; gate refuses; console shows reason | E4-02 · M1.2 | S6 |
| E4-07 | Bridge deployment runbook | S | Domain/DNS/PTR/TLS steps reproducible; full loop on a test domain; off-by-default asserted | E4-03 · M1.2, docs/30 | S7 |
### E5 — Agent runtime & integrations (P1, 4–6 EW)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E5-01 | Trigger + MCP bridge under auth | S | E2E cycle with `INBOX_AUTH_KEYS` enabled | E2-02 · docs/39 §6 | S2 |
| E5-02 | New-mail webhook + ingress events | S–M | HMAC signature; backoff retry (fake clock); dead-letter; SSRF guard; fires from every ingress path | E2-02 · docs/39 §5.3 | S5 |
| E5-03 | MCP parity + scopes + receipts | M | Resources, prompts, annotations, pagination, structured errors; scopes/receipts on `POST /mcp`; 24 tools unchanged | E2-02 · docs/31-AGENT-TOOLING | S6 |
| E5-04 | SDK / client compatibility | M | Stdlib client e2e; published schema; client config smoke matrix | E5-03 · docs/38 | S6 |
| E5-05 | Skill distribution + llms.txt sync | S | Skill tool list == `tools/list` (CI); versioned package | E5-03 · AGENTS.md, SKILL.md | S7 |
| E5-06 | Orchestrator / session recipes | S | Timer/service recipes lint-tested; docs/39 updated | E5-01 · docs/39 | S7 |
### E6 — Mobile & sync (P2, 6–8 EW)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E6-01 | PWA push + offline queue | M | Push subscription + notification path; offline compose replays; supported paths documented; no external assets | E2-05 · G19, M2.1 | S7 |
| E6-02 | Android thin client | L | Folder/flag sync over the gateway; Keystore device key; instrumentation tests; debug + release APK | E3-05 · G20, M2.1 | S7–S8 |
| E6-03 | Background Nostr sync + push wake | M | Scheduled gift-wrap fetch (mock relay); notification on new mail; battery note | E6-02 · M2.1 | S8 |
| E6-04 | Signed APK release pipeline | S–M | Reproducible build; signed APK + digest in CI | E6-02 · M2.1 | S8 |
| E6-05 | Keystore attestation + labelling | S | Attestation chain verified; `UNVERIFIED` fallback label in UI | E1-06 · M0.3, M2.1 | S9 |
| E6-06 | Mobile UX parity | S–M | Folders, flags, FTS search, drafts/outbox in-app; 390 px a11y checks | E6-02, E9-04 · M2.1 | S9 |
| E6-07 | Mesh transports tested | M | Loopback round-trips with loss/reordering for BLE/LoRa/Iroh extras; registry honest | — · M2.2 | S9 |
### E7 — Payments & Paid Inbox production rails (P2, 7–10 EW; live mode gated on audit)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E7-01 | Live provider webhooks behind flags | M | Sandbox per rail; constant-time verify; double-settlement rejected; missing keys → refuse start; kill switch; `/metrics` series | E1-04 · M3.1 | S9 |
| E7-02 | Refund-on-reply / slash in reply path | S–M | Reply via any ingress applies escrow policy; idempotent per thread | E3-07 · README caveat, M3.2 | S9 |
| E7-03 | Treasury ledger + reconciliation | M | Property test: escrow = priority + refunded + slashed + fees; statements export | E7-01 · M3.2 | S9 |
| E7-04 | Disputes / appeals state machine | S–M | Full transition matrix with timeouts; audit log per change | E7-03 · M3.2 | S9 |
| E7-05 | Anti-Sybil reputation decay | S–M | Simulation bounds sybil gain; parameters documented | — · M3.2, G22 | S9 |
| E7-06 | Postage bonds on live rails | M | Test-mint lifecycle; optional LND path; no real funds in CI | E7-01 · M3.1 | S10 |
| E7-07 | x402 / fiat hardening + compliance note | M | Replay + HMAC tests; TLS verified; docs updated; no custody claim | E7-01 · M3.1, M3.2 | S11 |
### E8 — Standards, groups & interop (P2, 5–7 EW)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E8-01 | Conformance runner | M | One command; JSON + text report; third-party reproducible; README link | E3-04 · M4.2 | S7 |
| E8-02 | MLS RFC 9420 sidecar hardening | M | Rotation/removal/revocation/out-of-order matrix; interop vectors; groups off the in-process ratchet; absent-sidecar behaviour documented | — · M4.1, limit 2 | S8 |
| E8-03 | A2A / ACP interop fixtures | S–M | Card fetch + validation; ACP handshake with fixture peer | E8-01 · M4.2 | S8 |
| E8-04 | MIMP / NIP conformance fixtures published | S–M | Vectors + runner published; external client passes | E8-01 · M4.2 | S11 |
| E8-05 | NIP-59 third-party wire interop | S–M | Independent-client interop test; SECURITY limitation 12 retired | — · limit 12 | S11 |
| E8-06 | JMAP conformance polish | S–M | Subset verified against an external client fixture; gaps documented | E3-10 · M4.2 | S6 |
| E8-07 | PQ / forward-secrecy status note | S | docs/31-FORWARD-SECRECY states hybrid KEM status honestly | — · docs/31 | S5 |
### E9 — Packaging, observability & operations (P1, 5–6 EW)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E9-01 | Backup/restore script + drill **shipped** | S | Backup → wipe → restore → identical state hash; drill documented | — · G25 | S1 |
| E9-02 | Observability: `/metrics` + structured logs **partial** (`/metrics` shipped) | S | Text-format metrics (S1); JSON logs with secret redaction and slow-request warnings (S10); tests; no new deps | — · G26 | S1, S10 |
| E9-03 | Schema migration runner | S–M | Upgrade from a v0.1.1 schema-1 DB; idempotent; rollback on failure | E9-01 · G25, M5.2 | S5 |
| E9-04 | FTS5 index + ranked search **shipped** | S | Ranked results with operator filters; parity with substring search; index migration | — · G15, path g | S1 |
| E9-05 | Optional engine sidecar recipe | S | Compose profile validates; protocol-only note; licence boundary | — · path d | S2 |
| E9-06 | Quotas | M | Per-mailbox + global disk quota; clear errors; metrics gauge | E9-03 · G24 | S5 |
| E9-07 | Install channels (pipx, Docker, systemd, Nix) | M–L | One-command fresh-machine install per channel; non-root, healthcheck; smoke each; `dependencies = []` unchanged | E0-01 · M5.1 | S10 |
| E9-08 | Signed reproducible releases | S–M | Identical digests; tag signature verifies; checksums + SBOM published | E0-02 · M5.2 | S10 |
### E10 — Docs, community & ecosystem (P2, 3–4 EW, continuous)
| ID | Task | Size | Acceptance (testable) | Deps · Closes | Sprint |
|---|---|---|---|---|---|
| E10-01 | Public docs refresh | S | Docs match shipped features; closed caveats pruned; all links resolve | E10-05 · docs/40 §6 | S11 |
| E10-02 | Tutorials + example agents | S–M | Quickstart, reply-bot, webhook receiver, client setup; CI smoke | E5-04 · ecosystem | S11 |
| E10-03 | Conformance suite publication | S | Runner + vectors + instructions versioned and reproducible | E8-01 · M4.2 | S11 |
| E10-04 | Contributing, release and migration guides | S | Conventions documented; release guide covers new artifacts; upgrade notes per change | E9-03 · community, M5.2 | S10 |
| E10-05 | Docs link + neutrality checker **shipped** | S | CI resolves relative links; banned terms and named third-party products rejected | — · docs/40 §7 | S0 |

## 6. Parallel lanes and the agent-wave execution model

| Lane | Exclusive write area | Carries |
|---|---|---|
| A — Gateway & store | `inbox/store.py`, `inbox/persistence.py`, `inbox/mailgw.py`, `inbox/mailauth.py`, `inbox/attachments.py`, new `inbox/mail*` modules | E3, E4 core |
| B — Console & HTTP | `inbox/ui.py`, `inbox/pwa.py`, `inbox/server.py`, `inbox/auth.py`, new `inbox/webhooks.py` | E2, E5-02 |
| C — Agent runtime & docs | `inbox/mcp.py`, `scripts/mail_trigger.py`, `skills/`, `AGENTS.md`, `llms.txt`, `docs/` | E5, E8-01, E10 |
| D — Packaging & CI | `pyproject.toml`, `Dockerfile`, `docker-compose.yml`, `.github/`, `scripts/`, `docs/sbom.cdx.json`, [RELEASE.md](RELEASE.md), [CHANGELOG.md](CHANGELOG.md) | E0, E9, E10-04 |
| E — Crypto & standards | `postboxd/`, `rust/mls-sidecar/` | E1, E8 |
| M — Mobile client | Separate app source tree (no `inbox/` writes) | E6 app tasks |
| P — Payments | `inbox/paid.py`, `postboxd` payment modules, [docs/26](docs/26-PAID-INBOX.md) | E7 |

Rules that keep waves cheap and safe:

1. **Contract first.** Cross-lane interfaces (store schema, folder registry,
   event bus, webhook envelope, MCP schema) are agreed and committed as types
   plus failing tests before either lane implements against them.
2. **Exclusive write areas.** A wave never has two writers in one lane's
   area; `ROADMAP.md`, `CHANGELOG.md` and other shared root files are touched
   only by the sprint integrator at the checkpoints.
3. **Checkpoints.** Mid-sprint (day 7) contract review; end-of-sprint
   (day 10) integration and tag candidate. Each lane passes its targeted
   module tests plus the light budget measurements before integration; the
   full suite runs in CI, never as a laptop gate.
4. **Strangler, not rewrite.** New behaviour lands in additive modules behind
   a flag with a compatibility test proving the old path still works; the old
   path is deleted only in a later sprint, after parity tests pass. No
   big-bang refactors of `mailgw.py`, `store.py` or `ui.py`.
5. **One lane per machine class.** CPU-light laptop lanes (A, B, C) run
   concurrently; heavyweight builds (D multi-arch, M APK, E sidecar) run on
   CI runners or separate sandboxes so no lane idles another.

## 7. Quality and security gates (definition of done)

Applies to every task, no exceptions:

- [ ] New tests added and the full existing suite green in CI.
- [ ] Claim-evidence map updated; no claim without a reproducible command.
- [ ] Zero new runtime dependencies; optional extras lazy-imported behind a
      flag that is off by default.
- [ ] Budget harness re-measured: startup, working set, SMTP latency within
      §2 limits; console checks (contrast, 390 px) still pass.
- [ ] Security-relevant change (auth, MIME, HTML, crypto, payments, network)
      carries a threat-model note in [docs/31-THREAT-MODEL.md](docs/31-THREAT-MODEL.md).
- [ ] Untrusted-input paths have a negative/fuzz test (sanitizer corpus,
      malformed MIME, oversized frames).
- [ ] Docs updated in the same change; every relative link resolves.
- [ ] CHANGELOG entry present; SBOM regenerated if artifacts changed.
- [ ] No published tag rewritten; fixes queue for the next PATCH.
- [ ] Public text stays neutral: standards and behaviour, no third-party
      product names, no marketing claims.

## 8. Risks and mitigations

| Risk | Likelihood · Impact | Mitigation |
|---|---|---|
| Copyleft licence contamination from borrowed mail code | Medium · High | Arm's-length integration only (sidecars, wire protocols, compose recipes); permissive code copied only with a NOTICE entry; licence gate in CI; docs/40 matrix is the reference |
| Scope creep past "light" | High · Medium | Parity is the §1 list, not a webmail clone; §10 non-goals; sprint WIP capped per lane; additions go to the stretch backlog |
| Crypto correctness (native backend, attestation) | Medium · Critical | Vectors on both backends; native default for release; fail-closed flag; no new primitives invented; external audit gates v1.0.0 |
| Audit timing slips | High · Medium | Engage at S7 (week 15); findings fix in PATCH releases; v1.0.0 waits for the report, not the calendar |
| Mobile effort exceeds estimate | High · Medium | Thin client over the finished E3 gateway first; PWA push as the fallback; no native iOS promise |
| Payment compliance / custody exposure | Medium · High | Live mode behind flags and the audit gate; sandbox-first; kill switches; no custody claims in docs |
| Performance regression (FTS5, UID maps, IDLE) | Medium · Medium | Budget harness every sprint; indexes measured, not assumed; CI budget job |
| New attack surface (auth, HTML, MIME, webhooks) | Medium · High | Fuzz/negative tests per gate; SSRF and CSRF suites; threat-model note per change; audit scope covers them |
| Legacy bridge abuse (relay, MX) | Medium · Medium | Bridge off by default; per-domain/per-sender limits; quarantine for non-`did_key` senders; test-domain loop before any docs claim |
| Public-claim drift | Medium · Medium | Claim-map gate plus the E10-05 link/neutrality checker on every change |

## 9. Milestone release train

| Version | Name | Scope (epics) | Exit criteria | Target |
|---|---|---|---|---|
| v0.1.x | Patch line | Fixes only | Tags immutable; release dry-run green; claim-map green | continuous |
| v0.2.0 | IMAP/store parity | E3-01..07, E2 complete, E9-01..04, E0 | Durable UIDs, folders, flags, IDLE, SEARCH, MIME, console auth/CSRF/OIDC mode, FTS, `/metrics`, backup/restore; IMAP conformance suite green; budgets re-measured; docs/29 scripts updated | end of S5 (week 12) |
| v0.3.0 | Agent runtime + outbound mail | E3-08..10, E4 complete, E5, E8-01/06/07 | Drafts/outbox/undo, contacts, rules, JMAP subset; relay + DKIM verified on a test domain; bridge off by default; webhooks + triggers from every ingress; MCP parity + SDK; conformance runner one command | end of S8 (week 18) |
| v0.4.0 | Mobile + paid rails hardening | E6, E7, E9-05..08, E8-02..05 | Signed Android APK in CI with Keystore attestation; MLS sidecar hardened; sandbox payment rails with ledger invariant and kill switches; all install channels; signed reproducible releases | end of S10 (week 22) |
| v1.0.0 | Audit complete + MLS + installers | E1-05 close, E7-07, E8-04..05, E10 | External audit report published and linked from SECURITY.md; every finding fixed or accepted; no open P0; all budgets and the claim map fully green; the "pre-audit" label is removed only here | after S11 + audit report |

## 10. What we deliberately will not do

- **No copyleft code in the repository.** GPL/AGPL/LGPL/EUPL/EPL/MPL components
  are used, if at all, as separate sidecar processes at arm's length.
- **No mandatory cloud dependency.** The default install makes zero external
  network calls and runs on one machine with free public relays.
- **No blockchain token.** Nothing is issued; nothing is required to hold.
- **No per-message vendor lock-in.** Mail is stored in open formats (RFC 5322
  messages, SQLite, content-addressed blobs) and leaves over standard
  protocols.
- **No heavy SPA framework in the core console.** `inbox/ui.py` stays a
  single inline file; richer optional front ends, if ever, ship separately
  and opt-in.
- **No default-on money paths.** Live payment rails, postage bonds on live
  networks and the legacy bridge stay behind flags until their gates pass.
- **No unverified claims.** "Audited", "constant-time", "MLS" and similar
  words appear only when the claim-evidence map has a reproducible command
  behind them.
- **No big-bang rewrites.** Parity work lands additively with compatibility
  tests; the strangler pattern (§6) governs every migration.

---

**Related:** [README.md](README.md) - [SECURITY.md](SECURITY.md) - [AGENTS.md](AGENTS.md) - [docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md](docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md) - [docs/39-MAIL-TRIGGERS.md](docs/39-MAIL-TRIGGERS.md) - [docs/38-AGENT-SETUP.md](docs/38-AGENT-SETUP.md) - [skills/machine-mail/SKILL.md](skills/machine-mail/SKILL.md) - [RELEASE.md](RELEASE.md) - [CHANGELOG.md](CHANGELOG.md)
