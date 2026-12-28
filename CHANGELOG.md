# Changelog - Postboxd (`MIMP`)

Version and tag history: `pyproject.toml` is `0.1.1`. Tags `v0.1.0` and `v0.1.1` (21 December 2026) are the public line. Tags `v0.3.0`, `v0.4.0`, `v0.4.1`, `v0.5.0` and `v0.6.0` (19–21 December 2026) are pre-release iterations kept below as history (the changelog also keeps v0.2.0 and v0.6.1 entries that were never tagged). The `v0.1.1` GitHub release is a draft, not published.

## [Unreleased]

Waves R1–R6 on main after v0.1.1. No version bump; final release notes await the next tag.

- **Apache-2.0 `LICENSE` file added.** The repository keeps its dual `MIT OR Apache-2.0` licence (`LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`); a top-level `LICENSE` with the Apache-2.0 text now matches the sibling repositories so licence tooling finds it.
- **Original Machine Mail banner restored.** `docs/assets/machine-mail-banner.png` and the README alt text return to the pre-27-December versions; the 24-tool MCP wording, release-channel note and test change from #16 are kept.
- **Inbox v1 API — inbox resources, scoped API keys and permissions:** `inbox/api_v1.py` adds a versioned JSON API under `/api/v1/` (`docs/42-INBOX-API.md`): inbox CRUD with aliases (up to 5), main-address changes that keep the old address as an alias, display names, signatures (text ≤ 1,000 / html ≤ 4,000 characters), metadata (merge/remove/clear, 256 keys), deactivation (`deactivate_at`/`deactivated`) and `client_id` idempotent creates; bearer API keys (`Authorization: Bearer mm_<prefix>_<secret>`, SHA-256 hash at rest, secret shown once) scoped to the organization or one inbox with a whitelist permission catalog (`inbox/inboxes.py`), scope intersection (an inbox-scoped key never holds org-level permissions), opt-in `security_release`, privilege-escalation protection, expiry and revocation; message routes (list/search/get/send/reply/reply-all/forward/update labels/trash/raw/attachment download) and thread routes (list/search/get/update labels/trash, organization-wide `/threads`), with `limit`/`page_token` pagination, `before`/`after`/`labels`/`q` filters, `include_spam`/`include_blocked`/`include_unauthenticated`/`include_trash` flags and label-visibility permissions; structured errors with stable `code`, `message` and `fix` (`inbox/errors.py`); snapshot schema version 3 with forward migration `2 -> 3` (`inbox/migrations.py`) and unknown top-level snapshot keys carried through a save. The legacy console routes are unchanged.
- **Inbox v1 API — allow/block lists, spam and authentication labels:** `inbox/lists.py` adds organization and inbox-scoped allow/block lists for the `send`, `receive` and `reply` directions (address or domain entries, block wins over allow at the same scope, narrower scope wins, reply lists separate from receive lists, allow lists active as soon as they have an entry) with `/api/v1/lists/{direction}/{type}` and `/api/v1/inboxes/{inbox_id}/lists/{direction}/{type}` routes (`list_read`/`list_create`/`list_delete`); blocked inbound mail is stored labelled `blocked` and fires `message.received.blocked`, outbound mail to a blocked recipient is refused with `403 message_rejected`, and deactivated inboxes refuse send with `403 inbox_deactivated`. `inbox/spam.py` adds a heuristic spam score (lure phrases, ALL-CAPS, exclamation marks, suspicious TLDs, link count, Reply-To mismatch, authority display names, hidden HTML, dangerous attachments) that labels inbound mail `spam` and fires `message.received.spam`, malware attachment rejection (`400 message_rejected`, `550` on SMTP/MX) and an `unauthenticated` label plus `message.received.unauthenticated` event when inbound authentication fails without a DMARC reject policy; reply lists detect replies from `In-Reply-To`/`References` on the MX, SMTP and IMAP APPEND paths. Restricted system labels (`spam`, `blocked`, `unauthenticated`, `trash`) are hidden unless the key holds the matching label permission and the request passes the matching include flag; label mutations and thread-wide updates enforce the same permissions and visibility. Organization-wide `/lists/...` routes require an administrator or an organization-scoped key; v1 send/reply/forward return the store's rejection status and code (`403 message_rejected`, `403 inbox_deactivated`); `References`-only replies use the reply lists; authentication failures label only the latest message; restricted labels are hidden on every direct route unless the key holds the label permission and passes the include flag; wire listeners screen attachment metadata before storing bytes so rejected malware leaves nothing behind; lure phrases alone are capped below the spam threshold so ordinary billing wording is not spam; list reasons must be strings.
- **Inbox API lists/spam hardening:** store compose rejections now keep the store's HTTP status (malware `400 message_rejected` with `reason: virus_detected`, list and deactivation refusals `403`), and v1 API attachment uploads are validated and screened as a whole batch before any bytes are stored, so a rejected send or reply (including a mixed batch with one malicious file) leaves no attachment blob behind.
- **Inbox v1 API — security verdicts (allow/monitor/hold):** `inbox/security.py` screens every inbound message with the prompt-injection guard (`postboxd/injection_guard.py`) and the spam heuristics, recording an `allow`, `monitor` or `hold` verdict per message in the store snapshot under `security` (verdicts, release records, bounded event log). Held messages carry the restricted `held` label (hidden from default lists; visible with `security_read` plus `include_held=true`), fire `message.received.held`, and can be released only by a key holding the opt-in `security_release` permission with a required reason — recorded as `manual_override` with `released_by`/`release_reason`, removing the `held` label and appending a `security.released` event; monitored messages fire `message.received.monitored` (or the spam/unauthenticated event) and failed sender authentication upgrades an `allow` verdict to `monitor`. New routes: `GET /api/v1/inboxes/{inbox_id}/messages/{message_id}/security` (`security_read`), `POST .../security/release` (`security_release`), `POST .../security/feedback` (`security_feedback`, types `false_positive`/`false_negative`/`confirmed`), `GET /api/v1/security/events` and `GET /api/v1/inboxes/{inbox_id}/security/events` (`security_read`, `limit`/`before`/`type` filters); message views include the verdict under `security`.
- **Inbox v1 API — webhooks and typed events:** `inbox/webhooks.py` adds webhook subscriptions (`/api/v1/webhooks` CRUD with `webhook_read`/`webhook_create`/`webhook_update`/`webhook_delete`, `client_id` idempotent creates, a `whsec_` signing secret shown once, exact/`*`/prefix-wildcard event types, optional inbox scoping, up to 10 custom headers, enable/disable) and asynchronous signed delivery (`X-Machine-Mail-Id`, `X-Machine-Mail-Event`, `X-Machine-Mail-Timestamp`, `X-Machine-Mail-Signature: sha256=<hmac over "{timestamp}.{body}">`, retries with backoff, auto-disable after repeated failures, last 50 deliveries per subscription, `POST .../test`). Typed events are recorded in a bounded polling log (`GET /api/v1/events` with `type`/`inbox_id`/`before`/`after`/`limit` filters) and dispatched for `message.received` (plus `.spam`/`.blocked`/`.unauthenticated`/`.held`/`.monitored`), `message.sent`, `message.replied`, `message.labeled`, `message.deleted`, `security.held`/`.monitored`/`.released`/`.feedback`, `inbox.created`/`.updated`/`.deleted` and `api_key.created`/`.revoked`; subscriptions, deliveries and the event log persist in the store snapshot under `webhooks`. Managed headers (`Host`, `Content-Length`, `Content-Type`, `X-Machine-Mail-*`) are refused case-insensitively; destinations are resolved and loopback/private/link-local addresses refused unless `INBOX_WEBHOOK_ALLOW_PRIVATE=1`; subscribing and polling require the read permissions each event type exposes; deliveries run on a bounded worker pool (4 workers, 100 pending); mail events are attributed by direction to every relevant local inbox and persisted with the mail state they describe. Events whose payload carries restricted labels (`message.labeled`, `message.deleted`, the `.spam`/`.blocked`/`.unauthenticated`/`.held` variants) require every label read permission they represent, and ungated payloads omit restricted labels; the host is resolved once and the connection is pinned to the validated address with the original Host header and TLS server name (DNS rebinding); sent mail with local Cc/Bcc recipients also emits `message.received` for those inboxes; label and deletion events fan out to every inbox the thread belongs to; repeated deletes emit `message.deleted` once.
- **Inbox API webhooks hardening:** `message.received.*` payloads drop restricted labels the event's permission gate does not cover and withhold the body snippet when that happens (a held or spam message marked `unauthenticated` no longer leaks its labels or body); label and delete events keep fanning out to every local recipient of an inbound thread after a reply; IPv6 literal webhook hosts are bracketed in the `Host` header.
- **Inbox v1 API — drafts, scheduled sends and idempotency:** `inbox/drafts.py` adds inbox drafts (`/api/v1/inboxes/{inbox_id}/drafts` CRUD with `draft_read`/`draft_create`/`draft_update`/`draft_delete`/`draft_send`, `client_id` idempotent creates, label-permission and attachment checks) and `POST .../drafts/{draft_id}/send` which composes through the normal send path (list checks, spam/security screening, webhooks, signature), replies in-thread when `in_reply_to` names an existing message, marks the draft sent and refuses a second send with `409 conflict`; scheduled sends via `send_at` on `POST .../messages/send` (`202` with `scheduled_send_id`, `GET .../scheduled`, `GET .../scheduled/{id}`, `DELETE .../scheduled/{id}` cancel, a daemon scheduler flushing due sends with `sent`/`failed` outcomes); and request idempotency — the `Idempotency-Key` header on `POST`/`PATCH`/`DELETE` stores the first successful response for 24 hours per caller (same request replays it, a different request is `409 idempotency_conflict`, an empty header is `400 idempotency_key_empty`) and `client_id` on send/reply/forward/draft create/scheduled send replays the original result. Drafts, scheduled sends and idempotency records persist in the store snapshot under `drafts`, `scheduled` and `idempotency`.
- **Inbox API drafts/scheduled hardening:** the `Idempotency-Key` route authorization now runs before a stored response is replayed (a revoked or narrowed key cannot read cached results); draft and scheduled stores take their own lock so concurrent create/list/due calls cannot race; draft and scheduled claims are persisted before composing and the composed message carries an `origin` link, so a send interrupted mid-flight is reconciled on the next store open instead of being repeated or left `sending`.
- **Inbox API drafts/scheduled hardening (post-commit failures):** a scheduled compose that raises or reports an error after committing its message is finalized as `sent` from the message's origin link instead of `failed`, so a committed send is never recorded as failed or retried.
- **Inbox v1 API — outbound send guard:** `inbox/guard.py` evaluates every outbound send (new messages to external recipients and replies) against an organization policy with optional per-inbox overrides — kill switch (`paused` refuses with `guard_paused`), `enabled`, `max_recipients_per_message` (`recipient_limit`), `max_sends_per_hour` (`rate_ceiling`), `max_sends_per_day` (`daily_budget`) and loop detection `max_messages_per_thread_per_hour` (`hold_for_approval` with `loop_detected`) — returning the decision shape `{decision, reason, message, evidence}`; refused sends return `403 message_rejected` with `reason` and `decision`, held sends return `202` with a `hold_id` and are sent only after `POST /api/v1/guard/holds/{hold_id}/approve` (`guard_update`, guard bypassed, hold records thread/message/decided_by/reason) or rejected via `POST .../reject`. Routes: `GET`/`PATCH /api/v1/guard/policy` (`guard_read`/`guard_update`, inbox-scoped keys limited to their own inbox), `GET /api/v1/guard/holds`, `GET /api/v1/guard/holds/{hold_id}`; guard events (`guard.held`, `guard.refused`, `guard.approved`, `guard.rejected`, `guard.failed`, `guard.policy_updated`) join the event log and webhooks, and policies and holds persist in the store snapshot under `guard`. Holds are claimed atomically before approval so concurrent decisions send once, persist before the `202` is returned, keep the original folder and outbound list checks on approval, and are capped at 500 (oldest decided holds pruned; `hold_limit` refusal when every hold is pending); the organization pause is authoritative over inbox overrides; budgets count only outbound mail inside the window; policy reads canonicalize the inbox, 404 unknown inboxes and hide other inboxes from inbox-scoped keys; held drafts and scheduled sends carry `source_type`/`source_id` and move to `held` then `sent`/`draft`/`failed` with the decision; decision reasons must be strings.
- **Inbox API send guard hardening:** a held draft can no longer be deleted (`409 conflict`) and a hold whose source draft or scheduled send is missing or no longer `held` fails with `message_rejected` instead of sending; the `approving` claim is persisted before composing and the approved message carries an `origin` link to the hold, so an approval interrupted mid-flight is reconciled on the next store open (approved with its thread/message ids and source finalized, or back to `pending`), and untracked holds or `held`/`sending` sources are terminalized instead of retried.
- **Search (FTS5):** `inbox/fts.py` adds a derived SQLite FTS5 table (`threads_fts`, rebuilt from a corpus fingerprint, never part of the snapshot) with bm25 ranking and an in-memory scan fallback when FTS5 is absent; `store.search_fts()` backs `GET /api/search?q=&limit=`, which now returns ranked `results: [{id, subject, from, snippet, score}]` alongside legacy `threads`.
- **Metrics:** public `GET /metrics` returns Prometheus text (up, uptime, threads/messages/verified/quarantined/events totals, MCP tools total 24, Python info), like `/healthz`.
- **Backup and restore:** `scripts/backup_restore.py` (`backup --db --out`, `verify --archive`, `restore --archive --db [--force]`, `inspect --json`) writes deterministic `.tar.gz` archives with a manifest and SHA-256; restore verifies the archive and requires the server to be stopped before overwriting a database.
- **IMAP gateway — durable mailboxes:** persistent per-message UIDs (persisted `next_uid`, `UIDVALIDITY=3`, monotonic `UIDNEXT`, UIDs never reused); seven mailboxes in `LIST` with RFC 6154 special-use attributes (INBOX, Sent `\Sent`, Drafts `\Drafts`, Trash `\Trash`, Archive `\Archive`, Priority, Quarantine); per-message flags (`\Seen`, `\Answered`, `\Flagged`, `\Deleted`; new mail arrives UNSEEN; non-PEEK read sets `\Seen`), `STORE` (`FLAGS`/`+FLAGS`/`-FLAGS`, `.SILENT`), `EXPUNGE`, `CLOSE` (no expunge) and `APPEND` per mailbox.
- **IMAP gateway — SEARCH and IDLE:** `SEARCH`/`UID SEARCH` evaluates RFC 3501 criteria (`ALL`, `SEEN`/`UNSEEN`, `ANSWERED`/`UNANSWERED`, `FLAGGED`/`UNFLAGGED`, `DELETED`/`UNDELETED`, `DRAFT`/`UNDRAFT`, `FROM`/`TO`/`SUBJECT`/`BODY`/`TEXT`/`HEADER`, `SINCE`/`BEFORE`/`ON`, `LARGER`/`SMALLER`, `UID`, `KEYWORD`/`UNKEYWORD`, `NOT`, `OR`, groups, literals); real `IDLE` push sends `* n EXISTS` on new mail per mailbox (30-minute cap).
- **Console auth (optional):** enabled by `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`), session TTL `INBOX_CONSOLE_TTL_HOURS` (default 12); `GET /` without a session returns 401 login page; `POST /login` (form or JSON, login CSRF) sets an HMAC-signed HttpOnly SameSite=Strict cookie (Secure behind TLS/`X-Forwarded-Proto`); failed logins throttled (10 per 60 s); CSRF token meta plus `X-CSRF-Token` on cookie-authenticated mutations (signed-request API/MCP clients and webhooks exempt); `POST /logout`; `/api/events` SSE requires a session; `/healthz`, `/metrics`, manifest, service worker and icons stay public; CSP and security headers sent. Disabled by default, preserving the previous behaviour.
- **CI gates:** `scripts/check_budgets.py` (0 runtime deps, 24 MCP tools, single inline console with no external resources, startup < 2 s, import warn < 800 ms, RSS < 35 MB, loopback SMTP median < 300 ms; `--soft`/`--strict`/`--json`) and `scripts/check_docs_neutral.py` (public-doc neutrality with narrow allowlist) run in a new `gates` job in `.github/workflows/tests.yml`; see `docs/18-PACKAGING-AND-CI.md` §5.
- **Outbound relay, DKIM and JMAP (R3):** `inbox/outbound.py` adds an opt-in SMTP relay (`INBOX_OUTBOUND_RELAY`, `INBOX_OUTBOUND_FROM`, `INBOX_OUTBOUND_USER`/`INBOX_OUTBOUND_PASS`, `INBOX_OUTBOUND_TLS`), pure-stdlib RSA-SHA256 DKIM signing (relaxed/relaxed; `INBOX_DKIM_DOMAIN`/`INBOX_DKIM_SELECTOR`/`INBOX_DKIM_PRIVATE_KEY_FILE`), delivery state (`sent`/`failed`/`queued`) and a persisted outbox; MIME multipart inbound/outbound with `BODYSTRUCTURE`/`BODY[n]`; read-only JMAP subset (`inbox/jmap.py`: `/.well-known/jmap`, `Mailbox/get`, `Email/query`, `Email/get`, `Thread/get`, `Identity/get`).
- **Isolation, limits and quotas (R4):** per-user IMAP mailbox isolation for app-password identities (recipient/legacy-owner/author rules; APPEND/EXPUNGE scoping; per-user IDLE); rate limits (`INBOX_RATE_LIMIT_PER_MIN`, `INBOX_COMPOSE_PER_MIN`, `INBOX_ATTACH_PER_MIN` → 429 + `Retry-After`), thread/storage quotas (`INBOX_MAX_THREADS`, `INBOX_MAX_STORAGE_MB` → 507), `GET /api/usage`, HSTS/security headers; console FTS search + delivery pill; PWA shell `inbox-shell-v4`.
- **Inbound policy, webhook, RBAC and packaging (R5):** `inbox/inbound.py` stdlib SPF/DKIM/DMARC verification with an injectable resolver, wired into SMTP behind `INBOX_INBOUND_VERIFY=1` / `INBOX_INBOUND_STRICT` → quarantine; `inbox/notify.py` HMAC-signed new-mail webhook (`INBOX_NEW_MAIL_WEBHOOK`, `INBOX_WEBHOOK_SECRET`, retries, dedupe); MCP prompts (`check_inbox_and_reply`, `triage_thread`, `compose_new_mail`, `approve_intent`) and resources (`inbox://skill`, `inbox://help`, `inbox://taxonomy`); RBAC roles `viewer < approver < admin` (`INBOX_CONSOLE_ROLE`) and proxy/OIDC header auth (`INBOX_PROXY_AUTH`, `INBOX_TRUST_PROXY`, `X-Forwarded-User`/`X-Forwarded-Role`); packaging (`packaging/systemd`, `packaging/launchd`, `packaging/windows/install-service.ps1`, `packaging/install.sh`, `flake.nix`).
- **MX listener (R6):** `inbox/mx.py` adds an unauthenticated, receive-only SMTP MX listener (`INBOX_MX_PORT`, `INBOX_MX_HOST`, `INBOX_MX_DOMAIN`, `INBOX_MX_MAX_SIZE`, `INBOX_MX_REQUIRE_VERIFY`, `INBOX_MX_STRICT`) — local recipients only, no AUTH/relay/STARTTLS, 25 MiB cap, 100 recipients, running inbound verification and quarantine on delivery; wired into `serve` when `INBOX_MX_PORT` is set.
- **HTML sanitiser (R6):** `inbox/htmlsanitize.py` allowlist stdlib parser (`sanitize_html`, `html_to_text`) and console rendering of server-sanitised `html_safe` bodies; scripts, event handlers, styles, forms and remote images are dropped, links are limited to http/https/mailto.
- **Schema migrations (R6):** `inbox/migrations.py` (`SCHEMA_VERSION = 2`, forward 0→1→2 migrations, `schema_history`, refusal of newer snapshots) with store auto-migration on load and `scripts/migrate.py` (`--check`, `--apply`, `--backup`, `--json`).
- **IMAP K-9 fixes:** `UID SEARCH` bare sequence-set criteria now follow RFC 3501 §6.4.8 (message sequence numbers, not UIDs — fixes K-9 sync `UID SEARCH 1:<count> NOT DELETED` on sparse UIDs); `EXAMINE` replies `[READ-ONLY]`; `INBOX_IMAP_UIDVALIDITY` overrides `UIDVALIDITY` (default 3) after a UID-space reset.
- **Tests:** 1,616 test functions across 107 test modules, including `tests/test_fts_metrics.py`, `tests/test_mailgw_search_idle.py`, `tests/test_mailgw_folders_uids.py`, `tests/test_console_auth.py`, `tests/test_backup_restore.py`, `tests/test_budget_gates.py`, `tests/test_mx_listener.py`, `tests/test_htmlsanitize.py` and `tests/test_migrations.py`; the 22 affected modules (386 tests) pass on Linux (Python 3.12, 2026-12-21).

## [`v0.1.1`] - 2026-12-21

Post-release fixes and console polish on top of v0.1.0.

- **K-9 Mail (Android) verified end-to-end:** INBOX sync over Tailscale with the self-signed cert trusted as a user CA; `Sent` folder advertised (`\Sent` special-use) with mailbox-scoped `SELECT`/`STATUS`/`FETCH`/`SEARCH`/`STORE` and `APPEND Sent` (no INBOX duplicate).
- **IMAP replies:** every message is its own IMAP message/UID (chronological), so a reply appended from another device appears as a new UID in K-9; `UIDVALIDITY` bumped to 2.
- **SMTP parsing:** DATA is parsed as RFC 5322 (decoded From/To addr-spec, RFC 2047 subject, quoted-printable/base64 UTF-8 body, HTML stripped) - no envelope leakage, emoji round-trip.
- **Console:** redesigned thread view (plain mail reads clean; machine actions show the Requested action gate; Priority & routing folded); Compose to a local `@dirgha.mail` recipient delivers to INBOX (external -> Sent); Send button lock + correct folder switch; identical resubmits within 10 s deduped.
- **MCP:** new `inbox_compose` tool (24 tools total); `python -m inbox mcp --api http://127.0.0.1:8090` (or `INBOX_API_URL`) bridges MCP tools to the live server; `--db` for local mode. Rehearsed live with opencode CLI (list -> get thread -> compose reply -> new mail).
- **Demo identity:** org renamed `dirgha.mail`; identities `laptop@dirgha.mail`, `phone@dirgha.mail`, `linux@dirgha.mail`.
- **Docs:** README rewritten as a product README; DEMO_RUNBOOK, ROADMAP; 24-tool / 1,150-test counts and gateway descriptions synced.
- **Tests:** 1,150 test functions across 88 test modules.

## [`v0.1.0`] - 2026-12-21

First public release of **Machine Mail** (`postboxd` / MIMP) + **Dirgha Inbox**.
The 0.2.0–0.6.1 iterations below were pre-release iterations and are kept as history.

- **Product name:** public brand is **Machine Mail** (a Dirgha project); console stays **Dirgha Inbox**.
- **Identity & rail:** spec-conformant `did:key`, NIP-44 v2 / NIP-59 envelopes, live Nostr bridge verified over `wss://relay.primal.net` (NIP-59 gift wrap publish -> second-identity pull -> `VERIFIED_MACHINE`).
- **Agent-safe gate:** nonce-fenced untrusted text, capability-gated typed intents, postage bonds, Avatar swarm triage, Paid Inbox escrow + ranked auction.
- **Clients & agents:** 24-tool MCP server (stdio + POST /mcp), TLS IMAP/SMTP gateway with one-command `inbox k9-setup`, installable PWA with DakYak icons, monochrome dark/light console.
- **Docs & release:** README with proof above the fold, DEMO_RUNBOOK, ROADMAP, threat model, audit RFP, claim-evidence map, reproducible SBOM.
- **Tests:** 1,095 test functions across 82 test modules; CI matrix Ubuntu 3.11–3.13 + Windows 3.12 + audit gates.

## [`v0.6.1`] - 2026-12-21

- **Brand:** the public product name is now **Machine Mail** (a Dirgha project); the console
  stays **Dirgha Inbox**. UI/PWA titles updated and the service-worker cache bumped to
  `inbox-shell-v3`.

- **Inbox UI icons:** Phosphor Icons (MIT) vendored inline in `inbox/ui.py`, replacing the hand-drawn glyphs.
- **DakYak mascot PWA icons:** 192/512/maskable icons base64-embedded in `inbox/pwa.py` (the envelope generator is kept as a fallback); service-worker cache bumped to `inbox-shell-v2`.
- **`inbox k9-setup`:** one-command K-9/Thunderbird TLS setup — app password, pure-stdlib P-256 self-signed certificate, bind-probed ports with SMTP 1025 fallback, and a self-check.
- **Mobile responsive fixes:** sidebar collapsed by default at <=980px, list-first layout, no horizontal overflow at 390px.
- **Docs:** `docs/37` HTTPS + phone guide, `DEMO_RUNBOOK.md`, `ROADMAP.md`, and a README rewritten in plain language with proof above the fold.

## [`v0.6.0`] - 2026-12-20

MM track: 15 PRs merged (Nostr wire conformance, relay completeness, identity & discovery, forward secrecy + PQ seam, transport honesty, hardware enclaves, verification UX + key transparency proofs, spam policy, payments, TLS gateway + PWA, agent tooling, audit prep, release readiness) and CI repair. README rewritten in plain language. 1,000+ tests green in CI (Ubuntu 3.11-3.13, Windows 3.12, audit gates).

### — 2026-12-20 (CI health: red main tests)

- **LND REST HODL adapter**: `postboxd/abundance_escrow.py` now imports
  `urllib.request`; the missing import was swallowed by the adapter's
  fallback `except`, so a live LND backend silently degraded to
  `LND_REST_FALLBACK` instead of creating/settling the hold invoice. The
  adapter now has a focused HTTP test (`tests/test_abundance_wiring.py`).
- **Blob stream protocol**: `BlobStreamProtocol.read_get()` reads a GET
  request on the responder side; without it a responder had no way to consume
  the request before answering, leaving bytes that would be parsed as the
  next frame header. The iroh/blob roundtrip tests now complete the
  request/response exchange instead of racing a writer thread against socket
  close (the `BrokenPipeError` flake).
- **Release dry-run test**: skips with a documented reason when the build
  tooling (`build`, `setuptools`) is absent - it is not a runtime dependency,
  and CI installs it explicitly. A bare stdlib-only checkout no longer
  reports red for a missing environment.
- **Abundance mock daemon**: tolerates a client that closes after reading
  only the status line, removing the `BrokenPipeError` noise (and its
  teardown race) from the test output.

### — 2026-12-19 (MM7 hardware enclaves)

- **MM7 hardware enclaves:**
  - Factory CA fails closed: the CLI (`init`, `serve`, `join`) refuses the
    built-in demo CA unless `--dev` or `MIMP_DEV_DEMO_CA=1` is set. Silicon
    certificates now carry a validity window and bind the subject P-256 key;
    verification rejects wrong CA, expired, not-yet-valid, key-mismatch and
    bad-signature certificates with explicit reasons (`postboxd/ca.py`).
  - Hardware key backend interface with capability probes
    (`postboxd/enclave.py`, `postboxd/enclave_linux_tpm.py`): Linux TPM 2.0
    (optional, import-guarded, injectable signer, clean skip without a TPM),
    macOS Secure Enclave and Android StrongBox (probe-only, honest
    unavailable off-platform), Windows CNG, and a software fallback that is
    never labelled hardware-backed. `postbox status` prints the
    platform × backend matrix (JSON or `--format text`).
  - VC-shaped hardware attestations (`postboxd/attestation.py`): issue and
    verify over the key's public key + platform claims with injectable
    evidence; verification rejects tampered, expired, wrong-issuer and
    key-mismatched credentials, and evidence rejected by the injected
    verifier.
  - `SECURITY.md` updated to match actual behaviour (enforced vs probe-only
    vs dev-CA caveat); tests for CA negatives, probe matrix and attestation.
### — 2026-12-19 (MM9 spam/reputation relay policy)

- **Spam/reputation relay policy (MM9)**: `postboxd/relay_policy.py` adds a pre-store
  `RelayPolicy` with pluggable PoW (NIP-13 over the event id, committed target never
  trusted below the minimum), Cashu postage (honest `unavailable` without an engine),
  reputation score, per-DID event/byte quotas and rspamd/CrowdSec adapters behind
  injectable HTTP clients (sidecars only, never bundled). `AdmissionController` in
  `postboxd/ratelimit.py` adds per-DID + per-IP buckets with 429/`Retry-After`, 421 for
  banned keys and LRU-bounded tables/blocklist. The relay now runs the per-IP bucket
  before signature verification and the per-DID bucket after it, emits
  `rate-limited:`/`blocked:` OK reasons and real HTTP 429/421 on WebSocket upgrades,
  and releases quota on replaceable-event replacement.
- Deterministic structured fuzz (`tests/test_spam_policy_fuzz.py`): 100,000 policy
  mutations + 20,000 adapter payloads + 20,000 admission ops, no crash, bounded tables.
- Docs: `docs/31-SPAM-POLICY-REPUTATION.md`; `docs/20` status/roadmap updated.
### — 2026-12-19 (MM13 audit prep & hardening)

- Threat model (`docs/31-THREAT-MODEL.md`) covering keys, relay, storage, network transports, enclaves, payments and build/supply chain; every STRIDE row has a mitigation/test or an explicit accepted risk.
- `SECURITY.md` rewritten to match actual behaviour (signed-request auth opt-in, SSE exemption, gateway login/TLS posture, demo CA, group-epoch ratchet vs RFC 9420 MLS, enclave coverage, at-rest key, webhook/rate-limit/key-transparency/UCAN scope, no independent audit).
- Claim-to-evidence map (`docs/claim-evidence-map.tsv`, 39 claims: 22 mapped, 15 partial, 2 gaps) and `scripts/check_claim_map.py`; checker now validates source files, claim text and evidence references, with negative tests. README claims tightened (23-tool MCP count, NIP-59 encoding caveat, hardware-backed did:key scope, gateway/paid-inbox limits).
- Audit scope template (`docs/32-AUDIT-RFP.md`) with three empty quote-request placeholders (no quotes requested/received; no audit performed).
- Reproducible build check (`scripts/repro_build.py`, `docs/34-REPRODUCIBLE-BUILDS.md`): wheel is byte-identical under `SOURCE_DATE_EPOCH`; raw sdist non-determinism documented with a normalized payload digest gate.
- Deterministic CycloneDX 1.5 SBOM (`scripts/make_sbom.py`, committed sample `docs/sbom.cdx.json`), license scan gate (0 runtime deps, 0 copyleft runtime), package metadata gate (`scripts/check_metadata.py`) and offline isolated-venv wheel install smoke (`scripts/package_smoke.py`).
- CI (`.github/workflows/tests.yml`): unit-test matrix Python 3.11-3.13 on Linux + 3.12 on Windows plus an `audit-gates` job on Linux and Windows running the claim map, license, metadata, SBOM, reproducibility and package-smoke gates.
- Tests: `tests/test_audit_hardening.py` for claim map, license gate, metadata/SBOM, reproducibility compare and package smoke.

### — 2026-12-19 (MM6 transport truth)

- **Transport capability registry** (`postboxd/transport_registry.py`): every bearer declares availability plus an honesty label (`real` / `simulated` / `mock` / `unavailable`) and a licence boundary (`permissive` / `injectable-only` / `not-bundled`). Exposed as `postbox transports [--json] [--blossom-url URL]`; docs and UIs read the same matrix instead of over-claiming.
- **Transport adapters** (`postboxd/transport_adapters.py`, stdlib only):
  - `BlossomBlobAdapter` — HTTP BUD-01 upload/download; every download is verified against its SHA-256 content address before it is returned.
  - `ReticulumSidecarAdapter` — JSON-lines request/response protocol over an injected sidecar transport; unsolicited events are queued, the sidecar is never imported.
  - `MeshtasticAdapter` — thin length-prefixed JSON client over an injected serial/TCP boundary; the vendor client is never imported.
  - `BLECourier` — store-and-forward over an injected GATT boundary with fragment reassembly, duplicate suppression, TTL expiry and spray-and-wait copy budgets.
- **Licence boundary doc** (`docs/31-TRANSPORT-LICENSE-BOUNDARY.md`): per-transport dependency licence status and what ships vs. what stays optional/external.
- **Tests** (`tests/test_transport_truth.py`, 63 tests): registry honesty labels, Blossom hash verification, mock Reticulum sidecar, mock Meshtastic device, BLE courier dedupe/TTL/fragmentation, clean skips (iroh extra, real device, real sidecar) and CLI output.
- **Fixed** a pre-existing socketpair race in `tests/test_iroh_blobs.py` (sender closed the stream before the receiver wrote its GET request).
- No new runtime dependencies; no third-party transport code bundled.

### — 2026-12-19 (relay completeness)

- **Relay completeness (`postboxd/nostr_relay.py`, `postboxd/nostr_ws_client.py`):**
  - NIP-11 relay information document over HTTP `GET` (`Accept: application/nostr+json`) on the relay port.
  - NIP-42 `AUTH` challenge + signed `kind: 22242` verification, per-connection auth state, `require_auth` / `auth_required_kinds` gates, and `auth_policy(event, auth_pubkey)` hook.
  - NIP-45 `COUNT` over TCP and WebSocket; client `count(...)` helpers.
  - NIP-09 `kind: 5` author-scoped deletion (`e` / `a` tags) with persisted tombstones.
  - NIP-40 `expiration` tag enforcement on ingest and query with lazy purge.
  - Live subscriptions after `EOSE` with deduplicated snapshot/live delivery.
  - NIP-01 kind ranges: replaceable (`0`, `3`, `10000-19999`), addressable (`30000-39999`), ephemeral (`20000-29999`, pushed live but never stored).
  - NIP-65 `kind: 10002` relay-list parse/build/query helpers and replaceable storage.
  - Optional NIP-86 management JSON-RPC over HTTP `POST` (token/Basic auth; bans, allows, stats) and optional NIP-77 `NEG-OPEN` hook surface (full negentropy not implemented).
  - Optional SQLite persistence (`db_path` / `postbox serve --relay-db`) for events, tombstones, and admin entries.
- **Docs:** `docs/01-PROTOCOL-SPEC-MIMP.md`, `docs/08-NIP-MIMP-SPEC.md`, and new `docs/31-NOSTR-RELAY.md`.
- **Tests:** `tests/test_nostr_relay_mm2.py` (20 tests covering NIP-11/42/45/09/40/65/86, live subs, kind ranges, persistence).

### — 2026-12-19

- Release readiness: a release checklist (version bump, changelog cut,
  build/sign, SBOM, test matrix, PyPI trusted publisher, announcement, rollback)
  and `scripts/release-dry-run.py` - validates version consistency, builds
  sdist+wheel, installs the wheel into a throwaway venv, smokes both entry
  points, proves the CycloneDX SBOM is reproducible and prints the upload plan
  while performing zero uploads or network calls (`tests/test_release_dry_run.py`
  blocks sockets in every child process to prove it).
### — MM10 mobile/desktop clients

- IMAP/SMTP gateway: STARTTLS (default) or implicit TLS; cleartext credentials refused by default (`--allow-cleartext-mailgw` is a dev-only opt-in). SASL PLAIN/LOGIN accepted over TLS only; IMAP `IDLE`/`APPEND` supported.
- Per-device app passwords (`inbox/mailauth.py`): PBKDF2-HMAC-SHA256 hashes with per-password salt, scopes (`imap`/`smtp`), expiry and revoke, failure counting with lockout. Managed via `python -m inbox app-password create|list|revoke` and persisted in the Inbox SQLite DB.
- PWA assets (`inbox/pwa.py`): manifest, deterministic PNG icons, service worker with an explicit offline boundary (app shell cached; `/api/*` and non-GET requests never cached).
- Docs: `docs/29-ANDROID-AND-EXTERNAL-MAIL.md` rewritten (client settings, PWA/iOS notes, protocol-level test honesty), deterministic settings-card HTML, and docs/24, docs/30, README, SECURITY updated.
- Tests: `test_mailauth.py`, `test_mailgw_tls_auth.py`, `test_pwa_manifest.py`; `test_inbox_mailgw.py` moved to TLS.
### — 2026-12-19 (MM8 verification UX & key transparency)

### Added
- RFC 9162 consistency proofs in `postboxd/keytransparency.py`: `consistency_proof()` generation and offline `verify_consistency()` verification (exhaustively tested for every prefix pair up to 17 leaves, plus tamper cases).
- Witness cosignature mock (`Witness`, `verify_witness_cosignature`, `verify_witnessed_head`, `witness_signing_hash`): the witness signs the tree head and refuses unsigned, stale and forked heads; the verifier rejects heads without a valid witness cosignature and can enforce a max age.
- Public log mirror as JSONL (`export_mirror_jsonl` / `import_mirror_jsonl`) with tamper detection: header size/root, entry sequence continuity, checkpoint prefix roots, checkpoint prev-hash chain and optional log signatures are re-verified on import.
- Minimal Verifiable Credentials checks (`postboxd/verifiable_credentials.py`): `did:key` issuers, BIP-340 proofs over a domain-separated canonical form, expiry, trust lists, chain verification and a display helper.
- Autocrypt ↔ key-transparency cross-check (`postboxd/verification.py`): match/mismatch/unverified with explicit flags; key-transparency entries may carry an optional `pgp_fingerprint`.
- Verification UX vocabulary: four badge states (`verified`/`failed`/`unverified`/`stale`), each with a word, an icon and an `aria_label` (never colour-only).
- Inbox key-change quarantine: sender keys are pinned, a changed key is staged for review with a split view of the old vs new key and explicit keep/accept decisions (`inbox/verification.py`, `GET /api/verification`, `POST /api/verification/observe`, `POST /api/verification/decide`), persisted with the inbox snapshot.
- Static render fixture `docs/screenshots/mm8-verification.html` plus headless-Chromium captures of the fixture (`mm8-verification.png`) and of the live inbox quarantine split view (`mm8-inbox-quarantine.png`); an interactive walkthrough remains manual (`docs/31-VERIFICATION-UX.md`).
- Docs: `docs/31-VERIFICATION-UX.md`; `docs/21-SENDER-VERIFICATION.md` roadmap updated.

### Changed
- Inbox thread JSON includes a `verification` view and a pending key change surfaces the thread as `input-required`.
### — 2026-12-19 (payments: Cashu wallet client, settlement receipts)

- **Cashu wallet-shaped client** (`postboxd/payments/cashu_wallet.py`): mint quote/mint, send/receive, swap and check-state over an injectable HTTP transport; real BDHKE blind/unblind over the repo's secp256k1; NUT-12 DLEQ verification when the mint provides it, otherwise an explicit `keyset-only` limited level; V3 `cashuA` token encode/decode (V4 `cashuB` rejected explicitly); local replay plus mint `SPENT`/`PENDING` double-spend handling; in-memory `DryRunMintTransport` for offline runs.
- **Abundance HODL settlement adapter** (`postboxd/payments/settlement.py`): maps create/settle onto the existing daemon client; testnet by default; mainnet refused unless explicitly allowed and then warns loudly; idempotent `settle` (replay returns the same receipt, no second backend call; key/order reuse conflicts); dry-run backend.
- **Signed settlement receipts**: canonical JSON + from-spec Ed25519 (`postboxd/payments/ed25519.py`, RFC 8032 vectors); verify and tamper detection; carries order id, amount, unit, mint, network, payment hash and preimage hash (never the preimage).
- **Dry-run mode**: `python -m postboxd.payments` runs the full Cashu + settlement flow against in-memory fakes and prints the plan with zero network calls; `tests/test_postage_live.py` is the opt-in live testnet check (skipped by default); `docs/31-PAYMENTS-AND-SETTLEMENT.md` documents the live testnet checklist.
### — 2026-12-19 (MM5 forward secrecy + PQ spike)

### Added
- **Double Ratchet conformance vectors** (`tests/vectors/double_ratchet_v1.json`, `tests/test_ratchet_vectors.py`): pinned 12-step transcript covering bidirectional DH ratchets, an out-of-order message served from a skipped key, counters and skipped-key state, checked against a spec-literal reference model. Provenance: constructed from the public Double Ratchet specification (no official vector file is vendored); not an external conformance claim.
- **Ratchet property tests** (`tests/test_ratchet_properties.py`): no chain/message-key reuse, randomized out-of-order delivery, forward secrecy of consumed envelopes, serialization round-trips and skip/store bounds.
- **State-compromise tests** (`tests/test_ratchet_security.py`): a compromise at time T cannot read consumed past messages; it can follow the current chain; the session heals after the next DH ratchet; the bounded skipped-key caveat is asserted explicitly.
- **NIP-17 kind-14 over NIP-59** ratcheted round-trip test in `tests/test_ratchet_integration.py`.
- **PQ KEM spike** (`postboxd/pq_kem.py`, `tests/test_pq_kem.py`): X-Wing/ML-KEM-768 interface with pinned sizes, fail-closed `KemUnavailable`, the X-Wing combiner, a provider seam and a vector-check entry point. No PQ claim: the stdlib-only core has no ML-KEM.
- `docs/31-FORWARD-SECRECY-AND-PQ.md`: FS/PCS semantics, state-compromise matrix, vector provenance, PQ threat model, sizes and migration path.

### Changed
- `postboxd/ratchet.py`: deterministic DH injection seam for vectors (`dh_key_factory`, default CSPRNG) and `from_dict` now rejects state whose `dh_pub` does not match `dh_priv`.
### — 2026-12-19 (PAY3 Abundance adapter hardening)

- Added `postboxd/abundance_backend.py`: `AbundanceBackend` HTTP adapter with
  Bearer/API-key auth + `X-CSRF-Token`/double-submit cookie headers, `/api/health`
  readiness probe, timeout handling, idempotency-key retry-safe `authorize_spend`,
  fail-closed reason mapping (`INSUFFICIENT_BALANCE`, `POLICY_DENIED`,
  `CSRF_TOKEN_INVALID`, `TIMEOUT`, ...), and AP2 `ap2/0.2` mandate issue/verify
  with a fixture/mock provider (fixture HMAC is test-only, not EIP-712).
- Fixed `AbundanceHodlClient` (legacy name, tUSD8 escrow API): sends auth/CSRF
  headers, uses `create_tusd8_escrow` / `advance_tusd8_escrow` with legacy aliases,
  and labels the daemon escrow as tUSD8 rather than Lightning HODL.
- Paid Inbox `AbundanceRail`: idempotent `hold` per `bid_id` with
  `Idempotency-Key`, once-only terminal capture/release/slash, persisted escrow-id
  mapping in the SQLite snapshot and restore on reopen; store returns 402 with
  `reason_code`/`reason` on rail denial without moving balances.
- Removed synthetic `lnbc…` bolt11 invoices from `AbundanceEscrowEngine`; a
  Lightning HODL invoice is only reported from a real LND REST response.
- Tests: `tests/test_abundance_backend.py` mock daemon enforces auth/CSRF (401
  without headers, 403 without CSRF), replay/duplicate bid idempotency, balance/
  policy denial without debit, timeout mapping, AP2 fixture vectors and escrow-id
  persistence; updated `tests/test_abundance_wiring.py` labels.
- Docs: `docs/26-PAID-INBOX.md` (Abundance rail).
### — 2026-12-19 (MM3 identity & discovery)

- NIP-05 resolver (`postboxd/discovery.py`): `name@domain` / `_@domain`, injectable HTTPS fetcher, redirect rejection, lowercase-hex pubkey validation, optional relay hints, TTL cache, typed error taxonomy.
- `did:web` resolver: `.well-known/did.json` and path/port URL mapping, document `id` binding, `verificationMethod` key extraction (multibase/base58/hex/JWK), TTL cache, honest encoding-only key validation.
- NIP-19 bech32 (`postboxd/nip19.py`): `npub`/`nsec`/`note`/`nprofile`/`nevent`/`naddr` with spec vectors, TLV validation and rejection cases.
- Relay-list bridge (`postboxd/relay_list.py`): kind 10051 ↔ NIP-65 kind 10002 parse/build/sign/publish helpers, legacy `relay`/`tcp://` normalisation, outbox/source/mention relay selection.
- Address book (`postboxd/address_book.py`): SQLite contacts (pubkey/DID, relays, labels, name/NIP-05) with CRUD, validation, duplicate checks and persisted self relays.
- QR onboarding (`postboxd/onboarding.py`): `mimp://onboard?...` payload encode/parse round-trip and SVG QR rendering; QR encoder extended to versions 1–10 (raises instead of truncating oversized payloads).
- CLI: `postbox status` (DIDs/npub/relays/contacts/honest limits, human + `--json`) and `postbox onboard` (URI/payload/QR SVG); docs/31 added; 66 new offline tests.
### — 2026-12-19 (NIP-59/NIP-17 wire conformance)

### Fixed
- **NIP-59 wire format:** `kind:13` Seal and `kind:1059` Gift-Wrap `content` are now the bare NIP-44 v2 base64 ciphertext string (per NIP-59) instead of a JSON envelope. Legacy JSON-envelope wraps (`{"v":"2","payload":"..."}`) are still detected and decrypted on read for backward compatibility. Canonical NIP-01 ids and BIP-340 signatures are enforced on Seal/Wrap layers, Seal tags must be empty, and the Seal signer must equal the rumor `pubkey`.

### Added
- **NIP-17 private direct messages** (`postboxd/nip17.py`, `HardwareEnclaveHAL` helpers): kind-14 chat and kind-15 file rumors inside the NIP-59 gift-wrap flow, per-recipient wraps plus optional sender copy, room/thread grouping (`e` reply tags, `subject`), and no outer metadata leak.
- **Inbox/relay wiring:** `inbox/bridge.py` maps kind-14/15 rumors to `nip17.chat.v1`/`nip17.file.v1` messages; `InboxStore.import_mimp_rumor` appends replies to the parent thread; `NostrInboxBridge.publish_nip17_message` publishes recipient + sender wraps.
- **Relay validation:** `postboxd/nostr_relay.py` validates lowercase hex fields, tag shape, non-negative timestamps, and rejects bare `kind:13/14/15/1401/1402/1403` inner events.
- **Tests & interop fixtures:** `tests/test_nip59_nip17.py`, `tests/fixtures/nip59_nip17_interop.json` (published NIP-59 example + deterministic NIP-17 kind-14/15 vectors), and offline `scripts/nip44_interop_check.py` (independent stdlib NIP-44 reference decrypts MM wraps and vice versa). `docs/31-KIND-REGISTRY.md` added and kind docs updated.
## [`v0.5.0`] — 2026-12-19

- Signed-request auth (`inbox/auth.py`, NIP-98-style kind 27235 events, BIP-340, replay cache, roles viewer/approver/admin; enabled by `INBOX_AUTH_KEYS`; webhooks and SSE exempt).
- Live Nostr rail bridge (`inbox/nostr_sync.py`: pull kind-1059 gift wraps from public relays into threads, publish threads back; `python -m inbox nostr-sync`).
- Zero-cost deployment kit (`Dockerfile`, `docker-compose.yml`, `docs/30-FREE-DEPLOYMENT.md`).
- Key transparency log (`postboxd/keytransparency.py`: Merkle inclusion proofs, signed checkpoints, split-view detection).
- Paper v0.5.

### — 2026-12-19 (MM11 agent tooling)

- Tool scopes (`postboxd/tool_scopes.py`): UCAN-style signed, expiring, attenuable capabilities for MCP tool calls; tool-only policy (no wildcard resource/intent), trusted-root chain, caller binding, deny by default. `InboxMCPServer` enforces a scope per call and filters `tools/list`; 12 tests including escalation attempts.
- A2A Agent Card (`postboxd/a2a_card.py`): spec-shaped A2A v1.0 card with skills and UCAN Bearer security, served at `/.well-known/agent-card.json` (`application/a2a+json`); dependency-free conformance validator + endpoint tests.
- ACP bridge (`postboxd/acp_bridge.py`): agent-side `initialize` / `session/new` / `session/prompt` / `session/cancel` over an injectable transport, with 1 MiB message bound, session cap, prompt validation and injectable-clock request timeouts.
- Signed tool receipts (`postboxd/tool_receipts.py`, `postboxd/ed25519.py`): canonical JSON + Ed25519 receipts for tool invocations, verify/tamper tests, attached at `result._meta.receipt` when an `InboxMCPServer` has an issuer.
- Prompt-injection guard (`postboxd/injection_guard.py`): normalization (NFKC, zero-width/bidi strip, homoglyph fold, HTML unescape), bounded base64/hex/percent/data-URI rescanning, hidden-text detection; 114-case corpus (`tests/fixtures/prompt_injection_corpus.json`) blocked 114/114, benign controls clean, fuzzed.
- Docs: `31-AGENT-TOOLING.md`.

## [`v0.4.1`] — 2026-12-19

- Replay-safe fiat/x402 settlement (idempotent mark_paid/mark_settled), shared ledger for ledger-settled rails, fixed-price auto-capture on webhook settlement, `POST /api/x402/settle`.
- Inbox HTTP rate limiting (per-IP token bucket, 429), `/healthz`, `/api/metrics`, MCP over HTTP (`POST /mcp`, 23 tools), MIMP import (`/api/import` + `inbox_import_rumor`).
- Full thread view, search operators, demo URL params, IMAP/SMTP gateway idle timeout, fuzz tests (460 total).

## [`v0.4.0`] — 2026-12-19

- **Inbox console (Gmail-style)**: monochrome polished UI (Apple/Gemini-like), folders (Inbox, Priority, Starred, Needs review, Quarantined, Sent, Archive, Trash), search, labels, stars, archive, trash, undo-send, reply threading, attachments, bulk actions, SSE live updates, light/dark theme, responsive drawer, reduced-motion + focus rings, compose modal a11y.
- **Agents**: 22-tool MCP stdio server, shared taxonomy, untrusted-text fencing, task states, Avatar teammates + bounded swarm triage, Avatar budgets.
- **Paid Inbox**: recipient price policies, fixed price + GSP-style auctions, escrow rails (ledger, Cashu bonds, Abundance HODL, Stripe/Razorpay/Lemon Squeezy/Paddle webhooks, x402), earnings + withdraw receipts, webhook endpoint.
- **Persistence & attachments**: SQLite WAL snapshot persistence (`--db`), content-addressed SHA-256 attachments (8 MiB cap).
- **Mail gateway**: IMAP4rev1 + SMTP gateway (ports 1143/1025) for standard clients (K-9 Mail, Thunderbird).
- Docs: `24`–`29` (Inbox, avatars/MCP, paid inbox, audit prep, demo script, Android/external mail).

## [`v0.3.0`] — 2026-12-19

- **Inbox console (`inbox/`)**: zero-dependency web app for reviewing machine mail — trust badges, quarantined display plane, capability-gated typed intents, Approve / Reject / Slash with bond refund/slash accounting, deterministic triage engine (`inbox/triage.py`), MIMP bridge (`inbox/bridge.py`), 19 tests.
- **L0 rate limiting**: token-bucket limiter wired into SMTP, IMAP, JMAP and relay servers (`postboxd/ratelimit.py`).
- **L2 Hashcash gate**: adaptive one-time PoW challenges (`postboxd/pow_gate.py`, ported from active_hashcash MIT) + relay `policy` hook.
- Docs: `20` spam/DDoS, `21` sender verification, `23` public infrastructure, `24` Inbox.

## [`v0.2.0`] — 2026-12-19 (pre-audit research release)

First public-ready release: aggregates the entries below (security hardening,
NIP-44 v2 conformance, spec-conformant `did:key`, canonical NIP-01 ids,
Double Ratchet, refundable postage bonds, Abundance HODL wiring, UCAN
signature verification, MIME interop, transport abstraction, cross-platform
P-256 signer) plus the claims/naming cleanup. Not audited; see `SECURITY.md`.
The previous `v1.0.0` label was a prototype milestone and is intentionally
re-numbered to `0.x` until an external review.

All notable architectural, cryptographic, protocol, and commercial clearinghouse milestones in this repository are tracked in this file.

---

### — 2026-12-19 (naming & claims cleanup)

### Changed (documentation and UI text only — no behavioural change)
- **Group construction named accurately:** the group ratchet is `GroupEpochRatchet` — an HKDF/SHA-256 epoch-key ratchet modelled on MLS semantics, **not RFC 9420 MLS**. Public class/table names such as `MLSTeamInbox` are retained for API stability, and legacy wire labels (`MLS_PRIVATE_MESSAGE`, `MLS_BROADCAST_DELIVERED`) are unchanged for compatibility. Remaining "MLS" mentions in docs are either clearly labelled interoperability/roadmap references (Marmot, OpenMLS, RFC 9420) or removed.
- **Identity and economics spec:** `docs/01-PROTOCOL-SPEC-MIMP.md` now specifies W3C `did:key` + hardware P-256 as the primary identity and a token-free economics model (PoW / Cashu postage); `peaq` / Machine RWA is documented as an OPTIONAL adapter, not a core dependency.
- **Transport claims labelled:** README and docs now state that BLE/LoRa are Python framing models (no radio drivers) and `iroh://` points at a local content-addressed store (Iroh streams are roadmap).
- **Code docstrings/UI text:** `teams.py`, `crypto_hal.py`, `web_console.py`, `qr_onboarding.py`, `nostr_relay.py`, and `cli.py` no longer call this project's construction "MLS". Full suite (129 tests) stays green.

---

### — 2026-12-19 (pre-publication hardening)

### Security fixes
- **Loopback-by-default CLI:** `postbox serve` previously bound the JMAP/webmail server to `0.0.0.0` while SMTP/IMAP/relay were loopback-only. All servers now bind `--host` (default `127.0.0.1`); non-loopback binds print a warning.
- **TLS verification on by default:** `LNDRestHodlAdapter` used an unverified SSL context for all HTTPS calls. Verification is now the default; `POSTBOX_ALLOW_INSECURE_TLS=1` or `verify_tls=False` opts out explicitly for local dev.
- **Demo factory CA labelled:** the built-in factory-CA root secret now reports `FACTORY_CA_IS_DEMO` and can be replaced via `MIMP_FACTORY_CA_SECRET_HEX`. See `SECURITY.md`.

### Added
- Dual licence files (`LICENSE-MIT`, `LICENSE-APACHE`), `SECURITY.md`, `CONTRIBUTING.md`, GitHub Actions test workflow (Python 3.11–3.13), and regression tests in `tests/test_security_defaults.py` (suite now 43 tests).
- **Spec-conformant `did:key`:** replaced the home-grown `did:key:z6Mk<hex-truncated>` format with real w3c-ccg encoding (multicodec varint + compressed pubkey + base58btc) for secp256k1 (`zQ3sh…`, `0xe7`) and P-256 (`zDn…`, `0x1200`), verified against the generator-point test vector (`tests/test_did_key.py`). `HardwareEnclaveHAL` now also exposes `p256_did_key`. Pre-release breaking change: previously persisted demo state under old-style DIDs must be re-provisioned.
- Commercial/DePIN reference engines are now lazy package exports; `import postboxd` no longer pulls `commercial_cloud`/`machine_economy_depin`.
- README rewritten to distinguish implemented / modelled / roadmap functionality.

---

## [`v1.0.0`] — 2026-11-09 (Mature Product Release — **29/29 End-to-End Integration Tests Passing**)

### Added
- **Opt-In Zero-Trust & Machine Privacy Profiles (`postboxd/crypto_hal.py`, `postboxd/teams.py`, `POST /api/v1/privacy/configure`):**
  - Supports three selectable machine privacy modes: `PUBLIC_VERIFIED`, `STEALTH_BLINDED`, and `AIRGAPPED_ZERO_TRUST`.
  - **Unlinkable `ZK-BLINDED:<HW>` Hardware Enclave Class Attestation:** Derives a one-time blinded P-256 scalar per message proving genuine hardware enclave origin (`TPM2.0`, `ATECC608B`, `StrongBox`) without exposing the machine's static public key or factory serial number.
  - **Ratcheted Blinded Queue Routing (`["q", <blinded_tag>]`) & Fixed Power-of-Two Bucket Padding (`4096 B`):** Prevents untrusted relays from correlating recipient inboxes or inferring command types from ciphertext size.
  - **Strict Zero-Trust UCAN Gate (`zero_trust_strict_ucan=True`):** Drops 100% of cold-contact mail at Stage 2 unless the sender holds a cryptographically signed `UCAN` capability.
- **Live `BuckyDaemonHttpClient` Bridge to `Dirgha-AI/abundance-protocol` (`postboxd/abundance_escrow.py`):**
  - Connects `postboxd` directly to `@dirgha/abundance-protocol`'s `BuckyDaemon` Hono HTTP server (`POST /api/tasks`, `GET /api/nodes`, `POST /api/governance`, `GET /api/health`).
- **Drop-In Agent Email SDK (`postboxd/agent_email_sdk.py`):**
  - The client (`inboxes.create`, `inboxes.list`, `messages.send`, `messages.reply`, `messages.search`, `threads.get`, `threads.list`, `webhooks.register`) provides 1-line migration from centralized cloud agent-email wrappers at `$0` marginal M2M cost.
  - **`WebhookRegistry`:** Real-time HTTP `POST` webhook push signed by the recipient node's `NIST P-256` Hardware Enclave (`X-MIMP-Webhook-P256-Sig`).
  - **`AttachmentStructuredExtractor`:** Deterministic, zero-LLM-token sandboxed parser converting CSV tables, SARIF 2.1.0 security reports, JSON payloads, and key-value telemetry into compact Markdown tables + JSON inside the `QUARANTINED_DISPLAY_ONLY` plane (~80% token savings).
  - **Cryptographic Agent Identity Cards (`GET /.well-known/mimp-agent.json`):** Publishes device `did:key`, `NIST P-256` X.509 silicon certificate, public `*.mimp.to` alias, supported intents, satoshi task pricing, and live `TrustGrid` safety score.
- **SQLite `FTS5` Full-Text & Ranked Semantic Thread Search (`postboxd/storage.py`):**
  - Added automatic `messages_fts` `FTS5` virtual table indexing and `search_messages(query, box, limit)` exposed via `GET /api/v1/search`, the Webmail UI search bar, and MCP tool `postbox_search_messages`.
- **Bitchat v2.0 Bluetooth Low Energy (`BLE`) 7-Hop Mesh & Courier Bridge (`postboxd/bitchat_ble_bridge.py`):**
  - `<= 500-byte` BLE GATT MTU fragmentation & reassembly with a 94-byte binary header (`MAGIC="BC" || VER=2 || TTL<=7 || FRAG_IDX || FRAG_TOTAL || PKT_ID[8B] || DEST_ID[8B] || SRC_ID[8B] || P256_SIG[64B]`).
  - 2048-bit 3-hash Bloom filter gossip deduplication and 7-hop controlled proximity flooding.
  - **Spray-and-Wait Opportunistic Courier Spool (`copy_budget=3`):** Caches fragments when a destination machine is out of radio range and flushes automatically upon Bluetooth proximity encounter (`POST /api/v1/bitchat/courier_sync`).
- **Public `TrustGrid` Safety Score, Gmail `RETVec` & Proton `PrivacyShield` (`postboxd/reputation_ledger.py`):**
  - `GmailSecurityGuard`: Detects and strips invisible Unicode tag smuggling (`U+200B..U+200F`, `U+202A..U+202E`, `U+E0000..U+E007F`), Cyrillic/Greek homoglyph spoofing, and clusters bulk campaigns via 64-bit locality-sensitive `SimHash` (Hamming distance $\le 6$).
  - `ProtonPrivacyShield` & `KeyTransparencyDirectory`: Strips 1x1 spy pixels and URL tracking parameters (`utm_*`, `fbclid`, `gclid`), manages burnable stealth aliases (`alias-xxxx@<org>.mimp`), and maintains an append-only Key Transparency (`KT`) Merkle directory.
  - `PublicTrustGridLedger`: Instant baseline silicon score (`600` for hardware-attested vs. `350` for unattested), 7-category semantic + programmatic classification, and signed `kind: 1984` Cryptographic Slash Attestations.
- **For-Profit Commercial Clearinghouse & OEM Root CA Reference Engine (`postboxd/commercial_cloud.py`):**
  - `CommercialTrustGridCloud`: Instant zero-DNS `<handle>.<org>@mimp.to` public bridge alias allocation, OEM `PLATINUM_SILICON` factory X.509 enrollment (`850/1000` score), enterprise USD-to-Cashu `NUT-07` postage minting, **85% Victim / 15% Clearinghouse** spam-slash settlement, and signed **EU-CRA / SOC2** WORM compliance bundle export (`POST /api/v1/commercial/compliance_bundle`).
- **Hardware Scaling Architecture (`docs/10-HARDWARE-SCALING-AND-LOCAL-LLM-ARCHITECTURE.md`):**
  - Documented the hardware scaling matrix and local small-LLM design.

---

## [`v0.9.0`] — 2026-11-08 (Local Small-LLM Split-Plane Router & Blossom / Cashu Mint Adapters — **22/22 Tests**)

### Added
- **`LocalLLMAgentBridge` (`postboxd/local_llm_agent.py`):**
  - Automatic RAM-aware model selection (`recommend_local_model_for_ram`) across 10 ultra-small 2026 agentic models (`FunctionGemma-270M`, `LFM2-350M`, `SmolLM2-360M`, `Hammer2.1-0.5B`, `Qwen3-0.6B`, `Granite-3.1-MoE-1B`, `Gemma3-1B`, `Qwen3-1.7B`, `Phi-4-mini-3.8B`, `Qwen3-4B`).
  - Strict separation between zero-token `PROGRAMMATIC_DETERMINISTIC` emails and `AGENTIC_LOCAL_LLM` proposals clamped by `PhysicsClamp` prior to enclave signing.
- **Blossom HTTP (`BUD-01`) Server/Client & Cashu `NUT-07` HTTP Mint Adapter (`postboxd/storage.py`, `postboxd/firewall.py`):**
  - Out-of-band encrypted blob upload (`PUT /upload`) and verified remote pull (`GET /blossom/<hash>`).
  - Live Cashu Mint state verification (`POST /v1/checkstate`).

---

## [`v0.8.0`] — 2026-11-07 (Production Daemon, `Abundance` HODL Escrow & Zero-Shared-Memory Sync — **20/20 Tests**)

### Added
- **`AbundanceEscrowEngine` (`postboxd/abundance_escrow.py`):**
  - Native `@dirgha/abundance-protocol` Bitcoin Lightning HODL Invoice escrow (`payment_hash = SHA256(preimage)`) + LND REST v2 adapter (`/v2/invoices/hodl`, `/v2/invoices/settle`) settling **70% Worker / 20% Protocol / 10% Treasury** upon dual-curve (`P-256` + `BIP-340`) `kind: 1402` execution receipts.
- **Real Mathematical `secp256k1` (`BIP-340` Schnorr + ECDH) & `NIST P-256` (`postboxd/crypto_hal.py`, `postboxd/win_tpm_enclave.py`):**
  - Pure-Python Jacobian curve arithmetic + live Windows CNG (`bcrypt.dll`) hardware P-256 signing.
- **Zero-Shared-Memory Nostr Relay Sync (`postboxd/nostr_relay.py`, `postboxd/nostr_ws_client.py`):**
  - Dual TCP + RFC 6455 WebSocket NIP-01 relay (`:7777`), background `RelaySyncDaemon`, and cross-machine `blob_payload` attachment replication.
- **Bidirectional Legacy SMTP Gateway (`postboxd/legacy_smtp_gateway.py`), QR Invite Onboarding (`postboxd/qr_onboarding.py`), and Reticulum/LXMF 98B LoRa Bridge (`postboxd/lora_lxmf_bridge.py`).**

---

## [`v0.1.0`] — 2026-11-05 (Initial Protocol Core & Loopback Bridges — **5/5 Full-Stack Tests**)

### Added
- Core `NIP-MIMP` event kinds (`1401`, `1402`, `1403`, `10051`), `CaMeLFirewall`, `PhysicsClamp`, `UCANEngine`, `PowStampEngine`, `CashuPostageEngine`, `ServerlessOrgMesh` (`BROADCAST`, `ANYCAST_QUEUE`, `QUORUM_GATE`, `ESCORT_AUDIT`), and local `127.0.0.1` `SMTP`, `IMAP4rev1`, `JMAP`, and `MCP` bridges.
