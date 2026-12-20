# ROADMAP — Machine Mail / Dirgha Inbox

**Status:** pre-audit research release (`v0.6.x`). This document is a plan only.
**Phase 2 freeze:** no refactors to core protocol, crypto, or payment code until the
hackathon demo video is recorded. Everything below is sequenced after that.

**Guiding constraints (do not break):**

- Zero runtime dependencies by default (Python 3.11+ stdlib only); heavy or native
  components are optional extras, lazy-imported, with a documented fallback.
- Monochrome console, WCAG AA contrast, no emoji in UI chrome.
- Licence `MIT OR Apache-2.0`; author/committer `Salik Shah`.
- Every milestone ships with tests and a claim-evidence entry; no claim without a
  reproducible command behind it.
- Zero-cost path stays first-class: a solo operator with one machine and the public
  Nostr relays can still run the whole rail without paying anyone.

**Legend:** P0 = blocks any production claim · P1 = required for a real product ·
P2 = scale, ecosystem, distribution. Effort is rough engineer-weeks (EW).

---

## P0 — Security & Crypto Hardening

### M0.1 Constant-time crypto backend
**Goal:** remove pure-Python curve arithmetic from the default security path.
- Work: optional native backend (`libsecp256k1` via `coincurve`/ctypes, `cryptography`
  for P-256/Ed25519); keep pure-Python implementation as an explicitly
  dev-only fallback that refuses to run when `DIMP_REQUIRE_NATIVE_CRYPTO=1`;
  document threat delta in `docs/31-THREAT-MODEL.md`.
- Acceptance: all NIP-44 v2, BIP-340, `did:key`, NIP-59 vectors pass on both
  backends; timing-variance smoke test on the native path; a release build with
  `DIMP_REQUIRE_NATIVE_CRYPTO=1` fails closed if the native backend is missing.
- Depends on: none. **EW: 2–3.**

### M0.2 Browser console auth (close the `INBOX_AUTH_KEYS` API-only gap)
**Goal:** safe remote access to the web console, not just API/MCP clients.
- Work: session login (signed challenge → short-lived HttpOnly cookie), CSRF token
  on all mutating routes, per-route role checks (viewer/approver/admin) applied to
  the HTML shell, SSE stream and form posts; rate-limit login; document reverse-proxy
  mode (mTLS / OIDC header) for teams.
- Acceptance: unauthenticated GET `/` and `/api/events` return 401/redirect when
  auth is enabled; CSRF-less POST is rejected; an end-to-end test drives login →
  read → approve → logout; `docs/37` warning about public tunnels is replaced by a
  tested auth posture.
- Depends on: M0.1 (signature verification). **EW: 2–3.**

### M0.3 Real attestation and CA provisioning
**Goal:** retire `FACTORY_CA_IS_DEMO`.
- Work: TPM 2.0 (Linux/Windows CNG) and Secure Enclave / Android Keystore
  attestation chains; a provisioning tool that binds a device key to a CA-signed
  credential; explicit demo-mode flag stays for tests only.
- Acceptance: attestation verification tests with recorded TPM quote fixtures and
  software-simulated Secure Enclave; a device without hardware attestation is
  labelled `UNVERIFIED` rather than silently trusted; factory CA unreachable when
  demo mode is off.
- Depends on: M0.1. **EW: 3–4.**

### M0.4 External cryptographic and threat-model audit
**Goal:** independent review before any "secure" claim.
- Work: scope from `docs/31-THREAT-MODEL.md` + `docs/32-AUDIT-RFP.md`; freeze a
  tagged commit; fix findings in patch releases (never rewrite a published tag).
- Acceptance: published audit report linked from `SECURITY.md`; every finding
  triaged with a fix commit or a documented accepted risk.
- Depends on: M0.1–M0.3. **EW: 4–6 (mostly calendar time, external).**

---

## P1 — Full IMAP/SMTP/JMAP Gateway & Legacy Bridge

### M1.1 Full IMAP gateway
**Goal:** the gateway is a real mailbox, not a demo surface.
- Work: durable per-message UIDs, full folders (`Priority`, `Quarantine`,
  `Archive`, `Trash`), flags (seen/flagged/answered) persisted, IDLE push,
  per-user mailbox isolation; per-account scoping by app-password identity.
  `INBOX` and `Sent` (with `\Sent` and per-message UIDs) already ship.
- Acceptance: a stdlib IMAP conformance test suite covering folder listing, UID
  fetch, flags, IDLE wake-up, and APPEND; K-9 Mail on Android verified
  2026-12-21 and a Thunderbird desktop manual test script in `docs/29`; no
  regression to the TLS-required default.
- Depends on: M0.2 for remote exposure. **EW: 3–4.**

### M1.2 Production legacy internet email bridge (optional)
**Goal:** talk to `@gmail.com` without making SMTP the rail.
- Work: MX ingress with SPF/DKIM/DMARC verification, bounce handling, strict
  quarantine for non-`did:key` senders, outbound relay with per-domain rate limits.
- Acceptance: inbound DMARC-failing mail lands in Quarantine with a reason code;
  outbound queue retries and reports bounces; a full loop with a test domain
  documented in `docs/30`; bridge stays off by default.
- Depends on: M1.1, domain ownership. **EW: 3–5.**

---

## P1 — Mobile Client & Offline-First Sync

### M2.1 Native lightweight Android client
**Goal:** replace "PWA + K-9" with a first-class Android app.
- Work: Kotlin/Compose thin shell (or native IMAP + Nostr client) using Android
  Keystore for device keys; push notifications; background Nostr relay sync;
  installable APK signed by the project.
- Acceptance: debug + release APK build in CI; device-key attestation verified;
  receive a NIP-59 gift wrap over a public relay in background; offline queue
  replays on reconnect.
- Depends on: M0.3, M0.1. **EW: 4–6.**

### M2.2 Mesh transports: from model to tested relay
**Goal:** BLE/LoRa/Iroh move from framing models to working packet transport.
- Work: BLE GATT packet relay (framing/defragmentation), LoRa serial framing with
  test vectors, Iroh blob/QUIC integration behind an optional extra.
- Acceptance: loopback packet round-trip tests for each transport with loss and
  reordering injection; transport registry reports honest capability; docs updated
  to say "tested" only where tests exist.
- Depends on: M0.1. **EW: 4–6.**

---

## P2 — Real Payment & Escrow Rails

### M3.1 Live provider rails behind feature flags
**Goal:** Paid Inbox and postage bonds with real money, opt-in per deployment.
- Work: live keys + webhook signature verification for Lightning/HODL (Abundance),
  Cashu, x402 (USDC on Base), Stripe/Razorpay/Lemon Squeezy/Paddle; idempotent
  settlement with replay protection; sandbox + live modes.
- Acceptance: provider sandbox integration tests for each enabled rail; a
  double-settlement attempt is rejected; live mode refuses to start with missing
  keys; every rail has a kill switch.
- Depends on: M0.4 for any public deployment. **EW: 4–6.**

### M3.2 Treasury, accounting, disputes, anti-Sybil
- Work: treasury ledger with exportable statements; dispute/appeal flow; rate
  limiting; reputation decay and sybil-resistance tuning for per-DID admission.
- Acceptance: ledger reconciliation test (escrow = priority + refunded + slashed);
  dispute state machine tested; reputation decay parameters documented.
- Depends on: M3.1. **EW: 3–4.**

---

## P2 — Standards & Group Messaging

### M4.1 Full RFC 9420 MLS
- Work: harden the OpenMLS sidecar; key rotation, removal, revocation, and
  out-of-order commit tests; replace the in-process ratchet for groups.
- Acceptance: sidecar interop vectors pass; group add/remove/rotate/revoke test
  matrix; documented failure modes when the sidecar is absent.
- Depends on: none (sidecar is optional). **EW: 3–5.**

### M4.2 Conformance suite and interop
- Work: publish a conformance runner for MIMP, MCP tools, the A2A agent card and
  the ACP bridge; reference interop fixtures.
- Acceptance: one command runs conformance against a running Inbox; results are
  reproducible by a third party; docs link to it from README.
- Depends on: M1.1. **EW: 2–3.**

---

## P2 — Packaging & Distribution

### M5.1 One-line installers
- Work: `pipx`/wheel install, multi-arch Docker image, systemd/launchd units,
  Nix flake; smoke test each artifact.
- Acceptance: fresh-machine install to running console in one command per channel;
  CI builds and tests every artifact; no runtime dependency creep.
- Depends on: none. **EW: 2–3.**

### M5.2 Reproducible releases, signed tags, migrations
- Work: keep `SOURCE_DATE_EPOCH` reproducible builds; signed tags and release
  artifacts; schema-version migration tooling for SQLite stores; release checklist
  automated.
- Acceptance: two clean builds produce identical digests; tag signature verifies;
  upgrade from the previous schema version is automatic and tested; release
  dry-run passes in CI.
- Depends on: M0.4 for signing keys policy. **EW: 2–3.**

---

## Sequencing summary

| Phase | Milestones | Why now |
|---|---|---|
| 1 | M0.1 → M0.2 → M0.3 | Without these, remote use and "secure" claims are not defensible |
| 2 | M1.1, M2.1, M5.1, M5.2 | Turns the demo into a product people can actually install and use |
| 3 | M0.4 (audit), M2.2, M3.1, M4.1 | External audit + real transports, payments, groups |
| 4 | M1.2, M3.2, M4.2 | Legacy bridge, economics, ecosystem conformance |

**Total rough effort:** ~41–61 engineer-weeks plus audit calendar time.
**First release that may drop the "pre-audit" label:** after M0.1–M0.4 and M1.1.
