# Independent Security Audit - Request for Proposal (RFP)

**Status:** template, not yet sent - no audit has been performed and no quote has
been received. Last updated 2026-12-19.

This document is the scope brief sent to candidate firms. Quote placeholders at
the end stay empty until a firm answers; do not fill them with estimates.

## 1. Project and contact

- **Project:** Machine Mail (`postboxd` / MIMP) + Inbox console.
- **Repository:** `Dirgha-AI/machine-mail` (private at the time of writing;
  the auditor gets read access under NDA).
- **Licence:** MIT OR Apache-2.0.
- **Language/runtime:** Python 3.11+ stdlib-only core; optional Rust
  `mls-sidecar` (OpenMLS).
- **Maintainer:** Salik Shah.
- **Preparation artifacts:** `SECURITY.md` (what is and is not guaranteed),
  `docs/31-THREAT-MODEL.md` (assets, actors, trust boundaries, STRIDE),
  `docs/33-SELF-AUDIT-FIX-LOG.md` (issues already found and fixed),
  `docs/claim-evidence-map.tsv` (public claim -> test/code evidence).

## 2. Goal

An independent review of the cryptography and application security of the
pre-1.0 codebase, producing a severity-ranked report and a re-check of the
remediation. The output feeds a public release and grant applications; it must
be honest about what was and was not reviewed.

This is **not** a certification or a "security guarantee". Do not phrase the
final report as an approval of merchantability, fitness or production
readiness.

## 3. Scope

### 3.1 In scope (code and behavior)

| Area | Files | What to review |
|---|---|---|
| Crypto primitives and envelopes | `postboxd/crypto_hal.py` | secp256k1 Schnorr (BIP-340), P-256 ECDSA, HKDF, NIP-44 v2 (ChaCha20, padding, HMAC), `did:key` multicodec, NIP-59 seal/gift-wrap, enclave tag verification |
| Ratchets | `postboxd/ratchet.py` | Double Ratchet state machine, persistence, rekeying |
| Capabilities / firewall | `postboxd/firewall.py` | UCAN-shaped chain verification (BIP-340), CaMeL split planes, postage gate |
| Postage / bonds | `postage.py`, `abundance_escrow.py` | Refundable bonds, NUT-10 secret serialization, HODL/LND adapter |
| Relay | `nostr_relay.py`, `nostr_ws_client.py` | NIP-01 validation, frame caps, TLS use, policy hook |
| Bridges | `bridges.py`, `inbox/mailgw.py`, `legacy_smtp_gateway.py` | SMTP/IMAP/HTTP parsing, limits, loopback defaults, gateway auth/TLS posture |
| Inbox HTTP API | `inbox/server.py`, `inbox/auth.py` | Signed-request auth (kind 27235), replay cache, roles, SSE exemption, rate limiting |
| Paid inbox | `inbox/paid.py` | Escrow state machine, auctions, provider webhook signature checks, Abundance/x402 rails |
| Persistence | `inbox/store.py`, `inbox/persistence.py`, `inbox/attachments.py`, `postboxd/storage.py` | Gate enforcement, SQLite/FTS, attachment encryption, at-rest key use |
| Sidecar boundary | `postboxd/mls_sidecar.py`, `rust/mls-sidecar/` | JSON protocol, subprocess handling, input validation |

### 3.2 Out of scope (documented, not claimed)

- Side-channel resistance: pure-Python big-int arithmetic is not constant
  time; no timing/power resistance is claimed.
- The built-in factory CA is a demo (`FACTORY_CA_IS_DEMO`); no real OEM
  attestation or production TPM quote flow is claimed.
- Hardware backends other than Windows CNG are modelled or probed only.
- BLE/LoRa/Iroh transports are framing models or optional extras without radio
  drivers in this repository.
- RFC 9420 MLS semantics in-process: group epochs use an HKDF ratchet. Real
  OpenMLS exists only behind the subprocess sidecar.
- The IMAP/SMTP gateway is a LAN/loopback development surface; it requires TLS
  and app-password auth by default, with cleartext and any-non-empty dev login
  as explicit opt-ins (`--allow-cleartext-mailgw`, `--mailgw-dev-login`).
- Fiat payment provider integration beyond webhook verification; mainnet
  funds; mobile apps; Docker image runtime behavior.
- Third-party libraries and services (Nostr relays, Cashu mints, LND,
  Abundance, Blossom) beyond how this repository uses them.

## 4. Deliverables

1. **Report** (Markdown + PDF) with an executive summary, methodology, the
   commit hash and build commands used, and findings keyed as
   `MM-AUD-001...` with severity (Critical/High/Medium/Low/Info), category,
   affected file/line, description, impact, reproduction or proof-of-concept,
   and a concrete remediation.
2. **Threat-model feedback:** disagreements or missing entries against
   `docs/31-THREAT-MODEL.md`, with the asset/actor/trust boundary affected.
3. **Scope statement:** exactly what was reviewed, what was skipped and why.
4. **Remediation re-check:** after fixes, a short delta report marking each
   finding fixed / mitigated / accepted with the auditor's opinion.
5. **Optional:** a 30-minute walkthrough call and a one-paragraph public
   summary that the maintainer can quote (no marketing language).

## 5. Timeline (target, from contract signature)

| Week | Milestone |
|---|---|
| 0 | Kickoff: access, commit frozen, scope confirmed |
| 1-2 | Crypto and protocol review; early questions |
| 2-3 | Application security (HTTP/IMAP/SMTP, persistence, payments) |
| 3 | Draft findings shared with the maintainer |
| 4 | Final report |
| 5-6 | Remediation by maintainer, then re-check and delta report |

The maintainer can provide a frozen tag and a reproducible wheel (see
`docs/34-REPRODUCIBLE-BUILDS.md`) so the auditor reviews exactly what shipped.

## 6. Vendor requirements

- Track record in applied cryptography and protocol review; references for
  two comparable open-source engagements.
- No conflict of interest with the project or its funders.
- Confidential handling of private keys, if any are provided (none should be:
  all tests use generated keys).
- Findings delivered privately first; publication coordinated with the
  maintainer.
- Clear pricing: fixed fee preferred; day rate plus a cap accepted.

## 7. Selection criteria

1. Cryptographic depth (NIP-44/NIP-59, Schnorr/P-256, ratchets).
2. Application-security coverage of Python network services and SQLite.
3. Experience with mail protocols or messaging protocols (nice to have).
4. Price and timeline.
5. Willingness to do the remediation re-check.

## 8. Budget expectation (maintainer estimate, not a quote)

A 10-15 day engagement is expected (crypto 5-8 days, application security 4-6
days, report and re-check 2 days). These are planning numbers only; the actual
figures come from the quote requests below.

## 9. Quote request template

Subject: `Quote request: security audit of Machine Mail (postboxd) v0.x`

> Hello,
>
> I maintain Machine Mail, a Python stdlib-only mail daemon for machines and AI
> agents (SMTP/IMAP/JMAP/MCP on loopback, NIP-44/NIP-59 envelopes over Nostr,
> did:key identity, capability-gated agent mail, optional Cashu/Lightning
> postage). It is MIT OR Apache-2.0 and pre-1.0, with no prior independent
> audit.
>
> I would like a quote for a code audit matching the attached RFP: crypto and
> envelopes, ratchets, UCAN/firewall, relay, bridges, Inbox HTTP auth, paid
> inbox, persistence and the Rust sidecar boundary, with a severity-ranked
> report and a remediation re-check.
>
> Could you reply with: availability, fixed fee or day rate with an estimate,
> team size, expected duration, two references for comparable work, and
> whether you would do the re-check? The repository is private; I will send
> access under NDA after a mutual fit check.
>
> Thank you,
> Salik Shah

## 10. Quote request log (placeholders - fill only with real answers)

| # | Vendor | Contact | Date sent | Quote received | Amount | Duration | Notes |
|---|---|---|---|---|---|---|---|
| 1 | _[vendor]_ | _[contact]_ | _[date]_ | _[date]_ | _[amount]_ | _[days]_ | _[notes]_ |
| 2 | _[vendor]_ | _[contact]_ | _[date]_ | _[date]_ | _[amount]_ | _[days]_ | _[notes]_ |
| 3 | _[vendor]_ | _[contact]_ | _[date]_ | _[date]_ | _[amount]_ | _[days]_ | _[notes]_ |

No quote has been requested or received as of 2026-12-19.

## 11. Acceptance of the audit

An audit counts as complete only when: the final report is received, every
Critical/High finding is fixed or explicitly accepted with a written reason,
the re-check delta report is attached, and `SECURITY.md` is updated to say what
was reviewed and what was not. Until then, no public material may call this
project "audited".
