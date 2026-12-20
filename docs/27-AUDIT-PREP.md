# Security Audit Preparation (Earlier Draft)

**Date:** 2026-12-19 · Status: superseded by the current audit-prep artifacts;
**not yet audited**.

This file was the first audit-prep note. The maintained documents are:

- [`docs/31-THREAT-MODEL.md`](31-THREAT-MODEL.md) - assets, actors, trust
  boundaries, STRIDE threats and accepted risks.
- [`docs/32-AUDIT-RFP.md`](32-AUDIT-RFP.md) - scope, deliverables and vendor
  quote-request template (three placeholders; no quotes requested or received
  as of 2026-12-19).
- [`docs/33-SELF-AUDIT-FIX-LOG.md`](33-SELF-AUDIT-FIX-LOG.md) - internal
  self-review findings, fixes and accepted risks (not an external audit).
- [`docs/34-REPRODUCIBLE-BUILDS.md`](34-REPRODUCIBLE-BUILDS.md) - reproducible
  wheel build procedure and documented sdist non-determinism.
- [`docs/claim-evidence-map.tsv`](claim-evidence-map.tsv) - public claim to
  test/code evidence map, checked by `scripts/check_claim_map.py`.
- [`SECURITY.md`](../SECURITY.md) - what is and is not guaranteed.

## Why an audit

Machine Mail / Inbox handles identity keys, sealed envelopes, capability gates
and money rails. No "secure", "audited" or "production-ready" claim is made
until an independent review has been completed and its findings remediated.

## Pre-audit status (verified 2026-12-19)

- [x] Threat model written (`docs/31-THREAT-MODEL.md`)
- [x] RFP scope and quote-request placeholders (`docs/32-AUDIT-RFP.md`)
- [x] Internal self-audit fix log (`docs/33-SELF-AUDIT-FIX-LOG.md`)
- [x] Claim-to-evidence map and checker (`docs/claim-evidence-map.tsv`,
  `scripts/check_claim_map.py`)
- [x] Stdlib-only core (`dependencies = []`), license gate clean
- [x] Reproducible wheel procedure and SBOM/metadata/package-smoke gates
- [x] CI matrix configured for Python 3.11-3.13 and Windows
  (`.github/workflows/tests.yml`); see `docs/18-PACKAGING-AND-CI.md`
- [ ] Public repository and signed release tag - pending publication approval
- [ ] Audit firm engaged and scope agreed - no vendor contacted yet
- [ ] Findings remediated and re-verified; only then may "audited" be used

**Out of scope (documented, not claimed):**

- Pure-Python curve arithmetic is not constant-time; no side-channel resistance is claimed.
- The built-in factory CA is a demo (`FACTORY_CA_IS_DEMO`) and the CLI fails
  closed unless `--dev`/`MIMP_DEV_DEMO_CA=1`; no real OEM attestation. Hardware
  key backends beyond Windows CNG are probe-only (TPM 2.0 needs an injected
  signer), and attestation credentials are VC-shaped, not certified VCs.
- BLE/LoRa/Iroh transports are framing models / optional extras.
- "MLS" groups use an epoch-key ratchet; real RFC 9420 lives only in the OpenMLS sidecar.
- The IMAP/SMTP gateway requires TLS and app-password auth by default (docs/29); cleartext is an explicit dev-only opt-in.

## 3. Known limitations to disclose

See `SECURITY.md` and `docs/13-LANDSCAPE-AUDIT.md`. Key items: demo CA, no audit,
timing side-channels, SQLite snapshot persistence, webhook secrets via environment.

## 4. Suggested firms (permissive public-interest pricing preferred)

- **Radically Open Security** (Netherlands, non-profit, common for NLnet grantees)
- **Least Authority** (used by open-source privacy projects; also an NLnet grantee)
- **Cure53** (audited NIP-44)
- **Trail of Bits**, **Doyensec**, **Include Security** (commercial)

## 5. Budget sketch

| Item | Estimate |
|---|---|
| Crypto review (NIP-44/did:key/ratchet/UCAN) | 5–8 days |
| Application security (HTTP/IMAP/SMTP/persistence/rails) | 4–6 days |
| Report + remediation re-check | 2 days |
| **Total** | ~11–16 days (typically €12k–€30k) |

## 6. Pre-audit checklist

- [x] Threat model written (`docs/31-THREAT-MODEL.md` + `SECURITY.md`)
- [x] Tests: 1,095 test functions across 82 test modules, Windows + Linux (`dirgha-server`)
- [x] Deterministic dependency-free core (stdlib only)
- [x] `pip-audit`-free by construction (no runtime dependencies)
- [ ] Public repository + reproducible tag (v0.4.0) — pending publication approval
- [ ] Audit firm engaged and scope agreed
- [ ] Findings remediated and re-verified; then and only then claim "audited"
