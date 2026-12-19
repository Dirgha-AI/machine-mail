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
