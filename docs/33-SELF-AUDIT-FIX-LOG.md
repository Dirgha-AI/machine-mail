# Internal Self-Audit Fix Log

**Status:** internal self-review only, last updated 2026-12-19. **No external
audit has been performed and no external findings exist yet.** The independent
audit scope is in [`docs/32-AUDIT-RFP.md`](32-AUDIT-RFP.md); the threat
model is in [`docs/31-THREAT-MODEL.md`](31-THREAT-MODEL.md).

This log records issues found while preparing the audit package. Each entry is
either **fixed** (with the test or gate that pins the fix), **accepted** (with
the reason and threat-model ID) or **open** (honest backlog). It is not a
substitute for an independent review.

## 1. Fixed in this prep pass

| ID | Area | Finding | Disposition | Evidence |
|---|---|---|---|---|
| SA-01 | Docs / Inbox MCP | `README.md` advertised a 22-tool MCP server while `inbox/mcp.py` actually defined more tools (23 at the time; 24 now). | **Fixed:** README now says 24-tool (raised when `inbox_compose` was added); a regression test pins the README count to `len(TOOLS)`. | `tests/test_audit_hardening.py::TestClaimMap.test_readme_mcp_tool_count_matches_code`; claim `R11` |
| SA-02 | Public claims | `README.md` listed NIP-59 sealed envelopes as implemented without the non-standard JSON content-encoding caveat; "hardware-rooted `did:key`" implied hardware backing on all platforms, though only Windows CNG is live; the gateway and paid-inbox rows did not state their development/physical-funds limits. | **Fixed:** README wording tightened; `SECURITY.md` rewritten to match actual behaviour and limitations. Claim map records partial rows with notes. | `README.md`, `SECURITY.md`, `docs/claim-evidence-map.tsv` rows `R02`, `R04`, `R08`, `R13`, `R14`, `R18`, `R19`, `S01`-`S19` |
| SA-03 | Claim-to-evidence gate | `scripts/check_claim_map.py` resolved test/code/doc references but did not verify that the `source` file exists or that `claim` is non-empty, so a typo in the source column could pass silently. | **Fixed:** checker now rejects missing/empty source, missing claim, missing source file; negative tests added. | `scripts/check_claim_map.py`; `tests/test_audit_hardening.py::TestClaimMap` |
| SA-04 | Audit-prep docs | `docs/27-AUDIT-PREP.md` still said "this doc" held the threat model, quoted stale test counts, and had ticked checklist items (e.g. reproducible tag) that were not true. | **Fixed:** `docs/27` is marked as an earlier draft and points to the current `docs/31`-`docs/34` artifacts; stale ticks removed. | `docs/27-AUDIT-PREP.md` |
| SA-05 | Supply chain / packaging | License, metadata, SBOM, reproducibility and package-smoke checks existed only as unverified scripts; nothing ran them in CI and no test exercised them. | **Fixed:** scripts have unit/integration tests and CI runs them on Linux + Windows; license gate reports 0 runtime dependencies and 0 copyleft runtime deps. | `scripts/check_licenses.py`, `scripts/check_metadata.py`, `scripts/make_sbom.py`, `scripts/repro_build.py`, `scripts/package_smoke.py`, `docs/sbom.cdx.json`; `tests/test_audit_hardening.py`; `.github/workflows/tests.yml` |
| SA-06 | Reproducible builds | Wheel builds are byte-identical under `SOURCE_DATE_EPOCH`; raw sdist archives differ because setuptools embeds filesystem/generation mtimes and gzip stores its own mtime. | **Accepted and documented:** the wheel is the release gate and the script also compares a normalized sdist payload digest (identical). See `docs/34-REPRODUCIBLE-BUILDS.md`. | `scripts/repro_build.py`; `tests/test_audit_hardening.py::TestReproducibleBuild` |

## 2. Accepted risks carried into the audit (not silently fixed)

These were already known limits and remain accepted for a pre-1.0 prototype.
They are listed so the auditor can disagree with the disposition.

| ID | Finding | Disposition | Reason / threat-model ref |
|---|---|---|---|
| AC-01 | Built-in factory CA secret is a demo (`FACTORY_CA_IS_DEMO`). | **Accepted** | Attestation proves nothing without `MIMP_FACTORY_CA_SECRET_HEX`; labelled in code/README/SECURITY. `TM-K-01`, `TM-E-01` |
| AC-02 | Pure-Python curve arithmetic is not constant-time / side-channel safe. | **Accepted** | No side-channel resistance is claimed; audit scope excludes timing/power. `TM-K-05`; claim `S06` (`gap`) |
| AC-03 | Local services assume loopback trust; IMAP/SMTP gateway accepts any non-empty login and has no TLS; signed-request auth is opt-in and SSE is exempt when enabled. | **Accepted** | Documented development/LAN boundaries; non-loopback binds must be protected externally. `TM-N-01`-`TM-N-03`, `TM-N-08`; claims `S03`, `S08`-`S10` |
| AC-04 | SQLite data directory is plaintext by default; node secrets are sealed only when `MIMP_STATE_KEY` is set; losing the key is unrecoverable. | **Accepted** | Operator protects the data directory and backs up the key; no key escrow. `TM-K-02`, `TM-K-06`, `TM-S-01`; claims `S07`, `S16` |
| AC-05 | In-process group epochs are an HKDF/SHA-256 ratchet, not RFC 9420 MLS; OpenMLS exists only in an optional manually built subprocess sidecar. | **Accepted** | Mirrored in README/SECURITY; no in-process MLS claim. `TM-E-01` (documentation), claim `S02`, `R08` |
| AC-06 | NIP-59-style envelopes use a JSON envelope content encoding and have no third-party client interop test; no NIP-42 AUTH, NIP-17 DMs, remote signer, or relay expiry/delete enforcement. | **Accepted for this prep pass** | Tracked as protocol-conformance work; documented in SECURITY limitation 11 and claim `R04`, `S17`. |
| AC-07 | Relay store is in memory with no durable backpressure; local key-transparency/audit log has no external witness; no NIP-42 AUTH on the local relay. | **Accepted** | Local convenience rail; not a durable mailbox or public witnessed log. `TM-R-04`-`TM-R-06`, `TM-S-02`, claim `S14`, `S17` |
| AC-08 | Fiat provider calls and payment mainnet flows are unverified; provider/mint/relay/LND trust is out of scope. | **Accepted** | Only signature verification and test-rail state transitions are tested. `TM-P-05`-`TM-P-07`, claim `S19` (`gap`) |
| AC-09 | Secrets are read from environment variables. | **Accepted** | Documented configuration channel; use a protected service manager. `TM-N-10`, claim `S18` |
| AC-10 | No automated secret scanner or artifact signing in CI yet; no external secret found in the tree during this self-review. | **Accepted** | Tag/hash integrity only; tracked in `TM-B-03`, `TM-B-04`. |

## 3. Open items for the external audit / later sprints

- Independent cryptographic and application-security review (not started; RFP
  template only, no quotes received as of 2026-12-19).
- NIP-59 wire-format interop fix and third-party client test.
- Real TLS + authentication on the IMAP/SMTP gateway and signed auth for SSE.
- Non-Windows enclave implementations and fail-closed demo-CA behaviour outside
  `--dev`.
- Artifact signing and an automated secret scanner in CI.
- Raw sdist reproducibility (currently normalized-payload identical only).

Do not cite this log as evidence that the project is audited. When the
external report arrives, add its finding IDs and remediation status here in a
separate section, keeping the self-review entries above.
