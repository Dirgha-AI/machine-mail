# 16 · Epic & Sprint Plan (E1–E6)

**Date:** 2026-12-19 · **Repo:** `D:\Projects\Public\machine-mail` (private remote `Dirgha-AI/machine-mail`; nothing public)
**Status:** living plan for the 0.2.0 research release. The sprint tables below are the original
baseline and are kept as history; current state is the Status table. No git command, tag or push
in this document is executed without Salik's explicit per-instance approval (AGENTS.md rule).

---

## Status 2026-12-19

Current state of each epic, measured against the working tree (full suite: **249 tests in 19
files**, green on the Windows laptop in 118 s). Evidence is a test file + test count, a document,
or a named blocker.

| Epic | State | Evidence / remaining work |
|---|---|---|
| **E1 · Identity & hardware attestation** | **IN PROGRESS** (mostly done) | Spec-conformant `did:key` with vector tests (`tests/test_did_key.py`, 7). Windows CNG enclave path live (`win_tpm_enclave.py`). Demo factory CA now fails closed unless `--dev`/`MIMP_DEV_DEMO_CA=1`, silicon certs are time-bounded/key-bound with negative tests (`tests/test_attestation.py`), probe matrix in `postbox status` (`tests/test_enclave_probe.py`). Remaining: real TPM key operations (probe + injectable signer today) and a production CA operator model. |
| **E2 · Crypto core** | **IN PROGRESS** | Pairwise Double Ratchet done (`postboxd/ratchet.py`, `tests/test_ratchet.py`, 9). NIP-44 v2 conformant (`tests/test_nip44.py`, 9). Remaining: MLS sidecar (ADR `docs/17` not written yet). |
| **E3 · Transport adapters** | **IN PROGRESS** | Transport abstraction done (`postboxd/transport.py`, `tests/test_transport.py`, 17). Marmot envelopes done (`postboxd/marmot.py`, `tests/test_marmot.py`, 23). KISS/RNode serial bridge done (`postboxd/radio_bridge.py`, `tests/test_radio_bridge.py`, 15). MIME/Autocrypt interop (`postboxd/email_interop.py`, `tests/test_email_interop.py`, 23). Remaining: real radios and MCU paths (Meshtastic PhoneAPI, microReticulum). |
| **E4 · Agent safety & postage** | **IN PROGRESS** | UCAN is real: BIP-340 signatures over `did:key`, legacy HMAC only with `allow_legacy` (`tests/test_ucan_verify.py`, 8). Refundable bond engine done (`postboxd/postage.py`, `tests/test_postage_bonds.py`, 25). Remaining: live Cashu mint integration (mint-dependent). |
| **E5 · Hardening & release** | **IN PROGRESS** | Windows + Linux green; 249 tests on Windows (2026-12-19), and the CI matrix runs ubuntu 3.11/3.12/3.13 plus windows 3.12. **External audit BLOCKED** - needs an external firm. |
| **E6 · Publication & funding** | **IN PROGRESS** | Private repo `Dirgha-AI/machine-mail`; paper draft at `D:\Programs\Capy\workspace\machine-mail-paper\paper.md`; grant one-pagers pending approval. |

**Blocked, not dropped**

- **External crypto audit (E5)** - BLOCKED: needs an external firm (and budget). No "secure"
  claim, and no `1.0.0`, until it lands.
- **Public release, tag, PyPI (E6)** - BLOCKED: needs Salik's explicit "publish". The repo is
  private at `Dirgha-AI/machine-mail`.
- **mlai cloud sandbox matrix** - BLOCKED while 2 cloud computers are active; `dirgha-server`
  sequential is the fallback.

---

## 0. Baseline this plan is grounded in

Verified against the working tree on 2026-12-19, at plan start. Kept for history: it is
superseded by Status 2026-12-19 (249 tests in 19 files; new modules `ratchet.py`,
`postage.py`, `marmot.py`, `radio_bridge.py`, `transport.py`, `email_interop.py`).

| Fact | Value |
|---|---|
| Package | `postboxd/` — 21 Python files (20 feature modules + `__init__.py`), stdlib-only, `requires-python >=3.11` |
| Largest modules | `web_console.py` 1477 L · `bridges.py` 1212 L · `teams.py` 1031 L · `crypto_hal.py` 893 L |
| Tests | 61 test methods in 8 files (`test_v10_complete.py` alone has 22 in 1501 L) |
| Version strings | `1.0.0` in `pyproject.toml` and `postboxd/__init__.py`; `docs/15` proposes `0.2.0` |
| Hardware attestation | Windows CNG (`win_tpm_enclave.py` + `HardwareEnclaveHAL`) is the only live path; factory CA is a demo (`FACTORY_CA_IS_DEMO`, `crypto_hal.py:348`) |
| "MLS" | `RatchetSession` (`crypto_hal.py:862`) is an HKDF/SHA-256 ratchet, not RFC 9420 |
| UCAN | `UCANEngine` signs with `hmac.new(issuer_did…)` (`firewall.py:45`) — the "key" is the public DID, so tokens are forgeable by anyone |
| Postage | `CashuPostageEngine` is an in-memory note dict; no real Cashu mint interaction |
| CI | `.github/workflows/tests.yml` runs `compileall` + unittest on ubuntu-latest, Python 3.11/3.12/3.13 |
| Baseline test count | `61` (record it in `docs/release-evidence/TEST-COUNT` when that dir is created) |

**Command aliases used below**

```powershell
# Laptop (this machine, Windows 10)
$PY = "C:\Users\ABC\AppData\Roaming\uv\python\cpython-3.12.6-windows-x86_64-none\python.exe"
# dirgha-server (authoritative Linux CI)
$LSH = python3
# Full gate (must print the count recorded in docs/release-evidence/TEST-COUNT)
& $PY -m unittest discover -s tests -p "test_*.py" -v
```

**Effort scale:** `S` ≤ 1 day · `M` 2–4 days · `L` 5–10 days (one engineer-week ≈ 5 working days).
Each task is sized so one lane can finish it without touching another lane's files.

---

## 1. Epics

### E1 · Identity & hardware attestation
**Goal:** identity that is actually rooted in hardware and honestly labelled: a production
CA/operator model instead of the demo root, at least one non-Windows enclave driver, and a
capability report that never claims more than the probe found.

**Exit criteria**
- Release builds refuse to start with the demo factory CA unless an explicit
  `--dev`/`MIMP_DEV_DEMO_CA=1` flag is set; `FACTORY_CA_IS_DEMO` is surfaced in `postbox status`.
- `verify_x509_silicon_cert` has negative tests for wrong CA, expired cert, device-key mismatch.
- Linux TPM 2.0 backend exists behind an optional extra and skips cleanly when no TPM is present.
- `did:key` conformance tests (`tests/test_did_key.py`, 7 tests) still pass unchanged.
- `SECURITY.md` §"Enclave coverage" matches the probe matrix exactly.

**Depends on:** nothing. **Blocks:** E2 (key material), E4 (UCAN bound to attested DID), E5 (release).

### E2 · Crypto core
**Goal:** stop over-claiming and make the envelope crypto real: an honest ratchet with
forward secrecy/post-compromise security vectors, a group wire format that can interop, and a
recorded MLS engine decision.

**Exit criteria**
- No user-visible "MLS" string where the HKDF ratchet is meant; `docs/08` names the construction.
- New `postboxd/ratchet.py` passes ported `nostr-double-ratchet` vectors; a state-compromise
  test proves earlier messages stay undecryptable.
- `tests/test_nip44.py` covers every padding-length boundary and rejects nonce reuse.
- Group envelopes round-trip against a Marmot-shaped fixture, or the group claim is removed
  from README until they do.
- ADR merging `OpenMLS` (Rust sidecar) vs `mls-rs` is merged and linked from README.

**Depends on:** E1. **Blocks:** E3 (envelope wire), E4 (postage AEAD), E6 (paper claims).

### E3 · Transport adapters
**Goal:** every transport is either real, behind an extra/sidecar, or clearly marked as a
framing simulation. No module silently pretends to be a radio.

**Exit criteria**
- `postboxd/transports/` defines one adapter interface; BLE/LoRa simulations register as
  `simulated` and `postbox status` prints the realism level per transport.
- Blossom client hardened and covered by its own test file.
- iroh stream transport behind an extra, skipped without the wheel.
- Reticulum and Meshtastic are reached only through a sidecar/thin serial client that imports
  no GPL or custom-licensed code (licence boundary documented).
- MIME/Autocrypt interop test against a chatmail-style fixture passes.

**Depends on:** E2. **Blocks:** E5 (release notes), E6 (paper's "multi-bearer" claim).

### E4 · Agent safety & postage
**Goal:** the security story holds up: UCANs verified by real signatures over `did:key`,
refundable postage bonds with a real mint, and a policy corpus that proves prose cannot mint
capabilities.

**Exit criteria**
- `UCANEngine.verify` validates a P-256/secp256k1 signature over the canonical payload; a
  token forged with the issuer's public DID as HMAC key is rejected (regression test).
- Refundable bond lifecycle (lock → accept/refund → slash → locktime auto-refund) tested
  against a Nutshell test mint or a recorded NUT-10 fixture.
- CaMeL corpus has ≥ 30 adversarial documents; every bypass attempt is blocked and slashing
  fires only on the documented patterns.
- HODL escrow state machine has tests for accept, timeout and cancel.
- `PhysicsClamp` limits are documented as policy constants, not physics.

**Depends on:** E1, E2. **Blocks:** E5, E6.

### E5 · Hardening & release
**Goal:** a truthful, reproducible `0.2.0` release: green on Linux, no secrets, no demo CA,
version strings consistent, parsers fuzzed, packaging installs.

**Exit criteria**
- Full suite green on `dirgha-server` for Python 3.11 and 3.12 (3.13 best-effort), evidence logs
  committed under `docs/release-evidence/`.
- `pyproject.toml`, `postboxd/__init__.py` and `CHANGELOG.md` all say `0.2.0`.
- Secret scan clean; `git log --format='%an <%ae>'` shows only `Salik Shah` (checked by Salik or
  an approved session, never by a git command in this plan's execution).
- Fuzz harness runs 100k iterations over SMTP/IMAP line parsers, relay event validation and
  NIP-44 unpad with no crash.
- `pip install .` in a clean venv gives a working `postbox --help`.
- `SECURITY.md` rewritten with the remaining limitations and a threat model.

**Depends on:** E1–E4 exit criteria. **Blocks:** E6.

### E6 · Publication & funding
**Goal:** get the work in front of reviewers and funders without over-claiming: public repo,
paper, grant one-pagers, demo video.

**Exit criteria**
- Every public claim maps to a test id or a cited document (claim-to-evidence map).
- Paper revised with Linux timing table and real-vector NIP-44 section.
- OpenSats and NLnet one-pagers ready; demo video script ready.
- Public repo, tag and PyPI upload happen only after Salik says "publish".

**Depends on:** E5. **Blocks:** nothing.

### Dependency order

```
E1 ─┬─> E2 ─┬─> E3 ──┐
    │       ├─> E4 ──┤
    └───────┴────────┴─> E5 ─> E6
```

Pull E5's CI baseline forward into Sprint 1: without a green Linux baseline every other
lane is guessing.

---

## 2. Sprints (2-week units)

Eight sprints = 16 weeks. `Gate` is the integration command for the sprint.

### Sprint 1 (W1–2) · Truth baseline
**Goal:** green Linux baseline, demo CA defused, test mega-file split so lanes stop colliding.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S1-T1 | Run full suite on `dirgha-server`, record failures and platform-only tests | `docs/release-evidence/linux-baseline.md` (new) | `$LSH -m unittest discover -s tests -p "test_*.py" -v` (evidence pasted) | M |
| S1-T2 | Demo CA cannot be the silent default; `--dev` opt-in and status line | `postboxd/crypto_hal.py`, `postboxd/cli.py`, `tests/test_security_defaults.py` | `& $PY -m unittest discover -s tests -p "test_security_defaults.py" -v` | M |
| S1-T3 | Attestation negative tests: wrong CA, expired, key mismatch | `tests/test_attestation.py` (new) | `& $PY -m unittest discover -s tests -p "test_attestation.py" -v` | S |
| S1-T4 | De-claim the ratchet: docstrings, README, spec wording (no code move) | `README.md`, `docs/08-NIP-MIMP-SPEC.md` + `crypto_hal.py` docstring after S1-T2 | `& $PY -m unittest discover -s tests -p "test_full_stack.py" -v` | S |
| S1-T5 | Split `test_v10_complete.py` into 4 thematic test modules | `tests/test_v10_mail.py`, `test_v10_economy.py`, `test_v10_trustgrid.py`, `test_v10_platform.py` (new) | full gate still reports 61 | L |

**Gate:** full gate on laptop + `dirgha-server`; `docs/release-evidence/TEST-COUNT` = 61.

### Sprint 2 (W3–4) · Attestation & ratchet
**Goal:** one non-Windows enclave path and a ratchet with real vectors.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S2-T1 | Linux TPM 2.0 backend behind extra (probe, sign, skip without TPM) | `postboxd/enclave_linux_tpm.py`, `tests/test_enclave_linux_tpm.py` (new) | `& $PY -m unittest discover -s tests -p "test_enclave_linux_tpm.py" -v` | L |
| S2-T2 | Capability probe matrix printed by `postbox status` | `postboxd/win_tpm_enclave.py`, `postboxd/crypto_hal.py`, `tests/test_enclave_probe.py` (new) | `& $PY -m unittest discover -s tests -p "test_enclave_probe.py" -v` | M |
| S2-T3 | `ratchet.py` with double-ratchet FS/PCS vectors ported from `nostr-double-ratchet` | `postboxd/ratchet.py`, `tests/test_ratchet_vectors.py` (new) | `& $PY -m unittest discover -s tests -p "test_ratchet_vectors.py" -v` | L |
| S2-T4 | NIP-44 extended-length boundaries + nonce-reuse rejection | `tests/test_nip44.py` | `& $PY -m unittest discover -s tests -p "test_nip44.py" -v` | S |
| S2-T5 | Claim-to-evidence map: every README claim → test id or doc | `launch_and_funding_pack/05-CLAIM-TO-EVIDENCE-MAP.md` (new) | manual review; no claim without an id | S |

**Gate:** `test_ratchet_vectors.py` + `test_nip44.py` + `test_enclave_probe.py` green; ratchet
re-exported from `crypto_hal.py` at integration.

### Sprint 3 (W5–6) · Group wire & transport seam
**Goal:** a group envelope that can interop, and one adapter interface instead of ad-hoc modules.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S3-T1 | Marmot-shaped group envelope subset (rumor/seal/gift-wrap fields, epoch tag) | `postboxd/groups.py`, `tests/test_groups.py` (new) | `& $PY -m unittest discover -s tests -p "test_groups.py" -v` | L |
| S3-T2 | ADR: OpenMLS sidecar vs `mls-rs`; licence note for each | `docs/17-ADR-0001-MLS-ENGINE.md` (new) | reviewed by Salik; linked from README | S |
| S3-T3 | Transport adapter ABC + registry with realism level | `postboxd/transports/__init__.py`, `postboxd/transports/base.py`, `tests/test_transport_base.py` (new) | `& $PY -m unittest discover -s tests -p "test_transport_base.py" -v` | M |
| S3-T4 | MIME/Autocrypt interop fixture (chatmail shape) | `postboxd/bridges.py`, `postboxd/legacy_smtp_gateway.py`, `tests/test_mime_interop.py` (new) | `& $PY -m unittest discover -s tests -p "test_mime_interop.py" -v` | M |
| S3-T5 | Secrets scan + commit-author evidence (no git run by agents) | `docs/release-evidence/secrets-and-authors.md` (new) | Salik confirms; document lists commands he ran | S |

**Gate:** group + transport tests green; `bridges.py` integration test
`test_full_stack.py` still green.

### Sprint 4 (W7–8) · Real transports
**Goal:** every advertised bearer is real, optional, or labelled simulated.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S4-T1 | Blossom client hardening (auth, timeouts, hash verification) | `postboxd/storage.py` (blossom methods), `tests/test_blossom.py` (new) | `& $PY -m unittest discover -s tests -p "test_blossom.py" -v` | M |
| S4-T2 | iroh stream transport behind extra, skip when wheel absent | `postboxd/iroh_transport.py`, `tests/test_iroh_transport.py` (new) | `& $PY -m unittest discover -s tests -p "test_iroh_transport.py" -v` | L |
| S4-T3 | Reticulum RNS sidecar protocol, zero code import | `postboxd/rns_sidecar.py`, `tests/test_rns_sidecar.py` (new) | `& $PY -m unittest discover -s tests -p "test_rns_sidecar.py" -v` | M |
| S4-T4 | Meshtastic thin serial/PhoneAPI client (no `meshtastic` import) | `postboxd/meshtastic_client.py`, `tests/test_meshtastic_client.py` (new) | `& $PY -m unittest discover -s tests -p "test_meshtastic_client.py" -v` | M |
| S4-T5 | Web console hardening (auth on non-loopback, CSRF, escaping) | `postboxd/web_console.py`, `tests/test_web_console.py` (new) | `& $PY -m unittest discover -s tests -p "test_web_console.py" -v` | M |

**Gate:** all five test files green on `dirgha-server`; `postbox status` prints realism per transport.

### Sprint 5 (W9–10) · Agent safety & postage
**Goal:** replace HMAC UCANs and in-memory postage with verifiable constructs.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S5-T1 | UCAN verify by `did:key` signature; reject public-DID-as-key forgery | `postboxd/firewall.py`, `tests/test_ucan.py` (new) | `& $PY -m unittest discover -s tests -p "test_ucan.py" -v` | M |
| S5-T2 | Refundable Cashu bonds, NUT-10 `after` leaves, locktime auto-refund | `postboxd/postage_bonds.py`, `tests/test_postage_bonds.py` (new) | `& $PY -m unittest discover -s tests -p "test_postage_bonds.py" -v` | L |
| S5-T3 | CaMeL adversarial corpus (≥ 30 docs) + slashing scope | `postboxd/local_llm_agent.py`, `tests/test_camel_policy.py` (new) | `& $PY -m unittest discover -s tests -p "test_camel_policy.py" -v` | M |
| S5-T4 | HODL escrow state machine: accept/timeout/cancel | `postboxd/abundance_escrow.py`, `tests/test_escrow.py` (new) | `& $PY -m unittest discover -s tests -p "test_escrow.py" -v` | M |
| S5-T5 | Reputation ledger determinism + Merkle audit interaction | `postboxd/reputation_ledger.py`, `tests/test_reputation.py` (new) | `& $PY -m unittest discover -s tests -p "test_reputation.py" -v` | S |

**Gate:** `test_full_stack.py` firewall test rewritten against the new UCAN path and green.

### Sprint 6 (W11–12) · Release hardening
**Goal:** the release is what the files say it is.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S6-T1 | Version 0.2.0 everywhere + changelog truth pass | `pyproject.toml`, `postboxd/__init__.py`, `CHANGELOG.md`, `README.md` | full gate green; `postbox --help` shows 0.2.0 | S |
| S6-T2 | Fuzz harness: SMTP/IMAP lines, relay events, NIP-44 unpad | `scripts/fuzz_wire.py`, `tests/test_fuzz_seeds.py` (new) | `& $PY -m unittest discover -s tests -p "test_fuzz_seeds.py" -v` + 100k-iteration run | M |
| S6-T3 | Cross-version matrix on `dirgha-server` (3.11/3.12/3.13 sequential) | `docs/release-evidence/matrix-0.2.0.md` (new) | logs pasted per version | M |
| S6-T4 | Packaging smoke: sdist/wheel, clean venv, console script | `docs/release-evidence/packaging.md` (new), `pyproject.toml` | `pip install .` then `postbox --help` | S |
| S6-T5 | Paper revision with Linux timing + NIP-44 vectors | outside repo: `D:\Programs\Capy\workspace\machine-mail-paper\paper.md` | Salik review | M |

**Gate:** full matrix on `dirgha-server`; 0.2.0 evidence folder complete.
`mlai` sandbox variant of the matrix is **BLOCKED** (2 active cloud computers) → fallback
`dirgha-server` sequential.

### Sprint 7 (W13–14) · Release candidate
**Goal:** freeze, document the threat model, prepare funder material.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S7-T1 | RC freeze; full gate on `dirgha-server`; fix-only window | `docs/release-evidence/rc-0.2.0.md` (new) | `$LSH -m unittest discover -s tests -p "test_*.py" -v` | M |
| S7-T2 | `SECURITY.md` rewrite + threat model | `SECURITY.md`, `docs/19-THREAT-MODEL.md` (new) | reviewed by Salik | M |
| S7-T3 | OpenSats + NLnet one-pagers | `launch_and_funding_pack/06-GRANT-ONEPAGERS.md` (new) | one page each, claims mapped | M |
| S7-T4 | Demo video script/storyboard | `docs/20-DEMO-VIDEO-SCRIPT.md` (new) | reviewed | S |

**Gate:** RC tag approved by Salik; `docs/15` checklist items 1, 2 and 9 all satisfied.

### Sprint 8 (W15–16) · Publish & submit
**Goal:** everything public, only with approval.

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| S8-T1 | Public repo publication (`gh repo create … --public --push`) | remote state; needs approval | Salik says "publish" | S |
| S8-T2 | PyPI name reservation + release upload | package index; needs approval | `pip install postboxd==0.2.0` in a clean venv | S |
| S8-T3 | OpenSats and NLnet submissions | external forms | acknowledgement emails recorded | M |
| S8-T4 | Community bootstrap: issue templates, CONTRIBUTING refresh | `.github/ISSUE_TEMPLATE/*.yml` (new), `CONTRIBUTING.md` | rendered on the published repo | S |

**Gate:** Salik's explicit approval for every public act. Nothing in S8 runs unattended.

---

## 3. Wave & parallelisation table

A **wave** is one sprint's set of tasks grouped by whether they can run at the same time.
Rule: **one task per file per wave**; a task that needs a file already in the wave waits for
the next wave.

| Wave | Runs in parallel (disjoint files) | Must serialise (shared file) | Integration point | Gate |
|---|---|---|---|---|
| W1 | S1-T1 (evidence doc), S1-T3 (`test_attestation.py`), S1-T5 (new test files) | **S1-T2** (`crypto_hal.py`, `cli.py`) → **S1-T4** (`crypto_hal.py` docstring) | after S1-T2: re-run `test_security_defaults.py`; after S1-T5: full gate | 61 tests |
| W2 | S2-T1 (`enclave_linux_tpm.py`), S2-T3 (`ratchet.py`), S2-T4 (`test_nip44.py`), S2-T5 (pack doc) | **S2-T2** (`crypto_hal.py`, `win_tpm_enclave.py`) after S2-T1's probe interface lands | merge order S2-T3 → S2-T2 → S2-T1; full gate | ratchet + nip44 + probe |
| W3 | S3-T1 (`groups.py`), S3-T3 (`transports/`), S3-T4 (`bridges.py`), S3-T5 (evidence) | **S3-T2** (ADR only; no code) may run anywhere | `test_full_stack.py` after S3-T4 | groups + transport + full stack |
| W4 | S4-T2 (`iroh_transport.py`), S4-T3 (`rns_sidecar.py`), S4-T4 (`meshtastic_client.py`), S4-T5 (`web_console.py`) | **S4-T1** (`storage.py` Blossom methods) | `postbox status` check after all five | 5 test files |
| W5 | S5-T2 (`postage_bonds.py`), S5-T3 (`local_llm_agent.py`), S5-T4 (`abundance_escrow.py`), S5-T5 (`reputation_ledger.py`) | **S5-T1** (`firewall.py`) first, then firewall-dependent integration only | rewrite `test_full_stack.py` firewall test last | firewall test |
| W6 | S6-T2 (`scripts/fuzz_wire.py`), S6-T3 (evidence), S6-T4 (packaging evidence), S6-T5 (paper, outside repo) | **S6-T1** (`pyproject.toml`, `__init__.py`, `CHANGELOG`, `README`) | full gate after S6-T1 | matrix logs |
| W7 | S7-T2 (`SECURITY.md`), S7-T3 (grant doc), S7-T4 (video script) | **S7-T1** (RC freeze: no other writes while the gate runs) | RC evidence file | full gate |
| W8 | S8-T2, S8-T3, S8-T4 (external/independent) | **S8-T1** (publication) must precede any link to the repo | Salik's approval | published repo |

**Standing serialisation rules**
- `postboxd/crypto_hal.py` has one owner per wave (E1 owns it; E2 hands off at integration).
- `postboxd/firewall.py`: S5-T1 owns the file until `test_ucan.py` is green.
- `postboxd/__init__.py`: only the E5 version task writes it in a release wave.
- `tests/test_v10_complete.py` is a hotspot until S1-T5 splits it: **no two lanes touch it**.
- `README.md` is edited in W1 (S1-T4) and W6 (S6-T1) only.
- `pyproject.toml` is edited in W6 (S6-T1) and W6 packaging only.
- `postboxd/postage.py` has one owner per wave: W8-T2 (bond wiring), W9-T2 (live mint), then
  W10-T2 fix-only while the end-to-end tests run.
- `postboxd/marmot.py` is owned by W10-T1 after the E2 integration.

### Wave 8-10 · next lanes

Same rules as above: one task per file per wave, and a lane that needs a file already in the wave
waits for the next one. Each lane is sized for one worker.

**Wave 8 · MLS decision, bond wiring, enclave driver, fuzz seeds**

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| W8-T1 | MLS engine ADR: OpenMLS Rust sidecar vs `mls-rs`; licence and process boundary | `docs/17-ADR-0001-MLS-ENGINE.md` (new) | Salik review; linked from README | S |
| W8-T2 | Wire the refundable bond ledger into the postage engine (verify → lock → accept/refund/slash/timeout) | `postboxd/postage.py`, `tests/test_postage_bonds.py` | `& $PY -m unittest discover -s tests -p "test_postage_bonds.py" -v` | M |
| W8-T3 | Linux TPM 2.0 enclave driver behind an extra (probe, sign, clean skip without a TPM) | `postboxd/enclave_linux_tpm.py`, `tests/test_enclave_linux_tpm.py` (new) | `& $PY -m unittest discover -s tests -p "test_enclave_linux_tpm.py" -v` | L |
| W8-T4 | Fuzz and property harness: SMTP/IMAP lines, relay events, NIP-44 unpad | `scripts/fuzz_wire.py`, `tests/test_fuzz_seeds.py` (new) | `& $PY -m unittest discover -s tests -p "test_fuzz_seeds.py" -v`, then a 100k-iteration run with no crash | M |

**Gate W8:** full gate green; `test_postage_bonds.py` and `test_fuzz_seeds.py` green; ADR merged.

**Wave 9 · MLS sidecar, live mint, iroh blobs, fuzz campaign**

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| W9-T1 | OpenMLS sidecar client (spawn an external process; no code import) | `postboxd/mls_sidecar.py`, `tests/test_mls_sidecar.py` (new) | `& $PY -m unittest discover -s tests -p "test_mls_sidecar.py" -v` | L |
| W9-T2 | Live Cashu mint: NUT HTTP against a Nutshell test mint; skip without `CASHU_TEST_MINT_URL` | `postboxd/postage.py`, `tests/test_postage_bonds.py` | `& $PY -m unittest discover -s tests -p "test_postage_bonds.py" -v` with the mint URL set; clean skip otherwise | L |
| W9-T3 | iroh blob framing over QUIC streams (SHA-256 addressed); skip without the wheel | `postboxd/iroh_transport.py`, `tests/test_iroh_transport.py` (new) | `& $PY -m unittest discover -s tests -p "test_iroh_transport.py" -v` | M |
| W9-T4 | 100k-iteration fuzz campaign on `dirgha-server`, evidence pasted | `docs/release-evidence/fuzz-0.2.0.md` (new) | no crash; tail pasted | S |

**Gate W9:** `test_mls_sidecar.py`, `test_postage_bonds.py` and `test_iroh_transport.py` green on
`dirgha-server`; fuzz evidence committed.

**Wave 10 · Interop and end-to-end**

| ID | Task | Write area | Acceptance | Effort |
|---|---|---|---|---|
| W10-T1 | MLS group interop against the Marmot-shaped fixture; the group claim stays gated on it | `postboxd/marmot.py`, `tests/test_marmot.py` | `& $PY -m unittest discover -s tests -p "test_marmot.py" -v` | M |
| W10-T2 | Bond → mint → settlement end-to-end: lock, HODL, accept/slash/timeout refunds | `tests/test_postage_live.py` (new) | `& $PY -m unittest discover -s tests -p "test_postage_live.py" -v` | M |
| W10-T3 | Enclave probe matrix surfaced in `postbox status`; `SECURITY.md` matches it | `postboxd/win_tpm_enclave.py`, `postboxd/cli.py`, `tests/test_enclave_probe.py` (new), `SECURITY.md` | `& $PY -m unittest discover -s tests -p "test_enclave_probe.py" -v` | M |
| W10-T4 | Ratchet state-compromise and property vectors (FS/PCS) | `postboxd/ratchet.py`, `tests/test_ratchet.py` | `& $PY -m unittest discover -s tests -p "test_ratchet.py" -v` | M |

**Gate W10:** full gate on `dirgha-server`; every group/mail/postage claim in README maps to a
passing test id (claim-to-evidence map).

---

## 4. Build & deploy plan

### 4.1 dirgha-server — authoritative Linux CI
- **Role:** the only machine whose result counts as "green on Linux". Sequential runs, one suite at a time (shared machine).
- **Per-gate sequence:**
  ```bash
  $LSH -m compileall -q postboxd tests
  $LSH -m unittest discover -s tests -p "test_*.py" -v
  ```
- **Evidence:** paste the tail (`Ran N tests`, `OK`) into `docs/release-evidence/<date>-dirgha-server.log`.
- **Never:** two full suites concurrently, or a suite plus a build.
- **Platform-only tests** (Windows CNG): skip with `unittest.skipUnless`, never fail the Linux gate.

### 4.2 mlai cloud sandbox — disposable heavy compute
- **Role:** Linux matrix 3.11/3.13, TPM emulation (`swtpm`), long fuzz campaigns, Android/ESP32 simulation.
- **Status:** **BLOCKED** while 2 cloud computers are active. Mark such tasks BLOCKED, don't idle a sprint on them; the `dirgha-server` sequential fallback is authoritative.
- **Hygiene:** stage only `src/`, `tests/`, `scripts/` in a temp folder; never sync the whole repo; long installs in `nohup` with a log.

### 4.3 Laptop (Windows 10, 8 GB) — light edits only
- Single test-file runs: `& $PY -m unittest discover -s tests -p "test_<name>.py" -v`.
- No full matrix, no long fuzz campaign, no Android emulator (no VT-x).
- Editing docs and one module per wave; commit locally only.

### 4.4 Promotion path
`laptop lane green` → integrate → `dirgha-server full gate` → RC freeze → tag `v0.2.0` → publish (Salik's approval).

---

## 5. Risk register

| ID | Risk | Likelihood | Impact | Mitigation | Trigger |
|---|---|---|---|---|---|
| R1 | **Bus factor 1** — single author, no independent audit | High | High | CONTRIBUTING, good-first-issue set, second-reviewer sessions, external crypto review before any "secure" claim or 1.0 | any public "secure" wording |
| R2 | **MLS claims** — `RatchetSession` is an HKDF ratchet; Marmot/MDK interop would fail today | High | High | De-claim (S1-T4, S3-T2), group wire tests (S3-T1), never say MLS in release notes until vectors pass | README/spec says MLS |
| R3 | **Licence traps** — AGPL/GPL neighbours (SimpleX, libsignal, Session, Briar, Meshtastic, Stalwart), Reticulum custom AI-training clause, Sideband CC BY-NC-SA | Medium | High | Sidecar-only interop, no vendoring, licence boundary doc, counsel before RNS sidecar, keep Reticulum out of the shipped wheel | any new dependency/sidecar |
| R4 | Demo factory CA makes attestation meaningless in a release | High | High | S1-T2 forces explicit dev mode; `postbox status` surfaces it | release build |
| R5 | Pure-Python crypto side channels; unaudited daemon | High | High | Scope statement, external review (R1), no "constant-time" claim | publication |
| R6 | Cloud capacity blocked (2 active cloud computers) | High | Medium | `dirgha-server` fallback; heavy tasks marked BLOCKED, not silently dropped | sprint planning |
| R7 | Standards absorption (Marmot/NIP-17 add postage/attestation) | Medium | Medium | Publish early, cite interop targets, focus on attestation+capability binding | upstream NIP merge |
| R8 | Grant claims drift from code (reviewers fact-check) | Medium | High | Claim-to-evidence map (S2-T5); never double-bill a milestone | grant draft |
| R9 | Deliverability wall — no domain/DKIM/IP reputation | High | Medium | Position as machine inbox + bridge operator; don't promise human deliverability | marketing copy |
| R10 | Windows-only hardware path; Linux TPM untested here | High | Medium | S2-T1 behind extra with skips; `dirgha-server` matrix | release notes |

---

## 6. Definition of done (per task)

1. The task's acceptance command passes on the lane machine.
2. No other lane's files modified.
3. New behaviour has a test in its own file (not appended to a shared mega-file).
4. Claims added to README/docs are in the claim-to-evidence map.
5. Evidence pasted into `docs/release-evidence/` when the task is a gate.
