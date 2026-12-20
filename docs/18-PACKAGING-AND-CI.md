# Packaging & CI

**Date:** 2026-12-19 · Covers the `pyproject.toml` metadata and optional extras,
the GitHub Actions workflow, and where continuous integration actually runs.
Companion to the optional-extras ADR in `docs/17` (in progress at the time of
writing); if the ADR and this document disagree, the ADR wins and this file
gets updated.

## 1. Three environments, three roles

| Environment | OS / interpreters | Role | Authoritative for |
|---|---|---|---|
| **Laptop** (this Windows machine) | Windows 11, Python 3.11–3.13 via `uv` | fast inner loop | Windows CNG (`bcrypt.dll`) signing, COM/serial ports, service-install script |
| **GitHub Actions** | `ubuntu-latest` 3.11/3.12/3.13 + `windows-latest` 3.12 | public gate on every push to `main` and every PR | cross-version compile + full unittest suite |
| **dirgha-server** | Linux | authoritative Linux CI and release gate | the Linux run that must be green before a tag or release |

GitHub Actions is a gate, not the release authority: a green PR run does not
authorise a release. dirgha-server's Linux run decides that.

## 2. How to run each

**Laptop (PowerShell):**

```powershell
& "C:\Users\ABC\AppData\Roaming\uv\python\cpython-3.12.6-windows-x86_64-none\python.exe" -m compileall -q postboxd tests
& "C:\Users\ABC\AppData\Roaming\uv\python\cpython-3.12.6-windows-x86_64-none\python.exe" -m unittest discover -s tests -p "test_*.py" -v
# or, with the launcher: py -m unittest discover -s tests -p "test_*.py" -v
```

**GitHub Actions:** runs automatically on push to `main` and on pull requests.
Inspect it with `gh run list --workflow tests` and `gh run watch`. Pushing to
GitHub still requires Salik's explicit, per-instance permission.

**dirgha-server (Linux, authoritative):**

```bash
python -m compileall -q postboxd tests
python -m unittest discover -s tests -p "test_*.py" -v
```

Repeat under each supported interpreter (3.11, 3.12, 3.13). The Windows-CNG
tests (`tests/test_v05_sequential.py`, guarded by
`@unittest.skipUnless(sys.platform == "win32", ...)`) skip here by design;
that is why the GitHub workflow also runs one Windows job.

## 3. Extras matrix

The core is stdlib-only: `dependencies = []` never changes. Extras are lazy
adapters, imported at call time, never at module load.

| Extra | Requirement | Unlocks in the code | Without it |
|---|---|---|---|
| *(core)* | none | loopback SMTP/IMAP/JMAP/MCP, storage, firewall, pure-Python crypto | — |
| `crypto` | `cryptography>=42` | optional accelerated crypto adapter | pure-Python fallback |
| `pgp` | `PGPy>=0.6` | OpenPGP interop | OpenPGP interop unavailable |
| `iroh` | `iroh>=0.1` | `transport.IrohTransport` QUIC streams | `TransportUnavailable` |
| `serial` | `pyserial>=3.5` | `radio_bridge.open_port` for real KISS serial radios | `TransportUnavailable` |

```powershell
python -m pip install -e ".[serial]"
python -m pip install -e ".[crypto,pgp,iroh,serial]"
```

Note: the `iroh` Python wheels expose QUIC streams only; iroh-blobs is not yet
exposed to Python, so blob transfer stays on the local content-addressed store.

## 4. The GitHub workflow (`.github/workflows/tests.yml`)

- **Triggers:** push to `main`, every pull request. `permissions: contents: read`.
- **Matrix:** `ubuntu-latest` × 3.11/3.12/3.13, plus `windows-latest` × 3.12 via
  a matrix `include` (the Windows-CNG tests skip elsewhere). `fail-fast: false`.
- **Job timeout:** `timeout-minutes: 20`.
- **Steps:** `actions/checkout@v4`, `actions/setup-python@v5`, CI-only
  `setuptools`/`build` tooling, then
  `python -m compileall -q postboxd inbox tests scripts`, then
  `python -m unittest discover -s tests -p "test_*.py" -v`.
- **Audit gates job:** a separate `audit-gates` job runs on `ubuntu-latest`
  and `windows-latest` with Python 3.12: claim-to-evidence map
  (`scripts/check_claim_map.py`), license scan (`scripts/check_licenses.py`,
  zero runtime deps / zero copyleft runtime), package metadata
  (`scripts/check_metadata.py`), deterministic CycloneDX SBOM
  (`scripts/make_sbom.py`), reproducible wheel comparison
  (`scripts/repro_build.py`), and offline isolated-venv wheel install smoke
  (`scripts/package_smoke.py`). See `docs/34-REPRODUCIBLE-BUILDS.md`.
- **YAML validation:** the file was parsed with the PyYAML 6.0.3 already present
  on the laptop (never installed for this). PyYAML is not a project dependency
  and the workflow does not use it; on a machine without it, the file must be
  reviewed by hand.

## 5. Release checklist

Package metadata: name `postboxd`, version in `pyproject.toml` (single source),
licence `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`), repo
`https://github.com/Dirgha-AI/machine-mail`.

1. Full suite green on the laptop (Windows) and on dirgha-server (Linux) for
   3.11/3.12/3.13; GitHub Actions green on `main`.
2. `CHANGELOG.md` updated; version bumped in `pyproject.toml`.
3. Commit and tag authored as **Salik Shah** (`git config user.name "Salik Shah"`,
   `git config user.email "793369+salikshah@users.noreply.github.com"`).
4. Annotated tag `vX.Y.Z`. A published tag is never force-pushed; defects are
   fixed in a new PATCH release.
5. Push branch and tag only with Salik's explicit "push/publish" for that request.
6. `gh release create vX.Y.Z --title "vX.Y.Z" --notes-file <notes>` after approval.
7. PyPI: the `postboxd` name reservation is **pending approval**. Once approved:
   `python -m build`, then `twine upload dist/*` (also approval-gated).
8. Post-release: fresh venv `pip install postboxd==X.Y.Z`, smoke-test
   `postbox --help` and the quickstart, update `docs/15` and the status page.
