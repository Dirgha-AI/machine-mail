# Packaging & CI

**Date:** 2026-12-19 · Covers the `pyproject.toml` metadata and optional extras,
the GitHub Actions workflow, and where continuous integration actually runs.
Companion to the optional-extras ADR in `docs/17` (in progress at the time of
writing); if the ADR and this document disagree, the ADR wins and this file
gets updated.

## 1. Three environments, three roles

| Environment | OS / interpreters | Role | Authoritative for |
|---|---|---|---|
| **Local Windows dev machine** | Windows, Python 3.11–3.13 via `uv` | fast inner loop | Windows CNG (`bcrypt.dll`) signing, COM/serial ports, service-install script |
| **GitHub Actions** | `ubuntu-latest` 3.11/3.12/3.13 + `windows-latest` 3.12 | public gate on every push to `main` and every PR | cross-version compile + full unittest suite |
| **Linux CI runner** | Linux | authoritative Linux CI and release gate | the Linux run that must be green before a tag or release |

GitHub Actions is a gate, not the release authority: a green PR run is necessary
but not sufficient. Run the full suite on Linux (3.11, 3.12, 3.13) before tagging.

## 2. How to run each

**Local (PowerShell):**

```powershell
python -m compileall -q postboxd tests
python -m unittest discover -s tests -p "test_*.py" -v
# or, with the launcher: py -m unittest discover -s tests -p "test_*.py" -v
```

**GitHub Actions:** runs automatically on push to `main` and on pull requests.
Inspect it with `gh run list --workflow tests` and `gh run watch`.

**Linux CI runner (authoritative):**

```bash
python -m compileall -q postboxd tests
python -m unittest discover -s tests -p "test_*.py" -v
```

Repeat under each supported interpreter (3.11, 3.12, 3.13). The Windows-CNG
tests (`tests/test_v05_sequential.py`, guarded by
`@unittest.skipUnless(sys.platform == "win32", ...)`) skip on Linux by design;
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
- **YAML validation:** the file is parsed with PyYAML 6.0.3 when available
  (never installed for this). PyYAML is not a project dependency
  and the workflow does not use it; on a machine without it, the file must be
  reviewed by hand.
- **Gates job:** `gates` runs on `ubuntu-latest` with Python 3.12 and installs
  nothing: `python scripts/check_docs_neutral.py` then
  `python scripts/check_budgets.py --soft --json`. See section 5.

## 5. Lightness and neutrality gates (E0-04, E10-05)

Two stdlib scripts turn the budgets in `ROADMAP.md` §2 and the public-doc
wording rules into something CI can fail on. Both are offline, need no
installs, and finish in a few seconds.

**`scripts/check_budgets.py`** — measures the light/fast budgets and prints a
table, or a JSON report with `--json`:

| Metric | Budget | Enforced |
|---|---|---|
| runtime dependencies (`pyproject.toml`) | `[]` | hard, always |
| MCP tools (`len(inbox.mcp.TOOLS)`) | 24 | hard, always |
| console source files | 1 (inline `inbox/ui.py`) | hard, always |
| console external resources (CDN, fonts, images) | 0 | hard, always |
| import of store + server + mailgw | ≤ 800 ms (warn), 2000 ms (hard) | strict |
| startup to first `/healthz` 200 | ≤ 2 s | strict |
| idle working set | ≤ 35 MB | strict |
| loopback SMTP median (5 transactions) | ≤ 300 ms | strict |

Modes: default (structural gates fail the run, timing budgets only warn),
`--strict` (timing budgets fail too — use this at the release gate), `--soft`
(warn only — what CI runs, because shared runners are noisy). The harness
spawns `python -m inbox serve` on an ephemeral loopback port with a temporary
database, times the first healthy response, reads the child's working set, then
terminates it and deletes the database. SMTP latency is five real submissions
through an in-process implicit-TLS loopback gateway built with the throwaway
certificate generator (`inbox.k9_setup`); if the gateway cannot be built it
falls back to in-process compose timing and labels the metric
`compose_median_ms` so the report never claims a measurement it did not take.
Working set is read through `psapi` on Windows and `/proc/<pid>/status` on
Linux; where neither is available the row is `n/a` and does not fail.

**`scripts/check_docs_neutral.py`** — scans `README.md`, `llms.txt`,
`AGENTS.md`, `CITATION.cff`, `NOTICE`, `RELEASE.md`, `CHANGELOG.md`,
`DEMO_RUNBOOK.md`, `SECURITY.md`, `ROADMAP.md`, `CONTRIBUTING.md`,
`docs/*.md`, `paper/README.md`, `paper/paper.md` and `skills/**/*.md` for
internal-only process words, internal host names, local absolute paths and the
bare names of third-party products. Matches print as `file:line:term` and the
script exits non-zero. The allowlist is narrow and reviewable: canonical
licence attribution lines, reference URLs, and generic engineering nouns inside
a described phrase are excused, and excused matches are still listed under
`allowed` in the JSON report instead of disappearing. `--paths` adds extra
files or directories; `--root` scans another checkout.

Both gates run in the `gates` CI job. A release runs the budget harness with
`--strict` on the Linux release runner, where the timing numbers are the
authoritative ones.

## 6. Release checklist

Package metadata: name `postboxd`, version in `pyproject.toml` (single source),
licence `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`), repo
`https://github.com/Dirgha-AI/machine-mail`.

1. Full suite green on Linux (3.11/3.12/3.13) and Windows; GitHub Actions green
   on `main`.
2. `CHANGELOG.md` updated; version bumped in `pyproject.toml`.
3. Commit and tag authored as **Salik Shah** (`git config user.name "Salik Shah"`,
   `git config user.email "793369+salikshah@users.noreply.github.com"`).
4. Annotated tag `vX.Y.Z`. A published tag is never force-pushed; defects are
   fixed in a new PATCH release.
5. Push the branch and tag when releasing.
6. `gh release create vX.Y.Z --title "vX.Y.Z" --notes-file <notes>` (draft first,
   then publish).
7. PyPI: the `postboxd` name reservation is **pending**. Once enabled:
   `python -m build`, then `twine upload dist/*`.
8. Post-release: fresh venv `pip install postboxd==X.Y.Z`, smoke-test
   `postbox --help` and the quickstart, update `CHANGELOG.md` and the status page.

## 7. Install channels (E9-07)

The core stays stdlib-only (`dependencies = []`); every channel below runs the
same `python -m inbox serve` process and keeps the console bound to
`127.0.0.1:8090` by default. Set `INBOX_CONSOLE_PASSWORD` (or
`INBOX_CONSOLE_PASSWORD_FILE`) to require a console login, and put an
authenticating TLS proxy in front before exposing the port beyond loopback.

| Channel | Entry point | What it sets up |
|---|---|---|
| Console scripts | `pipx install .` or `pip install .` | `postbox`, `inbox` and `machine-mail` (`machine-mail serve ...`) |
| User installer (Linux/macOS) | `sh packaging/install.sh` | pipx when present, else an offline venv at `~/.local/share/machine-mail/venv`; env template at `~/.config/machine-mail/env`; systemd user unit or macOS LaunchAgent |
| systemd (system mode) | `packaging/systemd/machine-mail.service` | `machine-mail` service user, `StateDirectory=machine-mail`, `/etc/machine-mail/env`, hardening (`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/machine-mail`) |
| launchd (macOS) | `packaging/launchd/ai.dirgha.machine-mail.plist` | LaunchAgent `ai.dirgha.machine-mail`, `RunAtLoad`/`KeepAlive`, log files under `~/Library/Logs` |
| Windows | `packaging/windows/install-service.ps1` | per-user Scheduled Task at logon (default) or `sc.exe` service with `-AsService`; `-Uninstall` removes it; parameters `-PythonPath`, `-RepoPath`, `-DbPath` |
| Docker / Compose | `Dockerfile`, `docker-compose.yml` | non-root user `inbox` (uid 10001), `VOLUME /data`, `EXPOSE 8090`, stdlib `urllib` healthcheck on `/healthz`, no `pip install`, compose port `127.0.0.1:8090:8090` |
| Nix flake | `flake.nix` | `nix run github:Dirgha-AI/machine-mail` (wraps `inbox serve`), `nix build` for `machine-mail`/`inbox`/`postbox`, `nix develop` with Python 3.12 + pytest |

`packaging/install.sh --uninstall` removes the unit/plist, the venv or app copy
and the pipx install, keeping the database and env file. The flake pins
`nixpkgs` `nixos-24.11` and builds with `python312`; `doCheck = false` because
the full suite lives in `tests/` and runs in CI and `nix develop`, not inside
the package build.

`tests/test_packaging.py` validates all of the above statically (pyproject
metadata, unit/plist structure, Dockerfile `COPY` sources and runtime contract,
compose ports/volume, flake markers, `sh -n` syntax when `sh` is available).
Docker, Nix, systemd and launchd are not executed by the test suite: run each
channel once on a host that has it before claiming it verified.
