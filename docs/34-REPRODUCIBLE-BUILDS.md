# Reproducible Builds and SBOM

**Date:** 2026-12-19. This documents what is deterministic today and what is
not. No external audit has reviewed these gates.

## 1. How to reproduce

```bash
# Builds the tree twice in fresh copies with a fixed SOURCE_DATE_EPOCH and
# compares SHA-256 hashes. Exits non-zero if the wheel differs.
python scripts/repro_build.py --json

# Same with an explicit epoch (default 315532800 = 1980-01-01T00:00:00Z, the
# zip timestamp floor):
SOURCE_DATE_EPOCH=315532800 python scripts/repro_build.py

# Strict mode also fails if raw sdist archives differ (they currently do):
python scripts/repro_build.py --strict-sdist

# Deterministic CycloneDX 1.5 SBOM (runtime components only):
python scripts/make_sbom.py --output dist/sbom.cdx.json

# Package metadata check against source and the built wheel:
python scripts/check_metadata.py --wheel dist/postboxd-0.5.0-py3-none-any.whl

# Offline install into an isolated venv + entry-point smoke:
python scripts/package_smoke.py
```

`scripts/repro_build.py` copies the tree with `shutil.copytree` (excluding
`.git`, caches, build/dist output, databases and Rust `target/`), sets
`SOURCE_DATE_EPOCH`, `PYTHONHASHSEED=0` and
`PIP_DISABLE_PIP_VERSION_CHECK=1`, and runs
`python -m pip wheel --no-deps --no-build-isolation` in each copy. The two
builds use the same interpreter and installed build backend (setuptools).

## 2. Measured result (2026-12-19)

Environment: Python 3.12.3, setuptools 82.0.1, Linux x86_64, epoch
`315532800`.

| Artifact | Result | Notes |
|---|---|---|
| Wheel (`postboxd-0.5.0-py3-none-any.whl`) | **Reproducible** | Byte-identical SHA-256 across both fresh tree copies. Sample hash: `34e9f5a71f2f48420708076b15f35e0472826052efb824176c5d2b5b66e77579`. |
| sdist (`postboxd-0.5.0.tar.gz`) raw archive | **Not byte-identical** | Sample hashes differed (`5875bb55...` vs `85700225...`). See section 3. |
| sdist normalized payload | **Reproducible** | Members sorted, owner/group/mtime fixed to epoch, mode normalized, gzip mtime 0. Sample digest: `45a6e5bd038c8599e8ab7cc2b119214811840c060483bc923cf6afaa9256d30d`. |

Hashes change whenever the packaged source, README/licence metadata or build
backend changes. The gate is the comparison result, not a pinned hash.

## 3. Non-determinism found in the sdist

The raw sdist differs between builds because setuptools writes each archive
member's filesystem mtime, emits a generation timestamp in `PKG-INFO`, and
gzip stores the archive mtime. `SOURCE_DATE_EPOCH` is not enough to make the
raw `.tar.gz` byte-identical with the current setuptools backend.

`scripts/repro_build.py` therefore reports:

- raw sdist hashes (informational; `--strict-sdist` turns a mismatch into a
  failure if a future backend makes this deterministic), and
- `normalized_sha256`: a SHA-256 over the sdist payload after sorting members,
  fixing uid/gid/uname/gname/mtime, normalizing modes and writing gzip with
  `mtime=0`. This must match between builds and is covered by
  `tests/test_audit_hardening.py::TestReproducibleBuild`.

The wheel is the release gate: it contains the package modules plus fixed
licence/readme metadata, has no runtime dependencies, and is byte-identical.

## 4. SBOM determinism and scope

`scripts/make_sbom.py` generates a CycloneDX 1.5 JSON document describing the
shipped distribution:

- Product: `postboxd` with version and `pkg:pypi/postboxd@<version>` purl, plus
  the `MIT OR Apache-2.0` license expression.
- Components: runtime dependencies from `pyproject.toml` (`dependencies = []`
  today, so zero components). Optional extras are separate installs and are
  covered by `scripts/check_licenses.py`, not bundled in the wheel.
- Serial number: UUIDv5 derived from name, version and sorted components, so
  it is stable for the same content.
- Timestamp: omitted unless `SOURCE_DATE_EPOCH` is set; when set it is the
  UTC RFC 3339 rendering of that epoch.
- Rendering: `json.dumps(..., indent=2, sort_keys=True)` plus trailing newline.

Running the generator twice over the same tree produces byte-identical output;
the test suite checks this, the schema fields, the zero-component runtime SBOM
and the epoch timestamp. A generated copy is committed at
[`docs/sbom.cdx.json`](sbom.cdx.json) (epoch `315532800`) and a regression test
asserts it matches the current tree; regenerate it with
`SOURCE_DATE_EPOCH=315532800 python scripts/make_sbom.py --output docs/sbom.cdx.json`
when packaging metadata changes.

## 5. CI integration

`.github/workflows/tests.yml` runs the license, metadata, claim-map, SBOM,
reproducibility and offline package-smoke gates in a dedicated `audit-gates`
job on `ubuntu-latest` and `windows-latest` (Python 3.12), alongside the
unit-test matrix on Python 3.11-3.13 (Linux) and Python 3.12 (Windows). The
workflow installs `setuptools` and `build` as CI tooling only; neither is a
runtime dependency of `postboxd`.
