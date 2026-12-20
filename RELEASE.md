# Releasing Machine Mail

This document covers verifying the tree, regenerating the SBOM, tagging a release,
pushing it and creating the GitHub release for `postboxd` (Machine Mail / Dirgha Inbox).
The full owner-gated checklist is in
[docs/35-RELEASE-CHECKLIST.md](docs/35-RELEASE-CHECKLIST.md); packaging details are in
[docs/18-PACKAGING-AND-CI.md](docs/18-PACKAGING-AND-CI.md) and reproducible builds in
[docs/34-REPRODUCIBLE-BUILDS.md](docs/34-REPRODUCIBLE-BUILDS.md).

## 1. Version sources

All current-release sources must agree before tagging:

| Source | Field |
|---|---|
| `pyproject.toml` | `[project].version` (canonical) |
| `postboxd/__init__.py` | `__version__` |
| `inbox/__init__.py` | `__version__` (bump it with the others) |
| `CHANGELOG.md` | newest released heading, e.g. ``## [`v0.1.1`] - 2026-12-21`` |
| `docs/35-RELEASE-CHECKLIST.md` | `<!-- release-version: 0.1.1 -->` marker |

`scripts/release-dry-run.py --check-only` enforces `pyproject.toml`,
`postboxd/__init__.py`, the newest released `CHANGELOG.md` heading and every
`release-version: X.Y.Z` marker. Keep `inbox/__init__.py` in step by hand.

## 2. Pre-flight

- [ ] Version bumped in every source above and `CHANGELOG.md` cut.
- [ ] Version sources agree: `python scripts/release-dry-run.py --check-only`
- [ ] Full suite green on Windows and on `dirgha-server` (Linux 3.11, 3.12, 3.13):
      `python -m unittest discover -s tests -p "test_*.py"`
- [ ] CI matrix green on `main` (Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates).
- [ ] Offline rehearsal passes (build, isolated install, entry points, SBOM):
      `python scripts/release-dry-run.py`
- [ ] Working tree is clean and committed as **Salik Shah**
      (`git config user.name "Salik Shah"`, `git config user.email "793369+salikshah@users.noreply.github.com"`).
- [ ] The tag does not already exist: `git tag -l "v$VERSION"` prints nothing.

The dry run makes no network call and uploads nothing; the tests run it with sockets
blocked to prove that. It needs `setuptools`, `wheel` and `build` importable locally
(never runtime dependencies).

## 3. SBOM regeneration

The committed CycloneDX 1.5 SBOM is `docs/sbom.cdx.json`, pinned to a fixed epoch so two
runs over the same tree are byte-identical:

```bash
SOURCE_DATE_EPOCH=315532800 python scripts/make_sbom.py --output docs/sbom.cdx.json
```

`315532800` is 1980-01-01T00:00:00Z. On PowerShell:
`$env:SOURCE_DATE_EPOCH="315532800"; python scripts/make_sbom.py --output docs/sbom.cdx.json`.
Commit the regenerated file; `git diff --exit-code docs/sbom.cdx.json` after a second run
confirms it is deterministic.

## 4. Tag convention

- Annotated, signed tag: `git tag -s "v$VERSION" -m "Machine Mail $VERSION"`.
- **Never rewrite, move or force-push a published tag.** Fix defects in a new PATCH
  release (example: `v0.1.0` -> `v0.1.1` was a PATCH for K-9 Sent/reply sync, SMTP parsing,
  console redesign and the 24-tool MCP `inbox_compose` addition).
- Tags are authored as Salik Shah; commits must link to GitHub `salikshah`.

## 5. Push and GitHub release

Only the owner publishes. After explicit per-instance approval:

```bash
git push origin main
git push origin "v$VERSION"
```

Create a **draft** GitHub release for the tag with notes from `CHANGELOG.md`, and attach
the SBOM and checksums once artifacts are built:

```bash
gh release create "v$VERSION" --draft --title "Machine Mail $VERSION" --notes-file <notes>
```

Release assets, when built: sdist, wheel, `sbom.cdx.json` and `SHA256SUMS` — nothing else.

## 6. PyPI

Not yet. The `postboxd` name reservation is pending; no trusted publisher or release
workflow is active. When approved, follow section 7 of
[docs/35-RELEASE-CHECKLIST.md](docs/35-RELEASE-CHECKLIST.md) (PyPI trusted publishing via
the protected `pypi` environment, owner-gated).

## 7. Owner-gated rules

- Pushing to any remote, creating a tag on a remote, publishing a release, flipping the
  repository from private to public, uploading to PyPI and announcing all require the
  owner's explicit, per-instance approval.
- A release checklist or dry run prepares a release; it never authorises one.
- No competitor names in release notes, changelogs or announcements.

## 8. Current state

- **v0.1.1** — commit `7f0e2bd`, tag `v0.1.1` pushed to the private `origin`; a draft
  GitHub release exists (not published).
- **v0.1.0** — tagged at commit `292dcc7` (first release tag under the Machine Mail name).
- Repository is **private**; PyPI publishing is not enabled.
