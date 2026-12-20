# Release Checklist — postboxd

<!-- release-version: 0.1.0 -->

**Status:** owner-gated. This checklist prepares a release; it never authorises
one. Every push, tag, GitHub release, PyPI upload and announcement needs an
explicit per-instance "publish" from the owner (see `AGENTS.md`).

Companions: `docs/36-ANNOUNCEMENT-DRAFT.md` (announcement text),
`docs/18-PACKAGING-AND-CI.md` (packaging matrix), `scripts/release-dry-run.py`
(the offline proof that the tree is releasable).

Conventions used below:

- `VERSION` is always read from `pyproject.toml`, never typed by hand.
- `[OWNER: ...]` marks a step only the owner can perform (credentials, UI
  settings, approval). Everything else is a command that can be run locally.
- Run from the repository root with the release branch checked out.

```bash
VERSION="$(python -c "import pathlib, tomllib; print(tomllib.loads(pathlib.Path('pyproject.toml').read_text())['project']['version'])")"
echo "$VERSION"
```

---

## 1. Version bump

- [ ] **1.1 Bump every current-release source at once.** Edit
      `pyproject.toml` (`[project].version`), `postboxd/__init__.py`
      (`__version__`), the newest released heading in `CHANGELOG.md`, and the
      `release-version` marker at the top of this file.
- [ ] **1.2 Prove the sources agree.** `python scripts/release-dry-run.py --check-only`
- [ ] **1.3 Confirm nothing else claims the old version as current.**
      `git grep -n "release-version:"` (only this file), and
      `git grep -n "$VERSION" -- pyproject.toml postboxd/__init__.py CHANGELOG.md`
- [ ] **1.4 Confirm the tag does not already exist.**
      `git tag -l "v$VERSION"` must print nothing.

## 2. Changelog cut

- [ ] **2.1 Cut the changelog.** Move `[Unreleased]` entries under
      `## [\`v$VERSION\`] - YYYY-MM-DD`, keep an empty `[Unreleased]` section at
      the top, and delete stale duplicate Unreleased blocks. Edit `CHANGELOG.md`.
- [ ] **2.2 Re-check the heading.** `python scripts/release-dry-run.py --check-only`
- [ ] **2.3 Review the notes for honesty and cleanliness.**
      `[OWNER: read the cut section; no competitor names, no unverified metrics,
      unfinished features labelled honestly]`
- [ ] **2.4 Stage and inspect the diff.** `git diff -- CHANGELOG.md pyproject.toml postboxd/__init__.py docs/35-RELEASE-CHECKLIST.md`

## 3. Test matrix confirmation

- [ ] **3.1 Compile on this host.** `python -m compileall -q postboxd tests`
- [ ] **3.2 Full suite on this host.** `python -m unittest discover -s tests -p "test_*.py" -v`
- [ ] **3.3 This change's targeted tests.**
      `python -m unittest discover -s tests -p "test_release_dry_run.py" -v`
- [ ] **3.4 Windows job (the CNG/enclave tests only run there).**
      `py -m unittest discover -s tests -p "test_*.py" -v`
- [ ] **3.5 Authoritative Linux matrix on `dirgha-server`, one interpreter at a
      time (3.11, 3.12, 3.13):**
      `ssh dirgha-server "cd /root/suite-test/machine-mail && python3 -m unittest discover -s tests -p 'test_*.py'"`
- [ ] **3.6 Confirm the public CI gate is green.**
      `gh run list --workflow tests --limit 5` then `gh run watch <run-id> --exit-status`
- [ ] **3.7 Owner signs off the matrix.**
      `[OWNER: confirm Linux 3.11/3.12/3.13 + Windows 3.12 green and the
      dirgha-server run green before tagging]`

## 4. Build

- [ ] **4.1 Build from a clean tree.**
      `rm -rf dist && python -m build --no-isolation --sdist --wheel`
      (no build isolation on purpose: it must not fetch from an index).
- [ ] **4.2 Validate the metadata twine will see.** `python -m twine check dist/*`
- [ ] **4.3 List exactly what will be uploaded.** `ls -l dist/`
- [ ] **4.4 Full offline rehearsal (build, venv install, entry points, SBOM).**
      `python scripts/release-dry-run.py`

## 5. Sign

- [ ] **5.1 Create the signed annotated tag.**
      `git tag -s "v$VERSION" -m "postboxd $VERSION"`
- [ ] **5.2 Verify the tag signature locally.** `git tag -v "v$VERSION"`
- [ ] **5.3 Sign the artifacts.**
      `python -m sigstore sign dist/*` (or `gpg --detach-sign --armor dist/*`)
- [ ] **5.4 Record checksums.** `sha256sum dist/* > dist/SHA256SUMS`
- [ ] **5.5 Owner confirms the signing identity.**
      `[OWNER: confirm the GPG key fingerprint or Sigstore OIDC identity that
      signs this release, and that the public key/certificate is published]`

## 6. SBOM attach

- [ ] **6.1 Regenerate the SBOM and keep the work directory.**
      `WORKDIR="$(python scripts/release-dry-run.py --json --workdir /tmp/opencode/mm-release | python -c 'import json,sys; print(json.load(sys.stdin)["workdir"])')"`
- [ ] **6.2 Copy it next to the artifacts.**
      `cp "$WORKDIR"/dist/postboxd-*.cdx.json dist/`
- [ ] **6.3 Verify it is reproducible and matches the artifacts.**
      `python scripts/release-dry-run.py --json | python -c 'import json,sys; d=json.load(sys.stdin); assert d["sbom"]["reproducible"] and not d["uploads"]; print(d["sbom"]["sha256"])'`
- [ ] **6.4 Attach SBOM + checksums to the GitHub release (after it exists).**
      `gh release upload "v$VERSION" dist/postboxd-*.cdx.json dist/SHA256SUMS`
- [ ] **6.5 Owner approves the attached files.**
      `[OWNER: confirm the release assets list exactly the sdist, wheel, SBOM and
      SHA256SUMS - nothing else]`

## 7. PyPI trusted publisher

- [ ] **7.1 Confirm the project name is reserved.**
      `[OWNER: PyPI says the `postboxd` name reservation is approved (it was
      pending as of docs/18)]`
- [ ] **7.2 Register the trusted publisher in PyPI.**
      `[OWNER: PyPI -> postboxd -> Publishing -> Trusted publisher: owner
      `Dirgha-AI`, repository `machine-mail`, workflow `release.yml`,
      environment `pypi`]`
- [ ] **7.3 Create the protected GitHub environment.**
      `[OWNER: GitHub -> Settings -> Environments -> new `pypi` environment with
      required reviewers (this is the second publish gate)]`
- [ ] **7.4 Verify the environment exists.**
      `gh api repos/Dirgha-AI/machine-mail/environments --jq '.environments[].name'`
- [ ] **7.5 Decide on the release workflow.**
      `[OWNER: approve committing Appendix A as .github/workflows/release.yml]`
- [ ] **7.6 No long-lived API token is required.** `[OWNER: if a token is used
      instead of trusted publishing, store it only in the `pypi` environment
      secret, never in the tree]`

## 8. Announcement

- [ ] **8.1 Fill every placeholder in `docs/36-ANNOUNCEMENT-DRAFT.md`.**
      `grep -n "\[OWNER:" docs/36-ANNOUNCEMENT-DRAFT.md`
- [ ] **8.2 Replace every metric with a measured value or remove it.**
      `[OWNER: paste the real test count from step 3.2's last line; no invented
      numbers anywhere]`
- [ ] **8.3 Owner approves channels, wording and date.**
      `[OWNER: approve the announcement text and the list of channels]`
- [ ] **8.4 Publish the GitHub release notes.**
      `gh release create "v$VERSION" --title "postboxd $VERSION" --notes-file docs/36-ANNOUNCEMENT-DRAFT.md`
- [ ] **8.5 Post elsewhere only after 8.3.**
      `[OWNER: post the approved text (blog/X/LinkedIn/Bluesky/Nostr/mailing lists)]`

## 9. Publish sequence (every line is owner-gated)

- [ ] **9.1 Push the branch.** `[OWNER: explicit "publish" approval first]` then
      `git push origin main`
- [ ] **9.2 Push the signed tag.** `[OWNER: explicit "publish" approval first]`
      then `git push origin "v$VERSION"`
- [ ] **9.3 Upload to PyPI.**
      `[OWNER: explicit "publish" approval first]` then either
      `gh workflow run release.yml -f version="$VERSION"` (trusted publishing,
      Appendix A) or `python -m twine upload dist/*`
- [ ] **9.4 Create the GitHub release.** `[OWNER: explicit "publish" approval
      first]` then `gh release create "v$VERSION" --title "postboxd $VERSION" --notes-file docs/36-ANNOUNCEMENT-DRAFT.md`
- [ ] **9.5 Announce.** `[OWNER: explicit approval, see section 8]`

## 10. Post-release verification

- [ ] **10.1 Fresh-venv install from the index.**
      `python -m venv /tmp/opencode/postboxd-verify && /tmp/opencode/postboxd-verify/bin/pip install --no-cache-dir "postboxd==$VERSION"`
- [ ] **10.2 Entry-point smoke on the published build.**
      `/tmp/opencode/postboxd-verify/bin/postbox --help` and
      `/tmp/opencode/postboxd-verify/bin/inbox --help`
- [ ] **10.3 Update the status docs.**
      `[OWNER: update docs/15, docs/18 and the status page to the published version]`

## 11. Rollback plan

- [ ] **11.1 Yank (never delete) a bad PyPI release.**
      `[OWNER: PyPI -> postboxd -> Manage -> Releases -> v$VERSION -> Yank. A
      version can never be deleted and re-uploaded; yanking keeps installs
      pinned to it working while hiding it from new resolutions]`
- [ ] **11.2 Tell users the last good version.**
      `pip install "postboxd==<previous>"` (replace `<previous>` with the last
      non-yanked version).
- [ ] **11.3 Remove a GitHub release that must not stand.**
      `[OWNER: approval]` then `gh release delete "v$VERSION" --yes`
- [ ] **11.4 Delete the tag only if nothing consumed it.**
      `[OWNER: approval; never after PyPI upload or announcement]` then
      `git push origin --delete "v$VERSION"` and `git tag -d "v$VERSION"`
- [ ] **11.5 Fix forward.** Bump the PATCH version and repeat this checklist
      from section 1: `python scripts/release-dry-run.py --check-only`
- [ ] **11.6 Correct the announcement.**
      `[OWNER: edit or reply to the original post with the correction and a
      link to the fixed release]`

---

## Appendix A — trusted-publishing workflow (owner decides whether to commit)

`.github/workflows/release.yml`:

```yaml
name: release
on:
  workflow_dispatch:
    inputs:
      version:
        description: Version already cut in pyproject.toml/CHANGELOG.md
        required: true
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    environment: pypi          # required reviewers = the owner gate
    permissions:
      id-token: write          # trusted publishing + attestations
    steps:
      - uses: actions/checkout@v4
        with:
          ref: v${{ inputs.version }}
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m pip install build
      - run: python -m build --no-isolation --sdist --wheel
      - run: python -m twine check dist/*
      - uses: pypa/gh-action-pypi-publish@release/v1
        with:
          attestations: true
```

## Appendix B — current-release version sources

`scripts/release-dry-run.py --check-only` enforces exactly this list:

1. `pyproject.toml` `[project].version` (canonical).
2. `postboxd/__init__.py` `__version__`.
3. The newest released heading in `CHANGELOG.md` (Unreleased is skipped).
4. Every `README.md`/`docs/**/*.md` carrying a `release-version: X.Y.Z`
   marker (today: this file only).

Historical documents that mention older versions (grant proposals, sprint
plans, old changelog entries) are intentionally not checked: they record the
release they were written for, not the current one.
