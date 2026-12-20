#!/usr/bin/env python3
"""License gate: zero copyleft in runtime deps, permissive-only optional extras.

Policy (see the workspace license inventory):
- Runtime dependencies must stay empty: the shipped core is stdlib-only.
- Optional extras are adapters, imported lazily. Each must have a verified
  permissive license (MIT / Apache-2.0 / BSD / ISC / Unlicense / CC0).
- Strong or weak copyleft (GPL, AGPL, LGPL, MPL, EPL, SSPL, BSL, Elastic,
  EUPL, CDDL) fails the gate unless the package is explicitly listed as a
  process-boundary exception with a written reason. There are none today.
- The project's own license expression must be MIT or Apache-2.0 compatible.

Exit status 1 on any violation.
"""
from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Verified licenses of the optional extras (checked against upstream metadata;
# re-verify before changing a version or adding a package).
EXTRAS_LICENSES: dict[str, tuple[str, ...]] = {
    "cryptography": ("Apache-2.0", "BSD-3-Clause"),
    "PGPy": ("BSD-3-Clause",),
    "iroh": ("MIT", "Apache-2.0"),
    "pyserial": ("BSD-3-Clause",),
}

PERMISSIVE = {
    "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC",
    "Unlicense", "CC0-1.0", "0BSD", "Python-2.0", "PSF-2.0",
}
COPYLEFT_MARKERS = (
    "GPL", "AGPL", "LGPL", "MPL", "EPL", "SSPL", "BSL", "Elastic", "EUPL",
    "CDDL", "OSL", "CPL", "Artistic",
)
# Packages allowed to be weak-copyleft *only* behind a process boundary.
PROCESS_BOUNDARY_EXCEPTIONS: dict[str, str] = {}


class LicenseError(Exception):
    pass


def _dep_name(spec: str) -> str:
    match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    if not match:
        raise LicenseError(f"cannot parse dependency spec: {spec!r}")
    return match.group(1)


def _is_copyleft(license_id: str) -> bool:
    return any(marker in license_id for marker in COPYLEFT_MARKERS)


def check(project_dir: Path = REPO_ROOT) -> dict[str, object]:
    """Run the gate; return a summary. Raises LicenseError on violation."""
    with (project_dir / "pyproject.toml").open("rb") as f:
        data = tomllib.load(f)
    project = data["project"]

    # 1. Runtime dependencies: must be empty (zero copyleft by construction).
    runtime = project.get("dependencies", [])
    if runtime:
        raise LicenseError(
            f"runtime dependencies must stay empty, found {runtime!r}; "
            "the core is stdlib-only (see CONTRIBUTING.md)"
        )

    # 2. Project license expression.
    own = str(project.get("license", {}).get("text", ""))
    if not any(token.strip() in ("MIT", "Apache-2.0") for token in own.split("OR")):
        raise LicenseError(f"project license must be MIT OR Apache-2.0, got {own!r}")

    # 3. Optional extras.
    extras = project.get("optional-dependencies", {})
    checked: dict[str, list[str]] = {}
    for group, specs in sorted(extras.items()):
        for spec in specs:
            dep = _dep_name(spec)
            licenses = EXTRAS_LICENSES.get(dep)
            if licenses is None:
                raise LicenseError(
                    f"extras[{group}] package {dep!r} has no verified license; "
                    "add it to EXTRAS_LICENSES only after checking upstream metadata"
                )
            bad = [lic for lic in licenses if _is_copyleft(lic)]
            if bad and dep not in PROCESS_BOUNDARY_EXCEPTIONS:
                raise LicenseError(
                    f"extras[{group}] package {dep!r} is copyleft ({bad!r}) "
                    "without a process-boundary exception"
                )
            unknown = [lic for lic in licenses if lic not in PERMISSIVE]
            if unknown:
                raise LicenseError(
                    f"extras[{group}] package {dep!r} has non-permissive license {unknown!r}"
                )
            checked.setdefault(dep, list(licenses))

    # 4. License files for the dual license.
    for name in ("LICENSE-MIT", "LICENSE-APACHE"):
        if not (project_dir / name).is_file():
            raise LicenseError(f"missing {name}")

    # 5. Any vendored LICENSE outside the root pair needs provenance review.
    vendored = [
        p for p in project_dir.rglob("LICENSE*")
        if p.is_file() and p.parent != project_dir and ".git" not in p.parts
        and "build" not in p.parts and "dist" not in p.parts
    ]
    if vendored:
        raise LicenseError(
            "vendored license files need a PROVENANCE entry: "
            + ", ".join(str(p.relative_to(project_dir)) for p in vendored)
        )

    return {
        "runtime_dependencies": 0,
        "copyleft_runtime": 0,
        "optional_extras": checked,
        "project_license": own,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)
    try:
        summary = check(args.project)
    except LicenseError as exc:
        print(f"license scan FAILED: {exc}", file=sys.stderr)
        return 1
    extras = ", ".join(f"{k} ({' / '.join(v)})" for k, v in summary["optional_extras"].items())  # type: ignore[union-attr]
    print(
        "license scan OK: "
        f"{summary['runtime_dependencies']} runtime deps "
        f"({summary['copyleft_runtime']} copyleft); extras: {extras}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
