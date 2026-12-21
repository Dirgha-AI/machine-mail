#!/usr/bin/env python3
"""Package metadata gate for postboxd.

Checks the source metadata (`pyproject.toml` + `postboxd.__version__`) and,
optionally, the metadata inside a built wheel:

    python scripts/check_metadata.py
    python scripts/check_metadata.py --wheel dist/postboxd-0.5.0-py3-none-any.whl

Failures are contradictions between what the project says about itself and
what it ships: name/version drift, a missing supported-Python classifier, an
entry point that does not exist, runtime dependencies, or a wheel whose
METADATA disagrees with the source.
"""
from __future__ import annotations

import argparse
import email
import re
import sys
import tomllib
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_NAME = "postboxd"
EXPECTED_EXTRAS = {"crypto", "pgp", "iroh", "serial"}
EXPECTED_SCRIPTS = {
    "postbox": "postboxd.cli:main",
    "inbox": "inbox.__main__:main",
    "machine-mail": "inbox.__main__:main",
}
PEP440 = re.compile(r"^\d+(\.\d+)*((a|b|rc)\d+)?(\.post\d+)?(\.dev\d+)?$")


class MetadataError(Exception):
    pass


def _source_version(project_dir: Path) -> str:
    text = (project_dir / "postboxd" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise MetadataError("postboxd/__init__.py has no __version__")
    return match.group(1)


def check_project(project_dir: Path = REPO_ROOT) -> dict[str, str]:
    with (project_dir / "pyproject.toml").open("rb") as f:
        project = tomllib.load(f)["project"]

    name = project.get("name", "")
    version = project.get("version", "")
    if name != EXPECTED_NAME:
        raise MetadataError(f"project name is {name!r}, expected {EXPECTED_NAME!r}")
    if not PEP440.match(version):
        raise MetadataError(f"version {version!r} is not a simple PEP 440 version")
    source_version = _source_version(project_dir)
    if source_version != version:
        raise MetadataError(
            f"pyproject version {version!r} != postboxd.__version__ {source_version!r}"
        )

    requires_python = project.get("requires-python", "")
    if "3.11" not in requires_python:
        raise MetadataError(f"requires-python must support 3.11, got {requires_python!r}")

    classifiers = project.get("classifiers", [])
    for minor in ("3.11", "3.12", "3.13"):
        wanted = f"Programming Language :: Python :: {minor}"
        if wanted not in classifiers:
            raise MetadataError(f"missing classifier {wanted!r}")
    if "Operating System :: OS Independent" not in classifiers:
        raise MetadataError("missing 'Operating System :: OS Independent' classifier")

    if project.get("dependencies", []):
        raise MetadataError("runtime dependencies must stay empty (stdlib-only core)")
    extras = set(project.get("optional-dependencies", {}))
    if extras != EXPECTED_EXTRAS:
        raise MetadataError(f"optional extras are {sorted(extras)}, expected {sorted(EXPECTED_EXTRAS)}")

    scripts = project.get("scripts", {})
    if scripts != EXPECTED_SCRIPTS:
        raise MetadataError(f"console scripts are {scripts!r}, expected {EXPECTED_SCRIPTS!r}")
    for target in scripts.values():
        module, _, func = target.partition(":")
        path = project_dir / (module.replace(".", "/") + ".py")
        if not path.is_file():
            raise MetadataError(f"entry point module not found: {module} ({path})")
        if f"def {func}(" not in path.read_text(encoding="utf-8"):
            raise MetadataError(f"entry point function not found: {func} in {module}")

    if not (project_dir / project.get("readme", "README.md")).is_file():
        raise MetadataError("readme file is missing")

    return {"name": name, "version": version, "requires_python": requires_python}


def check_wheel(wheel: Path) -> dict[str, str]:
    with zipfile.ZipFile(wheel) as zf:
        metadata_names = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise MetadataError(f"expected one METADATA file in {wheel.name}, found {metadata_names}")
        raw = zf.read(metadata_names[0]).decode("utf-8", errors="replace")
    msg = email.message_from_string(raw)
    name, version = msg.get("Name", ""), msg.get("Version", "")
    if name != EXPECTED_NAME:
        raise MetadataError(f"wheel Name is {name!r}")
    if version != _source_version(REPO_ROOT):
        raise MetadataError(f"wheel Version {version!r} != source version {_source_version(REPO_ROOT)!r}")
    requires_python = msg.get("Requires-Python", "")
    if "3.11" not in requires_python:
        raise MetadataError(f"wheel Requires-Python is {requires_python!r}")
    runtime = msg.get_all("Requires-Dist") or []
    runtime = [r for r in runtime if "extra ==" not in r]
    if runtime:
        raise MetadataError(f"wheel declares runtime dependencies: {runtime!r}")
    license_text = msg.get("License-Expression") or msg.get("License") or ""
    if "MIT" not in license_text and "Apache" not in license_text:
        raise MetadataError(f"wheel license metadata is {license_text!r}")
    return {"name": name, "version": version, "requires_python": requires_python}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", type=Path, default=REPO_ROOT)
    parser.add_argument("--wheel", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        summary = check_project(args.project)
        if args.wheel:
            summary.update(check_wheel(args.wheel))
    except MetadataError as exc:
        print(f"metadata check FAILED: {exc}", file=sys.stderr)
        return 1
    print(
        f"metadata OK: {summary['name']} {summary['version']} "
        f"(requires-python {summary['requires_python']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
