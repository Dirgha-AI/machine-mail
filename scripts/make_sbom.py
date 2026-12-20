#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 SBOM for the postboxd distribution.

The SBOM describes the artifact that is actually shipped: the project itself
and its *runtime* dependencies. Optional extras are not bundled - they are
separate installs - so they are not listed as components; the license gate
(`scripts/check_licenses.py`) covers them instead.

Determinism: the serial number is a UUIDv5 derived from the component content,
the timestamp is omitted unless SOURCE_DATE_EPOCH is set, and components are
sorted. Two runs over the same tree produce byte-identical JSON.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "dist" / "sbom.cdx.json"

# Fixed namespace for the content-derived serial number (never change it:
# the serial is part of the SBOM identity).
_SERIAL_NAMESPACE = uuid.UUID("7d3f6b2a-9c4e-5a18-8b7d-2e6f0c1a4d93")
_TOOL = {"vendor": "Dirgha-AI", "name": "make_sbom.py", "version": "1.0"}


def _project_data(project_dir: Path) -> dict:
    with (project_dir / "pyproject.toml").open("rb") as f:
        return tomllib.load(f)["project"]


def _dep_name(spec: str) -> str:
    match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    if not match:
        raise ValueError(f"cannot parse dependency spec: {spec!r}")
    return match.group(1)


def _canonical_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def build_sbom(project_dir: Path = REPO_ROOT, epoch: int | None = None) -> dict:
    """Return the CycloneDX document as a dict (deterministic for a given tree)."""
    project = _project_data(project_dir)
    name = project["name"]
    version = project["version"]
    purl = f"pkg:pypi/{_canonical_name(name)}@{version}"
    license_expr = project.get("license", {}).get("text", "")

    components: list[dict] = []
    for spec in project.get("dependencies", []):
        dep = _dep_name(spec)
        components.append(
            {
                "type": "library",
                "bom-ref": f"pkg:pypi/{_canonical_name(dep)}",
                "name": dep,
                "scope": "required",
                "properties": [{"name": "postboxd:requirement", "value": spec}],
            }
        )
    components.sort(key=lambda c: c["bom-ref"])

    metadata: dict = {
        "tools": [dict(_TOOL)],
        "component": {
            "type": "application",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "description": project.get("description", ""),
            "licenses": [{"expression": license_expr}] if license_expr else [],
            "purl": purl,
        },
    }
    if epoch is not None:
        import datetime

        metadata["timestamp"] = (
            datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        )

    identity = json.dumps(
        {"name": name, "version": version, "components": components}, sort_keys=True
    ).encode("utf-8")
    serial = f"urn:uuid:{uuid.uuid5(_SERIAL_NAMESPACE, identity.decode('utf-8'))}"

    doc = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": metadata,
        "components": components,
    }
    return doc


def render(doc: dict) -> str:
    """Stable JSON text (sorted keys, two-space indent, trailing newline)."""
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", type=Path, default=REPO_ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--stdout", action="store_true", help="print instead of writing")
    args = parser.parse_args(argv)
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    doc = build_sbom(args.project, int(epoch) if epoch else None)
    text = render(doc)
    if args.stdout:
        sys.stdout.write(text)
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    print(f"SBOM written: {args.output} ({len(doc['components'])} components)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
