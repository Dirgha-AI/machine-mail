#!/usr/bin/env python3
"""Release dry run for postboxd (Machine Mail / MIMP).

What it proves, in order:

1. **Version consistency** - `pyproject.toml`, `postboxd.__version__`, the
   newest released `CHANGELOG.md` heading and every document carrying a
   ``release-version: X.Y.Z`` marker agree. Historical documents (grant
   proposals, sprint plans) are deliberately excluded: they record the
   version they were written for, and only the explicit marker opts a doc
   into the current-release check.
2. **Build** - sdist + wheel build from a pristine copy of the tree with
   ``python -m build --no-isolation`` (no index access, no build isolation).
3. **Install** - the wheel installs into a throwaway venv with
   ``pip --no-index --no-deps`` (pip comes from ``ensurepip``, not the net).
4. **Entry points** - ``postbox --help`` and ``inbox --help`` run from
   outside the source tree and the installed ``__version__`` matches.
5. **SBOM** - a deterministic CycloneDX 1.5 document generated from the
   wheel metadata equals the one generated from the sdist metadata and from
   a second wheel pass, byte for byte.
6. **Plan** - prints exactly what WOULD be tagged, released and uploaded.

Nothing is uploaded and no network call is made by this script.
``tests/test_release_dry_run.py`` runs it with sockets blocked in every
Python child process (build backend, pip, entry points) to prove that.

Dev prerequisites (never runtime dependencies): Python 3.11+ with
``setuptools``, ``wheel`` and ``build`` importable::

    python scripts/release-dry-run.py                 # full dry run
    python scripts/release-dry-run.py --check-only    # versions only, fast
    python scripts/release-dry-run.py --json          # machine-readable
    python scripts/release-dry-run.py --workdir /tmp/opencode/mm-release --keep
"""

from __future__ import annotations

import argparse
import email.parser
import email.policy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import uuid
import venv
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent

PACKAGE_VERSION_RE = re.compile(
    r"^__version__\s*=\s*[\"']([^\"']+)[\"']", re.MULTILINE
)
CHANGELOG_VERSION_RE = re.compile(
    r"^##\s+\[\s*`?v?(\d+\.\d+\.\d+)`?\s*\]", re.MULTILINE
)
DOC_VERSION_RE = re.compile(r"release-version:\s*v?(\d+\.\d+\.\d+)")

# Directories that must never leak into the build copy.
COPY_IGNORES = shutil.ignore_patterns(
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "*.pyc",
    "*.pyo",
    "*.egg-info",
    "build",
    "dist",
    ".venv",
    "venv",
    "env",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    "node_modules",
)


class DryRunError(RuntimeError):
    """A checked step failed; carries the partial summary for --json output."""

    def __init__(
        self, message: str, summary: dict[str, Any] | None = None, exit_code: int = 1
    ) -> None:
        super().__init__(message)
        self.summary = summary
        self.exit_code = exit_code


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def artifact_info(path: Path) -> dict[str, Any]:
    return {
        "file": path.name,
        "path": str(path),
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def child_env(root: Path) -> dict[str, str]:
    """Environment for build/install/smoke children.

    Keeps third-party ``PYTHONPATH`` entries (the no-egress guard used by the
    tests lives there) but drops the source tree so the installed package is
    what gets imported. ``PIP_NO_INDEX`` is belt-and-braces on top of the
    explicit ``--no-index`` flag.
    """
    env = dict(os.environ)
    env["PIP_NO_INDEX"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    resolved_root = root.resolve()
    entries = env.get("PYTHONPATH")
    if entries:
        kept: list[str] = []
        for entry in entries.split(os.pathsep):
            if not entry:
                continue
            try:
                if Path(entry).resolve() == resolved_root:
                    continue
            except OSError:
                pass
            kept.append(entry)
        if kept:
            env["PYTHONPATH"] = os.pathsep.join(kept)
        else:
            env.pop("PYTHONPATH", None)
    return env


def run_command(
    command: Iterable[str | Path],
    *,
    cwd: Path,
    timeout: int,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    argv = [str(part) for part in command]
    try:
        result = subprocess.run(
            argv,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise DryRunError(f"command not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise DryRunError(f"timed out after {timeout}s: {' '.join(argv)}") from exc
    if result.returncode != 0:
        tail = (result.stdout + "\n" + result.stderr).strip().splitlines()[-25:]
        raise DryRunError(
            f"command failed (exit {result.returncode}): {' '.join(argv)}\n"
            + "\n".join(tail)
        )
    return result


# ---------------------------------------------------------------------------
# 1. Version consistency
# ---------------------------------------------------------------------------


def check_versions(root: Path) -> dict[str, Any]:
    """Compare every current-release version source against pyproject.toml."""
    sources: dict[str, str] = {}
    mismatches: list[str] = []

    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        raise DryRunError(f"missing pyproject.toml under {root}")
    project = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("project", {})
    expected = str(project.get("version", "")).strip()
    if not expected:
        raise DryRunError("pyproject.toml has no [project].version")
    sources["pyproject.toml [project].version"] = expected

    init = root / "postboxd" / "__init__.py"
    if init.is_file():
        match = PACKAGE_VERSION_RE.search(init.read_text(encoding="utf-8"))
        if match:
            value = match.group(1)
            sources["postboxd/__init__.py __version__"] = value
            if value != expected:
                mismatches.append(
                    f"postboxd/__init__.py declares {value}, expected {expected} "
                    "(from pyproject.toml)"
                )
        else:
            mismatches.append("postboxd/__init__.py has no __version__")
    else:
        mismatches.append("postboxd/__init__.py is missing")

    changelog = root / "CHANGELOG.md"
    if changelog.is_file():
        text = changelog.read_text(encoding="utf-8")
        match = CHANGELOG_VERSION_RE.search(text)
        if match:
            value = match.group(1)
            sources["CHANGELOG.md newest released heading"] = value
            if value != expected:
                mismatches.append(
                    f"CHANGELOG.md newest release heading is {value}, expected "
                    f"{expected} (from pyproject.toml)"
                )
        else:
            mismatches.append("CHANGELOG.md has no released version heading")
    else:
        mismatches.append("CHANGELOG.md is missing")

    doc_candidates = [root / "README.md"]
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        doc_candidates.extend(sorted(docs_dir.rglob("*.md")))
    for path in doc_candidates:
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        relative = path.relative_to(root).as_posix()
        for value in DOC_VERSION_RE.findall(content):
            sources[f"{relative} release-version marker"] = value
            if value != expected:
                mismatches.append(
                    f"{relative} release-version marker says {value}, expected "
                    f"{expected} (from pyproject.toml)"
                )

    return {
        "expected": expected,
        "expected_from": "pyproject.toml",
        "sources": sources,
        "mismatches": mismatches,
    }


# ---------------------------------------------------------------------------
# 2. Build
# ---------------------------------------------------------------------------


def copy_source_tree(root: Path, destination: Path) -> None:
    shutil.copytree(root, destination, ignore=COPY_IGNORES)


def build_artifacts(root: Path, workdir: Path) -> dict[str, Any]:
    try:
        import build  # noqa: F401  (availability probe only; runs as -m build)
    except ImportError as exc:
        raise DryRunError(
            "the 'build' package is required for the full dry run "
            "(python -m pip install build setuptools wheel); use --check-only "
            "to validate versions without it",
            exit_code=2,
        ) from exc

    source = workdir / "source"
    dist = workdir / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    copy_source_tree(root, source)

    run_command(
        [
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--sdist",
            "--wheel",
            "--outdir",
            dist,
            source,
        ],
        cwd=workdir,
        timeout=600,
        env=child_env(root),
    )

    wheels = sorted(dist.glob("*.whl"))
    sdists = sorted(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise DryRunError(
            "expected exactly one wheel and one sdist, got "
            f"{[p.name for p in wheels + sdists]}"
        )
    return {
        "workdir": str(workdir),
        "dist_dir": str(dist),
        "wheel": wheels[0],
        "sdist": sdists[0],
        "artifacts": [artifact_info(sdists[0]), artifact_info(wheels[0])],
    }


# ---------------------------------------------------------------------------
# 3-4. Venv install + entry-point smoke
# ---------------------------------------------------------------------------


def venv_paths(venv_dir: Path) -> tuple[Path, Path]:
    if os.name == "nt":
        scripts = venv_dir / "Scripts"
        return scripts / "python.exe", scripts
    scripts = venv_dir / "bin"
    return scripts / "python", scripts


def entry_point_path(scripts: Path, name: str) -> Path:
    if os.name == "nt":
        return scripts / f"{name}.exe"
    return scripts / name


def install_and_smoke(
    root: Path, workdir: Path, wheel: Path, expected_version: str
) -> dict[str, Any]:
    venv_dir = workdir / "venv"
    builder = venv.EnvBuilder(
        with_pip=True, clear=True, symlinks=(os.name != "nt")
    )
    builder.create(venv_dir)
    python, scripts = venv_paths(venv_dir)
    env = child_env(root)

    run_command(
        [
            python,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--disable-pip-version-check",
            wheel,
        ],
        cwd=workdir,
        timeout=300,
        env=env,
    )

    probe = run_command(
        [
            python,
            "-c",
            "import postboxd, inbox; print(postboxd.__version__)",
        ],
        cwd=workdir,
        timeout=120,
        env=env,
    )
    installed_version = probe.stdout.strip().splitlines()[-1] if probe.stdout.strip() else ""
    if installed_version != expected_version:
        raise DryRunError(
            f"installed postboxd.__version__ is {installed_version!r}, expected "
            f"{expected_version!r}"
        )

    entry_points: list[dict[str, Any]] = []
    for name in ("postbox", "inbox"):
        script = entry_point_path(scripts, name)
        if not script.is_file():
            raise DryRunError(f"console entry point missing after install: {script}")
        result = run_command(
            [script, "--help"], cwd=workdir, timeout=120, env=env
        )
        if not (result.stdout.strip() or result.stderr.strip()):
            raise DryRunError(f"{name} --help produced no output")
        entry_points.append({"command": f"{name} --help", "returncode": 0})

    return {
        "venv": str(venv_dir),
        "installed_version": installed_version,
        "entry_points": entry_points,
    }


# ---------------------------------------------------------------------------
# 5. SBOM (deterministic CycloneDX 1.5)
# ---------------------------------------------------------------------------


def read_artifact_metadata(path: Path) -> dict[str, Any]:
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            names = sorted(
                n for n in archive.namelist() if n.endswith(".dist-info/METADATA")
            )
            if not names:
                raise DryRunError(f"no METADATA in wheel {path.name}")
            raw = archive.read(names[0])
    elif path.name.endswith(".tar.gz"):
        with tarfile.open(path) as archive:
            members = [
                member.name
                for member in archive.getmembers()
                if member.name.endswith("PKG-INFO")
                and "egg-info" not in member.name
                and member.isfile()
            ]
            if not members:
                raise DryRunError(f"no PKG-INFO in sdist {path.name}")
            extracted = archive.extractfile(sorted(members)[0])
            if extracted is None:
                raise DryRunError(f"unreadable PKG-INFO in sdist {path.name}")
            raw = extracted.read()
    else:
        raise DryRunError(f"unsupported artifact type: {path.name}")

    message = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(raw)
    return {
        "name": str(message.get("Name", "")).strip(),
        "version": str(message.get("Version", "")).strip(),
        "license": license_expression(message),
        "requires_python": str(message.get("Requires-Python", "")).strip(),
        "requires_dist": sorted(
            str(item).strip() for item in (message.get_all("Requires-Dist") or [])
        ),
    }


def license_expression(message: email.message.Message) -> str:
    expression = str(message.get("License-Expression", "")).strip()
    if expression:
        return expression
    field = str(message.get("License", "")).strip()
    if field and "\n" not in field:
        return field
    known: list[str] = []
    for classifier in message.get_all("Classifier") or []:
        if classifier.endswith(":: MIT License"):
            known.append("MIT")
        elif classifier.endswith(":: Apache Software License"):
            known.append("Apache-2.0")
    return " OR ".join(dict.fromkeys(known)) or "NOASSERTION"


def optional_extras(requires_dist: Iterable[str]) -> list[str]:
    extras: set[str] = set()
    for requirement in requires_dist:
        match = re.search(r'extra\s*==\s*["\']([^"\']+)["\']', requirement)
        if match:
            extras.add(match.group(1))
    return sorted(extras)


def canonical_json(document: Any) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def build_sbom(metadata: dict[str, Any]) -> dict[str, Any]:
    """Deterministic CycloneDX 1.5 SBOM for a zero-runtime-dependency package.

    No timestamp and no artifact digests: those change between builds, and an
    SBOM that cannot be regenerated identically is not verifiable. Artifact
    digests are printed in the upload plan instead.
    """
    name = metadata["name"]
    version = metadata["version"]
    bom_ref = f"pkg:pypi/{name}@{version}"
    properties = [
        {"name": "postboxd:runtime-dependencies", "value": "0"},
        {
            "name": "python:requires-python",
            "value": metadata["requires_python"] or "NOASSERTION",
        },
    ]
    extras = optional_extras(metadata["requires_dist"])
    if extras:
        properties.append(
            {"name": "postboxd:optional-extras", "value": ",".join(extras)}
        )
    component = {
        "type": "application",
        "bom-ref": bom_ref,
        "name": name,
        "version": version,
        "purl": bom_ref,
        "licenses": [{"expression": metadata["license"]}],
        "properties": properties,
    }
    # Deterministic serial number: a UUIDv5 over the content, never random.
    content_digest = sha256_text(
        canonical_json({"component": component, "components": []})
    )
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"postboxd-sbom:{content_digest}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {"component": component},
        "components": [],
    }


def generate_sbom(
    wheel: Path, sdist: Path, dist_dir: Path, expected_version: str
) -> dict[str, Any]:
    wheel_metadata = read_artifact_metadata(wheel)
    sdist_metadata = read_artifact_metadata(sdist)
    if wheel_metadata["name"] != sdist_metadata["name"]:
        raise DryRunError(
            f"wheel/sdist name mismatch: {wheel_metadata['name']} vs "
            f"{sdist_metadata['name']}"
        )
    if wheel_metadata["version"] != expected_version:
        raise DryRunError(
            f"built artifact version {wheel_metadata['version']} does not match "
            f"pyproject.toml {expected_version}"
        )

    first = canonical_json(build_sbom(wheel_metadata))
    second = canonical_json(build_sbom(wheel_metadata))
    from_sdist = canonical_json(build_sbom(sdist_metadata))
    if not (first == second == from_sdist):
        raise DryRunError(
            "SBOM is not reproducible: wheel pass 1, wheel pass 2 and sdist "
            "metadata produced different documents"
        )

    path = dist_dir / f"{wheel_metadata['name']}-{wheel_metadata['version']}.cdx.json"
    path.write_text(first, encoding="utf-8")
    return {
        "file": path.name,
        "path": str(path),
        "sha256": sha256_text(first),
        "reproducible": True,
        "generated_from": ["wheel", "wheel (second pass)", "sdist"],
        "components": 0,
    }


# ---------------------------------------------------------------------------
# 6. Upload plan (printed, never executed)
# ---------------------------------------------------------------------------


def upload_plan(
    version: str, artifacts: list[dict[str, Any]], sbom: dict[str, Any]
) -> dict[str, Any]:
    tag = f"v{version}"
    return {
        "would_create": [
            {
                "item": f"signed annotated tag {tag}",
                "command": f'git tag -s {tag} -m "postboxd {version}"',
            },
            {
                "item": f"GitHub release {tag}",
                "command": (
                    f'gh release create {tag} --title "postboxd {version}" '
                    "--notes-file docs/36-ANNOUNCEMENT-DRAFT.md"
                ),
            },
        ],
        "would_upload": [
            {
                "target": "PyPI",
                "file": artifact["file"],
                "sha256": artifact["sha256"],
                "command": f"python -m twine upload {artifact['file']}",
            }
            for artifact in artifacts
        ]
        + [
            {
                "target": f"GitHub release asset {tag}",
                "file": sbom["file"],
                "sha256": sbom["sha256"],
                "command": f"gh release upload {tag} {sbom['file']}",
            }
        ],
        "not_executed": (
            "every item above is owner-gated; this script only prints the plan"
        ),
    }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def run_dry_run(options: argparse.Namespace) -> dict[str, Any]:
    root = options.root.resolve()
    human = not options.json

    version = check_versions(root)
    summary: dict[str, Any] = {
        "ok": False,
        "dry_run": True,
        "uploads": [],
        "version": version,
    }
    if version["mismatches"]:
        raise DryRunError(
            "version mismatch: " + "; ".join(version["mismatches"]), summary
        )
    if human:
        print(f"version: {version['expected']} (from pyproject.toml)")
        for source, value in version["sources"].items():
            print(f"  {value}  {source}")
        print("[ok] version consistency")

    if options.check_only:
        summary["ok"] = True
        summary["plan"] = {
            "would_create": [],
            "would_upload": [],
            "not_executed": "--check-only: nothing was built or planned",
        }
        return summary

    if options.workdir is not None:
        options.workdir.mkdir(parents=True, exist_ok=True)
        workdir = Path(
            tempfile.mkdtemp(
                prefix="postboxd-release-dry-run-", dir=options.workdir
            )
        )
        cleanup = False
    else:
        workdir = Path(tempfile.mkdtemp(prefix="postboxd-release-dry-run-"))
        cleanup = not options.keep

    try:
        built = build_artifacts(root, workdir)
        if human:
            for artifact in built["artifacts"]:
                print(
                    f"[ok] built {artifact['file']} "
                    f"({artifact['size']} bytes, sha256 {artifact['sha256'][:16]}...)"
                )

        installed = install_and_smoke(
            root, workdir, built["wheel"], version["expected"]
        )
        if human:
            commands = ", ".join(
                entry["command"] for entry in installed["entry_points"]
            )
            print(
                f"[ok] installed into throwaway venv, entry points: {commands}"
            )

        sbom = generate_sbom(
            built["wheel"], built["sdist"], Path(built["dist_dir"]), version["expected"]
        )
        if human:
            print(
                f"[ok] SBOM reproducible: {sbom['file']} "
                f"(sha256 {sbom['sha256'][:16]}...)"
            )

        plan = upload_plan(version["expected"], built["artifacts"], sbom)
        summary.update(
            ok=True,
            workdir=str(workdir),
            build={
                "artifacts": built["artifacts"],
            },
            install=installed,
            sbom=sbom,
            plan=plan,
        )
        if human:
            print("\nplan (nothing below is executed by this script):")
            for item in plan["would_create"]:
                print(f"  create  {item['item']}")
                print(f"          $ {item['command']}")
            for item in plan["would_upload"]:
                print(f"  upload  {item['file']} -> {item['target']}")
                print(f"          $ {item['command']}")
            print(
                f"\nDRY RUN COMPLETE - 0 uploads, 0 network calls. "
                f"Workdir: {workdir}"
            )
        return summary
    finally:
        if cleanup:
            shutil.rmtree(workdir, ignore_errors=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Validate, build, install and SBOM a postboxd release without "
            "uploading anything or touching the network."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="repository root to validate (default: this checkout)",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="only validate version consistency (fast, no build tools needed)",
    )
    parser.add_argument(
        "--json", action="store_true", help="emit one JSON document on stdout"
    )
    parser.add_argument(
        "--workdir",
        type=Path,
        default=None,
        help="parent directory for artifacts; contents are kept for inspection",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep the temporary work directory when --workdir is not given",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    options = parse_args(argv)
    try:
        summary = run_dry_run(options)
    except DryRunError as exc:
        summary = exc.summary or {
            "ok": False,
            "dry_run": True,
            "uploads": [],
        }
        summary.setdefault("ok", False)
        summary.setdefault("dry_run", True)
        summary.setdefault("uploads", [])
        summary.setdefault("errors", []).append(str(exc))
        if options.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print(f"[FAIL] {exc}", file=sys.stderr)
            if exc.summary and exc.summary.get("version", {}).get("mismatches"):
                for mismatch in exc.summary["version"]["mismatches"]:
                    print(f"  - {mismatch}", file=sys.stderr)
        return exc.exit_code
    if options.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
