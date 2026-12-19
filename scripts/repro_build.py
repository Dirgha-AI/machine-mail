#!/usr/bin/env python3
"""Build the distribution twice and compare hashes (reproducible builds).

Each build runs in a fresh copy of the tree with a fixed ``SOURCE_DATE_EPOCH``,
so filesystem timestamps and checkout order cannot leak into the wheel.

Result (measured 2026-12-19, Python 3.12 / setuptools 82):
- **wheel**: byte-identical across builds and across tree copies.
- **sdist**: NOT byte-identical. setuptools' sdist keeps filesystem mtimes and
  the generation time of PKG-INFO, and gzip stores its own mtime; the *payload*
  is identical. The script reports the raw hashes and a normalized payload hash
  (sorted members, fixed mtime/owner, gzip mtime 0) to document exactly that.

Usage::

    python scripts/repro_build.py                 # JSON report, wheel is a gate
    python scripts/repro_build.py --strict-sdist  # also fail on sdist mismatch
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EPOCH = 315532800  # 1980-01-01T00:00:00Z, the zip timestamp floor
_IGNORE = shutil.ignore_patterns(
    ".git", "__pycache__", "*.pyc", "build", "dist", "*.egg-info", ".venv",
    "*.db", "*.sqlite3", ".postboxd_data", "target",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _env(epoch: int) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "SOURCE_DATE_EPOCH": str(epoch),
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PYTHONHASHSEED": "0",
        }
    )
    return env


def _run(cmd: list[str], cwd: Path, env: dict[str, str]) -> None:
    proc = subprocess.run(
        cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=600
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )


def build_wheel(project_dir: Path, out_dir: Path, epoch: int) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    _run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation",
         "-w", str(out_dir), str(project_dir)],
        cwd=project_dir,
        env=_env(epoch),
    )
    wheels = sorted(out_dir.glob("*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(f"expected one wheel in {out_dir}, found {wheels}")
    return wheels[0]


def build_sdist(project_dir: Path, out_dir: Path, epoch: int) -> Path | None:
    try:
        import build  # noqa: F401
    except ImportError:
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    _run(
        [sys.executable, "-m", "build", "--sdist", "--no-isolation",
         "--outdir", str(out_dir), str(project_dir)],
        cwd=project_dir,
        env=_env(epoch),
    )
    sdists = sorted(out_dir.glob("*.tar.gz"))
    if len(sdists) != 1:
        raise RuntimeError(f"expected one sdist in {out_dir}, found {sdists}")
    return sdists[0]


def normalized_sdist_digest(path: Path, epoch: int = 0) -> str:
    """SHA-256 of the sdist payload with all non-deterministic metadata removed."""
    with tarfile.open(path, "r:gz") as tf:
        members = []
        for member in sorted(tf.getmembers(), key=lambda m: m.name):
            if member.isdir():
                members.append((member.name.rstrip("/") + "/", None))
            elif member.isfile():
                extracted = tf.extractfile(member)
                assert extracted is not None
                members.append((member.name, extracted.read()))
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as out:
            for name, data in members:
                info = tarfile.TarInfo(name)
                info.mtime = epoch
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                if data is None:
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    out.addfile(info)
                else:
                    info.mode = 0o644
                    info.size = len(data)
                    out.addfile(info, io.BytesIO(data))
    return hashlib.sha256(buf.getvalue()).hexdigest()


def run(project_dir: Path = REPO_ROOT, epoch: int = DEFAULT_EPOCH) -> dict:
    """Build twice; return the comparison report. Does not raise on mismatch."""
    with tempfile.TemporaryDirectory(prefix="mimp-repro-") as tmp:
        root = Path(tmp)
        wheel_hashes: list[str] = []
        sdist_hashes: list[str] = []
        normalized_hashes: list[str] = []
        for index in (1, 2):
            tree = root / f"tree{index}"
            shutil.copytree(project_dir, tree, ignore=_IGNORE)
            wheel = build_wheel(tree, root / f"wheel{index}", epoch)
            wheel_hashes.append(sha256_file(wheel))
            sdist = build_sdist(tree, root / f"sdist{index}", epoch)
            if sdist is not None:
                sdist_hashes.append(sha256_file(sdist))
                normalized_hashes.append(normalized_sdist_digest(sdist, epoch))
    report: dict = {
        "epoch": epoch,
        "wheel": {
            "sha256": wheel_hashes,
            "reproducible": len(set(wheel_hashes)) == 1,
        },
        "sdist": {
            "sha256": sdist_hashes,
            "reproducible": len(set(sdist_hashes)) == 1 if sdist_hashes else None,
            "normalized_sha256": normalized_hashes,
            "normalized_reproducible": (
                len(set(normalized_hashes)) == 1 if normalized_hashes else None
            ),
            "note": (
                "raw sdist archives embed filesystem/generation mtimes; the "
                "normalized payload hash removes them and must match"
            ),
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", type=Path, default=REPO_ROOT)
    parser.add_argument(
        "--epoch", type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_EPOCH)),
        help="SOURCE_DATE_EPOCH used for both builds",
    )
    parser.add_argument("--strict-sdist", action="store_true",
                        help="fail when the raw sdist hashes differ (they currently do)")
    parser.add_argument("--json", action="store_true", help="print the raw report")
    args = parser.parse_args(argv)
    report = run(args.project, args.epoch)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        wheel = report["wheel"]
        sdist = report["sdist"]
        print(f"wheel: {'REPRODUCIBLE' if wheel['reproducible'] else 'MISMATCH'} {wheel['sha256']}")
        if sdist["sha256"]:
            print(
                f"sdist: raw {'identical' if sdist['reproducible'] else 'differs (documented)'} "
                f"{sdist['sha256']}; normalized "
                f"{'identical' if sdist['normalized_reproducible'] else 'MISMATCH'} "
                f"{sdist['normalized_sha256']}"
            )
        else:
            print("sdist: skipped (the 'build' module is not installed)")
    ok = report["wheel"]["reproducible"]
    if args.strict_sdist and report["sdist"]["reproducible"] is False:
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
