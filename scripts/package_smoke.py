#!/usr/bin/env python3
"""Install the built wheel into an isolated venv and smoke-test it offline.

    python scripts/package_smoke.py                     # build a wheel, then smoke it
    python scripts/package_smoke.py --wheel dist/*.whl

The venv gets no network: ``pip install --no-index`` can only resolve the
wheel itself, which proves the wheel is self-contained (the core has zero
runtime dependencies). The smoke runs the console scripts ``postbox --help``
and ``inbox --help`` plus an import of both packages.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from repro_build import DEFAULT_EPOCH, REPO_ROOT, build_wheel  # noqa: E402


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _venv_script(venv_dir: Path, name: str) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / f"{name}.exe"
    return venv_dir / "bin" / name


def _run(cmd: list[str], env: dict[str, str], cwd: Path | None = None) -> str:
    proc = subprocess.run(
        [str(c) for c in cmd], cwd=str(cwd) if cwd else None, env=env,
        capture_output=True, text=True, timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc.stdout


def smoke(wheel: Path) -> dict:
    """Create a venv, install the wheel offline, run the entry points."""
    wheel = wheel.resolve()
    if not wheel.is_file():
        raise FileNotFoundError(wheel)
    with tempfile.TemporaryDirectory(prefix="mimp-smoke-") as tmp:
        venv_dir = Path(tmp) / "venv"
        venv.EnvBuilder(with_pip=True, clear=True).create(venv_dir)
        py = _venv_python(venv_dir)
        env = dict(os.environ)
        env.update({"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONNOUSERSITE": "1"})
        _run([py, "-m", "pip", "install", "--no-index", "--no-deps", wheel], env)
        version = _run(
            [py, "-c", "import postboxd, inbox; print(postboxd.__version__)"], env
        ).strip()
        postbox = _run([_venv_script(venv_dir, "postbox"), "--help"], env)
        inbox = _run([_venv_script(venv_dir, "inbox"), "--help"], env)
        return {
            "wheel": wheel.name,
            "installed_version": version,
            "postbox_help": "postbox" in postbox,
            "inbox_help": "inbox" in inbox,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wheel", type=Path, default=None)
    parser.add_argument("--project", type=Path, default=REPO_ROOT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.wheel is not None:
            result = smoke(args.wheel)
        else:
            with tempfile.TemporaryDirectory(prefix="mimp-wheel-") as tmp:
                wheel = build_wheel(args.project, Path(tmp), DEFAULT_EPOCH)
                result = smoke(wheel)
    except Exception as exc:  # noqa: BLE001 - report, then fail the gate
        print(f"package smoke FAILED: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"package smoke OK: {result['wheel']} installed {result['installed_version']}; "
            f"postbox --help={result['postbox_help']}, inbox --help={result['inbox_help']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
