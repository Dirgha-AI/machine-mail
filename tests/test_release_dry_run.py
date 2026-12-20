"""Release-readiness tests for MM14: dry run, checklist, announcement, egress.

The full dry run is executed with a ``sitecustomize`` guard that makes every
outbound socket operation raise, in the dry-run process and in every Python
child it spawns (build backend, pip, the installed entry points). A second test
proves the guard itself blocks egress, so a green dry run is evidence of zero
network calls rather than an assumption.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "release-dry-run.py"
CHECKLIST = REPO_ROOT / "docs" / "35-RELEASE-CHECKLIST.md"
ANNOUNCEMENT = REPO_ROOT / "docs" / "36-ANNOUNCEMENT-DRAFT.md"

GUARD_SOURCE = '''"""No-egress guard for the release dry-run tests (injected via PYTHONPATH)."""
import os
import socket

_log = os.environ.get("EGRESS_GUARD_LOG")
if _log:
    with open(_log, "a", encoding="utf-8") as stream:
        stream.write(f"{os.getpid()}\\n")

_real_socket = socket.socket


class _GuardedSocket(_real_socket):
    def connect(self, address):
        raise OSError(f"egress blocked by release dry-run test: connect {address!r}")

    def connect_ex(self, address):
        raise OSError(f"egress blocked by release dry-run test: connect_ex {address!r}")


def _blocked(*args, **kwargs):
    raise OSError("egress blocked by release dry-run test")


socket.socket = _GuardedSocket
socket.create_connection = _blocked
socket.getaddrinfo = _blocked
'''


def project_version() -> str:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    return pyproject["project"]["version"]


def write_guard(directory: Path) -> Path:
    guard = directory / "guard"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(GUARD_SOURCE, encoding="utf-8")
    return guard


def guarded_env(guard: Path, log: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(guard)
    if log is not None:
        env["EGRESS_GUARD_LOG"] = str(log)
    return env


def missing_build_tooling() -> list[str]:
    """Build tooling the full dry run needs but postboxd never requires at runtime.

    The project is stdlib-only by design (``dependencies = []``), so a bare
    checkout cannot build a wheel; CI installs this tooling explicitly
    (.github/workflows/tests.yml, "Install build tooling").
    """
    return [
        name for name in ("build", "setuptools") if importlib.util.find_spec(name) is None
    ]


def run_script(*args: str, env: dict[str, str] | None = None, timeout: int = 900):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def load_script_module():
    spec = importlib.util.spec_from_file_location("release_dry_run", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestFullDryRunWithoutNetwork(unittest.TestCase):
    def test_full_dry_run_on_the_repo_with_sockets_blocked(self) -> None:
        missing = missing_build_tooling()
        if missing:
            self.skipTest(
                "full dry run needs build tooling that is not installed here: "
                + ", ".join(missing)
                + " (not runtime dependencies; CI installs them - see "
                '.github/workflows/tests.yml "Install build tooling"; locally: '
                "python -m pip install build setuptools wheel)"
            )
        with tempfile.TemporaryDirectory() as tmp:
            guard = write_guard(Path(tmp))
            log = Path(tmp) / "guard.log"
            proc = run_script(
                "--json",
                "--workdir",
                str(Path(tmp) / "work"),
                env=guarded_env(guard, log),
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            expected = project_version()

            self.assertTrue(data["ok"])
            self.assertTrue(data["dry_run"])
            self.assertEqual(data["uploads"], [])  # nothing was uploaded
            self.assertEqual(data["version"]["expected"], expected)
            self.assertEqual(data["version"]["mismatches"], [])
            self.assertEqual(len(data["build"]["artifacts"]), 2)
            self.assertEqual(data["install"]["installed_version"], expected)
            self.assertEqual(
                [entry["command"] for entry in data["install"]["entry_points"]],
                ["postbox --help", "inbox --help"],
            )
            self.assertTrue(data["sbom"]["reproducible"])
            self.assertTrue(data["plan"]["would_upload"])
            self.assertTrue(data["plan"]["would_create"])

            # The guard loaded in the dry run and in its Python children:
            # build backend, pip, version probe and the two entry points.
            pids = {
                line.strip()
                for line in log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            }
            self.assertGreaterEqual(len(pids), 3)


class TestVersionMismatchFixture(unittest.TestCase):
    def test_mismatched_fixture_fails_with_every_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "postboxd").mkdir()
            (root / "docs").mkdir()
            (root / "pyproject.toml").write_text(
                '[project]\nname = "fixture"\nversion = "9.9.9"\n'
            )
            (root / "postboxd" / "__init__.py").write_text(
                '__version__ = "9.9.8"\n'
            )
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [Unreleased]\n\n"
                "## [`v9.9.7`] - 2026-01-01\n\n- old\n"
            )
            (root / "docs" / "35-RELEASE-CHECKLIST.md").write_text(
                "<!-- release-version: 9.9.6 -->\n"
            )

            proc = run_script(
                "--root", str(root), "--check-only", "--json", timeout=120
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["ok"])
            self.assertEqual(data["version"]["expected"], "9.9.9")
            mismatches = "\n".join(data["version"]["mismatches"])
            for stale in ("9.9.8", "9.9.7", "9.9.6"):
                self.assertIn(stale, mismatches)


class TestChecklistCoverage(unittest.TestCase):
    REQUIRED_SECTIONS = (
        "1. Version bump",
        "2. Changelog cut",
        "3. Test matrix",
        "4. Build",
        "5. Sign",
        "6. SBOM attach",
        "7. PyPI trusted publisher",
        "8. Announcement",
        "11. Rollback plan",
    )

    def test_checklist_covers_every_owner_action(self) -> None:
        text = CHECKLIST.read_text(encoding="utf-8")
        for section in self.REQUIRED_SECTIONS:
            self.assertIn(section, text)

        # Every checkbox item must carry a runnable command or an owner action.
        items = [
            item
            for item in re.split(r"\n(?=- \[ \])", text)
            if item.startswith("- [ ]")
        ]
        self.assertGreaterEqual(len(items), 20)
        for item in items:
            self.assertTrue(
                "`" in item or "[OWNER:" in item,
                f"step has neither a command nor an owner action: {item[:120]}",
            )

        owners = " ".join(
            match.lower()
            for match in re.findall(r"\[OWNER:(.*?)\]", text, flags=re.S)
        )
        for topic in ("publish", "pypi", "announce", "yank", "sign"):
            self.assertIn(topic, owners)

    def test_checklist_version_marker_matches_pyproject(self) -> None:
        text = CHECKLIST.read_text(encoding="utf-8")
        marker = re.search(r"release-version:\s*v?(\d+\.\d+\.\d+)", text)
        self.assertIsNotNone(marker)
        self.assertEqual(marker.group(1), project_version())


class TestAnnouncementDraft(unittest.TestCase):
    def test_owner_placeholders_and_no_invented_metrics(self) -> None:
        text = ANNOUNCEMENT.read_text(encoding="utf-8")
        self.assertIn("[OWNER:", text)
        # The version stays a placeholder until the release owner fills it.
        self.assertNotIn(project_version(), text)

        stripped = re.sub(r"\[OWNER:.*?\]", "", text, flags=re.S)
        stripped = re.sub(r"`[^`]*`", "", stripped)
        for pattern in (
            r"\d+\s*%",
            r"\d+\s+(?:tests?|users?|stars?|downloads?|contributors?)",
        ):
            self.assertIsNone(
                re.search(pattern, stripped),
                f"announcement contains an unbacked metric matching {pattern!r}",
            )


class TestEgressGuard(unittest.TestCase):
    def test_socket_guard_blocks_egress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            guard = write_guard(Path(tmp))
            code = textwrap.dedent(
                """
                import socket

                try:
                    socket.create_connection(("127.0.0.1", 9), timeout=1)
                except OSError:
                    print("BLOCKED create_connection")
                else:
                    raise SystemExit("egress allowed via create_connection")

                sock = socket.socket()
                try:
                    sock.connect(("127.0.0.1", 9))
                except OSError:
                    print("BLOCKED connect")
                else:
                    raise SystemExit("egress allowed via connect")
                finally:
                    sock.close()
                """
            )
            proc = subprocess.run(
                [sys.executable, "-c", code],
                env=guarded_env(guard),
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("BLOCKED create_connection", proc.stdout)
            self.assertIn("BLOCKED connect", proc.stdout)


if __name__ == "__main__":
    unittest.main()
