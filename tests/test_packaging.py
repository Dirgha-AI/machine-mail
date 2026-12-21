"""Packaging artifact tests (ROADMAP E9-07): install channels stay valid unbuilt.

Everything here is static: parses ``pyproject.toml``, the systemd/launchd
templates, ``Dockerfile``, ``docker-compose.yml``, ``flake.nix`` and the
installer scripts as text or structured data. Nothing runs Docker, Nix,
systemd, launchd or the Windows service APIs, so the suite stays fast and
stdlib-only on every platform.
"""

from __future__ import annotations

import plistlib
import shutil
import subprocess
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGING = REPO_ROOT / "packaging"
SYSTEMD_UNIT = PACKAGING / "systemd" / "machine-mail.service"
LAUNCHD_PLIST = PACKAGING / "launchd" / "ai.dirgha.machine-mail.plist"
WINDOWS_PS1 = PACKAGING / "windows" / "install-service.ps1"
INSTALL_SH = PACKAGING / "install.sh"
FLAKE_NIX = REPO_ROOT / "flake.nix"
DOCKERFILE = REPO_ROOT / "Dockerfile"
COMPOSE = REPO_ROOT / "docker-compose.yml"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _pyproject() -> dict:
    with (REPO_ROOT / "pyproject.toml").open("rb") as fh:
        return tomllib.load(fh)


class PyprojectChannelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.project = _pyproject()["project"]

    def test_machine_mail_console_script_exists(self) -> None:
        scripts = self.project.get("scripts", {})
        self.assertEqual(scripts.get("machine-mail"), "inbox.__main__:main")
        # Existing entry points stay in place.
        self.assertEqual(scripts.get("postbox"), "postboxd.cli:main")
        self.assertEqual(scripts.get("inbox"), "inbox.__main__:main")
        for name, target in scripts.items():
            module, _, func = target.partition(":")
            path = REPO_ROOT / (module.replace(".", "/") + ".py")
            self.assertTrue(path.is_file(), f"{name}: module {module} not found")
            self.assertIn(
                f"def {func}(", _read(path), f"{name}: function {func} not in {module}"
            )

    def test_name_version_and_zero_dependencies_unchanged(self) -> None:
        self.assertEqual(self.project["name"], "postboxd")
        self.assertEqual(self.project["version"], "0.1.1")
        self.assertEqual(self.project["dependencies"], [])

    def test_urls_and_classifiers(self) -> None:
        urls = self.project.get("urls", {})
        self.assertEqual(urls.get("Homepage"), "https://github.com/Dirgha-AI/machine-mail")
        self.assertEqual(urls.get("Repository"), "https://github.com/Dirgha-AI/machine-mail")
        classifiers = self.project.get("classifiers", [])
        for wanted in (
            "License :: OSI Approved :: MIT License",
            "License :: OSI Approved :: Apache Software License",
            "Programming Language :: Python :: 3.11",
            "Programming Language :: Python :: 3.12",
            "Programming Language :: Python :: 3.13",
            "Topic :: Communications :: Email",
        ):
            self.assertIn(wanted, classifiers)


class SystemdTemplateTests(unittest.TestCase):
    def test_system_unit_directives(self) -> None:
        text = _read(SYSTEMD_UNIT)
        for token in (
            "[Unit]",
            "[Service]",
            "[Install]",
            "User=machine-mail",
            "ExecStart=/usr/bin/env python3 -m inbox serve",
            "--host 127.0.0.1",
            "--port 8090",
            "--db /var/lib/machine-mail/inbox.db",
            "--no-mailgw",
            "EnvironmentFile=-/etc/machine-mail/env",
            "StateDirectory=machine-mail",
            "Restart=on-failure",
            "NoNewPrivileges=true",
            "PrivateTmp=true",
            "ProtectSystem=strict",
            "ReadWritePaths=/var/lib/machine-mail",
            "WantedBy=multi-user.target",
        ):
            self.assertIn(token, text)
        # Comments explain how to enable it, the console password env, and the
        # user-level variant that packaging/install.sh renders.
        self.assertIn("systemctl enable --now machine-mail", text)
        self.assertIn("INBOX_CONSOLE_PASSWORD", text)
        self.assertIn("systemctl --user", text)


class LaunchdTemplateTests(unittest.TestCase):
    def test_plist_parses_and_has_required_keys(self) -> None:
        raw = _read(LAUNCHD_PLIST)
        data = plistlib.loads(raw.encode("utf-8"))
        self.assertEqual(data["Label"], "ai.dirgha.machine-mail")
        args = data["ProgramArguments"]
        self.assertIsInstance(args, list)
        self.assertTrue(all(isinstance(a, str) for a in args))
        for token in ("-m", "inbox", "serve", "--host", "127.0.0.1", "--port", "8090", "--no-mailgw"):
            self.assertIn(token, args)
        self.assertTrue(data["RunAtLoad"])
        self.assertIn("KeepAlive", data)
        self.assertTrue(data["StandardOutPath"].endswith(".log"))
        self.assertTrue(data["StandardErrorPath"].endswith(".err.log"))
        self.assertIn("__PYTHON__", args)
        # Substituting the placeholder gives the documented per-user database path.
        home = "/Users/you"
        rendered = raw.replace("__PYTHON__", "/usr/bin/python3")
        rendered = rendered.replace("__APP_DIR__", f"{home}/machine-mail")
        rendered = rendered.replace("__DATA_DIR__", f"{home}/Library/Application Support/machine-mail")
        rendered = rendered.replace("__LOG_DIR__", f"{home}/Library/Logs")
        parsed = plistlib.loads(rendered.encode("utf-8"))
        self.assertNotIn("__", " ".join(parsed["ProgramArguments"]))
        db_index = parsed["ProgramArguments"].index("--db")
        self.assertEqual(
            parsed["ProgramArguments"][db_index + 1],
            f"{home}/Library/Application Support/machine-mail/inbox.db",
        )


class InstallerScriptTests(unittest.TestCase):
    def test_install_sh_markers(self) -> None:
        text = _read(INSTALL_SH)
        self.assertIn("set -eu", text)
        self.assertIn("--uninstall", text)
        self.assertIn("--pipx", text)
        self.assertIn("--no-pipx", text)
        self.assertIn("python3", text)
        self.assertIn("sys.version_info >= (3, 11)", text)
        self.assertIn("pipx install", text)
        self.assertIn("venv", text)
        self.assertIn("INBOX_CONSOLE_PASSWORD", text)
        self.assertIn("systemctl --user", text)
        self.assertIn("launchctl", text)
        # The templates it renders must exist in the repo.
        for rel in (
            "packaging/systemd/machine-mail.service",
            "packaging/launchd/ai.dirgha.machine-mail.plist",
        ):
            self.assertIn(rel, text)
            self.assertTrue((REPO_ROOT / rel).is_file(), rel)

    def test_install_sh_posix_syntax(self) -> None:
        sh = shutil.which("sh")
        if not sh:
            self.skipTest("sh not available on this platform")
        proc = subprocess.run(
            [sh, "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_windows_installer_markers(self) -> None:
        text = _read(WINDOWS_PS1)
        for token in (
            "param(",
            "$PythonPath",
            "$RepoPath",
            "$DbPath",
            "-Uninstall",
            "-AsService",
            "New-ScheduledTaskAction",
            "Register-ScheduledTask",
            "Unregister-ScheduledTask",
            "sc.exe create",
            "-m inbox serve",
            "--host 127.0.0.1",
            "--port $Port",
            "--db",
            "--no-mailgw",
            "LOCALAPPDATA",
            "machine-mail\\inbox.db",
            "INBOX_CONSOLE_PASSWORD",
        ):
            self.assertIn(token, text)


class FlakeTests(unittest.TestCase):
    def test_flake_structure(self) -> None:
        text = _read(FLAKE_NIX)
        version = _pyproject()["project"]["version"]
        for token in (
            "description",
            "nixpkgs",
            "nixos-24.11",
            "buildPythonApplication",
            "python312",
            "python3",
            "apps",
            "default",
            "devShells",
            "pytest",
            "inbox serve",
            "machine-mail",
            "pythonImportsCheck",
            f'version = "{version}"',
        ):
            self.assertIn(token, text)
        self.assertRegex(text, r"dependencies\s*=\s*\[\s*\]")
        self.assertIn("nix run github:Dirgha-AI/machine-mail", text)


class DockerArtifactTests(unittest.TestCase):
    def test_dockerfile_runtime_contract(self) -> None:
        text = _read(DOCKERFILE)
        self.assertIn("EXPOSE 8090", text)
        self.assertIn('VOLUME ["/data"]', text)
        self.assertIn("HEALTHCHECK", text)
        self.assertIn("urllib.request", text)
        self.assertIn("/healthz", text)
        self.assertIn("useradd", text)
        self.assertRegex(text, r"(?m)^USER\s+(?!root\b|0\b)\S+")
        # Stdlib-only: no RUN step may install packages.
        run_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("RUN ")]
        for line in run_lines:
            self.assertNotIn("pip install", line)
            self.assertNotIn("apt-get install", line)
        for token in ("-m", "inbox", "serve", "--host", "0.0.0.0", "--port", "8090",
                      "--db", "/data/inbox.db", "--no-mailgw"):
            self.assertIn(token, text)
        self.assertIn("INBOX_CONSOLE_PASSWORD", text)

    def test_dockerfile_copy_sources_exist(self) -> None:
        for line in _read(DOCKERFILE).splitlines():
            stripped = line.strip()
            if not stripped.startswith("COPY "):
                continue
            parts = [p for p in stripped.split()[1:] if not p.startswith("--")]
            self.assertGreaterEqual(len(parts), 2, stripped)
            for source in parts[:-1]:
                self.assertTrue(
                    (REPO_ROOT / source).exists(),
                    f"Dockerfile COPY source missing: {source}",
                )

    def test_compose_ports_volume_and_placeholders(self) -> None:
        text = _read(COMPOSE)
        for token in (
            "127.0.0.1:8090:8090",
            "inbox-data:/data",
            "restart: unless-stopped",
            "volumes:",
            "INBOX_CONSOLE_PASSWORD",
            "INBOX_AUTH_KEYS",
            "healthcheck:",
            "no-new-privileges:true",
        ):
            self.assertIn(token, text)

    def test_compose_parses_when_yaml_available(self) -> None:
        try:
            import yaml  # type: ignore
        except Exception:
            self.skipTest("PyYAML not installed")
        doc = yaml.safe_load(_read(COMPOSE))
        inbox = doc["services"]["inbox"]
        self.assertIn("127.0.0.1:8090:8090", inbox["ports"])
        self.assertIn("inbox-data:/data", inbox["volumes"])
        self.assertEqual(inbox["restart"], "unless-stopped")
        self.assertIn("INBOX_CONSOLE_PASSWORD", inbox["environment"])
        self.assertIn("inbox-data", doc["volumes"])


class PackagingLayoutTests(unittest.TestCase):
    def test_all_channel_files_exist_and_are_non_empty(self) -> None:
        for path in (
            SYSTEMD_UNIT,
            LAUNCHD_PLIST,
            WINDOWS_PS1,
            INSTALL_SH,
            FLAKE_NIX,
            DOCKERFILE,
            COMPOSE,
        ):
            self.assertTrue(path.is_file(), f"missing packaging file: {path}")
            self.assertGreater(len(_read(path).strip()), 0, f"empty packaging file: {path}")


if __name__ == "__main__":
    unittest.main()
