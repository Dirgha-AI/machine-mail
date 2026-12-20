"""Regression tests for secure-by-default behaviour.

Covers the three defects fixed before first public release:
1. CLI servers bind loopback by default (no silent 0.0.0.0 webmail).
2. LND REST adapter verifies TLS unless explicitly opted out.
3. Factory CA secret is labelled demo unless injected via environment.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestLoopbackDefault(unittest.TestCase):
    def test_cli_serve_help_advertises_loopback_host_default(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "postboxd.cli", "serve", "--help"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--host", proc.stdout)
        self.assertIn("127.0.0.1", proc.stdout)

    def test_jmap_server_defaults_to_loopback(self) -> None:
        from postboxd.bridges import LoopbackJMAPServer
        from postboxd.teams import ServerlessOrgMesh

        mesh = ServerlessOrgMesh(org_domain="dirgha.mail")
        server = LoopbackJMAPServer(mesh)  # no host -> default
        host, _port = server.start()
        try:
            self.assertEqual(host, "127.0.0.1")
        finally:
            server.stop()


class TestTLSVerifiedByDefault(unittest.TestCase):
    def test_lnd_adapter_verifies_tls_by_default(self) -> None:
        from postboxd.abundance_escrow import LNDRestHodlAdapter

        with mock.patch.dict(os.environ, {"POSTBOX_ALLOW_INSECURE_TLS": "0"}):
            adapter = LNDRestHodlAdapter("https://localhost:8080")
        self.assertTrue(adapter.verify_tls)

    def test_lnd_adapter_insecure_only_on_explicit_opt_in(self) -> None:
        from postboxd.abundance_escrow import LNDRestHodlAdapter

        with mock.patch.dict(os.environ, {"POSTBOX_ALLOW_INSECURE_TLS": "1"}):
            adapter = LNDRestHodlAdapter("https://localhost:8080")
        self.assertFalse(adapter.verify_tls)


class TestFactoryCADemoLabel(unittest.TestCase):
    def test_demo_secret_is_labelled(self) -> None:
        from postboxd import crypto_hal

        if not os.environ.get("MIMP_FACTORY_CA_SECRET_HEX"):
            self.assertTrue(crypto_hal.FACTORY_CA_IS_DEMO)

    def test_env_secret_replaces_demo(self) -> None:
        from postboxd import crypto_hal

        test_secret = "11" * 32
        try:
            with mock.patch.dict(os.environ, {"MIMP_FACTORY_CA_SECRET_HEX": test_secret}):
                import importlib

                reloaded = importlib.reload(crypto_hal)
                self.assertFalse(reloaded.FACTORY_CA_IS_DEMO)
                self.assertEqual(reloaded.FACTORY_CA_ROOT_SECRET.hex(), test_secret)
        finally:
            with mock.patch.dict(os.environ, {}, clear=True):
                import importlib

                importlib.reload(crypto_hal)


def _clean_ca_env() -> dict[str, str]:
    return {
        key: value
        for key, value in os.environ.items()
        if key not in ("MIMP_FACTORY_CA_SECRET_HEX", "MIMP_DEV_DEMO_CA")
    }


class TestDemoCAFailsClosedAtCli(unittest.TestCase):
    def test_init_refuses_demo_ca_without_dev_flag(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "postboxd.cli", "init", "--handle", "gate-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            env=_clean_ca_env(),
        )
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertIn("refusing to use the built-in demo factory CA", proc.stderr)
        self.assertIn("--dev", proc.stderr)

    def test_init_succeeds_with_explicit_dev_flag(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "postboxd.cli", "init", "--dev", "--handle", "gate-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            env=_clean_ca_env(),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        info = json.loads(proc.stdout)
        self.assertEqual(info["mode"], "PRODUCTION_NODE")
        self.assertIn("not_after", info["x509_silicon_cert"])

    def test_init_succeeds_with_env_opt_in(self) -> None:
        env = _clean_ca_env()
        env["MIMP_DEV_DEMO_CA"] = "1"
        proc = subprocess.run(
            [sys.executable, "-m", "postboxd.cli", "init", "--handle", "gate-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
