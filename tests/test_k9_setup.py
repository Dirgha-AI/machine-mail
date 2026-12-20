"""Tests for the one-command K-9 Mail setup helper (inbox.k9_setup).

Offline and fast: port probing uses loopback binds, the self-check starts the
real IMAP/SMTP gateways on loopback with a throwaway pure-stdlib certificate,
and no external mail client or network is involved.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import inbox.mailauth as mailauth
from inbox.k9_setup import (
    DEFAULT_IMAP_PORTS,
    DEFAULT_SMTP_PORTS,
    DEFAULT_USER,
    build_serve_command,
    choose_port,
    ensure_app_password,
    ensure_cert,
    generate_self_signed_cert,
    probe_port,
    render_setup_card,
    run_k9_setup,
    secret_file_for,
    self_check,
)
from inbox.mailauth import AppPasswordStore
from inbox.persistence import SqlitePersistence

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _FastAppPasswordStore(mailauth.AppPasswordStore):
    """Same store, fewer PBKDF2 iterations so tests stay well under 30s.

    Iterations are stored per record, so the gateway verifies with the same
    cheap iteration count the test record was created with.
    """

    def __init__(self, persistence=None, **kwargs):
        kwargs.setdefault("iterations", 1000)
        super().__init__(persistence, **kwargs)


class TestPortProbe(unittest.TestCase):
    def test_defaults_include_safe_high_fallback_ports(self) -> None:
        self.assertIn(11430, DEFAULT_IMAP_PORTS)
        self.assertIn(14660, DEFAULT_IMAP_PORTS)
        self.assertIn(14670, DEFAULT_SMTP_PORTS)
        self.assertIn(15870, DEFAULT_SMTP_PORTS)
        self.assertEqual(DEFAULT_IMAP_PORTS[0], 1143)
        self.assertEqual(DEFAULT_SMTP_PORTS[0], 1025)

    def test_blocked_1025_falls_back_to_14670(self) -> None:
        chosen, skipped = choose_port(
            "127.0.0.1",
            DEFAULT_SMTP_PORTS,
            blocked={1025},
            probe=lambda host, port: (True, "available"),
        )
        self.assertEqual(chosen, 14670)
        self.assertEqual([p for p, _ in skipped], [1025])
        self.assertIn("blocked", skipped[0][1])

    def test_blocked_1025_and_14670_fall_back_to_15870(self) -> None:
        chosen, skipped = choose_port(
            "127.0.0.1",
            DEFAULT_SMTP_PORTS,
            blocked={1025, 14670},
            probe=lambda host, port: (True, "available"),
        )
        self.assertEqual(chosen, 15870)
        self.assertEqual([p for p, _ in skipped], [1025, 14670])

    def test_imap_preferred_port_then_high_fallback(self) -> None:
        chosen, skipped = choose_port(
            "127.0.0.1",
            [1143, 11430, 14660],
            probe=lambda host, port: (port != 1143, "reserved" if port == 1143 else "ok"),
        )
        self.assertEqual(chosen, 11430)
        self.assertEqual(skipped, [(1143, "reserved")])

    def test_all_candidates_unusable_returns_none(self) -> None:
        chosen, skipped = choose_port(
            "127.0.0.1",
            [1025, 14670],
            probe=lambda host, port: (False, "in use"),
        )
        self.assertIsNone(chosen)
        self.assertEqual([p for p, _ in skipped], [1025, 14670])

    def test_real_bind_detects_busy_port(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        busy_port = listener.getsockname()[1]
        try:
            ok, reason = probe_port("127.0.0.1", busy_port)
            self.assertFalse(ok)
            self.assertTrue(reason)
            chosen, skipped = choose_port(
                "127.0.0.1", [busy_port, 11430, 14660]
            )
            self.assertIsNotNone(chosen)
            self.assertNotEqual(chosen, busy_port)
            self.assertEqual(skipped[0][0], busy_port)
        finally:
            listener.close()

    def test_invalid_ports_are_skipped(self) -> None:
        chosen, skipped = choose_port(
            "127.0.0.1",
            [0, -1, 70000, 14670],
            probe=lambda host, port: (True, "available"),
        )
        self.assertEqual(chosen, 14670)
        self.assertEqual(skipped, [])


class TestAppPasswordReuse(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="k9-setup-auth-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = os.path.join(self.tmp, "demo.db")
        self.sidecar = secret_file_for(self.db)
        self.store = AppPasswordStore(SqlitePersistence(self.db), iterations=1000)

    def test_created_password_roundtrips_through_store(self) -> None:
        record_id, secret, reused = ensure_app_password(
            self.store,
            DEFAULT_USER,
            label="K-9 on Pixel",
            ttl_days=7,
            secret_file=self.sidecar,
        )
        self.assertFalse(reused)
        self.assertTrue(secret.startswith("mmap_"))
        self.assertTrue(record_id)
        self.assertTrue(os.path.isfile(self.sidecar))
        rows = self.store.list(DEFAULT_USER)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["scopes"], ["imap", "smtp"])
        self.assertEqual(rows[0]["label"], "K-9 on Pixel")

        # A fresh store over the same SQLite file (what `serve --db` opens).
        reloaded = AppPasswordStore(SqlitePersistence(self.db), iterations=1000)
        self.assertIsNotNone(reloaded.verify(DEFAULT_USER, secret, "imap"))
        self.assertIsNotNone(reloaded.verify(DEFAULT_USER, secret, "smtp"))
        self.assertIsNone(reloaded.verify(DEFAULT_USER, secret + "x", "imap"))
        self.assertIsNone(reloaded.verify("someone@else.mimp", secret, "imap"))

    def test_second_run_reuses_same_password(self) -> None:
        first_id, first_secret, first_reused = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        self.assertFalse(first_reused)
        second_id, second_secret, second_reused = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        self.assertTrue(second_reused)
        self.assertEqual(first_id, second_id)
        self.assertEqual(first_secret, second_secret)
        self.assertEqual(len(self.store.list(DEFAULT_USER)), 1)

    def test_rotate_creates_fresh_password(self) -> None:
        _id1, secret1, _ = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        _id2, secret2, reused = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar, rotate=True
        )
        self.assertFalse(reused)
        self.assertNotEqual(secret1, secret2)
        self.assertIsNotNone(self.store.verify(DEFAULT_USER, secret2, "imap"))
        self.assertIsNotNone(self.store.verify(DEFAULT_USER, secret2, "smtp"))

    def test_revoked_password_is_not_reused(self) -> None:
        record_id, secret, _ = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        self.assertTrue(self.store.revoke(record_id))
        new_id, new_secret, reused = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        self.assertFalse(reused)
        self.assertNotEqual(new_id, record_id)
        self.assertNotEqual(new_secret, secret)
        self.assertIsNotNone(self.store.verify(DEFAULT_USER, new_secret, "imap"))

    def test_tampered_or_missing_sidecar_regenerates(self) -> None:
        _id, secret, _ = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        with open(self.sidecar, "w", encoding="utf-8") as fh:
            json.dump({"id": "x", "user": DEFAULT_USER, "secret": "mmap_bogus_nope"}, fh)
        _id2, secret2, reused = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        self.assertFalse(reused)
        self.assertNotEqual(secret2, secret)
        self.assertIsNotNone(self.store.verify(DEFAULT_USER, secret2, "smtp"))

        os.remove(self.sidecar)
        _id3, secret3, reused3 = ensure_app_password(
            self.store, DEFAULT_USER, secret_file=self.sidecar
        )
        self.assertFalse(reused3)
        self.assertIsNotNone(self.store.verify(DEFAULT_USER, secret3, "imap"))


class TestSetupCard(unittest.TestCase):
    def test_card_contains_client_fields(self) -> None:
        cmd = build_serve_command(
            bind_host="0.0.0.0",
            web_port=8090,
            db_path="inbox-k9-demo.db",
            imap_port=11430,
            smtp_port=14670,
            cert_path="inbox-k9-cert.pem",
            key_path="inbox-k9-key.pem",
            implicit_tls=True,
        )
        card = render_setup_card(
            advertise_host="192.168.1.20",
            imap_port=11430,
            smtp_port=14670,
            username="phone@dirgha.mail",
            secret="mmap_abc123_secret",
            tls_mode="implicit",
            password_id="abc123",
            reused=False,
            db_path="inbox-k9-demo.db",
            cert_path="inbox-k9-cert.pem",
            key_path="inbox-k9-key.pem",
            serve_command=cmd,
            imap_skipped=[(1143, "in use")],
            smtp_skipped=[(1025, "blocked (excluded/reserved)")],
        )
        self.assertIn("K-9 Mail manual setup", card)
        self.assertIn("IMAPS server  : 192.168.1.20:11430", card)
        self.assertIn("SMTP server   : 192.168.1.20:14670", card)
        self.assertIn("(client submits here)", card)
        self.assertIn("Username      : phone@dirgha.mail", card)
        self.assertIn("Password      : mmap_abc123_secret", card)
        self.assertIn("Security      : TLS", card)
        self.assertIn("accept the self-signed", card)
        self.assertIn("certificate warning on first connect", card)
        self.assertIn("security SSL/TLS", card)
        self.assertIn("--implicit-tls", cmd)
        self.assertIn("--implicit-tls", card)
        self.assertIn("IMAP ports skipped: 1143 (in use)", card)
        self.assertIn("SMTP ports skipped: 1025", card)
        self.assertIn(cmd, card)

    def test_starttls_card_says_starttls(self) -> None:
        card = render_setup_card(
            advertise_host="127.0.0.1",
            imap_port=1143,
            smtp_port=14670,
            username="phone@dirgha.mail",
            secret="mmap_x_y",
            tls_mode="starttls",
            password_id="x",
            reused=True,
            db_path="d.db",
            cert_path="c.pem",
            key_path="k.pem",
            serve_command="python -m inbox serve",
        )
        self.assertIn("TLS (STARTTLS)", card)
        self.assertIn("security STARTTLS", card)
        self.assertIn("(reused)", card)
        self.assertNotIn("--implicit-tls", card)


class TestCertAndSelfCheck(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="k9-setup-live-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_generated_cert_loads_in_ssl_and_is_reused(self) -> None:
        cert = os.path.join(self.tmp, "cert.pem")
        key = os.path.join(self.tmp, "key.pem")
        c, k, created = ensure_cert(cert, key)
        self.assertTrue(created)
        self.assertEqual((c, k), (cert, key))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        _c2, _k2, created_again = ensure_cert(cert, key)
        self.assertFalse(created_again)

    def test_self_check_passes_for_implicit_and_starttls(self) -> None:
        cert = os.path.join(self.tmp, "cert.pem")
        key = os.path.join(self.tmp, "key.pem")
        generate_self_signed_cert(cert, key)
        db = os.path.join(self.tmp, "demo.db")
        store = AppPasswordStore(SqlitePersistence(db), iterations=1000)
        _id, secret, _ = ensure_app_password(store, DEFAULT_USER)
        for mode in ("implicit", "starttls"):
            with self.subTest(mode=mode):
                imap_port, _ = choose_port("127.0.0.1", DEFAULT_IMAP_PORTS, blocked={1025})
                smtp_port, _ = choose_port(
                    "127.0.0.1", DEFAULT_SMTP_PORTS, blocked={1025}
                )
                self.assertIsNotNone(imap_port)
                self.assertIsNotNone(smtp_port)
                results = self_check(
                    host="127.0.0.1",
                    imap_port=imap_port,
                    smtp_port=smtp_port,
                    tls_mode=mode,
                    certfile=cert,
                    keyfile=key,
                    db_path=db,
                    username=DEFAULT_USER,
                    secret=secret,
                    timeout=5.0,
                )
                for name, ok, detail in results:
                    self.assertTrue(ok, f"{mode} {name}: {detail}")
                self.assertEqual([r[0] for r in results], ["IMAP", "SMTP"])

    @mock.patch("inbox.mailauth.AppPasswordStore", _FastAppPasswordStore)
    def test_run_k9_setup_end_to_end_with_blocked_1025(self) -> None:
        def make_args(**overrides: object) -> argparse.Namespace:
            values = dict(
                user=DEFAULT_USER,
                label="K-9 Mail (demo)",
                host="127.0.0.1",
                advertise_host=None,
                db=os.path.join(self.tmp, "inbox-k9-demo.db"),
                cert=os.path.join(self.tmp, "inbox-k9-cert.pem"),
                key=os.path.join(self.tmp, "inbox-k9-key.pem"),
                web_port=8090,
                ttl_days=7.0,
                rotate=False,
                starttls=False,
                imap_port=None,
                smtp_port=None,
                self_check=True,
            )
            values.update(overrides)
            return argparse.Namespace(**values)

        lines: list[str] = []
        rc = run_k9_setup(make_args(), blocked={1025}, out=lines.append)
        text = "\n".join(lines)
        self.assertEqual(rc, 0, text)
        self.assertIn("K-9 Mail manual setup", text)
        self.assertIn("IMAPS server  : 127.0.0.1:", text)
        self.assertIn("SMTP server   : 127.0.0.1:14670", text)
        self.assertIn("Username      : phone@dirgha.mail", text)
        self.assertIn("Password      : mmap_", text)
        self.assertIn("SMTP ports skipped: 1025", text)
        self.assertIn("--implicit-tls", text)
        self.assertIn("self-check: OK", text)
        self.assertIn("[PASS] IMAP", text)
        self.assertIn("[PASS] SMTP", text)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "inbox-k9-cert.pem")))
        self.assertTrue(os.path.isfile(secret_file_for(make_args().db)))

        def password_of(chunks: list[str]) -> str:
            for line in "\n".join(chunks).splitlines():
                if line.strip().startswith("Password"):
                    return line.split(":", 1)[1].strip()
            return ""

        first_pw = password_of(lines)
        self.assertTrue(first_pw.startswith("mmap_"))

        # Second run reuses the same password and reports "(reused)".
        lines2: list[str] = []
        rc2 = run_k9_setup(
            make_args(self_check=False), blocked={1025}, out=lines2.append
        )
        text2 = "\n".join(lines2)
        self.assertEqual(rc2, 0, text2)
        self.assertIn("(reused)", text2)
        self.assertEqual(first_pw, password_of(lines2))

        # Rotate + STARTTLS produces a different password and still self-checks.
        lines3: list[str] = []
        rc3 = run_k9_setup(
            make_args(rotate=True, starttls=True), blocked={1025}, out=lines3.append
        )
        text3 = "\n".join(lines3)
        self.assertEqual(rc3, 0, text3)
        third_pw = password_of(lines3)
        self.assertTrue(third_pw.startswith("mmap_"))
        self.assertNotEqual(first_pw, third_pw)
        self.assertIn("TLS (STARTTLS)", text3)
        self.assertNotIn("--implicit-tls", text3)
        self.assertIn("self-check: OK", text3)

    def test_cli_help_and_cli_run(self) -> None:
        from inbox.__main__ import main as inbox_main

        buf = io.StringIO()
        old_argv = sys.argv
        sys.argv = ["inbox", "k9-setup", "--help"]
        try:
            with contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit) as ctx:
                    inbox_main()
        finally:
            sys.argv = old_argv
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("k9-setup", buf.getvalue())
        self.assertIn("--self-check", buf.getvalue())

        env = dict(os.environ)
        env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
        run = subprocess.run(
            [
                sys.executable, "-m", "inbox", "k9-setup",
                "--host", "127.0.0.1",
                "--db", "cli.db",
                "--cert", "cli-cert.pem",
                "--key", "cli-key.pem",
            ],
            cwd=self.tmp,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("K-9 Mail manual setup", run.stdout)
        self.assertIn("IMAPS server  : 127.0.0.1:", run.stdout)
        self.assertIn("SMTP server   : 127.0.0.1:", run.stdout)
        self.assertIn("Username      : phone@dirgha.mail", run.stdout)
        self.assertIn("Password      : mmap_", run.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "cli.db")))
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "cli-cert.pem")))
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, secret_file_for("cli.db"))))


if __name__ == "__main__":
    unittest.main()
