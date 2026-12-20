"""TLS enforcement, SASL and app-password auth on the IMAP/SMTP gateway.

Protocol-level tests only: real stdlib clients (imaplib / smtplib) and a
scripted raw-socket session stand in for a phone or desktop mail client.
No physical device is involved.
"""
from __future__ import annotations

import base64
import email.message
import imaplib
import os
import shutil
import smtplib
import socket
import ssl
import subprocess
import tempfile
import unittest

from inbox.mailauth import AppPasswordStore, AuthThrottle, MailAuth
from inbox.mailgw import IMAPGateway, SMTPGateway, TLSConfig
from inbox.store import InboxStore


def _make_cert(directory: str) -> tuple[str, str]:
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", key, "-out", cert, "-days", "2", "-nodes",
            "-subj", "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class FakeClock:
    def __init__(self, t: float = 0.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class TestTLSConfigValidation(unittest.TestCase):
    def test_cleartext_rejected_by_default(self) -> None:
        with self.assertRaises(ValueError):
            TLSConfig(mode="none").validate()
        self.assertEqual(TLSConfig(mode="none").validate(allow_cleartext=True).mode, "none")

    def test_starttls_requires_cert_and_key(self) -> None:
        with self.assertRaises(ValueError):
            TLSConfig(mode="starttls").validate()
        with self.assertRaises(ValueError):
            TLSConfig(mode="starttls", certfile="only-cert.pem").validate()

    def test_injected_context_skips_certificate_requirement(self) -> None:
        TLSConfig(mode="starttls").validate(context_injected=True)

    def test_unknown_mode_rejected(self) -> None:
        with self.assertRaises(ValueError):
            TLSConfig(mode="sslv2").validate(allow_cleartext=True)

    def test_gateway_refuses_to_start_cleartext_by_default(self) -> None:
        with self.assertRaises(ValueError):
            IMAPGateway(InboxStore(), "127.0.0.1", 0)
        with self.assertRaises(ValueError):
            SMTPGateway(InboxStore(), "127.0.0.1", 0)


@unittest.skipUnless(shutil.which("openssl"), "openssl not available for the test certificate")
class _TLSCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.mkdtemp(prefix="inbox-tls-")
        cls.cert, cls.key = _make_cert(cls._tmp)
        cls.tls = TLSConfig(mode="starttls", certfile=cls.cert, keyfile=cls.key)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def setUp(self) -> None:
        self.store = InboxStore()

    @staticmethod
    def client_context() -> ssl.SSLContext:
        # Self-signed test certificate: verification is not the thing under test.
        return ssl._create_unverified_context()

    def make_auth(
        self,
        *,
        max_failures: int = 5,
        lockout_seconds: float = 60.0,
        clock=None,
    ) -> tuple[AppPasswordStore, MailAuth]:
        passwords = AppPasswordStore(iterations=1000)
        throttle = AuthThrottle(max_failures=max_failures, lockout_seconds=lockout_seconds, clock=clock or FakeClock())
        return passwords, MailAuth(passwords, throttle)

    def start_imap(self, **kwargs) -> tuple[str, int]:
        gw = IMAPGateway(self.store, "127.0.0.1", 0, **kwargs)
        self.addCleanup(gw.stop)
        return gw.start()

    def start_smtp(self, **kwargs) -> tuple[str, int]:
        gw = SMTPGateway(self.store, "127.0.0.1", 0, **kwargs)
        self.addCleanup(gw.stop)
        return gw.start()


class TestCleartextPolicy(_TLSCase):
    def test_imap_capability_hides_auth_before_tls(self) -> None:
        _passwords, auth = self.make_auth()
        host, port = self.start_imap(tls=self.tls, auth=auth)
        client = imaplib.IMAP4(host, port)
        try:
            _typ, caps = client.capability()
            joined = b" ".join(caps)
            self.assertIn(b"STARTTLS", joined)
            self.assertIn(b"LOGINDISABLED", joined)
            self.assertNotIn(b"AUTH=PLAIN", joined)
        finally:
            client.logout()

    def test_imap_login_rejected_before_starttls(self) -> None:
        passwords, auth = self.make_auth()
        _record, secret = passwords.create("laptop@dirgha.mail")
        host, port = self.start_imap(tls=self.tls, auth=auth)
        client = imaplib.IMAP4(host, port)
        try:
            with self.assertRaises(imaplib.IMAP4.error):
                client.login("laptop@dirgha.mail", secret)
        finally:
            client.logout()

    def test_smtp_hides_auth_and_rejects_it_before_starttls(self) -> None:
        _passwords, auth = self.make_auth()
        host, port = self.start_smtp(tls=self.tls, auth=auth)
        with smtplib.SMTP(host, port, timeout=5) as client:
            client.ehlo()
            self.assertIn("starttls", client.esmtp_features)
            self.assertNotIn("auth", client.esmtp_features)
            payload = base64.b64encode(b"\x00u\x00p").decode()
            code, _resp = client.docmd("AUTH", f"PLAIN {payload}")
            self.assertEqual(code, 530)

    def test_gateway_without_authenticator_fails_closed(self) -> None:
        host, port = self.start_imap(tls=self.tls)
        client = imaplib.IMAP4(host, port)
        try:
            client.starttls(self.client_context())
            with self.assertRaises(imaplib.IMAP4.error):
                client.login("laptop@dirgha.mail", "anything")
        finally:
            client.logout()

    def test_cleartext_gateway_requires_explicit_opt_in_and_works(self) -> None:
        passwords, auth = self.make_auth()
        _record, secret = passwords.create("laptop@dirgha.mail")
        host, port = self.start_imap(tls=None, auth=auth, allow_cleartext=True)
        client = imaplib.IMAP4(host, port)
        try:
            typ, _ = client.login("laptop@dirgha.mail", secret)
            self.assertEqual(typ, "OK")
        finally:
            client.logout()

    def test_injected_tls_context_is_used(self) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        passwords, auth = self.make_auth()
        _record, secret = passwords.create("laptop@dirgha.mail")
        host, port = self.start_imap(tls=TLSConfig(mode="starttls"), tls_context=ctx, auth=auth)
        client = imaplib.IMAP4(host, port)
        try:
            client.starttls(self.client_context())
            typ, _ = client.login("laptop@dirgha.mail", secret)
            self.assertEqual(typ, "OK")
        finally:
            client.logout()


class TestIMAPAuth(_TLSCase):
    def setUp(self) -> None:
        super().setUp()
        self.passwords, self.auth = self.make_auth()
        self.record, self.secret = self.passwords.create("laptop@dirgha.mail")
        self.host, self.port = self.start_imap(tls=self.tls, auth=self.auth)

    def _client(self) -> imaplib.IMAP4:
        client = imaplib.IMAP4(self.host, self.port)
        client.starttls(self.client_context())
        return client

    def test_starttls_login_select_fetch(self) -> None:
        client = self._client()
        try:
            client.login("laptop@dirgha.mail", self.secret)
            typ, data = client.select("INBOX")
            self.assertEqual(typ, "OK")
            self.assertEqual(int(data[0]), 6)
            typ, data = client.uid("search", None, "ALL")
            ids = data[0].split()
            self.assertEqual(len(ids), 6)
            typ, data = client.uid("fetch", ids[0], "(UID FLAGS)")
            self.assertEqual(typ, "OK")
            self.assertTrue(any(b"UID 1" in part for part in data))
        finally:
            client.logout()

    def test_authenticate_plain(self) -> None:
        client = self._client()
        try:
            client.authenticate(
                "PLAIN", lambda _challenge: ("\0laptop@dirgha.mail\0" + self.secret).encode()
            )
            typ, _data = client.select("INBOX")
            self.assertEqual(typ, "OK")
        finally:
            client.logout()

    def test_wrong_password_rejected(self) -> None:
        client = self._client()
        try:
            with self.assertRaises(imaplib.IMAP4.error):
                client.login("laptop@dirgha.mail", "not-the-secret")
        finally:
            client.logout()

    def test_scope_is_enforced(self) -> None:
        _record, smtp_only = self.passwords.create("laptop@dirgha.mail", scopes=("smtp",))
        client = self._client()
        try:
            with self.assertRaises(imaplib.IMAP4.error):
                client.login("laptop@dirgha.mail", smtp_only)
        finally:
            client.logout()

    def test_implicit_tls(self) -> None:
        host, port = self.start_imap(
            tls=TLSConfig(mode="implicit", certfile=self.cert, keyfile=self.key), auth=self.auth
        )
        client = imaplib.IMAP4_SSL(host, port, ssl_context=self.client_context())
        try:
            typ, _ = client.login("laptop@dirgha.mail", self.secret)
            self.assertEqual(typ, "OK")
        finally:
            client.logout()


class TestSMTPAuth(_TLSCase):
    def setUp(self) -> None:
        super().setUp()
        self.passwords, self.auth = self.make_auth()
        self.record, self.secret = self.passwords.create("laptop@dirgha.mail")
        self.host, self.port = self.start_smtp(tls=self.tls, auth=self.auth)

    def test_starttls_login_send(self) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=5) as client:
            client.ehlo()
            self.assertNotIn("auth", client.esmtp_features)
            client.starttls(context=self.client_context())
            client.ehlo()
            self.assertIn("auth", client.esmtp_features)
            client.login("laptop@dirgha.mail", self.secret)
            msg = email.message.EmailMessage()
            msg["From"] = "ops@dirgha.mail"
            msg["To"] = "someone@example.org"
            msg["Subject"] = "SMTP over TLS"
            msg.set_content("hello")
            client.send_message(msg)
        sent = [t for t in self.store.threads if t.get("folder") == "sent"]
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["subject"], "SMTP over TLS")

    def test_mail_from_requires_auth(self) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=5) as client:
            code, _resp = client.docmd("MAIL", "FROM:<ops@dirgha.mail>")
            self.assertEqual(code, 530)

    def test_wrong_password_rejected(self) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=5) as client:
            client.starttls(context=self.client_context())
            with self.assertRaises(smtplib.SMTPAuthenticationError):
                client.login("laptop@dirgha.mail", "not-the-secret")

    def test_lockout_blocks_even_the_right_password_until_expiry(self) -> None:
        clock = FakeClock()
        passwords, auth = self.make_auth(max_failures=2, lockout_seconds=30, clock=clock)
        _record, secret = passwords.create("laptop@dirgha.mail")
        gw = SMTPGateway(self.store, "127.0.0.1", 0, tls=self.tls, auth=auth)
        self.addCleanup(gw.stop)
        host, port = gw.start()
        with smtplib.SMTP(host, port, timeout=5) as client:
            client.starttls(context=self.client_context())
            for _ in range(2):
                with self.assertRaises(smtplib.SMTPAuthenticationError):
                    client.login("laptop@dirgha.mail", "wrong")
            with self.assertRaises(smtplib.SMTPAuthenticationError) as caught:
                client.login("laptop@dirgha.mail", secret)
            self.assertEqual(caught.exception.smtp_code, 454)
            clock.advance(31)
            client.login("laptop@dirgha.mail", secret)


class _ScriptedClient:
    """Line-oriented raw socket client for protocol-level session fixtures."""

    def __init__(self, host: str, port: int) -> None:
        self.sock = socket.create_connection((host, port), timeout=5)
        self.file = self.sock.makefile("rb")

    def line(self) -> bytes:
        return self.file.readline()

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def until(self, tag: bytes) -> list[bytes]:
        lines: list[bytes] = []
        while True:
            line = self.line()
            if not line:
                raise AssertionError(f"connection closed before {tag!r}; got {lines!r}")
            lines.append(line)
            if line.startswith(tag + b" ") or line.startswith(tag + b"\r\n"):
                return lines

    def upgrade(self, context: ssl.SSLContext) -> None:
        self.sock = context.wrap_socket(self.sock, server_hostname="localhost")
        self.file = self.sock.makefile("rb")

    def close(self) -> None:
        try:
            self.file.close()
        finally:
            self.sock.close()


class TestProtocolSessionFixtures(_TLSCase):
    """A scripted mail-client session: CAPABILITY, STARTTLS, auth, mail ops."""

    def test_imap_client_session(self) -> None:
        passwords, auth = self.make_auth()
        _record, secret = passwords.create("laptop@dirgha.mail")
        host, port = self.start_imap(tls=self.tls, auth=auth)
        client = _ScriptedClient(host, port)
        try:
            self.assertTrue(client.line().startswith(b"* OK"))

            client.send(b"a1 CAPABILITY\r\n")
            caps = client.until(b"a1")
            self.assertTrue(any(b"STARTTLS" in line for line in caps))
            self.assertTrue(any(b"LOGINDISABLED" in line for line in caps))

            client.send(b"a2 STARTTLS\r\n")
            self.assertTrue(client.until(b"a2")[-1].startswith(b"a2 OK"))
            client.upgrade(self.client_context())

            client.send(b"a3 CAPABILITY\r\n")
            caps = client.until(b"a3")
            self.assertTrue(any(b"AUTH=PLAIN" in line for line in caps))
            self.assertFalse(any(b"LOGINDISABLED" in line for line in caps))

            client.send(b"a4 AUTHENTICATE PLAIN\r\n")
            self.assertTrue(client.line().startswith(b"+"))
            payload = base64.b64encode(b"\x00laptop@dirgha.mail\x00" + secret.encode())
            client.send(payload + b"\r\n")
            self.assertTrue(client.until(b"a4")[-1].startswith(b"a4 OK"))

            client.send(b"a5 SELECT INBOX\r\n")
            self.assertTrue(any(b"EXISTS" in line for line in client.until(b"a5")))

            client.send(b"a6 UID SEARCH ALL\r\n")
            self.assertTrue(any(line.startswith(b"* SEARCH") for line in client.until(b"a6")))

            client.send(b"a7 UID FETCH 1 (UID FLAGS)\r\n")
            self.assertTrue(any(b"FETCH (UID 1" in line for line in client.until(b"a7")))

            client.send(b"a8 IDLE\r\n")
            self.assertTrue(client.line().startswith(b"+"))
            client.send(b"DONE\r\n")
            self.assertTrue(client.until(b"a8")[-1].startswith(b"a8 OK"))

            raw = (
                b"From: append@dirgha.mail\r\nTo: laptop@dirgha.mail\r\n"
                b"Subject: Appended over IMAP\r\n\r\nhello\r\n"
            )
            client.send(b"a9 APPEND INBOX {" + str(len(raw)).encode() + b"}\r\n")
            self.assertTrue(client.line().startswith(b"+"))
            client.send(raw + b"\r\n")
            self.assertTrue(client.until(b"a9")[-1].startswith(b"a9 OK"))

            client.send(b"a10 LOGOUT\r\n")
            self.assertTrue(client.until(b"a10")[-1].startswith(b"a10 OK"))
        finally:
            client.close()
        self.assertTrue(any(t["subject"] == "Appended over IMAP" for t in self.store.threads))

    def test_smtp_submission_session(self) -> None:
        passwords, auth = self.make_auth()
        _record, secret = passwords.create("laptop@dirgha.mail")
        host, port = self.start_smtp(tls=self.tls, auth=auth)
        client = _ScriptedClient(host, port)
        try:
            self.assertTrue(client.line().startswith(b"220"))

            client.send(b"EHLO fixture\r\n")
            ehlo = client.until(b"250")
            self.assertTrue(any(b"STARTTLS" in line for line in ehlo))
            self.assertFalse(any(b"AUTH" in line for line in ehlo))

            client.send(b"STARTTLS\r\n")
            self.assertTrue(client.line().startswith(b"220"))
            client.upgrade(self.client_context())

            client.send(b"EHLO fixture\r\n")
            ehlo = client.until(b"250")
            self.assertTrue(any(b"AUTH PLAIN LOGIN" in line for line in ehlo))

            payload = base64.b64encode(b"\x00laptop@dirgha.mail\x00" + secret.encode())
            client.send(b"AUTH PLAIN " + payload + b"\r\n")
            self.assertTrue(client.line().startswith(b"235"))

            client.send(b"MAIL FROM:<ops@dirgha.mail>\r\n")
            self.assertTrue(client.line().startswith(b"250"))
            client.send(b"RCPT TO:<laptop@dirgha.mail>\r\n")
            self.assertTrue(client.line().startswith(b"250"))
            client.send(b"DATA\r\n")
            self.assertTrue(client.line().startswith(b"354"))
            client.send(
                b"From: ops@dirgha.mail\r\nTo: laptop@dirgha.mail\r\n"
                b"Subject: Fixture submission\r\n\r\nbody\r\n.\r\n"
            )
            self.assertTrue(client.line().startswith(b"250"))
            client.send(b"QUIT\r\n")
            self.assertTrue(client.line().startswith(b"221"))
        finally:
            client.close()
        self.assertTrue(any(t["subject"] == "Fixture submission" for t in self.store.threads))


if __name__ == "__main__":
    unittest.main()
