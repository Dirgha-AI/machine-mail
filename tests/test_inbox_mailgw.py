"""IMAP4rev1 + SMTP gateway tests with real imaplib / smtplib clients over TLS."""
from __future__ import annotations

import email.message
import imaplib
import os
import shutil
import smtplib
import ssl
import subprocess
import tempfile
import unittest

from inbox.mailauth import AppPasswordStore, MailAuth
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


@unittest.skipUnless(shutil.which("openssl"), "openssl not available for the test certificate")
class TestMailGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.mkdtemp(prefix="inbox-mailgw-")
        cls.cert, cls.key = _make_cert(cls._tmp)
        cls.tls = TLSConfig(mode="starttls", certfile=cls.cert, keyfile=cls.key)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def setUp(self) -> None:
        self.store = InboxStore()
        self.passwords = AppPasswordStore(iterations=1000)
        _record, self.secret = self.passwords.create("laptop@dirgha.mail")
        self.auth = MailAuth(self.passwords)
        self.imap = IMAPGateway(self.store, "127.0.0.1", 0, tls=self.tls, auth=self.auth)
        self.host, self.port = self.imap.start()
        self.smtp = SMTPGateway(self.store, "127.0.0.1", 0, tls=self.tls, auth=self.auth)
        self.smtp.start()

    def tearDown(self) -> None:
        self.imap.stop()
        self.smtp.stop()

    def _imap(self) -> imaplib.IMAP4:
        m = imaplib.IMAP4(self.host, self.port)
        m.starttls(ssl._create_unverified_context())
        m.login("laptop@dirgha.mail", self.secret)
        return m

    def _smtp(self) -> smtplib.SMTP:
        s = smtplib.SMTP(self.host, self.smtp.port, timeout=5)
        s.starttls(context=ssl._create_unverified_context())
        s.login("laptop@dirgha.mail", self.secret)
        return s

    def test_imap_login_select_search_fetch(self) -> None:
        m = self._imap()
        try:
            typ, mailboxes = m.list()
            self.assertEqual(typ, "OK")
            self.assertIn(b"INBOX", b"".join(mailboxes))
            typ, data = m.select("INBOX")
            self.assertEqual(typ, "OK")
            self.assertEqual(int(data[0]), 6)
            typ, data = m.uid("search", None, "ALL")
            self.assertEqual(typ, "OK")
            ids = data[0].split()
            self.assertEqual(len(ids), 6)
            typ, data = m.uid("fetch", ids[0], "(UID FLAGS RFC822)")
            self.assertEqual(typ, "OK")
            raw = b"".join(part[1] for part in data if isinstance(part, tuple))
            self.assertIn(b"Subject:", raw)
            self.assertIn(b"From:", raw)
        finally:
            m.logout()

    def test_imap_flag_maps_to_star(self) -> None:
        m = self._imap()
        try:
            m.select("INBOX")
            typ, data = m.uid("search", None, "ALL")
            uid = data[0].split()[0]
            m.uid("store", uid, "+FLAGS", "(\\Flagged)")
            flagged = [t for t in self.store.threads if t.get("starred")]
            self.assertEqual(len(flagged), 1)
        finally:
            m.logout()

    def test_smtp_send_creates_sent_thread(self) -> None:
        msg = email.message.EmailMessage()
        msg["From"] = "ops@dirgha.mail"
        msg["To"] = "someone@example.org"
        msg["Subject"] = "Hello from SMTP"
        msg.set_content("Sent by a standard mail client.")
        with self._smtp() as s:
            s.send_message(msg)
        sent = [t for t in self.store.threads if t.get("folder") == "sent"]
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["subject"], "Hello from SMTP")
        self.assertEqual(sent[0]["messages"][0]["human_markdown"].strip(), "Sent by a standard mail client.")

    def test_imap_after_smtp_sees_new_message(self) -> None:
        msg = email.message.EmailMessage()
        msg["From"] = "a@b.c"
        msg["To"] = "laptop@dirgha.mail"
        msg["Subject"] = "Count check"
        msg.set_content("x")
        with self._smtp() as s:
            s.send_message(msg)
        m = self._imap()
        try:
            typ, data = m.select("INBOX")
            self.assertEqual(int(data[0]), 7)
        finally:
            m.logout()


if __name__ == "__main__":
    unittest.main()
