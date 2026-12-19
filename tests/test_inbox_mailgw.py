"""IMAP4rev1 + SMTP gateway tests with real imaplib / smtplib clients."""
from __future__ import annotations

import email.message
import imaplib
import smtplib
import unittest

from inbox.mailgw import IMAPGateway, SMTPGateway
from inbox.store import InboxStore


class TestMailGateway(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.imap = IMAPGateway(self.store, "127.0.0.1", 0)
        self.host, self.port = self.imap.start()
        self.smtp = SMTPGateway(self.store, "127.0.0.1", 0)
        self.smtp.start()

    def tearDown(self) -> None:
        self.imap.stop()
        self.smtp.stop()

    def test_imap_login_select_search_fetch(self) -> None:
        m = imaplib.IMAP4(self.host, self.port)
        try:
            typ, _ = m.login("operator@acme.mimp", "dev")
            self.assertEqual(typ, "OK")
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
        m = imaplib.IMAP4(self.host, self.port)
        try:
            m.login("operator@acme.mimp", "dev")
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
        msg["From"] = "ops@acme.mimp"
        msg["To"] = "operator@acme.mimp"
        msg["Subject"] = "Hello from SMTP"
        msg.set_content("Sent by a standard mail client.")
        with smtplib.SMTP(self.host, self.smtp.port, timeout=5) as s:
            s.send_message(msg)
        sent = [t for t in self.store.threads if t.get("folder") == "sent"]
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["subject"], "Hello from SMTP")
        self.assertEqual(sent[0]["messages"][0]["human_markdown"].strip(), "Sent by a standard mail client.")

    def test_imap_after_smtp_sees_new_message(self) -> None:
        msg = email.message.EmailMessage()
        msg["From"] = "a@b.c"
        msg["To"] = "operator@acme.mimp"
        msg["Subject"] = "Count check"
        msg.set_content("x")
        with smtplib.SMTP(self.host, self.smtp.port, timeout=5) as s:
            s.send_message(msg)
        m = imaplib.IMAP4(self.host, self.port)
        try:
            m.login("u", "p")
            typ, data = m.select("INBOX")
            self.assertEqual(int(data[0]), 7)
        finally:
            m.logout()


if __name__ == "__main__":
    unittest.main()
