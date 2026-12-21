"""K-9 Mail SMTP submission + per-message IMAP view regression tests.

Offline and fast: real IMAP/SMTP gateways on ephemeral loopback ports with
implicit TLS using the pure-stdlib throwaway certificate generator from
``inbox.k9_setup`` (no openssl needed).
"""
from __future__ import annotations

import base64
import email
import email.policy
import os
import re
import shutil
import smtplib
import socket
import ssl
import tempfile
import unittest

from inbox.k9_setup import generate_self_signed_cert
from inbox.mailauth import AppPasswordStore, MailAuth
from inbox.mailgw import IMAPGateway, SMTPGateway, TLSConfig, _imap_list
from inbox.store import InboxStore

USERNAME = "laptop@dirgha.mail"
# The fixture identity is the legacy-thread owner (default laptop@{org}), so the
# demo corpus is visible to the logged-in client; isolation is covered by
# tests/test_mailgw_user_isolation.py.


class _RawClient:
    """Scripted raw-socket client for exact wire-level assertions (implicit TLS)."""

    def __init__(self, host: str, port: int) -> None:
        ctx = ssl._create_unverified_context()
        sock = socket.create_connection((host, port), timeout=5)
        self.sock = ctx.wrap_socket(sock, server_hostname="localhost")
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
            if line.startswith(tag + b" "):
                return lines

    def fetch_until(self, tag: bytes) -> tuple[list[tuple[bytes, bytes]], bytes]:
        """Read FETCH responses carrying one trailing literal each."""
        records: list[tuple[bytes, bytes]] = []
        while True:
            line = self.line()
            if not line:
                raise AssertionError(f"connection closed before {tag!r}; got {records!r}")
            if line.startswith(tag + b" "):
                return records, line
            match = re.search(rb"\{(\d+)\}\r\n$", line)
            if match and b" FETCH " in line:
                literal = self.file.read(int(match.group(1)))
                tail = self.line()
                if tail.strip() != b")":
                    raise AssertionError(f"unexpected fetch trailer {tail!r} after {line!r}")
                records.append((line, literal))
            else:
                raise AssertionError(f"unexpected line while waiting for {tag!r}: {line!r}")

    def close(self) -> None:
        try:
            self.file.close()
        finally:
            self.sock.close()


class _K9ReplyCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.mkdtemp(prefix="inbox-k9reply-")
        cert = os.path.join(cls._tmp, "cert.pem")
        key = os.path.join(cls._tmp, "key.pem")
        generate_self_signed_cert(cert, key)
        cls.tls = TLSConfig(mode="implicit", certfile=cert, keyfile=key)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def setUp(self) -> None:
        self.store = InboxStore()
        passwords = AppPasswordStore(iterations=1000)
        _record, self.secret = passwords.create(USERNAME)
        self.auth = MailAuth(passwords)
        imap = IMAPGateway(self.store, "127.0.0.1", 0, tls=self.tls, auth=self.auth)
        self.addCleanup(imap.stop)
        self.host, self.imap_port = imap.start()
        smtp = SMTPGateway(self.store, "127.0.0.1", 0, tls=self.tls, auth=self.auth)
        self.addCleanup(smtp.stop)
        self.host, self.smtp_port = smtp.start()

    def _raw(self) -> _RawClient:
        raw = _RawClient(self.host, self.imap_port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        raw.send(
            b'a1 LOGIN "' + USERNAME.encode("ascii") + b'" "' + self.secret.encode("ascii") + b'"\r\n'
        )
        self.assertTrue(raw.until(b"a1")[-1].startswith(b"a1 OK"))
        return raw

    def _smtp_send(
        self,
        raw_message: bytes,
        *,
        mail_from: str = "phone@dirgha.mail",
        rcpt: str = "laptop@dirgha.mail",
        options: tuple[str, ...] = ("BODY=8BITMIME",),
    ) -> None:
        with smtplib.SMTP_SSL(
            self.host, self.smtp_port, timeout=5, context=ssl._create_unverified_context()
        ) as client:
            client.login(USERNAME, self.secret)
            code, resp = client.mail(mail_from, options)
            self.assertEqual(code, 250, resp)
            code, resp = client.rcpt(rcpt)
            self.assertEqual(code, 250, resp)
            code, resp = client.data(raw_message)
            self.assertEqual(code, 250, resp)


class TestK9SmtpDataParsing(_K9ReplyCase):
    def test_quoted_printable_emoji_with_display_name_and_body_param(self) -> None:
        raw_message = (
            "From: Phone <phone@dirgha.mail>\r\n"
            "To: laptop@dirgha.mail\r\n"
            "Subject: =?UTF-8?B?8J+YgCBmcm9tIEstOQ==?=\r\n"
            "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Transfer-Encoding: quoted-printable\r\n"
            "\r\n"
            "Hello =F0=9F=98=80 caf=C3=A9\r\n"
        ).encode("ascii")
        self._smtp_send(raw_message)

        thread = next(t for t in self.store.threads if t["subject"] == "\U0001f600 from K-9")
        msg = thread["messages"][0]
        self.assertEqual(msg["from"], "phone@dirgha.mail")
        self.assertEqual(msg["to"], "laptop@dirgha.mail")
        self.assertEqual(thread.get("folder"), "inbox")
        self.assertIn("Hello \U0001f600 caf\u00e9", msg["human_markdown"])
        self.assertNotIn("????", msg["human_markdown"])
        for field in (msg["from"], msg["to"], thread["subject"], msg["human_markdown"]):
            self.assertNotIn("BODY=8BITMIME", field)
            self.assertNotIn("phone@dirgha.mail>", field)

    def test_base64_emoji_body_round_trips(self) -> None:
        body = "Base64 \U0001f600 rocket \U0001f680"
        encoded = base64.b64encode(body.encode("utf-8")).decode("ascii")
        raw_message = (
            "From: Phone <phone@dirgha.mail>\r\n"
            "To: laptop@dirgha.mail\r\n"
            "Subject: Base64 emoji\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            f"{encoded}\r\n"
        ).encode("ascii")
        self._smtp_send(raw_message)

        thread = next(t for t in self.store.threads if t["subject"] == "Base64 emoji")
        msg = thread["messages"][0]
        self.assertEqual(msg["from"], "phone@dirgha.mail")
        self.assertEqual(msg["to"], "laptop@dirgha.mail")
        self.assertEqual(thread.get("folder"), "inbox")
        self.assertEqual(msg["human_markdown"].strip(), body)
        self.assertNotIn("BODY=8BITMIME", msg["human_markdown"])

    def test_missing_to_header_falls_back_to_rcpt_to(self) -> None:
        raw_message = (
            "From: Phone <phone@dirgha.mail>\r\n"
            "Subject: No To header\r\n"
            "\r\n"
            "body without to header\r\n"
        ).encode("utf-8")
        self._smtp_send(raw_message, rcpt="laptop@dirgha.mail")

        thread = next(t for t in self.store.threads if t["subject"] == "No To header")
        msg = thread["messages"][0]
        self.assertEqual(msg["from"], "phone@dirgha.mail")
        self.assertEqual(msg["to"], "laptop@dirgha.mail")
        self.assertEqual(thread.get("folder"), "inbox")

    def test_html_only_body_is_tag_stripped(self) -> None:
        raw_message = (
            "From: Phone <phone@dirgha.mail>\r\n"
            "To: laptop@dirgha.mail\r\n"
            "Subject: HTML only\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "Content-Transfer-Encoding: quoted-printable\r\n"
            "\r\n"
            "<p>Hello <b>=F0=9F=98=80</b> world</p>\r\n"
        ).encode("ascii")
        self._smtp_send(raw_message)

        thread = next(t for t in self.store.threads if t["subject"] == "HTML only")
        msg = thread["messages"][0]
        self.assertIn("Hello \U0001f600 world", msg["human_markdown"])
        self.assertNotIn("<p>", msg["human_markdown"])
        self.assertNotIn("<b>", msg["human_markdown"])


class TestK9PerMessageImapView(_K9ReplyCase):
    def test_two_message_thread_counts_messages_and_fetches_each(self) -> None:
        code, out = self.store.compose(
            "phone@dirgha.mail", "laptop@dirgha.mail", "Thread with reply", "first message body"
        )
        self.assertEqual(code, 200)
        thread_id = out["thread"]["id"]
        code, out = self.store.compose(
            "laptop@dirgha.mail", "phone@dirgha.mail", "Re: Thread with reply",
            "reply body \u2705", reply_to_thread=thread_id,
        )
        self.assertEqual(code, 200)
        self.assertTrue(out.get("replied"))

        raw = self._raw()
        raw.send(b"s1 SELECT INBOX\r\n")
        select_lines = raw.until(b"s1")
        self.assertTrue(any(b"8 EXISTS" in line for line in select_lines), select_lines)
        self.assertTrue(any(b"[UIDNEXT 9]" in line for line in select_lines), select_lines)
        self.assertTrue(select_lines[-1].startswith(b"s1 OK"))

        raw.send(b"f1 UID FETCH 1:* (UID ENVELOPE BODY.PEEK[])\r\n")
        records, tag_line = raw.fetch_until(b"f1")
        self.assertTrue(tag_line.startswith(b"f1 OK"))
        self.assertEqual(len(records), 8)

        matching: list[tuple[int, str, str, str]] = []
        for header_line, literal in records:
            uid_match = re.search(rb"UID (\d+)", header_line)
            self.assertIsNotNone(uid_match)
            uid = int(uid_match.group(1))
            parsed = email.message_from_bytes(literal, policy=email.policy.default)
            if str(parsed["Subject"]) == "Thread with reply":
                self.assertIn(b"Thread with reply", header_line)  # ENVELOPE subject
                matching.append(
                    (uid, str(parsed["From"]), str(parsed["To"]), parsed.get_content().strip())
                )
        self.assertEqual(len(matching), 2, matching)
        matching.sort()
        first, reply = matching
        self.assertLess(first[0], reply[0])
        self.assertEqual(first[1], "phone@dirgha.mail")
        self.assertEqual(first[2], "laptop@dirgha.mail")
        self.assertEqual(first[3], "first message body")
        self.assertEqual(reply[1], "laptop@dirgha.mail")
        self.assertEqual(reply[2], "phone@dirgha.mail")
        self.assertEqual(reply[3], "reply body \u2705")
        # The reply is the newest message, at the end of the view (UID 8).
        self.assertEqual(first[0], 7)
        self.assertEqual(reply[0], 8)

    def test_live_reply_gets_new_uid_at_end(self) -> None:
        raw = self._raw()
        raw.send(b"s1 SELECT INBOX\r\n")
        select_lines = raw.until(b"s1")
        self.assertTrue(any(b"6 EXISTS" in line for line in select_lines), select_lines)
        self.assertTrue(any(b"[UIDNEXT 7]" in line for line in select_lines), select_lines)
        raw.send(b"u1 UID SEARCH ALL\r\n")
        search = raw.until(b"u1")[0]
        old_uids = [int(tok) for tok in search.split()[2:]]
        self.assertEqual(old_uids, [1, 2, 3, 4, 5, 6])
        old_max = max(old_uids)

        # Snapshot UID 2 (th-002 CNC) so we can prove old UIDs did not move.
        raw.send(b"g1 UID FETCH 2 (UID ENVELOPE)\r\n")
        before = b" ".join(raw.until(b"g1"))
        self.assertIn(b"CNC-01 spindle warm-up", before)

        code, out = self.store.compose(
            "laptop@dirgha.mail", "cnc-01@dirgha.mail", "Re: CNC",
            "live reply body \U0001f680", reply_to_thread="th-002",
        )
        self.assertEqual(code, 200)
        self.assertTrue(out.get("replied"))

        raw.send(b"s2 STATUS INBOX (MESSAGES UIDNEXT UNSEEN)\r\n")
        status = b" ".join(raw.until(b"s2"))
        self.assertIn(b"MESSAGES 7", status)
        self.assertIn(b"UIDNEXT 8", status)
        self.assertIn(b"UNSEEN 7", status)

        new_uid = old_max + 1
        raw.send(f"f2 UID FETCH {new_uid} (UID ENVELOPE BODY.PEEK[])\r\n".encode())
        records, tag_line = raw.fetch_until(b"f2")
        self.assertTrue(tag_line.startswith(b"f2 OK"))
        self.assertEqual(len(records), 1)
        header_line, literal = records[0]
        self.assertIn(f"UID {new_uid}".encode(), header_line)
        parsed = email.message_from_bytes(literal, policy=email.policy.default)
        self.assertEqual(str(parsed["Subject"]), "[AGENT] CNC-01 spindle warm-up request")
        self.assertEqual(str(parsed["From"]), "laptop@dirgha.mail")
        self.assertEqual(str(parsed["To"]), "cnc-01@dirgha.mail")
        self.assertIn("live reply body \U0001f680", parsed.get_content())

        # Old UID 2 still points at the original CNC message.
        raw.send(b"g2 UID FETCH 2 (UID ENVELOPE)\r\n")
        after = b" ".join(raw.until(b"g2"))
        self.assertIn(b"CNC-01 spindle warm-up", after)

    def test_sent_view_excludes_inbox_and_vice_versa(self) -> None:
        code, out = self.store.compose(
            "laptop@dirgha.mail", "someone@example.org", "External outbound", "outbound body"
        )
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "sent")
        code, out = self.store.compose(
            "phone@dirgha.mail", "laptop@dirgha.mail", "Local inbound", "inbound body"
        )
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "inbox")
        self.assertEqual(len(_imap_list(self.store, "Sent")), 1)
        self.assertEqual(len(_imap_list(self.store, "INBOX")), 7)

        raw = self._raw()
        raw.send(b"s1 SELECT Sent\r\n")
        sent_lines = raw.until(b"s1")
        self.assertTrue(any(b"1 EXISTS" in line for line in sent_lines), sent_lines)
        self.assertTrue(any(b"[UIDNEXT 9]" in line for line in sent_lines), sent_lines)
        raw.send(b"f1 UID FETCH 1:* (UID ENVELOPE BODY.PEEK[])\r\n")
        records, tag_line = raw.fetch_until(b"f1")
        self.assertTrue(tag_line.startswith(b"f1 OK"))
        self.assertEqual(len(records), 1)
        header_line, literal = records[0]
        self.assertIn(b"External outbound", header_line)
        self.assertNotIn(b"Local inbound", header_line)
        parsed = email.message_from_bytes(literal, policy=email.policy.default)
        self.assertEqual(str(parsed["Subject"]), "External outbound")
        self.assertEqual(str(parsed["To"]), "someone@example.org")
        self.assertIn("outbound body", parsed.get_content())

        raw.send(b"s2 SELECT INBOX\r\n")
        inbox_lines = raw.until(b"s2")
        self.assertTrue(any(b"7 EXISTS" in line for line in inbox_lines), inbox_lines)
        raw.send(b"f2 UID FETCH 1:* (ENVELOPE)\r\n")
        inbox_fetch = b" ".join(raw.until(b"f2"))
        self.assertIn(b"Local inbound", inbox_fetch)
        self.assertNotIn(b"External outbound", inbox_fetch)


if __name__ == "__main__":
    unittest.main()
