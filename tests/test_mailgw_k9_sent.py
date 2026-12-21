"""K-9 Mail Sent-folder behaviour for the Dirgha Inbox IMAP gateway.

Offline and fast: the real IMAP gateway is started on an ephemeral loopback
port with implicit TLS using the pure-stdlib throwaway certificate generator
from ``inbox.k9_setup`` (no openssl needed), and exercised with ``imaplib``
and a scripted raw-socket client that mimics K-9's wire commands.
"""
from __future__ import annotations

import email
import email.policy
import imaplib
import os
import shutil
import socket
import ssl
import tempfile
import unittest

from inbox.k9_setup import generate_self_signed_cert
from inbox.mailauth import AppPasswordStore, MailAuth
from inbox.mailgw import IMAPGateway, TLSConfig, _imap_list
from inbox.store import InboxStore

USERNAME = "laptop@dirgha.mail"
# The fixture identity is the legacy-thread owner (default laptop@{org}), so the
# demo corpus is visible to the logged-in client; isolation is covered by
# tests/test_mailgw_user_isolation.py.


def _raw_message(
    subject: str = "Sent from phone",
    sender: str = "phone@dirgha.mail",
    to: str = "laptop@dirgha.mail",
    body: str = "Hello from K-9",
) -> bytes:
    return (
        f"From: {sender}\r\n"
        f"To: {to}\r\n"
        f"Subject: {subject}\r\n"
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
        "Message-ID: <k9-sent-1@dirgha.mail>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    ).encode("utf-8")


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

    def close(self) -> None:
        try:
            self.file.close()
        finally:
            self.sock.close()


class _SentCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.mkdtemp(prefix="inbox-k9sent-")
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
        gw = IMAPGateway(self.store, "127.0.0.1", 0, tls=self.tls, auth=self.auth)
        self.addCleanup(gw.stop)
        self.host, self.port = gw.start()

    # ---- clients ----------------------------------------------------------
    def _raw(self) -> _RawClient:
        raw = _RawClient(self.host, self.port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        raw.send(
            b'a1 LOGIN "' + USERNAME.encode("ascii") + b'" "' + self.secret.encode("ascii") + b'"\r\n'
        )
        self.assertTrue(raw.until(b"a1")[-1].startswith(b"a1 OK"))
        return raw

    def _imap(self) -> imaplib.IMAP4:
        client = imaplib.IMAP4_SSL(
            self.host, self.port, ssl_context=ssl._create_unverified_context()
        )
        client.login(USERNAME, self.secret)
        self.addCleanup(self._safe_logout, client)
        return client

    @staticmethod
    def _safe_logout(client: imaplib.IMAP4) -> None:
        try:
            client.logout()
        except Exception:
            pass

    def _append_raw(self, raw: _RawClient, tag: bytes, mailbox_arg: str, payload: bytes) -> list[bytes]:
        prefix = f"APPEND {mailbox_arg} " if mailbox_arg else "APPEND "
        raw.send(tag + b" " + prefix.encode("ascii") + b"{" + str(len(payload)).encode("ascii") + b"}\r\n")
        self.assertTrue(raw.line().startswith(b"+"))
        raw.send(payload + b"\r\n")
        return raw.until(tag)

    @staticmethod
    def _joined(data: list[bytes]) -> bytes:
        return b" ".join(part for part in data if isinstance(part, bytes))


class TestK9SentMailbox(_SentCase):
    def test_list_advertises_inbox_and_sent_with_special_use(self) -> None:
        raw = self._raw()
        for i, pattern in enumerate(('"*"', '"%"', '"INBOX"'), start=1):
            tag = f"l{i}".encode()
            raw.send(tag + b' LIST "" ' + pattern.encode() + b"\r\n")
            lines = raw.until(tag)
            self.assertIn(b'* LIST (\\HasNoChildren) "/" "INBOX"\r\n', lines)
            self.assertIn(b'* LIST (\\HasNoChildren \\Sent) "/" "Sent"\r\n', lines)
            self.assertTrue(lines[-1].startswith(tag + b" OK"))

        m = self._imap()
        typ, mailboxes = m.list()
        self.assertEqual(typ, "OK")
        joined = b" ".join(mailboxes)
        self.assertIn(b'"INBOX"', joined)
        self.assertIn(b'"Sent"', joined)
        self.assertIn(b"\\Sent", joined)

    def test_capability_advertises_special_use(self) -> None:
        m = self._imap()
        typ, caps = m.capability()
        self.assertEqual(typ, "OK")
        self.assertIn(b"SPECIAL-USE", b" ".join(caps))

    def test_local_delivery_is_in_inbox_view_not_sent(self) -> None:
        code, out = self.store.compose(
            "phone@dirgha.mail", "laptop@dirgha.mail", "Local note", "hi from phone"
        )
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "inbox")

        raw = self._raw()
        raw.send(b"s1 SELECT INBOX\r\n")
        inbox = raw.until(b"s1")
        self.assertTrue(any(b"7 EXISTS" in line for line in inbox))
        self.assertTrue(inbox[-1].startswith(b"s1 OK"))
        raw.send(b"s2 UID SEARCH ALL\r\n")
        search = raw.until(b"s2")
        self.assertTrue(
            any(line.startswith(b"* SEARCH") and len(line.split()) == 9 for line in search)  # "* SEARCH" + 7 ids
        )

        raw.send(b"s3 SELECT Sent\r\n")
        sent = raw.until(b"s3")
        self.assertTrue(any(b"0 EXISTS" in line for line in sent))
        self.assertTrue(sent[-1].startswith(b"s3 OK"))

        raw.send(b's4 STATUS "Sent" (MESSAGES UIDNEXT UNSEEN)\r\n')
        status = raw.until(b"s4")
        line = b" ".join(status)
        self.assertIn(b'"Sent"', line)
        self.assertIn(b"MESSAGES 0", line)
        # UIDNEXT is the durable account-wide counter (6 demo + 1 local = 7
        # assigned, so the next one is 8); an empty view does not reset it.
        self.assertIn(b"UIDNEXT 8", line)
        self.assertIn(b"UNSEEN 0", line)

        self.assertEqual(len(_imap_list(self.store, "INBOX")), 7)
        self.assertEqual(len(_imap_list(self.store, "Sent")), 0)

    def test_append_to_sent_creates_sent_copy_without_inbox_duplicate(self) -> None:
        self.assertEqual(len(_imap_list(self.store, "INBOX")), 6)
        self.assertEqual(len(_imap_list(self.store, "Sent")), 0)
        raw = self._raw()
        payload = _raw_message(subject="Sent from phone", to="laptop@dirgha.mail")
        lines = self._append_raw(raw, b"a2", '"Sent"', payload)
        self.assertTrue(lines[-1].startswith(b"a2 OK"), lines)

        sent_threads = [t for t in self.store.threads if t.get("folder") == "sent"]
        self.assertEqual(len(sent_threads), 1)
        self.assertEqual(sent_threads[0]["subject"], "Sent from phone")
        self.assertEqual(sent_threads[0]["messages"][0]["to"], "laptop@dirgha.mail")
        # No duplicate thread was created in INBOX for the local recipient.
        inbox_threads = [t for t in self.store.threads if t.get("folder", "inbox") != "sent"]
        self.assertEqual(len(inbox_threads), 6)
        self.assertEqual(sum(1 for t in self.store.threads if t["subject"] == "Sent from phone"), 1)

        raw.send(b's1 SELECT "Sent"\r\n')
        sent_lines = raw.until(b"s1")
        self.assertTrue(any(b"1 EXISTS" in line for line in sent_lines))
        self.assertTrue(any(b"[UIDNEXT 8]" in line for line in sent_lines))
        self.assertTrue(sent_lines[-1].startswith(b"s1 OK"))

        raw.send(b"s2 UID SEARCH ALL\r\n")
        search = raw.until(b"s2")
        # The appended copy took the next durable UID (7); UIDs are never
        # positional in this gateway.
        self.assertIn(b"* SEARCH 7\r\n", search)

        raw.send(b"s3 UID FETCH 1:* (UID FLAGS ENVELOPE BODY.PEEK[])\r\n")
        fetched = raw.until(b"s3")
        joined = self._joined(fetched)
        self.assertIn(b"UID 7", joined)
        self.assertIn(b"ENVELOPE (", joined)
        self.assertIn(b'"Sent from phone"', joined)
        # The literal body follows the line that announces "{n}" bytes and
        # runs to the closing ")" of the FETCH response.
        literal = b""
        for i, line in enumerate(fetched):
            if b"BODY[] {" in line:
                literal = b"".join(fetched[i + 1 :])
                break
        if literal.endswith(b")\r\n"):
            literal = literal[:-3]
        self.assertIn(b"Hello from K-9", literal)
        parsed = email.message_from_bytes(literal, policy=email.policy.default)
        self.assertEqual(str(parsed["Subject"]), "Sent from phone")

        raw.send(b's4 STATUS "Sent" (MESSAGES UIDNEXT UIDVALIDITY UNSEEN)\r\n')
        status = b" ".join(raw.until(b"s4"))
        self.assertIn(b"MESSAGES 1", status)
        self.assertIn(b"UIDNEXT 8", status)
        self.assertIn(b"UIDVALIDITY 3", status)
        self.assertIn(b"UNSEEN 1", status)

        # INBOX is unchanged and does not expose the sent copy.
        raw.send(b"s5 SELECT INBOX\r\n")
        inbox_lines = raw.until(b"s5")
        self.assertTrue(any(b"6 EXISTS" in line for line in inbox_lines))
        raw.send(b"s6 UID SEARCH ALL\r\n")
        self.assertEqual(len(raw.until(b"s6")[0].split()), 8)  # "* SEARCH" + 6 ids
        raw.send(b"s7 UID FETCH 1:* (ENVELOPE)\r\n")
        inbox_fetch = self._joined(raw.until(b"s7"))
        self.assertNotIn(b"Sent from phone", inbox_fetch)

        raw.send(b's8 STATUS "INBOX" (MESSAGES)\r\n')
        self.assertIn(b"MESSAGES 6", b" ".join(raw.until(b"s8")))

    def test_append_to_inbox_lands_in_inbox(self) -> None:
        raw = self._raw()
        payload = _raw_message(
            subject="Inbox append",
            sender="ops-alerts@dirgha.mail",
            to="laptop@dirgha.mail",
            body="appended to inbox",
        )
        lines = self._append_raw(raw, b"a3", "INBOX", payload)
        self.assertTrue(lines[-1].startswith(b"a3 OK"), lines)

        threads = [t for t in self.store.threads if t["subject"] == "Inbox append"]
        self.assertEqual(len(threads), 1)
        self.assertEqual(threads[0].get("folder"), "inbox")
        self.assertEqual(len(_imap_list(self.store, "INBOX")), 7)
        self.assertEqual(len(_imap_list(self.store, "Sent")), 0)

        raw.send(b"s1 SELECT INBOX\r\n")
        self.assertTrue(any(b"7 EXISTS" in line for line in raw.until(b"s1")))
        raw.send(b"s2 SELECT Sent\r\n")
        self.assertTrue(any(b"0 EXISTS" in line for line in raw.until(b"s2")))

    def test_append_without_mailbox_defaults_to_inbox(self) -> None:
        raw = self._raw()
        payload = _raw_message(subject="Default mailbox append")
        lines = self._append_raw(raw, b"a4", "", payload)
        self.assertTrue(lines[-1].startswith(b"a4 OK"), lines)
        thread = next(t for t in self.store.threads if t["subject"] == "Default mailbox append")
        self.assertEqual(thread.get("folder"), "inbox")
        self.assertEqual(len(_imap_list(self.store, "INBOX")), 7)
        self.assertEqual(len(_imap_list(self.store, "Sent")), 0)

    def test_unknown_mailbox_select_returns_no(self) -> None:
        raw = self._raw()
        raw.send(b'u1 SELECT "Junk"\r\n')
        lines = raw.until(b"u1")
        self.assertTrue(lines[-1].startswith(b"u1 NO"), lines)
        self.assertIn(b"[NONEXISTENT]", lines[-1])

        raw.send(b"u2 EXAMINE Spam\r\n")
        lines = raw.until(b"u2")
        self.assertTrue(lines[-1].startswith(b"u2 NO"), lines)
        self.assertIn(b"[NONEXISTENT]", lines[-1])

        raw.send(b"u3 STATUS Junk (MESSAGES)\r\n")
        lines = raw.until(b"u3")
        self.assertTrue(lines[-1].startswith(b"u3 NO"), lines)
        self.assertIn(b"[NONEXISTENT]", lines[-1])

        # The connection still works and INBOX is selectable afterwards.
        raw.send(b"u4 SELECT INBOX\r\n")
        lines = raw.until(b"u4")
        self.assertTrue(any(b"6 EXISTS" in line for line in lines))
        self.assertTrue(lines[-1].startswith(b"u4 OK"))

        # Archive IS advertised now (RFC 6154 \Archive) and case-insensitive.
        raw.send(b'u5 SELECT "archive"\r\n')
        lines = raw.until(b"u5")
        self.assertTrue(any(b"0 EXISTS" in line for line in lines), lines)
        self.assertTrue(lines[-1].startswith(b"u5 OK"))

    def test_select_case_and_quotes_and_close_resets_view(self) -> None:
        raw = self._raw()
        payload = _raw_message(subject="Scoped sent copy")
        self.assertTrue(self._append_raw(raw, b"a2", "Sent", payload)[-1].startswith(b"a2 OK"))

        raw.send(b'c1 SELECT "Sent"\r\n')
        lines = raw.until(b"c1")
        self.assertTrue(any(b"1 EXISTS" in line for line in lines))

        raw.send(b"c2 SELECT sent\r\n")
        lines = raw.until(b"c2")
        self.assertTrue(any(b"1 EXISTS" in line for line in lines))
        self.assertTrue(lines[-1].startswith(b"c2 OK"))

        raw.send(b"c3 UID SEARCH ALL\r\n")
        self.assertIn(b"* SEARCH 7\r\n", raw.until(b"c3"))

        raw.send(b"c4 CLOSE\r\n")
        self.assertTrue(raw.until(b"c4")[-1].startswith(b"c4 OK"))
        raw.send(b"c5 UID SEARCH ALL\r\n")
        ids = raw.until(b"c5")[0].split()
        self.assertEqual(len(ids), 8)  # "* SEARCH" + 6 INBOX ids

        raw.send(b'c6 SELECT "INBOX"\r\n')
        lines = raw.until(b"c6")
        self.assertTrue(any(b"6 EXISTS" in line for line in lines))
        self.assertTrue(lines[-1].startswith(b"c6 OK"))

    def test_uid_fetch_and_store_operate_on_selected_mailbox(self) -> None:
        raw = self._raw()
        payload = _raw_message(subject="Sent to star")
        self.assertTrue(self._append_raw(raw, b"a2", "Sent", payload)[-1].startswith(b"a2 OK"))

        raw.send(b"f1 SELECT Sent\r\n")
        raw.until(b"f1")
        raw.send(b"f2 UID STORE 7 +FLAGS (\\Flagged)\r\n")
        self.assertTrue(raw.until(b"f2")[-1].startswith(b"f2 OK"))
        sent_thread = next(t for t in self.store.threads if t.get("folder") == "sent")
        self.assertTrue(sent_thread.get("starred"))
        # No INBOX thread was starred by the Sent-view STORE.
        inbox_starred = [t for t in self.store.threads if t.get("starred") and t.get("folder", "inbox") != "sent"]
        self.assertEqual(inbox_starred, [])

        raw.send(b"f3 UID FETCH 7 (FLAGS ENVELOPE)\r\n")
        fetched = self._joined(raw.until(b"f3"))
        self.assertIn(b"\\Flagged", fetched)
        self.assertIn(b'"Sent to star"', fetched)


class TestComposeFolderOverride(unittest.TestCase):
    def test_default_routing_unchanged(self) -> None:
        store = InboxStore()
        code, out = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Local", "hi")
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "inbox")
        code, out = store.compose("laptop@dirgha.mail", "someone@example.org", "External", "hi")
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "sent")

    def test_explicit_folder_overrides_auto_routing(self) -> None:
        store = InboxStore()
        code, out = store.compose(
            "phone@dirgha.mail", "laptop@dirgha.mail", "Sent copy", "hi", folder="sent"
        )
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "sent")
        full = next(t for t in store.threads if t["id"] == out["thread"]["id"])
        self.assertEqual(full["to"], "laptop@dirgha.mail")
        self.assertEqual(full["messages"][0]["to"], "laptop@dirgha.mail")

        code, out = store.compose(
            "phone@dirgha.mail", "someone@example.org", "Inbox copy", "hi", folder="inbox"
        )
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "inbox")

    def test_explicit_folder_does_not_affect_reply_path(self) -> None:
        store = InboxStore()
        code, out = store.compose(
            "laptop@dirgha.mail", "cnc-01@dirgha.mail", "Re: CNC", "ok",
            reply_to_thread="th-002", folder="sent",
        )
        self.assertEqual(code, 200)
        self.assertTrue(out.get("replied"))
        self.assertEqual(out["thread"]["folder"], "inbox")

    def test_invalid_folder_rejected(self) -> None:
        store = InboxStore()
        code, _out = store.compose("a@b", "c@d", "s", "b", folder="archive")
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()
