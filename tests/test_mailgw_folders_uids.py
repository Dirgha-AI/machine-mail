"""Durable per-message UIDs, the folder map and flag persistence (IMAP gateway).

Offline and fast: the real IMAP gateway runs on an ephemeral loopback port with
implicit TLS using the pure-stdlib throwaway certificate from ``inbox.k9_setup``
(no openssl needed). Raw sockets give wire-exact assertions; ``imaplib`` proves
client compatibility. Each test starts from a fresh store so UID allocation and
folder predicates are checked in isolation.

UID model under test
--------------------
* every message owns one integer ``uid`` from a monotonic store counter;
* a new message/reply always takes ``uidnext`` and old UIDs never move;
* ``UIDVALIDITY`` is 3 (positional UIDs were 2) and ``UIDNEXT`` is the counter;
* IMAP views are ordered by UID; sequence numbers are 1..N in that order.

Folder map under test
---------------------
``INBOX`` / ``Sent`` (\\Sent) / ``Drafts`` (\\Drafts) / ``Trash`` (\\Trash) /
``Archive`` (\\Archive) / ``Priority`` / ``Quarantine``, derived from thread
fields: ``folder``, ``deleted``, ``archived``, ``priority`` and quarantine
state (thread flag, thread trust or the triage verdict on the last message).
"""
from __future__ import annotations

import datetime
import imaplib
import os
import shutil
import socket
import ssl
import tempfile
import time
import unittest

from inbox.k9_setup import generate_self_signed_cert
from inbox.mailauth import AppPasswordStore, MailAuth
from inbox.mailgw import IMAPGateway, TLSConfig, _imap_list
from inbox.store import InboxStore

USERNAME = "laptop@dirgha.mail"
# The fixture identity is the store's legacy-thread owner (``INBOX_OWNER``,
# default ``laptop@{org}``), so the shared demo corpus stays in view: these
# tests cover folder/UID mechanics, not per-identity isolation (which
# tests/test_mailgw_user_isolation.py covers).
UTC = datetime.timezone.utc
MAILBOXES = ("INBOX", "Sent", "Drafts", "Trash", "Archive", "Priority", "Quarantine")


def _ts(year: int, month: int, day: int, hour: int = 10) -> int:
    return int(datetime.datetime(year, month, day, hour, tzinfo=UTC).timestamp())


def _thread(
    tid: str,
    subject: str,
    sender: str,
    to: str,
    body: str,
    when: int,
    **fields,
) -> dict:
    thread = {
        "id": tid,
        "subject": subject,
        "from": sender,
        "to": to,
        "folder": fields.pop("folder", "inbox"),
        "created_at": when,
        "messages": [
            {
                "id": f"{tid}-m0",
                "from": sender,
                "to": to,
                "intent": "mail.compose.v1",
                "human_markdown": body,
                "created_at": when,
            }
        ],
    }
    thread.update(fields)
    return thread


def _raw_message(subject: str = "Appended", sender: str = "phone@dirgha.mail",
                 to: str = "laptop@dirgha.mail", body: str = "hello") -> bytes:
    return (
        f"From: {sender}\r\n"
        f"To: {to}\r\n"
        f"Subject: {subject}\r\n"
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    ).encode("utf-8")


class _RawClient:
    """Minimal scripted IMAP client over implicit TLS (wire-exact assertions)."""

    def __init__(self, host: str, port: int) -> None:
        ctx = ssl._create_unverified_context()
        sock = socket.create_connection((host, port), timeout=8)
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


class _GatewayCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.mkdtemp(prefix="inbox-folders-uids-")
        cert = os.path.join(cls._tmp, "cert.pem")
        key = os.path.join(cls._tmp, "key.pem")
        generate_self_signed_cert(cert, key)
        cls.tls = TLSConfig(mode="implicit", certfile=cert, keyfile=key)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def _store(self, **kwargs) -> InboxStore:
        return InboxStore(**kwargs)

    def _start(self, store: InboxStore) -> tuple[str, int]:
        passwords = AppPasswordStore(iterations=1000)
        _record, self.secret = passwords.create(USERNAME)
        gw = IMAPGateway(store, "127.0.0.1", 0, tls=self.tls, auth=MailAuth(passwords))
        self.addCleanup(gw.stop)
        return gw.start()

    def setUp(self) -> None:
        self.store = InboxStore()
        self.host, self.port = self._start(self.store)

    # ---- clients ----------------------------------------------------------
    def _raw(self) -> _RawClient:
        raw = _RawClient(self.host, self.port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        raw.send(
            b'a0 LOGIN "' + USERNAME.encode("ascii") + b'" "' + self.secret.encode("ascii") + b'"\r\n'
        )
        self.assertTrue(raw.until(b"a0")[-1].startswith(b"a0 OK"))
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
        except Exception:  # noqa: BLE001 - cleanup only
            pass

    # ---- assertions helpers ----------------------------------------------
    @staticmethod
    def _ids(lines: list[bytes], *, uid: bool = False) -> list[str]:
        for line in lines:
            if line.upper().startswith(b"* SEARCH"):
                return [part.decode() for part in line.split()[2:]]
        raise AssertionError(f"no untagged SEARCH response in {lines!r}")

    def _select(self, raw: _RawClient, tag: bytes, mailbox: str) -> list[bytes]:
        raw.send(tag + b" SELECT " + mailbox.encode() + b"\r\n")
        lines = raw.until(tag)
        self.assertTrue(lines[-1].startswith(tag + b" OK"), lines)
        return lines

    @staticmethod
    def _exists(lines: list[bytes]) -> int:
        for line in lines:
            if line.endswith(b"EXISTS\r\n"):
                return int(line.split()[1])
        raise AssertionError(f"no EXISTS line in {lines!r}")

    def _search(self, raw: _RawClient, tag: bytes, criteria: bytes, *, uid: bool = False) -> list[str]:
        prefix = b" UID SEARCH " if uid else b" SEARCH "
        raw.send(tag + prefix + criteria + b"\r\n")
        lines = raw.until(tag)
        self.assertTrue(lines[-1].startswith(tag + b" OK"), lines)
        return self._ids(lines)

    def _append(self, raw: _RawClient, tag: bytes, mailbox: str, payload: bytes | None = None) -> None:
        payload = payload or _raw_message()
        raw.send(
            tag + b" APPEND " + mailbox.encode() + b" {" + str(len(payload)).encode() + b"}\r\n"
        )
        self.assertTrue(raw.line().startswith(b"+"))
        raw.send(payload + b"\r\n")
        lines = raw.until(tag)
        self.assertTrue(lines[-1].startswith(tag + b" OK"), lines)

    @staticmethod
    def _joined(lines: list[bytes]) -> bytes:
        return b" ".join(part for part in lines if isinstance(part, bytes))


class TestDurableUids(_GatewayCase):
    def test_reply_gets_new_uid_and_old_uids_never_move(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")
        self.assertEqual(self._search(raw, b"s2", b"ALL", uid=True), ["1", "2", "3", "4", "5", "6"])

        # UID 2 is the CNC thread; remember exactly what it renders as.
        raw.send(b"g1 UID FETCH 2 (UID ENVELOPE)\r\n")
        before = self._joined(raw.until(b"g1"))
        self.assertIn(b"CNC-01 spindle warm-up", before)

        code, first = self.store.compose("phone@dirgha.mail", "laptop@dirgha.mail", "Two message", "first")
        self.assertEqual(code, 200)
        thread_id = first["thread"]["id"]
        code, _out = self.store.compose(
            "laptop@dirgha.mail", "phone@dirgha.mail", "Re: Two message", "reply",
            reply_to_thread=thread_id,
        )
        self.assertEqual(code, 200)

        first_uid = next(t for t in self.store.threads if t["id"] == thread_id)["messages"][0]["uid"]
        reply_uid = next(t for t in self.store.threads if t["id"] == thread_id)["messages"][-1]["uid"]
        self.assertGreater(reply_uid, first_uid)
        self.assertEqual((first_uid, reply_uid), (7, 8))

        raw.send(b"s3 UID SEARCH ALL\r\n")
        self.assertEqual(self._ids(raw.until(b"s3")), [str(i) for i in range(1, 9)])

        # The old UID still points at the original message after the reply.
        raw.send(b"g2 UID FETCH 2 (UID ENVELOPE)\r\n")
        after = self._joined(raw.until(b"g2"))
        self.assertIn(b"CNC-01 spindle warm-up", after)
        self.assertIn(b"UID 2", after)

        # And the reply is reachable by its own new UID.
        raw.send(b"g3 UID FETCH 8 (UID ENVELOPE BODY.PEEK[])\r\n")
        reply = self._joined(raw.until(b"g3"))
        self.assertIn(b"UID 8", reply)
        self.assertIn(b"Two message", reply)

    def test_uidnext_monotonic_and_uidvalidity_three(self) -> None:
        raw = self._raw()
        lines = self._select(raw, b"s1", "INBOX")
        self.assertTrue(any(b"[UIDVALIDITY 3]" in line for line in lines), lines)
        self.assertTrue(any(b"[UIDNEXT 7]" in line for line in lines), lines)

        code, _ = self.store.compose("phone@dirgha.mail", "laptop@dirgha.mail", "One", "1")
        self.assertEqual(code, 200)
        raw.send(b"s2 STATUS INBOX (MESSAGES UIDNEXT UIDVALIDITY UNSEEN)\r\n")
        status = self._joined(raw.until(b"s2"))
        self.assertIn(b"MESSAGES 7", status)
        self.assertIn(b"UIDNEXT 8", status)
        self.assertIn(b"UIDVALIDITY 3", status)
        self.assertIn(b"UNSEEN 7", status)

        code, _ = self.store.compose("phone@dirgha.mail", "laptop@dirgha.mail", "Two", "2")
        self.assertEqual(code, 200)
        raw.send(b"s3 STATUS INBOX (UIDNEXT)\r\n")
        self.assertIn(b"UIDNEXT 9", self._joined(raw.until(b"s3")))

    def test_uid_fetch_returns_same_message_after_other_mail_arrives(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")
        raw.send(b"f1 UID FETCH 3 (UID ENVELOPE)\r\n")
        first = self._joined(raw.until(b"f1"))
        self.assertIn(b"Invoice #8841", first)

        for subject in ("Later one", "Later two"):
            code, _ = self.store.compose("phone@dirgha.mail", "laptop@dirgha.mail", subject, "x")
            self.assertEqual(code, 200)

        raw.send(b"f2 UID FETCH 3 (UID ENVELOPE)\r\n")
        second = self._joined(raw.until(b"f2"))
        self.assertIn(b"Invoice #8841", second)
        self.assertIn(b"UID 3", second)

        # UID FETCH * means the highest UID in the mailbox (8), not the count.
        raw.send(b"f3 UID FETCH * (UID ENVELOPE)\r\n")
        newest = self._joined(raw.until(b"f3"))
        self.assertIn(b"UID 8", newest)
        self.assertIn(b"Later two", newest)
        self.assertEqual(newest.count(b"* "), 1)

    def test_trashed_threads_do_not_hand_uids_back(self) -> None:
        code, out = self.store.compose("phone@dirgha.mail", "laptop@dirgha.mail", "Throw away", "x")
        self.assertEqual(code, 200)
        trashed_uid = self.store.threads[0]["messages"][0]["uid"]
        self.assertEqual(trashed_uid, 7)
        self.store.set_deleted(out["thread"]["id"], True)

        code, out2 = self.store.compose("phone@dirgha.mail", "laptop@dirgha.mail", "Keep", "y")
        self.assertEqual(code, 200)
        kept_uid = self.store.threads[0]["messages"][0]["uid"]
        self.assertEqual(kept_uid, 8)
        self.assertNotEqual(kept_uid, trashed_uid)
        self.assertEqual(self.store.uidnext(), 9)

        # The trashed thread keeps its UID and is visible in Trash.
        raw = self._raw()
        trash = self._select(raw, b"s1", "Trash")
        self.assertEqual(self._exists(trash), 1)
        self.assertEqual(self._search(raw, b"s2", b"ALL", uid=True), ["7"])

    def test_uid_ranges_sets_and_sequence_numbers_differ(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")
        raw.send(b"f1 UID FETCH 1:2 (UID)\r\n")
        fetched = raw.until(b"f1")
        self.assertEqual(sum(1 for line in fetched if line.startswith(b"* ") and b"UID " in line), 2)

        # SEARCH answers with sequence numbers; UID SEARCH with durable UIDs.
        self.assertEqual(self._search(raw, b"s2", b"ALL"), ["1", "2", "3", "4", "5", "6"])
        self.assertEqual(self._search(raw, b"s3", b"UID 2:3", uid=True), ["2", "3"])

        # Prove a view numbers sequences from 1 while UIDs stay account-wide.
        # The Sent copy must be authored by the session identity to be in its
        # Sent view (see the isolation rules in inbox/mailgw.py).
        code, _out = self.store.compose(
            "laptop@dirgha.mail", "someone@example.org", "Outbound", "x", folder="sent"
        )
        self.assertEqual(code, 200)
        raw.send(b"m1 SELECT Sent\r\n")
        raw.until(b"m1")
        self.assertEqual(self._search(raw, b"s4", b"ALL"), ["1"])
        self.assertEqual(self._search(raw, b"s5", b"ALL", uid=True), ["7"])


class TestFolderMap(_GatewayCase):
    def test_list_advertises_seven_mailboxes_with_special_use(self) -> None:
        raw = self._raw()
        for pattern in ('"*"', '"%"', '"INBOX"'):
            raw.send(b'l1 LIST "" ' + pattern.encode() + b"\r\n")
            lines = raw.until(b"l1")
            self.assertIn(b'* LIST (\\HasNoChildren) "/" "INBOX"\r\n', lines)
            self.assertIn(b'* LIST (\\HasNoChildren \\Sent) "/" "Sent"\r\n', lines)
            self.assertIn(b'* LIST (\\HasNoChildren \\Drafts) "/" "Drafts"\r\n', lines)
            self.assertIn(b'* LIST (\\HasNoChildren \\Trash) "/" "Trash"\r\n', lines)
            self.assertIn(b'* LIST (\\HasNoChildren \\Archive) "/" "Archive"\r\n', lines)
            self.assertIn(b'* LIST (\\HasNoChildren) "/" "Priority"\r\n', lines)
            self.assertIn(b'* LIST (\\HasNoChildren) "/" "Quarantine"\r\n', lines)
            self.assertTrue(lines[-1].startswith(b"l1 OK"))

        client = self._imap()
        typ, mailboxes = client.list()
        self.assertEqual(typ, "OK")
        joined = b" ".join(mailboxes)
        for name in MAILBOXES:
            self.assertIn(b'"' + name.encode() + b'"', joined)
        self.assertIn(b"\\Sent", joined)
        self.assertIn(b"\\Archive", joined)

    def _fixture_store(self) -> InboxStore:
        return InboxStore(
            threads=[
                _thread("t-inbox", "Inbox thread", "a@dirgha.mail", "laptop@dirgha.mail", "in", _ts(2026, 12, 1)),
                _thread("t-sent", "Sent thread", "laptop@dirgha.mail", "x@example.org", "out",
                        _ts(2026, 12, 2), folder="sent"),
                _thread("t-draft", "Draft thread", "laptop@dirgha.mail", "x@example.org", "draft",
                        _ts(2026, 12, 3), folder="drafts"),
                _thread("t-trash", "Trashed thread", "a@dirgha.mail", "laptop@dirgha.mail", "trash",
                        _ts(2026, 12, 4), deleted=True),
                _thread("t-arch", "Archived thread", "a@dirgha.mail", "laptop@dirgha.mail", "arch",
                        _ts(2026, 12, 5), archived=True),
                _thread("t-pri", "Priority thread", "a@dirgha.mail", "laptop@dirgha.mail", "pri",
                        _ts(2026, 12, 6), priority=True),
                _thread("t-quar", "Quarantined thread", "evil@edge.mimp", "laptop@dirgha.mail", "q",
                        _ts(2026, 12, 7), quarantined=True),
            ]
        )

    def test_select_each_mailbox_has_the_expected_membership(self) -> None:
        store = self._fixture_store()
        expected = {
            # Priority/Quarantine are cross-cutting views: those threads stay in
            # INBOX unless trashed or archived.
            "INBOX": ["t-inbox", "t-pri", "t-quar"],
            "Sent": ["t-sent"],
            "Drafts": ["t-draft"],
            "Trash": ["t-trash"],
            "Archive": ["t-arch"],
            "Priority": ["t-pri"],
            "Quarantine": ["t-quar"],
        }
        counts = {mailbox: len(threads) for mailbox, threads in expected.items()}
        for mailbox, threads in expected.items():
            ids = [entry["thread"]["id"] for entry in _imap_list(store, mailbox)]
            self.assertEqual(ids, threads, mailbox)

        host, port = self._start(store)
        raw = _RawClient(host, port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        raw.send(b'a0 LOGIN "' + USERNAME.encode() + b'" "' + self.secret.encode() + b'"\r\n')
        self.assertTrue(raw.until(b"a0")[-1].startswith(b"a0 OK"))
        for mailbox in MAILBOXES:
            for spelling in (mailbox, mailbox.lower(), mailbox.upper()):
                lines = self._select(raw, b"s1", spelling)
                self.assertEqual(self._exists(lines), counts[mailbox], (mailbox, spelling))

        raw.send(b"u1 SELECT Junk\r\n")
        lines = raw.until(b"u1")
        self.assertTrue(lines[-1].startswith(b"u1 NO"), lines)
        self.assertIn(b"[NONEXISTENT]", lines[-1])

    def test_status_reports_counts_per_mailbox(self) -> None:
        store = self._fixture_store()
        host, port = self._start(store)
        raw = _RawClient(host, port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        raw.send(b'a0 LOGIN "' + USERNAME.encode() + b'" "' + self.secret.encode() + b'"\r\n')
        self.assertTrue(raw.until(b"a0")[-1].startswith(b"a0 OK"))

        for mailbox in MAILBOXES:
            raw.send(
                b'r1 STATUS "' + mailbox.encode() + b'" (MESSAGES UIDNEXT UIDVALIDITY UNSEEN)\r\n'
            )
            status = self._joined(raw.until(b"r1"))
            self.assertIn(b'"' + mailbox.encode() + b'"', status)
            messages = 3 if mailbox == "INBOX" else 1  # Priority/Quarantine stay in INBOX
            self.assertIn(f"MESSAGES {messages}".encode(), status, mailbox)
            self.assertIn(b"UIDNEXT 8", status)  # account-wide counter, 7 assigned
            self.assertIn(b"UIDVALIDITY 3", status)
            self.assertIn(f"UNSEEN {messages}".encode(), status)

        raw.send(b'r2 STATUS "Junk" (MESSAGES)\r\n')
        lines = raw.until(b"r2")
        self.assertTrue(lines[-1].startswith(b"r2 NO"), lines)


class TestAppendToFolders(_GatewayCase):
    def test_append_honours_each_mailbox(self) -> None:
        raw = self._raw()
        self._append(raw, b"a1", "Drafts", _raw_message(subject="Saved draft", to="x@example.org"))
        self._append(raw, b"a2", "Trash", _raw_message(subject="Trashed copy"))
        self._append(raw, b"a3", "Archive", _raw_message(subject="Archived copy"))
        self._append(raw, b"a4", "Priority", _raw_message(subject="Priority copy"))
        self._append(raw, b"a5", "Sent", _raw_message(subject="Sent copy", to="x@example.org"))
        self._append(raw, b"a6", "INBOX", _raw_message(subject="Inbox copy"))

        def thread(subject: str) -> dict:
            return next(t for t in self.store.threads if t["subject"] == subject)

        self.assertEqual(thread("Saved draft")["folder"], "drafts")
        self.assertTrue(thread("Trashed copy")["deleted"])
        self.assertTrue(thread("Archived copy")["archived"])
        self.assertTrue(thread("Priority copy")["priority"])
        self.assertEqual(thread("Sent copy")["folder"], "sent")
        self.assertEqual(thread("Inbox copy")["folder"], "inbox")

        # Exactly one thread per subject: APPEND never duplicates into INBOX.
        self.assertEqual(sum(1 for t in self.store.threads if t["subject"] == "Sent copy"), 1)
        inbox_ids = [entry["thread"]["id"] for entry in _imap_list(self.store, "INBOX")]
        self.assertIn(thread("Inbox copy")["id"], inbox_ids)
        for subject in ("Sent copy", "Saved draft", "Trashed copy", "Archived copy"):
            self.assertNotIn(thread(subject)["id"], inbox_ids, subject)
        # Priority/Quarantine are cross-cutting views, so those copies stay in
        # INBOX as well as in their own mailbox.
        self.assertIn(thread("Priority copy")["id"], inbox_ids)

        # Each view shows exactly the appended copy plus its own demo-dataset
        # members (the demo threads are all INBOX threads).
        self.assertEqual(
            [entry["thread"]["subject"] for entry in _imap_list(self.store, "Drafts")], ["Saved draft"]
        )
        self.assertEqual(
            [entry["thread"]["subject"] for entry in _imap_list(self.store, "Archive")], ["Archived copy"]
        )
        self.assertEqual(
            [entry["thread"]["subject"] for entry in _imap_list(self.store, "Sent")], ["Sent copy"]
        )

        raw.send(b"s1 SELECT Sent\r\n")
        self.assertEqual(self._exists(raw.until(b"s1")), 1)
        raw.send(b"s2 SELECT Drafts\r\n")
        self.assertEqual(self._exists(raw.until(b"s2")), 1)
        raw.send(b"s3 SELECT Trash\r\n")
        self.assertEqual(self._exists(raw.until(b"s3")), 1)

    def test_append_to_quarantine_view(self) -> None:
        raw = self._raw()
        self._append(raw, b"a1", "Quarantine", _raw_message(subject="Held copy"))
        thread = next(t for t in self.store.threads if t["subject"] == "Held copy")
        self.assertTrue(thread["quarantined"])
        self.assertIn(thread["id"], [e["thread"]["id"] for e in _imap_list(self.store, "Quarantine")])
        raw.send(b"s1 SELECT Quarantine\r\n")
        self.assertGreaterEqual(self._exists(raw.until(b"s1")), 1)


class TestFlagPersistence(_GatewayCase):
    def test_store_flags_reflect_in_fetch_and_survive_reconnect(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")

        raw.send(b"t1 UID STORE 1 +FLAGS (\\Seen)\r\n")
        self.assertTrue(raw.until(b"t1")[-1].startswith(b"t1 OK"))
        raw.send(b"t2 UID STORE 2 +FLAGS (\\Flagged)\r\n")
        self.assertTrue(raw.until(b"t2")[-1].startswith(b"t2 OK"))
        raw.send(b"t3 UID STORE 3 +FLAGS (\\Answered)\r\n")
        self.assertTrue(raw.until(b"t3")[-1].startswith(b"t3 OK"))

        raw.send(b"f1 UID FETCH 1:3 (UID FLAGS)\r\n")
        joined = self._joined(raw.until(b"f1"))
        self.assertIn(b"UID 1", joined)
        self.assertIn(b"\\Seen", joined)
        self.assertIn(b"\\Flagged", joined)
        self.assertIn(b"\\Answered", joined)
        self.assertNotIn(b"\\Deleted", joined)

        self.assertEqual(self._search(raw, b"q1", b"SEEN"), ["1"])
        self.assertEqual(self._search(raw, b"q2", b"UNSEEN"), ["2", "3", "4", "5", "6"])
        self.assertEqual(self._search(raw, b"q3", b"FLAGGED"), ["2"])
        self.assertEqual(self._search(raw, b"q4", b"ANSWERED"), ["3"])
        self.assertEqual(self._search(raw, b"q5", b"UNANSWERED"), ["1", "2", "4", "5", "6"])

        # A brand-new connection sees the same flags (they live on the message).
        again = self._raw()
        self._select(again, b"s2", "INBOX")
        again.send(b"f2 UID FETCH 1 (FLAGS)\r\n")
        self.assertIn(b"\\Seen", self._joined(again.until(b"f2")))
        again.send(b"f3 UID FETCH 2 (FLAGS)\r\n")
        self.assertIn(b"\\Flagged", self._joined(again.until(b"f3")))

    def test_peek_does_not_mark_seen_but_body_read_does(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")
        raw.send(b"f1 UID FETCH 1 (BODY.PEEK[])\r\n")
        raw.until(b"f1")
        self.assertIn("1", self._search(raw, b"q1", b"UNSEEN"))

        raw.send(b"f2 UID FETCH 1 (BODY[])\r\n")
        self.assertTrue(self._joined(raw.until(b"f2")).startswith(b"* 1 FETCH (BODY[] {"))
        self.assertEqual(self._search(raw, b"q2", b"SEEN"), ["1"])
        self.assertEqual(self._search(raw, b"q3", b"UNSEEN"), ["2", "3", "4", "5", "6"])

    def test_deleted_flag_moves_to_trash_and_expunge_purges(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")
        raw.send(b"t1 UID STORE 3 +FLAGS (\\Deleted)\r\n")
        self.assertTrue(raw.until(b"t1")[-1].startswith(b"t1 OK"))

        # INBOX no longer shows it; Trash does, and it is flagged \Deleted there.
        self.assertEqual(self._exists(self._select(raw, b"s2", "INBOX")), 5)
        trash = self._select(raw, b"s3", "Trash")
        self.assertEqual(self._exists(trash), 1)
        self.assertEqual(self._search(raw, b"q1", b"DELETED"), ["1"])
        self.assertEqual(self._search(raw, b"q2", b"DELETED", uid=True), ["3"])

        raw.send(b"e1 EXPUNGE\r\n")
        lines = raw.until(b"e1")
        self.assertIn(b"* 1 EXPUNGE\r\n", lines)
        self.assertTrue(lines[-1].startswith(b"e1 OK"))
        self.assertEqual(self._exists(self._select(raw, b"s4", "Trash")), 0)
        self.assertIsNone(self.store.message_by_uid(3))
        # UIDs are never reused after an expunge.
        code, _ = self.store.compose("phone@dirgha.mail", "laptop@dirgha.mail", "After purge", "x")
        self.assertEqual(code, 200)
        self.assertEqual(self.store.threads[0]["messages"][0]["uid"], 7)

    def test_undelete_restores_a_thread_to_inbox(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")
        raw.send(b"t1 UID STORE 1 +FLAGS (\\Deleted)\r\n")
        raw.until(b"t1")
        self.assertEqual(self._exists(self._select(raw, b"s2", "INBOX")), 5)

        self._select(raw, b"s3", "Trash")
        raw.send(b"t2 UID STORE 1 -FLAGS (\\Deleted)\r\n")
        self.assertTrue(raw.until(b"t2")[-1].startswith(b"t2 OK"))
        self.assertEqual(self._exists(self._select(raw, b"s4", "Trash")), 0)
        self.assertEqual(self._exists(self._select(raw, b"s5", "INBOX")), 6)

    def test_star_store_still_maps_to_the_thread_star(self) -> None:
        store = InboxStore()
        host, port = self._start(store)
        raw = _RawClient(host, port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        raw.send(b'a0 LOGIN "' + USERNAME.encode() + b'" "' + self.secret.encode() + b'"\r\n')
        self.assertTrue(raw.until(b"a0")[-1].startswith(b"a0 OK"))
        self._select(raw, b"s1", "INBOX")
        raw.send(b"t1 UID STORE 2 +FLAGS (\\Flagged)\r\n")
        raw.until(b"t1")
        starred = [t for t in store.threads if t.get("starred")]
        self.assertEqual(len(starred), 1)
        raw.send(b"t2 UID STORE 2 -FLAGS (\\Flagged)\r\n")
        raw.until(b"t2")
        self.assertEqual([t for t in store.threads if t.get("starred")], [])
        self.assertEqual(self._search(raw, b"q1", b"FLAGGED"), [])
        self.assertEqual(self._search(raw, b"q2", b"UNFLAGGED"), ["1", "2", "3", "4", "5", "6"])

    def test_silent_store_and_empty_view_fetch(self) -> None:
        raw = self._raw()
        self._select(raw, b"s1", "INBOX")
        # .SILENT suppresses the untagged FLAGS report (but still persists).
        raw.send(b"t1 UID STORE 1 +FLAGS.SILENT (\\Seen)\r\n")
        lines = raw.until(b"t1")
        self.assertFalse(any(line.startswith(b"* ") for line in lines), lines)
        self.assertTrue(lines[-1].startswith(b"t1 OK"), lines)
        self.assertEqual(self._search(raw, b"q1", b"SEEN"), ["1"])

        # An empty view answers UID FETCH 1:* with no data, not an error.
        raw.send(b"m1 SELECT Drafts\r\n")
        self.assertEqual(self._exists(raw.until(b"m1")), 0)
        raw.send(b"f1 UID FETCH 1:* (UID FLAGS BODY.PEEK[])\r\n")
        lines = raw.until(b"f1")
        self.assertFalse(any(line.startswith(b"* 1 FETCH") for line in lines), lines)
        self.assertTrue(lines[-1].startswith(b"f1 OK"), lines)
        self.assertEqual(self._search(raw, b"q2", b"ALL", uid=True), [])


class TestLegacyAndPersistence(_GatewayCase):
    def test_legacy_snapshot_without_uids_numbers_chronologically(self) -> None:
        # Newest thread first in the list, so list order != chronological order:
        # uids must follow the message timestamps, and the view follows the uids.
        older = _thread("th-old", "Older", "a@dirgha.mail", "laptop@dirgha.mail", "1", _ts(2026, 11, 1))
        newer = _thread("th-new", "Newer", "b@dirgha.mail", "laptop@dirgha.mail", "2", _ts(2026, 12, 20))
        middle = _thread("th-mid", "Middle", "c@dirgha.mail", "laptop@dirgha.mail", "3", _ts(2026, 12, 1))
        for thread in (older, newer, middle):
            thread["messages"][0].pop("uid", None)
        store = InboxStore(threads=[newer, older, middle])

        by_id = {t["id"]: t["messages"][0]["uid"] for t in store.threads}
        self.assertEqual(by_id, {"th-old": 1, "th-mid": 2, "th-new": 3})
        self.assertEqual(store.uidnext(), 4)

        view = [entry["thread"]["id"] for entry in _imap_list(store, "INBOX")]
        self.assertEqual(view, ["th-old", "th-mid", "th-new"])
        self.assertEqual([entry["uid"] for entry in _imap_list(store, "INBOX")], [1, 2, 3])

    def test_uids_and_uidnext_survive_a_database_restart(self) -> None:
        path = os.path.join(self._tmp, f"uids-{time.time_ns()}.db")
        store = InboxStore(threads=[], db_path=path)
        self.addCleanup(store.close)
        self.assertEqual(store.uidnext(), 1)
        code, first = store.compose("phone@dirgha.mail", "laptop@dirgha.mail", "Persisted", "one")
        self.assertEqual(code, 200)
        uid = store.threads[0]["messages"][0]["uid"]
        self.assertEqual(uid, 1)
        store.set_message_flags(store.threads[0]["id"], {"seen": True}, message_id=store.threads[0]["messages"][0]["id"])
        self.assertEqual(store.uidnext(), 2)
        store.close()

        reopened = InboxStore(db_path=path)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.uidnext(), 2)
        self.assertEqual(reopened.threads[0]["messages"][0]["uid"], uid)
        self.assertTrue(reopened.threads[0]["messages"][0]["flags"]["seen"])
        code, second = reopened.compose("phone@dirgha.mail", "laptop@dirgha.mail", "Second", "two")
        self.assertEqual(code, 200)
        self.assertEqual(reopened.threads[0]["messages"][0]["uid"], 2)

        # A legacy snapshot (no uid, no next_uid) opens cleanly and is upgraded.
        legacy_path = os.path.join(self._tmp, f"legacy-{time.time_ns()}.db")
        legacy = InboxStore(threads=[], db_path=legacy_path)
        self.addCleanup(legacy.close)
        snapshot = legacy._snapshot()
        snapshot.pop("next_uid", None)
        snapshot["threads"] = [
            _thread("th-legacy", "Legacy", "a@dirgha.mail", "laptop@dirgha.mail", "old", _ts(2026, 10, 1))
        ]
        snapshot["threads"][0]["messages"][0].pop("uid", None)
        legacy.persistence.save_snapshot(snapshot)
        legacy.close()

        upgraded = InboxStore(db_path=legacy_path)
        self.addCleanup(upgraded.close)
        self.assertEqual(upgraded.threads[0]["messages"][0]["uid"], 1)
        self.assertEqual(upgraded.uidnext(), 2)


if __name__ == "__main__":
    unittest.main()
