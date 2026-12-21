"""Per-user mailbox isolation in the IMAP/SMTP gateway.

Offline and fast: one shared store, two app-password identities
(``phone@dirgha.mail``, ``laptop@dirgha.mail``) and a cleartext loopback
gateway, so the isolation rules can be asserted directly with ``imaplib`` and a
scripted raw socket.

Rules under test (documented in ``inbox/mailgw.py`` / ``inbox/store.py``)
-------------------------------------------------------------------------
* ``INBOX(U)``: messages the user was a recipient of (thread/message ``to``),
  plus legacy threads with no top-level recipient when ``U`` is the default
  owner (``INBOX_OWNER`` or ``laptop@{org}``).
* ``Sent(U)`` / ``Drafts(U)``: threads in that folder the user authored.
* ``Trash`` / ``Archive`` / ``Priority`` / ``Quarantine``: the folder predicate
  and either side of the conversation (recipient, author or legacy owner).
* ``user=None`` (no authenticator, unauthenticated, or dev-login mode) keeps
  the historical admin view: every thread is visible.
"""
from __future__ import annotations

import imaplib
import os
import select
import socket
import unittest
from unittest import mock

from inbox.mailauth import AppPasswordStore, MailAuth
from inbox.mailgw import IMAPGateway, TLSConfig
from inbox.store import (
    InboxStore,
    address_keys,
    default_owner,
    thread_owned_by,
    thread_owner,
)

PHONE = "phone@dirgha.mail"
LAPTOP = "laptop@dirgha.mail"
BASE_TS = 1_800_000_000


def _thread(
    tid: str,
    subject: str,
    sender: str,
    to: str | None,
    body: str,
    offset: int,
    *,
    folder: str = "inbox",
    deleted: bool = False,
) -> dict:
    """One thread, optionally legacy (``to=None`` means "no top-level To")."""
    when = BASE_TS + offset
    thread: dict = {
        "id": tid,
        "subject": subject,
        "from": sender,
        "folder": folder,
        "deleted": deleted,
        "created_at": when,
        "messages": [
            {
                "id": f"{tid}-m0",
                "from": sender,
                "intent": "mail.compose.v1",
                "human_markdown": body,
                "created_at": when,
            }
        ],
    }
    if to is not None:
        thread["to"] = to
        thread["messages"][0]["to"] = to
    return thread


#: Deterministic corpus. UIDs follow ``offset`` order: 1..7.
#: A -> laptop, B -> phone, C legacy (no To at all), D sent by phone,
#: E draft by phone, F trashed for phone, G trashed for laptop.
SEED = [
    _thread("th-a", "For the laptop", "cnc-01@dirgha.mail", LAPTOP, "spindle", 1),
    _thread("th-b", "For the phone", "drill-02@dirgha.mail", PHONE, "battery", 2),
    _thread("th-c", "Legacy demo thread", "ops-alerts@dirgha.mail", None, "health", 3),
    _thread("th-d", "Sent from phone", PHONE, "someone@example.org", "out", 4, folder="sent"),
    _thread("th-e", "Draft from phone", PHONE, "someone@example.org", "draft", 5, folder="drafts"),
    _thread("th-f", "Trashed for phone", "drill-02@dirgha.mail", PHONE, "trash", 6, deleted=True),
    _thread("th-g", "Trashed for laptop", "cnc-01@dirgha.mail", LAPTOP, "trash", 7, deleted=True),
]

#: UIDs from the seed order above.
UID_A, UID_B, UID_C, UID_D, UID_E, UID_F, UID_G = range(1, 8)


def _raw_message(
    subject: str = "Appended",
    sender: str = PHONE,
    to: str | None = LAPTOP,
    body: str = "hello",
) -> bytes:
    headers = [f"From: {sender}\r\n"]
    if to is not None:
        headers.append(f"To: {to}\r\n")
    headers += [
        f"Subject: {subject}\r\n",
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        f"{body}\r\n",
    ]
    return "".join(headers).encode("utf-8")


class _RawClient:
    """Minimal scripted IMAP client (cleartext loopback)."""

    def __init__(self, host: str, port: int) -> None:
        self.sock = socket.create_connection((host, port), timeout=10)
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

    def idle(self, tag: bytes = b"i1") -> None:
        self.send(tag + b" IDLE\r\n")
        line = self.line()
        assert line.startswith(b"+ idling"), line
        self.idle_tag = tag

    def quiet(self, seconds: float = 0.9) -> bool:
        """True when the server pushed nothing within ``seconds``."""
        ready, _, _ = select.select([self.sock], [], [], seconds)
        return not ready

    def close(self) -> None:
        try:
            self.file.close()
        finally:
            self.sock.close()


class _IsolationCase(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore(threads=[dict(t) for t in SEED])
        passwords = AppPasswordStore(iterations=1000)
        _record, self.phone_secret = passwords.create(PHONE)
        _record, self.laptop_secret = passwords.create(LAPTOP)
        self.auth = MailAuth(passwords)
        self.imap = IMAPGateway(
            self.store, "127.0.0.1", 0,
            tls=TLSConfig(mode="none"), auth=self.auth, allow_cleartext=True,
        )
        self.addCleanup(self.imap.stop)
        self.host, self.port = self.imap.start()

    # ---- clients ----------------------------------------------------------
    def _imap(self, user: str | None = None, password: str | None = None) -> imaplib.IMAP4:
        client = imaplib.IMAP4(self.host, self.port)
        self.addCleanup(self._logout, client)
        if user is not None:
            secret = password or (self.phone_secret if user == PHONE else self.laptop_secret)
            client.login(user, secret)
        return client

    @staticmethod
    def _logout(client: imaplib.IMAP4) -> None:
        try:
            client.logout()
        except Exception:  # noqa: BLE001 - cleanup only
            pass

    def _raw(self, user: str = PHONE, password: str | None = None) -> _RawClient:
        raw = _RawClient(self.host, self.port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        secret = password or (self.phone_secret if user == PHONE else self.laptop_secret)
        raw.send(f'a0 LOGIN "{user}" "{secret}"\r\n'.encode("ascii"))
        self.assertTrue(raw.until(b"a0")[-1].startswith(b"a0 OK"))
        return raw

    # ---- assertions -------------------------------------------------------
    @staticmethod
    def _select(client: imaplib.IMAP4, mailbox: str) -> int:
        typ, data = client.select(mailbox)
        assert typ == "OK", data
        return int(data[0])

    @staticmethod
    def _uids(client: imaplib.IMAP4) -> list[int]:
        typ, data = client.uid("search", None, "ALL")
        assert typ == "OK", data
        return [int(part) for part in data[0].split()] if data[0] else []

    @staticmethod
    def _status(client: imaplib.IMAP4, mailbox: str, items: str) -> str:
        typ, data = client.status(mailbox, items)
        assert typ == "OK", data
        return data[0].decode() if isinstance(data[0], bytes) else str(data[0])


class TestReceivingIdentity(_IsolationCase):
    def test_inbox_shows_only_mail_delivered_to_the_user_or_legacy_owner(self) -> None:
        phone = self._imap(PHONE)
        self.assertEqual(self._select(phone, "INBOX"), 1)
        self.assertEqual(self._uids(phone), [UID_B])

        laptop = self._imap(LAPTOP)
        self.assertEqual(self._select(laptop, "INBOX"), 2)  # own mail + legacy demo thread
        self.assertEqual(self._uids(laptop), [UID_A, UID_C])

    def test_sent_and_drafts_are_scoped_to_the_author(self) -> None:
        phone = self._imap(PHONE)
        self.assertEqual(self._select(phone, "Sent"), 1)
        self.assertEqual(self._uids(phone), [UID_D])
        self.assertEqual(self._select(phone, "Drafts"), 1)
        self.assertEqual(self._uids(phone), [UID_E])

        laptop = self._imap(LAPTOP)
        self.assertEqual(self._select(laptop, "Sent"), 0)
        self.assertEqual(self._uids(laptop), [])
        self.assertEqual(self._select(laptop, "Drafts"), 0)

    def test_trash_shows_only_threads_the_user_owns(self) -> None:
        phone = self._imap(PHONE)
        self.assertEqual(self._select(phone, "Trash"), 1)
        self.assertEqual(self._uids(phone), [UID_F])

        laptop = self._imap(LAPTOP)
        self.assertEqual(self._select(laptop, "Trash"), 1)
        self.assertEqual(self._uids(laptop), [UID_G])

    def test_status_reports_the_scoped_counts(self) -> None:
        phone = self._imap(PHONE)
        status = self._status(phone, "INBOX", "(MESSAGES UNSEEN UIDNEXT)")
        self.assertIn("MESSAGES 1", status)
        self.assertIn("UNSEEN 1", status)
        # UIDNEXT is the durable account-wide counter, not a per-user one.
        self.assertIn("UIDNEXT 8", status)
        self.assertIn("MESSAGES 1", self._status(phone, "Sent", "(MESSAGES)"))

        laptop = self._imap(LAPTOP)
        self.assertIn("MESSAGES 2", self._status(laptop, "INBOX", "(MESSAGES)"))
        self.assertIn("MESSAGES 0", self._status(laptop, "Sent", "(MESSAGES)"))

    def test_uid_fetch_and_store_cannot_reach_another_users_message(self) -> None:
        phone = self._imap(PHONE)
        self._select(phone, "INBOX")

        typ, data = phone.uid("fetch", str(UID_A), "(UID ENVELOPE)")
        self.assertEqual(typ, "OK")
        self.assertFalse(any(part for part in data if part), data)

        # A STORE on a UID outside the view is a no-op, not an edit on th-a.
        typ, _data = phone.uid("store", str(UID_A), "+FLAGS", "(\\Flagged)")
        self.assertEqual(typ, "OK")
        thread_a = next(t for t in self.store.threads if t["id"] == "th-a")
        self.assertFalse(thread_a.get("starred"))
        self.assertFalse((thread_a["messages"][0]["flags"] or {}).get("flagged"))

    def test_admin_view_is_unchanged_without_an_authenticator(self) -> None:
        # A dev-login authenticator is the loopback path: it accepts any
        # credentials without identifying a mailbox, so the session keeps the
        # historical admin view (every thread visible).
        gw = IMAPGateway(
            self.store, "127.0.0.1", 0, tls=TLSConfig(mode="none"),
            auth=MailAuth(None, allow_dev_login=True), allow_cleartext=True,
        )
        self.addCleanup(gw.stop)
        host, port = gw.start()
        client = imaplib.IMAP4(host, port)
        self.addCleanup(self._logout, client)
        client.login("dev", "dev")
        self.assertEqual(self._select(client, "INBOX"), 3)  # A, B and legacy C
        self.assertEqual(self._uids(client), [UID_A, UID_B, UID_C])
        self.assertEqual(self._select(client, "Sent"), 1)
        self.assertEqual(self._select(client, "Trash"), 2)

    def test_legacy_owner_can_be_repinned_with_inbox_owner(self) -> None:
        with mock.patch.dict(os.environ, {"INBOX_OWNER": PHONE}):
            phone = self._imap(PHONE)
            self.assertEqual(self._select(phone, "INBOX"), 2)  # B + legacy C
            self.assertEqual(self._uids(phone), [UID_B, UID_C])

            laptop = self._imap(LAPTOP)
            self.assertEqual(self._select(laptop, "INBOX"), 1)  # only its own mail
            self.assertEqual(self._uids(laptop), [UID_A])


class TestIdleScoping(_IsolationCase):
    def test_idle_pushes_only_when_this_users_view_grows(self) -> None:
        raw = self._raw(PHONE)
        raw.send(b"s0 SELECT INBOX\r\n")
        self.assertTrue(any(b"1 EXISTS" in line for line in raw.until(b"s0")))
        raw.idle()

        # Mail for the laptop only: the phone's IDLE stays silent.
        code, _out = self.store.compose(
            LAPTOP, "cnc-01@dirgha.mail", "Laptop only", "not for the phone"
        )
        self.assertEqual(code, 200)
        self.assertTrue(raw.quiet(0.9), "phone@ was pushed mail addressed to laptop@")

        # Mail for the phone: the view grows from 1 to 2 and is pushed.
        code, _out = self.store.compose(
            "drill-02@dirgha.mail", PHONE, "Phone only", "for the phone"
        )
        self.assertEqual(code, 200)
        ready, _, _ = select.select([raw.sock], [], [], 5)
        self.assertTrue(ready, "no EXISTS push for mail addressed to phone@")
        self.assertTrue(raw.line().startswith(b"* 2 EXISTS"))

        raw.send(b"DONE\r\n")
        self.assertTrue(raw.until(b"i1")[-1].startswith(b"i1 OK IDLE terminated"))


class TestAppendScoping(_IsolationCase):
    def _append(self, raw: _RawClient, tag: bytes, mailbox: str, payload: bytes) -> None:
        raw.send(
            tag + b" APPEND " + mailbox.encode() + b" {" + str(len(payload)).encode() + b"}\r\n"
        )
        self.assertTrue(raw.line().startswith(b"+"))
        raw.send(payload + b"\r\n")
        self.assertTrue(raw.until(tag)[-1].startswith(tag + b" OK"))

    def test_append_to_sent_and_drafts_uses_the_authenticated_author(self) -> None:
        raw = self._raw(PHONE)
        self._append(raw, b"a1", "Sent", _raw_message(subject="From phone", to="x@example.org"))
        self._append(
            raw, b"a2", "Drafts",
            _raw_message(subject="Phone draft", sender=LAPTOP, to="x@example.org"),
        )

        sent = next(t for t in self.store.threads if t["subject"] == "From phone")
        self.assertEqual(sent["folder"], "sent")
        self.assertEqual(sent["from"], PHONE)
        # A spoofed From header cannot plant a draft in another identity's view.
        draft = next(t for t in self.store.threads if t["subject"] == "Phone draft")
        self.assertEqual(draft["folder"], "drafts")
        self.assertEqual(draft["from"], PHONE)

        phone = self._imap(PHONE)
        new_sent_uid = sent["messages"][0]["uid"]
        self.assertEqual(new_sent_uid, 8)  # both appends took fresh durable UIDs
        self.assertEqual(self._select(phone, "Sent"), 2)
        self.assertEqual(self._uids(phone), [UID_D, new_sent_uid])
        laptop = self._imap(LAPTOP)
        self.assertEqual(self._select(laptop, "Sent"), 0)

    def test_append_to_inbox_is_delivered_to_the_uploader(self) -> None:
        raw = self._raw(PHONE)
        self._append(raw, b"a1", "INBOX", _raw_message(subject="To phone", to=PHONE))
        self._append(raw, b"a2", "INBOX", _raw_message(subject="No recipient", to=None))

        no_recipient = next(t for t in self.store.threads if t["subject"] == "No recipient")
        self.assertEqual(no_recipient["to"], PHONE)

        phone = self._imap(PHONE)
        self.assertEqual(self._select(phone, "INBOX"), 3)  # B + both appends
        self.assertEqual(sorted(self._uids(phone)), [UID_B, 8, 9])
        laptop = self._imap(LAPTOP)
        self.assertEqual(self._select(laptop, "INBOX"), 2)  # A + legacy C, no phone mail


class TestOwnershipHelpers(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore(threads=[dict(t) for t in SEED])
        self.by_id = {t["id"]: t for t in self.store.threads}

    def test_address_keys_normalises_display_names_and_lists(self) -> None:
        self.assertEqual(address_keys("Phone <Phone@Dirgha.Mail>"), [PHONE])
        self.assertEqual(address_keys("a@x, b@y"), ["a@x", "b@y"])
        self.assertEqual(address_keys(None), [])
        self.assertEqual(address_keys(""), [])

    def test_thread_owner_is_recipient_else_legacy_owner(self) -> None:
        self.assertEqual(thread_owner(self.by_id["th-a"], self.store), LAPTOP)
        self.assertEqual(thread_owner(self.by_id["th-b"], self.store), PHONE)
        self.assertEqual(thread_owner(self.by_id["th-c"], self.store), LAPTOP)
        with mock.patch.dict(os.environ, {"INBOX_OWNER": PHONE}):
            self.assertEqual(thread_owner(self.by_id["th-c"], self.store), PHONE)
            self.assertEqual(default_owner(self.store.org), PHONE)

    def test_thread_owned_by_covers_admin_recipient_sender_and_legacy(self) -> None:
        self.assertTrue(thread_owned_by(self.by_id["th-c"], None, self.store))
        self.assertTrue(thread_owned_by(self.by_id["th-c"], LAPTOP, self.store))
        self.assertFalse(thread_owned_by(self.by_id["th-c"], PHONE, self.store))
        self.assertTrue(thread_owned_by(self.by_id["th-a"], LAPTOP, self.store))
        self.assertFalse(thread_owned_by(self.by_id["th-a"], PHONE, self.store))
        # The sender owns a thread too (both sides keep their trashed copies).
        self.assertTrue(thread_owned_by(self.by_id["th-d"], PHONE, self.store))
        self.assertFalse(thread_owned_by(self.by_id["th-d"], LAPTOP, self.store))


if __name__ == "__main__":
    unittest.main()
