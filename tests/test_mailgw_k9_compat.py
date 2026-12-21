"""K-9 Mail / Thunderbird for Android IMAP compatibility tests.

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
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

from inbox.k9_setup import generate_self_signed_cert
from inbox.mailauth import AppPasswordStore, MailAuth
from inbox.mailgw import IMAPGateway, TLSConfig, _imap_list, _rfc822
from inbox.store import InboxStore

USERNAME = "laptop@dirgha.mail"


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


class _GatewayCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.mkdtemp(prefix="inbox-k9compat-")
        cert = os.path.join(cls._tmp, "cert.pem")
        key = os.path.join(cls._tmp, "key.pem")
        generate_self_signed_cert(cert, key)
        cls.tls = TLSConfig(mode="implicit", certfile=cert, keyfile=key)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def start_gateway(self, store: InboxStore | None = None) -> tuple[InboxStore, str, int]:
        store = store if store is not None else InboxStore()
        passwords = AppPasswordStore(iterations=1000)
        _record, secret = passwords.create(USERNAME)
        auth = MailAuth(passwords)
        gw = IMAPGateway(store, "127.0.0.1", 0, tls=self.tls, auth=auth)
        self.addCleanup(gw.stop)
        host, port = gw.start()
        self.secret = secret
        return store, host, port

    def setUp(self) -> None:
        self.store, self.host, self.port = self.start_gateway()

    def _imap(self, host: str | None = None, port: int | None = None) -> imaplib.IMAP4:
        client = imaplib.IMAP4_SSL(
            host or self.host,
            port or self.port,
            ssl_context=ssl._create_unverified_context(),
        )
        client.login(USERNAME, self.secret)
        client.select("INBOX")
        self.addCleanup(self._safe_logout, client)
        return client

    @staticmethod
    def _safe_logout(client: imaplib.IMAP4) -> None:
        try:
            client.logout()
        except Exception:
            pass

    def _raw(self, host: str | None = None, port: int | None = None) -> _RawClient:
        raw = _RawClient(host or self.host, port or self.port)
        self.addCleanup(raw.close)
        self.assertTrue(raw.line().startswith(b"* OK"))
        raw.send(
            b'a1 LOGIN "laptop@dirgha.mail" "' + self.secret.encode("ascii") + b'"\r\n'
        )
        self.assertTrue(raw.until(b"a1")[-1].startswith(b"a1 OK"))
        return raw


class TestK9StatusAndCapabilities(_GatewayCase):
    def test_status_inbox_returns_real_values(self) -> None:
        m = self._imap()
        typ, data = m.status("INBOX", "(MESSAGES UIDNEXT UIDVALIDITY UNSEEN)")
        self.assertEqual(typ, "OK")
        line = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(b'"INBOX"', line)
        self.assertIn(b"MESSAGES 6", line)
        self.assertIn(b"UIDNEXT 7", line)
        self.assertIn(b"UIDVALIDITY 3", line)
        self.assertIn(b"UNSEEN 6", line)

    def test_status_emits_only_requested_items_in_order(self) -> None:
        m = self._imap()
        typ, data = m.status("INBOX", "(UNSEEN MESSAGES RECENT)")
        self.assertEqual(typ, "OK")
        line = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(b"(UNSEEN 6 MESSAGES 6 RECENT 0)", line)
        self.assertNotIn(b"UIDNEXT", line)
        self.assertNotIn(b"UIDVALIDITY", line)

    def test_capability_advertises_k9_extensions(self) -> None:
        m = self._imap()
        typ, caps = m.capability()
        self.assertEqual(typ, "OK")
        joined = b" ".join(caps)
        for cap in (b"IMAP4rev1", b"ID", b"NAMESPACE", b"IDLE", b"AUTH=PLAIN"):
            self.assertIn(cap, joined)

    def test_id_and_namespace_wire_responses(self) -> None:
        raw = self._raw()
        raw.send(b'a2 ID ("name" "K-9 Mail" "version" "1.0")\r\n')
        id_lines = raw.until(b"a2")
        self.assertIn(b"* ID NIL\r\n", id_lines)
        self.assertTrue(id_lines[-1].startswith(b"a2 OK"))

        raw.send(b"a3 NAMESPACE\r\n")
        ns_lines = raw.until(b"a3")
        self.assertIn(b'* NAMESPACE (("" "/")) NIL NIL\r\n', ns_lines)
        self.assertTrue(ns_lines[-1].startswith(b"a3 OK"))

        raw.send(b"a4 ID NIL\r\n")
        id_nil = raw.until(b"a4")
        self.assertIn(b"* ID NIL\r\n", id_nil)
        self.assertTrue(id_nil[-1].startswith(b"a4 OK"))

    def test_id_and_namespace_via_imaplib(self) -> None:
        m = self._imap()
        typ, _data = m.xatom("ID", '("name" "imaplib-test")')
        self.assertEqual(typ, "OK")
        typ, data = m.namespace()
        self.assertEqual(typ, "OK")
        joined = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(b'""', joined)
        self.assertIn(b'"/"', joined)

    def test_select_reports_permanentflags_and_unseen(self) -> None:
        raw = self._raw()
        raw.send(b'a2 SELECT "INBOX"\r\n')
        lines = raw.until(b"a2")
        self.assertTrue(any(b"6 EXISTS" in line for line in lines))
        self.assertTrue(any(b"RECENT" in line for line in lines))
        self.assertTrue(
            any(
                b"[PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)]" in line
                for line in lines
            )
        )
        self.assertTrue(any(b"[UNSEEN 1]" in line for line in lines))
        self.assertTrue(any(b"[UIDVALIDITY 3]" in line for line in lines))
        self.assertTrue(any(b"[UIDNEXT 7]" in line for line in lines))
        self.assertTrue(lines[-1].startswith(b"a2 OK"))

    def test_select_on_empty_store_omits_unseen(self) -> None:
        _store, host, port = self.start_gateway(InboxStore(threads=[]))
        raw = self._raw(host, port)
        raw.send(b"a2 EXAMINE INBOX\r\n")
        lines = raw.until(b"a2")
        self.assertTrue(any(b"0 EXISTS" in line for line in lines))
        self.assertTrue(any(b"[PERMANENTFLAGS" in line for line in lines))
        self.assertFalse(any(b"[UNSEEN" in line for line in lines))
        self.assertTrue(lines[-1].startswith(b"a2 OK"))

        m = self._imap(host, port)
        typ, data = m.status("INBOX", "(MESSAGES UIDNEXT UNSEEN)")
        self.assertEqual(typ, "OK")
        line = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(b"MESSAGES 0", line)
        self.assertIn(b"UIDNEXT 1", line)
        self.assertIn(b"UNSEEN 0", line)

    def test_examine_is_read_only_and_select_is_read_write(self) -> None:
        raw = self._raw()
        raw.send(b'a2 SELECT "INBOX"\r\n')
        select_lines = raw.until(b"a2")
        self.assertIn(b"[READ-WRITE]", select_lines[-1])
        raw.send(b'a3 EXAMINE "INBOX"\r\n')
        examine_lines = raw.until(b"a3")
        self.assertIn(b"[READ-ONLY]", examine_lines[-1])

    def test_uidvalidity_env_override_defaults_to_three(self) -> None:
        # The constant is read at import time; prove the override in a fresh interpreter
        # and the default (3) without the variable.
        probe = (
            "import os; os.environ.pop('INBOX_IMAP_UIDVALIDITY', None); "
            "import inbox.mailgw as m; print(m.IMAP_UIDVALIDITY)"
        )
        proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "3")
        override = (
            "import os; os.environ['INBOX_IMAP_UIDVALIDITY'] = '4'; "
            "import inbox.mailgw as m; print(m.IMAP_UIDVALIDITY)"
        )
        proc = subprocess.run([sys.executable, "-c", override], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "4")


class TestK9Fetch(_GatewayCase):
    def test_uid_fetch_envelope_bodystructure_and_metadata(self) -> None:
        m = self._imap()
        typ, data = m.uid(
            "fetch",
            "1:*",
            "(UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE)",
        )
        self.assertEqual(typ, "OK")
        entries = _imap_list(self.store)
        responses = [part for part in data if isinstance(part, bytes)]
        self.assertEqual(len(responses), len(entries))

        date_re = re.compile(
            rb'INTERNALDATE "\d{2}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-\d{4} '
            rb'\d{2}:\d{2}:\d{2} \+0000"'
        )
        body_re = re.compile(
            rb'BODYSTRUCTURE \("TEXT" "PLAIN" \("CHARSET" "UTF-8"\) NIL NIL "7BIT" \d+ \d+\)'
        )
        for index, (response, entry) in enumerate(zip(responses, entries), start=1):
            self.assertIn(f"UID {index}".encode(), response)
            # Delivered mail arrives UNSEEN: status items do not set \Seen.
            self.assertIn(b"FLAGS ()", response)
            self.assertRegex(response, date_re)
            self.assertRegex(response, rb"RFC822\.SIZE \d+")
            self.assertIn(b"ENVELOPE (", response)
            subject = entry["thread"]["subject"]
            self.assertIn(subject.encode("utf-8"), response)
            self.assertRegex(response, body_re)
            # Only the requested items are present, in the requested order.
            self.assertNotIn(b"BODY[", response)
            order = [
                response.index(b"UID "),
                response.index(b"FLAGS "),
                response.index(b"INTERNALDATE "),
                response.index(b"RFC822.SIZE "),
                response.index(b"ENVELOPE "),
                response.index(b"BODYSTRUCTURE "),
            ]
            self.assertEqual(order, sorted(order))
        # Address list shape in ENVELOPE for the first demo message.
        self.assertIn(b'((NIL NIL "ops-alerts" "dirgha.mail"))', responses[0])
        # Starred threads surface \\Flagged.
        self.store.set_star(entries[0]["thread"]["id"], True)
        typ, data = m.uid("fetch", "1", "(FLAGS)")
        self.assertEqual(typ, "OK")
        self.assertIn(b"FLAGS (\\Flagged)", b" ".join(data))

    def test_uid_fetch_header_fields_only(self) -> None:
        m = self._imap()
        typ, data = m.uid(
            "fetch",
            "1:*",
            "(UID BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])",
        )
        self.assertEqual(typ, "OK")
        entries = _imap_list(self.store)
        tuples = [part for part in data if isinstance(part, tuple)]
        self.assertEqual(len(tuples), len(entries))
        wanted = ["From", "To", "Subject", "Date", "Message-ID"]
        for (header_info, literal), entry in zip(tuples, entries):
            # RFC 3501 response label never carries .PEEK; K-9 looks up "BODY".
            self.assertIn(b"BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]", header_info)
            self.assertNotIn(b"PEEK", header_info)
            text = literal.decode("utf-8")
            self.assertTrue(text.endswith("\r\n\r\n"))
            header_lines = [line for line in text.split("\r\n") if line]
            names = [line.split(":", 1)[0] for line in header_lines]
            self.assertEqual(names, wanted)
            self.assertNotIn("MIME-Version", text)
            self.assertNotIn("ZFS healthy", text)
            self.assertIn(entry["thread"]["subject"], text)

    def test_uid_fetch_full_message_and_size(self) -> None:
        m = self._imap()
        entries = _imap_list(self.store)
        expected = _rfc822(entries[0])

        typ, data = m.uid("fetch", "1", "(UID RFC822.SIZE BODY.PEEK[])")
        self.assertEqual(typ, "OK")
        tuple_part = next(part for part in data if isinstance(part, tuple))
        info, literal = tuple_part
        self.assertIn(b"RFC822.SIZE " + str(len(expected)).encode(), info)
        self.assertIn(b"BODY[]", info)
        self.assertNotIn(b"PEEK", info)
        self.assertEqual(literal, expected)

        typ, data = m.uid("fetch", "1", "(RFC822)")
        self.assertEqual(typ, "OK")
        tuple_part = next(part for part in data if isinstance(part, tuple))
        self.assertIn(b"RFC822 {", tuple_part[0])
        self.assertEqual(tuple_part[1], expected)
        self.assertIn(b"Subject:", tuple_part[1])

    def test_uid_fetch_header_text_and_rfc822_variants(self) -> None:
        m = self._imap()
        expected = _rfc822(_imap_list(self.store)[0])
        head, _sep, body = expected.partition(b"\r\n\r\n")

        typ, data = m.uid("fetch", "1", "(BODY.PEEK[HEADER])")
        self.assertEqual(typ, "OK")
        header_literal = next(part for part in data if isinstance(part, tuple))[1]
        self.assertEqual(header_literal, head + b"\r\n\r\n")

        typ, data = m.uid("fetch", "1", "(BODY.PEEK[TEXT])")
        self.assertEqual(typ, "OK")
        text_literal = next(part for part in data if isinstance(part, tuple))[1]
        self.assertEqual(text_literal, body)

        typ, data = m.uid("fetch", "1", "(RFC822.HEADER RFC822.TEXT)")
        self.assertEqual(typ, "OK")
        literals = [part[1] for part in data if isinstance(part, tuple)]
        self.assertEqual(literals, [head + b"\r\n\r\n", body])

    def test_uid_fetch_partial_and_comma_uid_set(self) -> None:
        m = self._imap()
        expected = _rfc822(_imap_list(self.store)[0])
        typ, data = m.uid("fetch", "1", "(BODY.PEEK[]<0.24>)")
        self.assertEqual(typ, "OK")
        info, literal = next(part for part in data if isinstance(part, tuple))
        self.assertIn(b"BODY[]<0>", info)
        self.assertEqual(literal, expected[:24])

        typ, data = m.uid("fetch", "1,3,5", "(UID)")
        self.assertEqual(typ, "OK")
        joined = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertEqual(joined.count(b"UID "), 3)

    def test_non_uid_fetch_and_flags_only(self) -> None:
        m = self._imap()
        typ, data = m.fetch("1", "(UID FLAGS RFC822.SIZE)")
        self.assertEqual(typ, "OK")
        response = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(b"UID 1", response)
        self.assertIn(b"FLAGS ()", response)
        self.assertRegex(response, rb"RFC822\.SIZE \d+")
        self.assertNotIn(b"RFC822 {", response)

        typ, data = m.uid("fetch", "2", "(FLAGS)")
        self.assertEqual(typ, "OK")
        response = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(b"FLAGS ()", response)
        self.assertNotIn(b"UID ", response)

    def test_non_ascii_subject_round_trips(self) -> None:
        subject = "Caf\u00e9 \u2014 r\u00e9sum\u00e9 \u2705"
        body = "na\u00efve fa\u00e7ade"
        newest = max(int(t.get("created_at") or 0) for t in self.store.threads)
        self.store.threads.append(
            {
                "id": "th-uni",
                "subject": subject,
                "from": "caf\u00e9@dirgha.mail",
                "trust": "VERIFIED_MACHINE",
                "trust_score": 900,
                "created_at": newest + 1,
                "messages": [
                    {
                        "id": "m-uni",
                        "from": "caf\u00e9@dirgha.mail",
                        "human_markdown": body,
                        "created_at": newest + 1,
                    }
                ],
            }
        )
        uid = str(len(_imap_list(self.store)))
        m = self._imap()

        typ, data = m.uid("fetch", uid, "(UID ENVELOPE BODYSTRUCTURE)")
        self.assertEqual(typ, "OK")
        response = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(subject.encode("utf-8"), response)
        self.assertRegex(response, rb'BODYSTRUCTURE \("TEXT" "PLAIN"')
        decoded = response.decode("utf-8")
        self.assertIn(subject, decoded)

        typ, data = m.uid("fetch", uid, "(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)])")
        self.assertEqual(typ, "OK")
        literal = next(part for part in data if isinstance(part, tuple))[1]
        self.assertIn(("Subject: " + subject).encode("utf-8"), literal)
        self.assertIn(("From: caf\u00e9@dirgha.mail").encode("utf-8"), literal)

        typ, data = m.uid("fetch", uid, "(BODY.PEEK[])")
        self.assertEqual(typ, "OK")
        raw = next(part for part in data if isinstance(part, tuple))[1]
        parsed = email.message_from_bytes(raw, policy=email.policy.default)
        self.assertEqual(str(parsed["Subject"]), subject)
        self.assertIn(body, raw.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
