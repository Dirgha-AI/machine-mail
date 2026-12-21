"""MX listener tests: raw-socket SMTP conversation, policy and quarantine.

Offline end to end: every listener binds ``127.0.0.1:0`` (an ephemeral port),
the client speaks the wire protocol over a real loopback socket, and inbound
authentication is driven by an injected fake resolver, so no DNS, no network and
no TLS material is involved. Each test gets a clean environment so the
``INBOX_MX_*`` defaults (off, verify on, strict off) are what is being tested.
"""
from __future__ import annotations

import os
import socket
import threading
import unittest
from unittest import mock

from inbox import mx
from inbox.demo import QUARANTINED
from inbox.inbound import DnsTempError
from inbox.mailgw import _imap_list
from inbox.store import InboxStore

LOCAL = "laptop@dirgha.mail"
LEGACY = "legacy@old.example"

MESSAGE = (
    f"From: Legacy Sender <{LEGACY}>\r\n"
    f"To: {LOCAL}\r\n"
    "Subject: Legacy hello\r\n"
    "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
    "Message-ID: <legacy-1@old.example>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Hello from a pre-DID sender.\r\n"
).encode("utf-8")


def _message(subject: str, body: str = "Hello from a pre-DID sender.", **headers: str) -> bytes:
    extra = "".join(f"{key.replace('_', '-')}: {value}\r\n" for key, value in headers.items())
    return (
        f"From: Legacy Sender <{LEGACY}>\r\n"
        f"To: {LOCAL}\r\n"
        f"Subject: {subject}\r\n"
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"{extra}"
        "\r\n"
        f"{body}\r\n"
    ).encode("utf-8")


def _resolver(records: dict[str, list[str]] | None = None):
    """A resolver callable over a dict, so no test touches DNS."""
    table = {key.lower(): list(value) for key, value in (records or {}).items()}

    def lookup(name: str) -> list[str]:
        return table.get((name or "").lower().rstrip("."), [])

    lookup.table = table  # type: ignore[attr-defined]
    return lookup


class _Client:
    """Minimal SMTP client that reads the wire format verbatim."""

    def __init__(self, gateway: mx.MXGateway, timeout: float = 10.0) -> None:
        self._sock = socket.create_connection((gateway.host, gateway.port), timeout=timeout)
        self._file = self._sock.makefile("rb")
        self.banner = self.reply()

    # -- reading -----------------------------------------------------------
    def reply(self) -> str:
        """One (possibly multi-line) reply; continuation lines are joined by LF."""
        lines: list[str] = []
        while True:
            raw = self._file.readline()
            if not raw:
                raise AssertionError("server closed the connection unexpectedly")
            text = raw.decode("utf-8", "replace").rstrip("\r\n")
            lines.append(text)
            if len(text) < 4 or text[3] != "-":
                break
        return lines[0] if len(lines) == 1 else "\n".join(lines)

    # -- writing -----------------------------------------------------------
    def send(self, command: str) -> str:
        self._sock.sendall(command.encode("utf-8") + b"\r\n")
        return self.reply()

    def raw(self, payload: bytes) -> str:
        self._sock.sendall(payload)
        return self.reply()

    def data(self, message: bytes, *, stuff: bool = True) -> str:
        """Send DATA + message; ``stuff`` applies RFC 5321 dot-stuffing."""
        self._sock.sendall(b"DATA\r\n")
        start = self.reply()
        if not start.startswith("354"):
            return start
        lines = message.split(b"\n")
        if lines and lines[-1] == b"":
            lines = lines[:-1]
        body = b""
        for line in lines:
            line = line.rstrip(b"\r")
            if stuff and line[:1] == b".":
                line = b"." + line
            body += line + b"\r\n"
        self._sock.sendall(body + b".\r\n")
        return self.reply()

    def close(self) -> None:
        try:
            self._file.close()
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> "_Client":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class _MXCase(unittest.TestCase):
    """Base: isolated environment, a fresh store and ephemeral listeners."""

    def setUp(self) -> None:
        self._saved = dict(os.environ)
        for name in list(os.environ):
            if name.startswith("INBOX_MX_") or name.startswith("INBOX_INBOUND_"):
                del os.environ[name]
        os.environ.pop("INBOX_VERIFIED_SENDER_DOMAINS", None)
        mx.MX_RESOLVER = None
        self.store = InboxStore(threads=[])

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved)
        mx.MX_RESOLVER = None

    # -- fixtures ----------------------------------------------------------
    def start_gateway(self, **kwargs: object) -> mx.MXGateway:
        gateway = mx.MXGateway(self.store, "127.0.0.1", 0, **kwargs)  # type: ignore[arg-type]
        gateway.start()
        self.addCleanup(gateway.stop)
        return gateway

    def client(self, gateway: mx.MXGateway) -> _Client:
        client = _Client(gateway)
        self.addCleanup(client.close)
        return client

    def deliver(self, gateway: mx.MXGateway, message: bytes = MESSAGE, sender: str = LEGACY) -> str:
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            self.assertTrue(client.send(f"MAIL FROM:<{sender}>").startswith("250"))
            self.assertTrue(client.send(f"RCPT TO:<{LOCAL}>").startswith("250"))
            return client.data(message)

    def thread(self, subject: str) -> dict:
        return next(t for t in self.store.threads if t.get("subject") == subject)


# ---------------------------------------------------------------------------
# Protocol surface
# ---------------------------------------------------------------------------


class TestMxProtocol(_MXCase):
    def test_banner_and_esmtp_capabilities(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            self.assertTrue(client.banner.startswith("220"))
            self.assertIn("ESMTP Machine Mail MX", client.banner)
            hello = client.send("EHLO client.example")
            self.assertTrue(hello.startswith("250"))
            self.assertIn(f"SIZE {mx.DEFAULT_MAX_SIZE}", hello)
            self.assertIn("8BITMIME", hello)
            # The MX listener must never invite authentication or TLS.
            self.assertNotIn("AUTH", hello)
            self.assertNotIn("STARTTLS", hello)

    def test_helo_gets_a_single_line_greeting(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            reply = client.send("HELO client.example")
            self.assertTrue(reply.startswith("250"))
            self.assertNotIn("\n", reply)

    def test_commands_before_helo_are_refused_and_session_survives(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            self.assertTrue(client.send(f"MAIL FROM:<{LEGACY}>").startswith("503"))
            self.assertTrue(client.send(f"RCPT TO:<{LOCAL}>").startswith("503"))
            self.assertTrue(client.send("DATA").startswith("503"))
            self.assertTrue(client.send("NOOP").startswith("250"))
            self.assertTrue(client.send("EHLO test.example").startswith("250"))
            self.assertTrue(client.send(f"MAIL FROM:<{LEGACY}>").startswith("250"))

    def test_unknown_and_malformed_commands_do_not_kill_the_session(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            self.assertTrue(client.send("FROBNICATE now").startswith("502"))
            self.assertTrue(client.send("MAIL FROM").startswith("500"))
            self.assertTrue(client.send("RCPT").startswith("500"))
            self.assertTrue(client.send("").startswith("500"))
            # The parser is intact after every bad line.
            self.assertTrue(client.send("NOOP").startswith("250"))

    def test_starttls_and_auth_are_refused(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            self.assertTrue(client.send("STARTTLS").startswith("502"))
            self.assertTrue(client.send("AUTH PLAIN dGVzdA==").startswith("502"))
            self.assertTrue(client.send("NOOP").startswith("250"))

    def test_rset_aborts_the_transaction(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            self.assertTrue(client.send(f"MAIL FROM:<{LEGACY}>").startswith("250"))
            self.assertTrue(client.send(f"RCPT TO:<{LOCAL}>").startswith("250"))
            self.assertTrue(client.send("RSET").startswith("250"))
            self.assertTrue(client.send("DATA").startswith("503"))
            self.assertEqual(self.store.threads, [])

    def test_quit_says_bye_and_closes(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        client = _Client(gateway)
        self.assertTrue(client.send("QUIT").startswith("221"))
        self.assertEqual(client._file.read(), b"")
        client.close()

    def test_recipient_limit(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with mock.patch.object(mx, "MAX_RECIPIENTS", 2):
            with self.client(gateway) as client:
                client.send("EHLO test.example")
                client.send(f"MAIL FROM:<{LEGACY}>")
                self.assertTrue(client.send(f"RCPT TO:<{LOCAL}>").startswith("250"))
                self.assertTrue(client.send(f"RCPT TO:<other@{self.store.org}>").startswith("250"))
                self.assertTrue(client.send(f"RCPT TO:<third@{self.store.org}>").startswith("452"))


# ---------------------------------------------------------------------------
# Delivery, recipients and the size cap
# ---------------------------------------------------------------------------


class TestMxDelivery(_MXCase):
    def test_local_delivery_stores_the_parsed_message(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        self.assertTrue(self.deliver(gateway).startswith("250"))
        thread = self.thread("Legacy hello")
        self.assertEqual(thread["folder"], "inbox")
        self.assertEqual(thread["from"], LEGACY)
        self.assertEqual(thread["to"], LOCAL)
        message = thread["messages"][-1]
        self.assertEqual(message["from"], LEGACY)
        self.assertEqual(message["to"], LOCAL)
        self.assertIn("Hello from a pre-DID sender.", message["human_markdown"])
        # Delivered mail is readable in INBOX and arrives UNSEEN.
        subjects = [entry["thread"]["subject"] for entry in _imap_list(self.store, "INBOX")]
        self.assertIn("Legacy hello", subjects)
        self.assertFalse((message.get("flags") or {}).get("seen"))

    def test_envelope_sender_is_the_fallback_when_the_header_is_missing(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        raw = (
            f"To: {LOCAL}\r\n"
            "Subject: No From header\r\n"
            "\r\n"
            "body only\r\n"
        ).encode("utf-8")
        self.assertTrue(self.deliver(gateway, raw).startswith("250"))
        self.assertEqual(self.thread("No From header")["from"], LEGACY)

    def test_external_recipient_is_rejected_and_never_relayed(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            self.assertTrue(client.send(f"MAIL FROM:<{LEGACY}>").startswith("250"))
            reply = client.send("RCPT TO:<victim@elsewhere.example>")
            self.assertTrue(reply.startswith("550"), reply)
            # A relay attempt is called out as such, not just "unknown user".
            self.assertIn("Relaying denied", reply)
            self.assertTrue(client.send("DATA").startswith("503"))
            self.assertTrue(client.send("NOOP").startswith("250"))
        self.assertEqual(self.store.threads, [])

    def test_local_sender_to_external_recipient_is_still_refused(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            client.send(f"MAIL FROM:<someone@{self.store.org}>")
            self.assertTrue(client.send("RCPT TO:<outside@example.org>").startswith("550"))
        self.assertEqual(self.store.threads, [])

    def test_case_insensitive_local_recipient(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            client.send(f"MAIL FROM:<{LEGACY}>")
            self.assertTrue(
                client.send(f"RCPT TO:<LAPTOP@{self.store.org.upper()}>").startswith("250")
            )

    def test_size_cap_replies_552_and_keeps_the_session_in_sync(self) -> None:
        gateway = self.start_gateway(require_verify=False, max_size=1024)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            self.assertTrue(client.send(f"MAIL FROM:<{LEGACY}>").startswith("250"))
            self.assertTrue(client.send(f"RCPT TO:<{LOCAL}>").startswith("250"))
            big = _message("Too big", body="x" * 4096)
            self.assertTrue(client.data(big).startswith("552"))
            self.assertEqual(self.store.threads, [])
            # Same connection, next transaction: the envelope was reset cleanly.
            self.assertTrue(client.send(f"MAIL FROM:<{LEGACY}>").startswith("250"))
            self.assertTrue(client.send(f"RCPT TO:<{LOCAL}>").startswith("250"))
            self.assertTrue(client.data(_message("Small enough", body="ok")).startswith("250"))
        self.assertEqual(len(self.store.threads), 1)

    def test_declared_size_over_the_cap_is_refused_before_data(self) -> None:
        gateway = self.start_gateway(require_verify=False, max_size=1024)
        with self.client(gateway) as client:
            client.send("EHLO test.example")
            self.assertTrue(client.send(f"MAIL FROM:<{LEGACY}> SIZE=4096").startswith("552"))
            self.assertTrue(client.send("NOOP").startswith("250"))

    def test_dot_stuffing_is_undone(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        # A logical body whose lines begin with "." — the client stuffs them and
        # the listener must hand back exactly the original text.
        raw = _message("Dot stuffed", body=".stuffed line\r\n.another one")
        self.assertTrue(self.deliver(gateway, raw).startswith("250"))
        body = self.thread("Dot stuffed")["messages"][-1]["human_markdown"]
        self.assertIn(".stuffed line", body)
        self.assertIn(".another one", body)
        self.assertNotIn("..stuffed", body)

    def test_concurrent_clients_are_both_delivered(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        results: list[str] = []
        errors: list[BaseException] = []

        def send(subject: str) -> None:
            try:
                results.append(self.deliver(gateway, _message(subject)))
            except BaseException as exc:  # noqa: BLE001 - surfaced by the assertion below
                errors.append(exc)

        threads = [
            threading.Thread(target=send, args=(f"Concurrent {index}",)) for index in range(2)
        ]
        for worker in threads:
            worker.start()
        for worker in threads:
            worker.join(timeout=20)
            self.assertFalse(worker.is_alive(), "an MX handler thread did not finish")
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        subjects = sorted(t.get("subject") for t in self.store.threads)
        self.assertEqual(subjects, ["Concurrent 0", "Concurrent 1"])


# ---------------------------------------------------------------------------
# Inbound authentication and quarantine (SPF/DKIM/DMARC policy)
# ---------------------------------------------------------------------------


class TestMxInboundPolicy(_MXCase):
    def test_authenticated_mail_is_not_quarantined(self) -> None:
        gateway = self.start_gateway()  # verify on by default
        self.assertTrue(gateway.require_verify)
        # SPF pass for the connecting address makes the verdict "pass".
        mx.MX_RESOLVER = _resolver({"old.example": ["v=spf1 ip4:127.0.0.1 -all"]})
        self.assertTrue(self.deliver(gateway, _message("Properly authenticated")).startswith("250"))

        thread = self.thread("Properly authenticated")
        self.assertEqual(thread["auth_verdict"], "pass")
        self.assertEqual(thread["auth"]["decision"], "accept")
        self.assertFalse(thread.get("quarantined"))
        self.assertIn("auth", thread["messages"][-1])
        self.assertNotIn(
            "Properly authenticated",
            [entry["thread"]["subject"] for entry in _imap_list(self.store, "Quarantine")],
        )
        code, payload = self.store.apply_action(thread["id"], "approve")
        self.assertEqual(code, 200, payload)

    def test_dmarc_reject_quarantines_but_still_delivers(self) -> None:
        gateway = self.start_gateway()
        mx.MX_RESOLVER = _resolver({"_dmarc.old.example": ["v=DMARC1; p=reject"]})
        self.assertTrue(self.deliver(gateway, _message("Looks phishy")).startswith("250"))

        thread = self.thread("Looks phishy")
        self.assertEqual(thread["auth_verdict"], "fail")
        self.assertEqual(thread["auth"]["dmarc"]["policy"], "reject")
        self.assertEqual(thread["auth"]["decision"], "quarantine")
        self.assertTrue(thread["quarantined"])
        self.assertEqual(thread["trust"], QUARANTINED)
        self.assertIn("auth", thread["messages"][-1])
        self.assertIn(
            "Looks phishy",
            [entry["thread"]["subject"] for entry in _imap_list(self.store, "Quarantine")],
        )
        # Delivered, never dropped — and the approval gate refuses it.
        self.assertEqual(len(thread["messages"]), 1)
        code, payload = self.store.apply_action(thread["id"], "approve")
        self.assertEqual(code, 403, payload)

    def test_strict_off_accepts_unauthenticated_legacy_mail(self) -> None:
        gateway = self.start_gateway(strict=False)
        mx.MX_RESOLVER = _resolver({})
        self.assertTrue(self.deliver(gateway, _message("No DMARC at all")).startswith("250"))

        thread = self.thread("No DMARC at all")
        self.assertEqual(thread["auth_verdict"], "none")
        self.assertEqual(thread["auth"]["decision"], "accept")
        self.assertFalse(thread.get("quarantined"))

    def test_strict_on_quarantines_unauthenticated_legacy_mail(self) -> None:
        gateway = self.start_gateway(strict=True)
        mx.MX_RESOLVER = _resolver({})
        self.assertTrue(self.deliver(gateway, _message("No DMARC strict")).startswith("250"))

        thread = self.thread("No DMARC strict")
        self.assertEqual(thread["auth_verdict"], "none")
        self.assertEqual(thread["auth"]["decision"], "quarantine")
        self.assertTrue(thread["quarantined"])
        self.assertEqual(thread["trust"], QUARANTINED)

    def test_strict_defaults_from_the_environment(self) -> None:
        os.environ["INBOX_MX_STRICT"] = "1"
        gateway = self.start_gateway()  # strict=None reads INBOX_MX_STRICT
        self.assertTrue(gateway.strict)
        mx.MX_RESOLVER = _resolver({})
        self.assertTrue(self.deliver(gateway, _message("Strict from env")).startswith("250"))
        self.assertTrue(self.thread("Strict from env")["quarantined"])

    def test_inbox_inbound_strict_does_not_leak_into_the_mx_listener(self) -> None:
        # The MX listener owns its own switch: the submission gateway's
        # INBOX_INBOUND_STRICT must not silently quarantine internet mail.
        os.environ["INBOX_INBOUND_STRICT"] = "1"
        gateway = self.start_gateway()
        self.assertFalse(gateway.strict)
        mx.MX_RESOLVER = _resolver({})
        self.assertTrue(self.deliver(gateway, _message("Not MX strict")).startswith("250"))
        self.assertFalse(self.thread("Not MX strict").get("quarantined"))

    def test_verification_can_be_switched_off(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        mx.MX_RESOLVER = _resolver({"_dmarc.old.example": ["v=DMARC1; p=reject"]})
        self.assertTrue(self.deliver(gateway).startswith("250"))

        thread = self.thread("Legacy hello")
        self.assertNotIn("auth", thread)
        self.assertNotIn("auth_verdict", thread)
        self.assertNotIn("auth", thread["messages"][-1])
        self.assertFalse(thread.get("quarantined"))

    def test_require_verify_defaults_from_the_environment(self) -> None:
        os.environ["INBOX_MX_REQUIRE_VERIFY"] = "0"
        gateway = self.start_gateway()
        self.assertFalse(gateway.require_verify)
        self.assertTrue(self.deliver(gateway).startswith("250"))
        self.assertNotIn("auth", self.thread("Legacy hello"))

    def test_explicit_resolver_argument_wins_over_the_module_hook(self) -> None:
        explicit = _resolver({"_dmarc.old.example": ["v=DMARC1; p=reject"]})
        gateway = self.start_gateway(resolver=explicit)
        mx.MX_RESOLVER = _resolver({"old.example": ["v=spf1 ip4:127.0.0.1 -all"]})
        self.assertTrue(self.deliver(gateway, _message("Explicit resolver")).startswith("250"))
        thread = self.thread("Explicit resolver")
        self.assertEqual(thread["auth_verdict"], "fail")
        self.assertTrue(thread["quarantined"])

    def test_a_broken_verifier_is_a_temporary_error(self) -> None:
        gateway = self.start_gateway()

        def explode(_raw: bytes, *_args: object, **_kwargs: object) -> dict:
            raise RuntimeError("verifier bug")

        with mock.patch.object(mx, "verify_inbound", explode):
            self.assertTrue(self.deliver(gateway, _message("Verifier bug")).startswith("451"))
        # Nothing half-stored: the sending MTA can retry the identical message.
        self.assertEqual(self.store.threads, [])

    def test_a_dns_outage_still_delivers(self) -> None:
        gateway = self.start_gateway()

        def broken(_name: str) -> list[str]:
            raise DnsTempError("no resolver")

        mx.MX_RESOLVER = broken
        self.assertTrue(self.deliver(gateway, _message("DNS down")).startswith("250"))
        thread = self.thread("DNS down")
        # A DNS failure is a temperror component, not a verdict: deliver it.
        self.assertEqual(thread["auth_verdict"], "none")
        self.assertEqual(thread["auth"]["decision"], "accept")
        self.assertEqual(thread["auth"]["spf"]["result"], "temperror")

    def test_a_store_failure_replies_temporary_error(self) -> None:
        gateway = self.start_gateway(require_verify=False)
        with mock.patch.object(self.store, "compose", side_effect=RuntimeError("db down")):
            with self.client(gateway) as client:
                client.send("EHLO test.example")
                client.send(f"MAIL FROM:<{LEGACY}>")
                client.send(f"RCPT TO:<{LOCAL}>")
                self.assertTrue(client.data(MESSAGE).startswith("451"))
                # The handler survived and can take another transaction.
                self.assertTrue(client.send("NOOP").startswith("250"))


# ---------------------------------------------------------------------------
# Configuration / startup wiring
# ---------------------------------------------------------------------------


class TestMxConfig(_MXCase):
    def test_disabled_when_the_port_is_unset(self) -> None:
        self.assertIsNone(mx.mx_config(self.store))
        self.assertFalse(mx.mx_enabled(self.store))
        self.assertIsNone(mx.start_mx_server(self.store))

    def test_zero_port_means_disabled(self) -> None:
        os.environ["INBOX_MX_PORT"] = "0"
        self.assertIsNone(mx.mx_config(self.store))

    def test_defaults_when_only_the_port_is_set(self) -> None:
        os.environ["INBOX_MX_PORT"] = "2525"
        config = mx.mx_config(self.store)
        assert config is not None
        self.assertTrue(config.enabled)
        self.assertEqual(config.host, "127.0.0.1")
        self.assertEqual(config.port, 2525)
        self.assertEqual(config.domain, self.store.org)
        self.assertEqual(config.max_size, mx.DEFAULT_MAX_SIZE)
        self.assertTrue(config.require_verify)
        self.assertFalse(config.strict)

    def test_every_variable_is_honoured(self) -> None:
        os.environ.update(
            {
                "INBOX_MX_PORT": "2526",
                "INBOX_MX_HOST": "0.0.0.0",
                "INBOX_MX_DOMAIN": "Mail.Example.",
                "INBOX_MX_MAX_SIZE": "2048",
                "INBOX_MX_REQUIRE_VERIFY": "0",
                "INBOX_MX_STRICT": "1",
            }
        )
        config = mx.mx_config(self.store)
        assert config is not None
        self.assertEqual(config.host, "0.0.0.0")
        self.assertEqual(config.domain, "mail.example")
        self.assertEqual(config.max_size, 2048)
        self.assertFalse(config.require_verify)
        self.assertTrue(config.strict)

    def test_a_non_numeric_port_is_reported(self) -> None:
        os.environ["INBOX_MX_PORT"] = "smtp"
        with self.assertRaises(ValueError):
            mx.mx_config(self.store)

    def test_start_mx_server_uses_an_ephemeral_port_and_stops_cleanly(self) -> None:
        gateway = mx.start_mx_server(self.store, "127.0.0.1", 0, require_verify=False)
        assert gateway is not None
        self.addCleanup(gateway.stop)
        self.assertGreater(gateway.port, 0)
        self.assertEqual(gateway.host, "127.0.0.1")
        with self.client(gateway) as client:
            self.assertTrue(client.banner.startswith("220"))
        gateway.stop()
        # A second stop is a no-op rather than a hang.
        gateway.stop()

    def test_custom_domain_becomes_the_only_local_recipient(self) -> None:
        gateway = self.start_gateway(require_verify=False, domain="example.test")
        with self.client(gateway) as client:
            self.assertIn("example.test", client.banner)
            client.send("EHLO test.example")
            client.send(f"MAIL FROM:<{LEGACY}>")
            self.assertTrue(client.send("RCPT TO:<box@example.test>").startswith("250"))
            self.assertTrue(client.send(f"RCPT TO:<{LOCAL}>").startswith("550"))
            # The To header names the store org, not the MX domain: the message
            # must still be filed for the local recipient, in INBOX.
            self.assertTrue(client.data(_message("Custom domain")).startswith("250"))
        thread = self.thread("Custom domain")
        self.assertEqual(thread["to"], "box@example.test")
        self.assertEqual(thread["folder"], "inbox")
        self.assertIn(
            "Custom domain",
            [entry["thread"]["subject"] for entry in _imap_list(self.store, "INBOX")],
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
