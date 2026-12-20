"""Outbound SMTP relay + DKIM signing (E4) and MIME attachments (E3).

Everything runs on loopback with no external network: a threaded fake SMTP
relay captures ``DATA``, the real ``SMTPGateway`` / ``IMAPGateway`` run on
ephemeral ports, and DKIM uses an embedded 1024-bit test key (stdlib has no RSA
key generation, so the key is a fixture). Signature verification is performed
by the *independent* helpers below (own canonicalisation, ``pow(sig, e, n)``),
never by the signer.
"""
from __future__ import annotations

import base64
import email
import email.policy
import hashlib
import imaplib
import os
import re
import smtplib
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path

from inbox.mailauth import AppPasswordStore, MailAuth
from inbox.mailgw import IMAPGateway, SMTPGateway, TLSConfig
from inbox.outbound import (
    DEFAULT_SIGNED_HEADERS,
    DkimConfigError,
    DkimSigner,
    OutboundRelay,
    RsaPrivateKey,
    deliver_outbound,
    flush_outbox,
    parse_rsa_private_key,
    relaxed_body,
    relaxed_header,
    render_message,
    split_headers,
    verify_dkim,
)
from inbox.store import InboxStore

#: Fixed 1024-bit RSA test key (PKCS#1). Throwaway material, never deployed.
TEST_DKIM_PEM = """-----BEGIN RSA PRIVATE KEY-----
MIICXAIBAAKBgQCNIzAMQ2o3QdlzZXPD33In51DtmbXTKhWr2Tsrovp5MrnQ5ojO
1aPH8595vzrz9yRZ1n7FTwOj6Tw/xKyO6AeB1NCGVF8pvvne9ANvTt0ClWYP2dm5
Rkn/5DVFaCTxdlec7cL3FwKA12+cPHonUFsTFlaagGCwOmfPOonTKSquywIDAQAB
AoGAEboyuxzt8W+ESESc7CRbv/wDo+Rjpy3+Yi27NeRBq7Qdt3R4CJVi/fwcCCcR
2OTY8a50ZoS3LgEJ/+8hxs1ewSmmrAH6fjGWd412XVeZnXz6JtbLyeCnWi0jcDz8
oqjde2QSm9qDQAzhFf4+0nnGAvVOWAK4N+QGLQJK1/uWI9ECQQCTRszGhc0PaWs7
NUgkd07iYyTmVe4f9L6QIGA1v9mcwvMeNMeRr9sb5v+UGJ1bX6xSdW/wDfavGZZ7
eej3NK5JAkEA9VQup32SbE6Jo4kuOe11YNuicyM9cnJmj1aGKiBajY8ZU4079O92
10pyvFzp6+1k8O7nAOVZkv7S5uUNII1EcwJANLTbyBhOYLubcp8I6HQCOSa+J+iM
xcbzA+VySQoVuPJTy3WcDllfEsdCpB+DARZmN0RsAP8eT1/a6OmiJAYocQJBAPIB
NfihRbSzkNESvNgF55lBcDHWHIJuWb+iIb0ip1EnTVt/YhrPslLULPSlT1gdmUqW
0KewlzkLSO7eGqH22QMCQHvQDjFbYlZF09/0OxGd5K7m8e2tGaYhK1q3aOqisVVA
JhcrQXz1IHwWoOXxphUsfSIWVEnCgtpRGmxM5bjTtdo=
-----END RSA PRIVATE KEY-----
"""

TEST_N_HEX = (
    "8d23300c436a3741d9736573c3df7227e750ed99b5d32a15abd93b2ba2fa7932"
    "b9d0e688ced5a3c7f39f79bf3af3f72459d67ec54f03a3e93c3fc4ac8ee80781"
    "d4d086545f29bef9def4036f4edd0295660fd9d9b94649ffe435456824f17657"
    "9cedc2f7170280d76f9c3c7a27505b1316569a8060b03a67cf3a89d3292aaecb"
)

#: PKCS#8 AlgorithmIdentifier for rsaEncryption (OID 1.2.840.113549.1.1.1).
_PKCS8_ALG = bytes.fromhex("300d06092a864886f70d0101010500")


# ---------------------------------------------------------------------------
# Fake loopback SMTP relay (captures DATA; no TLS)
# ---------------------------------------------------------------------------


class _RelayHandler(socketserver.StreamRequestHandler):
    def _say(self, line: bytes) -> None:
        self.wfile.write(line)
        self.wfile.flush()

    def handle(self) -> None:
        self._say(b"220 fake-relay ESMTP\r\n")
        mail_from = ""
        rcpt: list[str] = []
        server = self.server
        while True:
            line = self.rfile.readline(1 << 20)
            if not line:
                return
            upper = line.strip().upper()
            if upper.startswith(b"EHLO") or upper.startswith(b"HELO"):
                self._say(b"250-fake-relay\r\n250-8BITMIME\r\n250 SIZE 10485760\r\n")
            elif upper.startswith(b"MAIL FROM:"):
                mail_from = line.split(b":", 1)[1].strip().decode("utf-8", "replace")
                rcpt = []
                self._say(b"250 2.1.0 OK\r\n")
            elif upper.startswith(b"RCPT TO:"):
                rcpt.append(line.split(b":", 1)[1].strip().decode("utf-8", "replace"))
                self._say(b"250 2.1.5 OK\r\n")
            elif upper == b"DATA":
                self._say(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                chunks: list[bytes] = []
                while True:
                    dl = self.rfile.readline(1 << 20)
                    if not dl:
                        return
                    if dl in (b".\r\n", b".\n"):
                        break
                    if dl.startswith(b".."):
                        dl = dl[1:]
                    chunks.append(dl)
                with server.lock:  # type: ignore[attr-defined]
                    server.messages.append(  # type: ignore[attr-defined]
                        {"mail_from": mail_from, "rcpt": list(rcpt), "data": b"".join(chunks)}
                    )
                self._say(b"250 2.0.0 accepted\r\n")
            elif upper == b"RSET":
                mail_from, rcpt = "", []
                self._say(b"250 2.0.0 OK\r\n")
            elif upper == b"QUIT":
                self._say(b"221 2.0.0 Bye\r\n")
                return
            elif upper == b"STARTTLS":
                self._say(b"502 5.5.1 STARTTLS not supported\r\n")
            else:
                self._say(b"250 2.0.0 OK\r\n")


class _FakeRelay(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int = 0) -> None:
        super().__init__(("127.0.0.1", port), _RelayHandler)
        self.messages: list[dict] = []
        self.lock = threading.Lock()
        self.port = self.server_address[1]
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)

    def start(self) -> "_FakeRelay":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.shutdown()
        self.server_close()

    def captured(self) -> list[dict]:
        with self.lock:
            return list(self.messages)


def _closed_port() -> int:
    """An ephemeral loopback port with nothing listening on it."""
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Independent DKIM verification (own canonicalisation + pow)
# ---------------------------------------------------------------------------


def _i_split(raw: bytes) -> tuple[list[tuple[bytes, bytes]], bytes]:
    head, _sep, body = raw.partition(b"\r\n\r\n")
    fields: list[list] = []
    current: list | None = None
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and current is not None:
            current[1].append(line)
            continue
        current = None
        name, colon, value = line.partition(b":")
        if not colon:
            continue
        current = [name, [value]]
        fields.append(current)
    return [(name, b"\r\n".join(parts)) for name, parts in fields], body


def _i_relax_header(name: bytes, value: bytes) -> bytes:
    unfolded = re.sub(rb"[ \t]+", b" ", value.replace(b"\r\n", b""))
    return name.strip().lower() + b":" + unfolded.strip(b" \t")


def _i_relax_body(body: bytes) -> bytes:
    lines = [
        re.sub(rb"[ \t]+", b" ", line).rstrip(b" ")
        for line in body.replace(b"\r\n", b"\n").split(b"\n")
    ]
    while lines and lines[-1] == b"":
        lines.pop()
    return b"" if not lines else b"\r\n".join(lines) + b"\r\n"


def _i_emsa(digest: bytes, size: int) -> bytes:
    info = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    return b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info


def _i_verify(raw: bytes, n: int, e: int) -> tuple[bool, dict[str, str]]:
    """Verify a DKIM-Signature without touching inbox.outbound's signer."""
    fields, body = _i_split(raw)
    dkim = next(
        ((name, value) for name, value in fields if name.strip().lower() == b"dkim-signature"),
        None,
    )
    if dkim is None:
        return False, {}
    value = dkim[1].replace(b"\r\n", b"").decode("ascii")
    tags: dict[str, str] = {}
    for part in value.split(";"):
        key, sep, val = part.partition("=")
        if sep:
            tags[key.strip()] = val.strip()
    covered = b""
    for name in tags.get("h", "").split(":"):
        if not name:
            continue
        match = next(
            ((nm, val) for nm, val in fields if nm.strip().lower() == name.lower().encode()),
            None,
        )
        if match is not None:
            covered += _i_relax_header(match[0], match[1])
    cut = value.rfind("; b=")
    unsigned = (value[:cut] + "; b=") if cut != -1 else value
    data = covered + _i_relax_header(b"DKIM-Signature", unsigned.encode("ascii"))
    digest = hashlib.sha256(data).digest()
    signature = base64.b64decode(tags.get("b", ""))
    size = (n.bit_length() + 7) // 8
    recovered = pow(int.from_bytes(signature, "big"), e, n).to_bytes(size, "big")
    signature_ok = recovered == _i_emsa(digest, size)
    body_ok = tags.get("bh") == base64.b64encode(
        hashlib.sha256(_i_relax_body(body)).digest()
    ).decode()
    return (signature_ok and body_ok), tags


def _pkcs8_wrap(pkcs1_der: bytes) -> bytes:
    """Wrap a PKCS#1 RSAPrivateKey DER in a PKCS#8 PrivateKeyInfo."""
    inner = b"\x04" + _der_len(len(pkcs1_der)) + pkcs1_der
    body = b"\x02\x01\x00" + _PKCS8_ALG + inner
    return b"\x30" + _der_len(len(body)) + body


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(out)]) + out


def _pem_wrap(der: bytes, label: str) -> str:
    encoded = base64.b64encode(der).decode()
    lines = [encoded[i:i + 64] for i in range(0, len(encoded), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


class _EnvCase(unittest.TestCase):
    """Isolate the INBOX_OUTBOUND_* / INBOX_DKIM_* environment per test."""

    def setUp(self) -> None:
        saved = {
            key: value for key, value in os.environ.items()
            if key.startswith(("INBOX_OUTBOUND_", "INBOX_DKIM_"))
        }
        self._saved_env = saved
        for key in saved:
            os.environ.pop(key, None)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        for key in [k for k in os.environ if k.startswith(("INBOX_OUTBOUND_", "INBOX_DKIM_"))]:
            os.environ.pop(key, None)
        os.environ.update(self._saved_env)

    def set_env(self, **values: str) -> None:
        for key, value in values.items():
            os.environ[key] = value


def _raw_message(
    subject: str = "Relay me",
    sender: str = "ops@dirgha.mail",
    to: str = "someone@example.org",
    body: str = "Hello over the relay",
) -> bytes:
    return (
        f"From: {sender}\r\n"
        f"To: {to}\r\n"
        f"Subject: {subject}\r\n"
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
        "Message-ID: <relay-1@dirgha.mail>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# Relay configuration
# ---------------------------------------------------------------------------


class TestOutboundRelayConfig(_EnvCase):
    def test_unset_means_local_only(self) -> None:
        self.assertIsNone(OutboundRelay.from_env())

    def test_full_configuration_is_read_from_env(self) -> None:
        self.set_env(
            INBOX_OUTBOUND_RELAY="relay.example.test:587",
            INBOX_OUTBOUND_USER="robot@dirgha.mail",
            INBOX_OUTBOUND_PASS="s3cret",
            INBOX_OUTBOUND_TLS="SSL",
            INBOX_OUTBOUND_TIMEOUT="25",
            INBOX_OUTBOUND_FROM="bounce@dirgha.mail",
        )
        relay = OutboundRelay.from_env()
        assert relay is not None
        self.assertEqual((relay.host, relay.port), ("relay.example.test", 587))
        self.assertEqual(relay.security, "ssl")
        self.assertEqual((relay.username, relay.password), ("robot@dirgha.mail", "s3cret"))
        self.assertEqual(relay.timeout, 25)
        self.assertEqual(relay.envelope_from, "bounce@dirgha.mail")
        self.assertEqual(relay.label, "relay.example.test:587")

    def test_defaults_when_only_the_relay_is_set(self) -> None:
        self.set_env(INBOX_OUTBOUND_RELAY="127.0.0.1:2525")
        relay = OutboundRelay.from_env()
        assert relay is not None
        self.assertEqual(relay.security, "starttls")
        self.assertEqual(relay.timeout, 10)
        self.assertEqual(relay.username, "")
        self.assertEqual(relay.envelope_from, "")

    def test_bad_values_raise_clear_errors(self) -> None:
        self.set_env(INBOX_OUTBOUND_RELAY="no-port-here")
        with self.assertRaises(ValueError):
            OutboundRelay.from_env()
        self.set_env(INBOX_OUTBOUND_RELAY="host:notaport")
        with self.assertRaises(ValueError):
            OutboundRelay.from_env()

        self.set_env(INBOX_OUTBOUND_RELAY="127.0.0.1:2525", INBOX_OUTBOUND_TLS="tls1.3")
        with self.assertRaises(ValueError):
            OutboundRelay.from_env()

        self.set_env(INBOX_OUTBOUND_RELAY="127.0.0.1:2525", INBOX_OUTBOUND_TIMEOUT="soon")
        with self.assertRaises(ValueError):
            OutboundRelay.from_env()


class TestRelaySend(_EnvCase):
    def test_relay_accepts_a_message_and_reports_250(self) -> None:
        relay_server = _FakeRelay().start()
        self.addCleanup(relay_server.stop)
        relay = OutboundRelay(
            host="127.0.0.1", port=relay_server.port, security="none", timeout=5
        )
        raw = _raw_message()
        ok, response = relay.send(raw, "ops@dirgha.mail", ["someone@example.org"])
        self.assertTrue(ok, response)
        self.assertIn("250", response)
        captured = relay_server.captured()
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["data"], raw)
        self.assertEqual(captured[0]["mail_from"], "<ops@dirgha.mail>")
        self.assertEqual(captured[0]["rcpt"], ["<someone@example.org>"])

    def test_dead_relay_returns_false_instead_of_raising(self) -> None:
        relay = OutboundRelay(
            host="127.0.0.1", port=_closed_port(), security="none", timeout=2
        )
        ok, response = relay.send(_raw_message(), "ops@dirgha.mail", ["a@example.org"])
        self.assertFalse(ok)
        self.assertTrue(response)


# ---------------------------------------------------------------------------
# DKIM: canonicalisation, key parsing, signing
# ---------------------------------------------------------------------------


class TestDkimCanonicalisation(unittest.TestCase):
    def test_relaxed_header_unfolds_lowercases_and_collapses(self) -> None:
        value = b"  Hello \t World\r\n  folded next  "
        self.assertEqual(relaxed_header(b"Subject", value), b"subject:Hello World folded next")
        self.assertEqual(relaxed_header("SUBJECT", b"x"), b"subject:x")
        # WSP around the colon disappears; the colon itself stays.
        self.assertEqual(relaxed_header(b"Subject ", b" value"), b"subject:value")

    def test_relaxed_body_collapses_trailing_wsp(self) -> None:
        self.assertEqual(relaxed_body(b"a  b  \r\nc\t\r\n"), b"a b\r\nc\r\n")
        # Internal runs collapse but leading WSP on a line survives as one SP.
        self.assertEqual(relaxed_body(b"  indented\r\n"), b" indented\r\n")

    def test_relaxed_body_empty_rule(self) -> None:
        self.assertEqual(relaxed_body(b""), b"")
        self.assertEqual(relaxed_body(b"\r\n\r\n\r\n"), b"")
        # Trailing empty lines are dropped, a single CRLF remains.
        self.assertEqual(relaxed_body(b"x\r\n\r\n\r\n"), b"x\r\n")
        # Missing final CRLF is added.
        self.assertEqual(relaxed_body(b"x"), b"x\r\n")

    def test_relaxed_body_keeps_interior_blank_lines(self) -> None:
        self.assertEqual(relaxed_body(b"a\r\n\r\nb\r\n"), b"a\r\n\r\nb\r\n")

    def test_split_headers_keeps_folded_values(self) -> None:
        raw = b"A: 1\r\nB: two\r\n  folded\r\n\r\nbody\r\n"
        fields, body = split_headers(raw)
        self.assertEqual(fields, [(b"A", b" 1"), (b"B", b" two\r\n  folded")])
        self.assertEqual(body, b"body\r\n")


class TestDkimKeyParsing(unittest.TestCase):
    def setUp(self) -> None:
        self.key = parse_rsa_private_key(TEST_DKIM_PEM)

    def test_pkcs1_key_parses_to_expected_integers(self) -> None:
        self.assertEqual(self.key.n, int(TEST_N_HEX, 16))
        self.assertEqual(self.key.e, 65537)
        self.assertEqual(self.key.n.bit_length(), 1024)
        self.assertEqual(self.key.size_bytes, 128)
        self.assertGreater(self.key.d, 1)

    def test_pkcs8_wrapped_key_parses_identically(self) -> None:
        der = base64.b64decode(
            "".join(
                line for line in TEST_DKIM_PEM.splitlines() if not line.startswith("-----")
            )
        )
        pkcs8 = parse_rsa_private_key(_pem_wrap(_pkcs8_wrap(der), "PRIVATE KEY"))
        self.assertEqual(pkcs8.n, self.key.n)
        self.assertEqual(pkcs8.d, self.key.d)

    def test_malformed_keys_raise_dkim_config_error(self) -> None:
        with self.assertRaises(DkimConfigError):
            parse_rsa_private_key("not a pem")
        with self.assertRaises(DkimConfigError):
            parse_rsa_private_key("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----")
        with self.assertRaises(DkimConfigError):
            parse_rsa_private_key(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"
            )


class TestDkimSigning(_EnvCase):
    def setUp(self) -> None:
        super().setUp()
        self.signer = DkimSigner(
            domain="dirgha.mail", selector="mail", key=parse_rsa_private_key(TEST_DKIM_PEM)
        )

    def test_signature_header_shape_and_tags(self) -> None:
        signed = self.signer.sign_message(_raw_message())
        self.assertTrue(signed.startswith(b"DKIM-Signature: v=1; a=rsa-sha256;"))
        ok, tags = _i_verify(signed, int(TEST_N_HEX, 16), 65537)
        self.assertTrue(ok, tags)
        self.assertEqual(tags["v"], "1")
        self.assertEqual(tags["a"], "rsa-sha256")
        self.assertEqual(tags["c"], "relaxed/relaxed")
        self.assertEqual(tags["d"], "dirgha.mail")
        self.assertEqual(tags["s"], "mail")
        self.assertEqual(tags["h"], ":".join(DEFAULT_SIGNED_HEADERS))
        for tag in ("bh", "b", "t"):
            self.assertTrue(tags.get(tag), tag)
        self.assertNotIn("; l=", signed.split(b"\r\n\r\n")[0].decode())

    def test_verify_helper_agrees_with_independent_verifier(self) -> None:
        signed = self.signer.sign_message(_raw_message())
        n, e = int(TEST_N_HEX, 16), 65537
        ours, _tags = verify_dkim(signed, n=n, e=e)
        independent, _ = _i_verify(signed, n, e)
        self.assertTrue(ours)
        self.assertTrue(independent)

    def test_tampering_breaks_verification(self) -> None:
        signed = self.signer.sign_message(_raw_message())
        n, e = int(TEST_N_HEX, 16), 65537
        body_tampered = signed.replace(b"Hello over the relay", b"Hello over the wire")
        self.assertFalse(_i_verify(body_tampered, n, e)[0])
        header_tampered = signed.replace(b"Subject: Relay me", b"Subject: Relay me!")
        self.assertFalse(_i_verify(header_tampered, n, e)[0])

    def test_empty_body_signs(self) -> None:
        raw = b"From: a@dirgha.mail\r\nTo: b@example.org\r\nSubject: e\r\n\r\n"
        signed = self.signer.sign_message(raw)
        ok, _tags = verify_dkim(signed, n=int(TEST_N_HEX, 16), e=65537)
        self.assertTrue(ok)

    def test_from_env_requires_domain_and_key_together(self) -> None:
        self.assertIsNone(DkimSigner.from_env())
        self.set_env(INBOX_DKIM_DOMAIN="dirgha.mail")
        with self.assertRaises(DkimConfigError):
            DkimSigner.from_env()
        os.environ.pop("INBOX_DKIM_DOMAIN")
        self.set_env(INBOX_DKIM_PRIVATE_KEY_FILE="/nonexistent.pem")
        with self.assertRaises(DkimConfigError):
            DkimSigner.from_env()

    def test_from_env_reads_a_key_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dkim-key-") as tmp:
            key_path = Path(tmp) / "dkim.pem"
            key_path.write_text(TEST_DKIM_PEM, encoding="ascii")
            self.set_env(
                INBOX_DKIM_DOMAIN="dirgha.mail",
                INBOX_DKIM_PRIVATE_KEY_FILE=str(key_path),
            )
            signer = DkimSigner.from_env()
            assert signer is not None
            self.assertEqual(signer.selector, "mail")
            self.assertEqual(signer.key.n, int(TEST_N_HEX, 16))


# ---------------------------------------------------------------------------
# Gateway + relay integration
# ---------------------------------------------------------------------------


class _GatewayCase(_EnvCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = InboxStore()
        self.smtp: SMTPGateway | None = None
        self.addCleanup(self._stop_smtp)
        self.start_gateway()

    def start_gateway(self) -> None:
        """(Re)start the SMTP gateway so it picks up the current environment."""
        if self.smtp is not None:
            self.smtp.stop()
        self.smtp = SMTPGateway(
            self.store, "127.0.0.1", 0, tls=TLSConfig(mode="none"), allow_cleartext=True
        )
        self.host, self.port = self.smtp.start()

    def _stop_smtp(self) -> None:
        if self.smtp is not None:
            self.smtp.stop()
            self.smtp = None

    def send(self, raw: bytes, sender: str = "ops@dirgha.mail", rcpt: str | None = None) -> str:
        to = rcpt or parseaddr(
            str(email.message_from_bytes(raw, policy=email.policy.default).get("To", ""))
        )[1]
        with smtplib.SMTP(self.host, self.port, timeout=10) as client:
            client.sendmail(sender, [to], raw)
        return to

    def sent_threads(self) -> list[dict]:
        return [t for t in self.store.threads if t.get("folder") == "sent"]


class TestGatewayRelay(_GatewayCase):
    def setUp(self) -> None:
        super().setUp()
        self.relay_server = _FakeRelay().start()
        self.addCleanup(self.relay_server.stop)
        self.set_env(
            INBOX_OUTBOUND_RELAY=f"127.0.0.1:{self.relay_server.port}",
            INBOX_OUTBOUND_TLS="none",
            INBOX_OUTBOUND_TIMEOUT="5",
        )
        # Rebuild the gateway so it picks the relay up from the environment.
        self.start_gateway()

    def test_external_message_is_relayed_and_marked_sent(self) -> None:
        self.send(_raw_message(subject="Outbound", to="someone@example.org"))
        captured = self.relay_server.captured()
        self.assertEqual(len(captured), 1)
        self.assertIn(b"Subject: Outbound", captured[0]["data"])
        self.assertEqual(captured[0]["rcpt"], ["<someone@example.org>"])

        sent = self.sent_threads()
        self.assertEqual(len(sent), 1)
        delivery = sent[0]["delivery"]
        self.assertEqual(delivery["status"], "sent")
        self.assertFalse(delivery["dkim"])
        self.assertEqual(delivery["relay"], "127.0.0.1")
        self.assertIsNone(delivery["error"])
        self.assertIn("250", delivery["response"])
        self.assertEqual(self.store.outbox, [])

    def test_local_message_is_not_relayed_and_has_no_delivery_state(self) -> None:
        self.send(_raw_message(subject="Internal", to="laptop@dirgha.mail"))
        self.assertEqual(self.relay_server.captured(), [])
        thread = next(t for t in self.store.threads if t.get("subject") == "Internal")
        self.assertEqual(thread.get("folder"), "inbox")
        self.assertNotIn("delivery", thread)
        self.assertEqual(self.store.outbox, [])

    def test_envelope_sender_override(self) -> None:
        self.set_env(INBOX_OUTBOUND_FROM="bounce@dirgha.mail")
        self.start_gateway()
        self.send(_raw_message(subject="Override", sender="human@dirgha.mail"))
        self.assertEqual(
            self.relay_server.captured()[0]["mail_from"], "<bounce@dirgha.mail>"
        )

    def test_down_relay_queues_then_flushes_when_it_returns(self) -> None:
        # Point the gateway at a closed port, send, then bring the relay up on
        # exactly that port and flush: the queued message is delivered.
        self.relay_server.stop()
        dead_port = _closed_port()
        self.set_env(
            INBOX_OUTBOUND_RELAY=f"127.0.0.1:{dead_port}",
            INBOX_OUTBOUND_TLS="none",
            INBOX_OUTBOUND_TIMEOUT="2",
        )
        self.start_gateway()
        self.send(_raw_message(subject="Queued please", to="someone@example.org"))

        sent = self.sent_threads()
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["delivery"]["status"], "queued")
        self.assertTrue(sent[0]["delivery"]["error"])
        self.assertEqual(len(self.store.outbox), 1)
        entry = self.store.outbox[0]
        self.assertEqual(entry["thread_id"], sent[0]["id"])
        self.assertEqual(entry["to"], ["someone@example.org"])

        relay = _FakeRelay(port=dead_port).start()
        self.addCleanup(relay.stop)
        summary = flush_outbox(self.store)
        self.assertEqual(summary["attempted"], 1)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(summary["remaining"], 0)
        self.assertEqual(len(relay.captured()), 1)
        self.assertIn(b"Subject: Queued please", relay.captured()[0]["data"])
        self.assertEqual(sent[0]["delivery"]["status"], "sent")
        self.assertEqual(self.store.outbox, [])

    def test_dkim_configuration_error_fails_the_send_without_relaying(self) -> None:
        self.set_env(
            INBOX_DKIM_DOMAIN="dirgha.mail",
            INBOX_DKIM_PRIVATE_KEY_FILE=str(Path(tempfile.gettempdir()) / "missing-dkim.pem"),
        )
        self.start_gateway()
        self.send(_raw_message(subject="Unsigned never", to="someone@example.org"))

        self.assertEqual(self.relay_server.captured(), [])
        sent = self.sent_threads()
        self.assertEqual(len(sent), 1)
        delivery = sent[0]["delivery"]
        self.assertEqual(delivery["status"], "failed")
        self.assertIn("DKIM", delivery["response"])
        self.assertTrue(delivery["error"])
        self.assertEqual(self.store.outbox, [])

    def test_signed_relay_message_verifies(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dkim-key-") as tmp:
            key_path = Path(tmp) / "dkim.pem"
            key_path.write_text(TEST_DKIM_PEM, encoding="ascii")
            self.set_env(
                INBOX_DKIM_DOMAIN="dirgha.mail",
                INBOX_DKIM_SELECTOR="sel2026",
                INBOX_DKIM_PRIVATE_KEY_FILE=str(key_path),
            )
            self.start_gateway()
            self.send(_raw_message(subject="Signed outbound", to="someone@example.org"))

            captured = self.relay_server.captured()
            self.assertEqual(len(captured), 1)
            ok, tags = _i_verify(captured[0]["data"], int(TEST_N_HEX, 16), 65537)
            self.assertTrue(ok, tags)
            self.assertEqual(tags["d"], "dirgha.mail")
            self.assertEqual(tags["s"], "sel2026")
            sent = self.sent_threads()
            self.assertTrue(sent[0]["delivery"]["dkim"])
            self.assertEqual(sent[0]["delivery"]["status"], "sent")


class TestOutboxPersistence(_EnvCase):
    def test_flush_without_relay_is_a_noop(self) -> None:
        store = InboxStore()
        summary = flush_outbox(store)
        self.assertEqual(summary["attempted"], 0)
        self.assertEqual(summary["remaining"], 0)

    def test_queued_entry_survives_restart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="inbox-outbox-") as tmp:
            db = str(Path(tmp) / "inbox.db")
            store = InboxStore(db_path=db)
            code, out = store.compose(
                "ops@dirgha.mail", "someone@example.org", "Queued restart", "hi"
            )
            self.assertEqual(code, 200)
            tid = out["thread"]["id"]
            store.set_delivery(
                tid,
                {"status": "queued", "at": "2026-12-21T00:00:00+00:00",
                 "relay": "127.0.0.1", "dkim": False, "error": "down", "response": "down"},
            )
            store.queue_outbound(
                {"thread_id": tid, "message_id": "m-c999", "from": "ops@dirgha.mail",
                 "to": ["someone@example.org"], "at": "2026-12-21T00:00:00+00:00",
                 "error": "down"}
            )
            store.close()

            reopened = InboxStore(db_path=db)
            self.assertEqual(len(reopened.outbox), 1)
            self.assertEqual(reopened.outbox[0]["thread_id"], tid)
            self.assertEqual(reopened.thread(tid)["delivery"]["status"], "queued")
            reopened.dequeue_outbound(tid)
            self.assertEqual(reopened.outbox, [])
            reopened.close()


# ---------------------------------------------------------------------------
# MIME attachments: inbound SMTP, outbound relay, IMAP BODYSTRUCTURE
# ---------------------------------------------------------------------------

PDF_BYTES = b"%PDF-1.4\n" + bytes(range(256)) * 48  # ~12 KB of binary


def _multipart_message(
    subject: str = "Payload report",
    sender: str = "ops@dirgha.mail",
    to: str = "laptop@dirgha.mail",
    body: str = "Report attached.",
    filename: str = "report.pdf",
    payload: bytes = PDF_BYTES,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    msg.add_attachment(
        payload, maintype="application", subtype="octet-stream", filename=filename
    )
    return msg


class ToBytesMixin:
    @staticmethod
    def wire(msg: EmailMessage) -> bytes:
        return msg.as_bytes(policy=email.policy.SMTP)


class TestMimeInbound(_GatewayCase, ToBytesMixin):
    def test_multipart_smtp_data_stores_attachment_and_body(self) -> None:
        raw = self.wire(_multipart_message())
        self.send(raw, rcpt="laptop@dirgha.mail")

        thread = next(t for t in self.store.threads if t.get("subject") == "Payload report")
        self.assertEqual(thread.get("folder"), "inbox")
        message = thread["messages"][-1]
        self.assertIn("Report attached.", message["human_markdown"])
        attachments = message["attachments"]
        self.assertEqual(len(attachments), 1)
        meta = attachments[0]
        self.assertEqual(meta["filename"], "report.pdf")
        self.assertEqual(meta["mime"], "application/octet-stream")
        self.assertEqual(meta["size"], len(PDF_BYTES))
        self.assertEqual(meta["hash"], hashlib.sha256(PDF_BYTES).hexdigest())
        self.assertEqual(self.store.get_attachment_bytes(meta["hash"]), PDF_BYTES)
        self.assertIsNone(self.store.get_attachment_bytes("0" * 64))

    def test_plain_text_message_still_has_no_attachments(self) -> None:
        self.send(_raw_message(subject="Plain inbound", to="laptop@dirgha.mail"))
        thread = next(t for t in self.store.threads if t.get("subject") == "Plain inbound")
        self.assertEqual(thread["messages"][-1]["attachments"], [])


class TestMimeRendering(_GatewayCase, ToBytesMixin):
    def test_render_without_attachments_is_plain_text(self) -> None:
        self.send(_raw_message(subject="Plain render", to="laptop@dirgha.mail"))
        thread = next(t for t in self.store.threads if t.get("subject") == "Plain render")
        entry = {
            "thread": thread,
            "msg": thread["messages"][-1],
            "uid": thread["messages"][-1].get("uid", 1),
        }
        rendered = render_message(entry["thread"], entry["msg"], self.store)
        self.assertFalse(rendered.multipart)
        self.assertNotIn(b"multipart", rendered.raw)
        self.assertIn(b"Content-Type: text/plain; charset=utf-8", rendered.raw)

    def test_render_with_attachment_is_multipart_mixed(self) -> None:
        self.send(self.wire(_multipart_message()), rcpt="laptop@dirgha.mail")
        thread = next(t for t in self.store.threads if t.get("subject") == "Payload report")
        message = thread["messages"][-1]
        rendered = render_message(thread, message, self.store)
        self.assertTrue(rendered.multipart)
        self.assertEqual(len(rendered.parts), 2)
        self.assertIn(b'multipart/mixed; boundary="', rendered.raw)
        self.assertIn(b'Content-Disposition: attachment; filename="report.pdf"', rendered.raw)

        parsed = email.message_from_bytes(rendered.raw, policy=email.policy.default)
        self.assertTrue(parsed.is_multipart())
        attachments = list(parsed.iter_attachments())
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0].get_payload(decode=True), PDF_BYTES)
        self.assertEqual(attachments[0].get_filename(), "report.pdf")
        # Body text part survives unchanged.
        body = parsed.get_body(preferencelist=("plain",)).get_content()
        self.assertIn("Report attached.", body)


class TestImapMultipart(_EnvCase, ToBytesMixin):
    def setUp(self) -> None:
        super().setUp()
        self.store = InboxStore()
        passwords = AppPasswordStore(iterations=1000)
        _record, self.secret = passwords.create("laptop@dirgha.mail")
        self.auth = MailAuth(passwords)
        self.smtp = SMTPGateway(
            self.store, "127.0.0.1", 0, tls=TLSConfig(mode="none"), allow_cleartext=True
        )
        self.smtp_host, self.smtp_port = self.smtp.start()
        self.addCleanup(self.smtp.stop)
        self.imap = IMAPGateway(
            self.store, "127.0.0.1", 0,
            tls=TLSConfig(mode="none"), auth=self.auth, allow_cleartext=True,
        )
        self.imap_host, self.imap_port = self.imap.start()
        self.addCleanup(self.imap.stop)

    def _deliver(self) -> int:
        raw = self.wire(_multipart_message(subject="IMAP payload"))
        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as client:
            client.sendmail("ops@dirgha.mail", ["laptop@dirgha.mail"], raw)
        thread = next(t for t in self.store.threads if t.get("subject") == "IMAP payload")
        return int(thread["messages"][-1]["uid"])

    def _client(self) -> imaplib.IMAP4:
        client = imaplib.IMAP4(self.imap_host, self.imap_port)
        client.login("laptop@dirgha.mail", self.secret)
        self.addCleanup(self._logout, client)
        return client

    @staticmethod
    def _logout(client: imaplib.IMAP4) -> None:
        try:
            client.logout()
        except Exception:
            pass

    def test_bodystructure_reports_multipart_with_filename(self) -> None:
        uid = self._deliver()
        client = self._client()
        client.select("INBOX")
        typ, data = client.uid("fetch", str(uid), "(BODYSTRUCTURE)")
        self.assertEqual(typ, "OK")
        info = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertIn(b'"TEXT" "PLAIN" ("CHARSET" "UTF-8")', info)
        self.assertIn(b'"APPLICATION" "OCTET-STREAM" ("NAME" "report.pdf")', info)
        self.assertIn(b'"BASE64"', info)
        self.assertIn(b'"MIXED"', info)
        # Exactly two child parts: one TEXT, one APPLICATION.
        self.assertEqual(info.count(b'"TEXT"'), 1)
        self.assertEqual(info.count(b'"APPLICATION"'), 1)

    def test_single_part_bodystructure_unchanged(self) -> None:
        client = self._client()
        client.select("INBOX")
        typ, data = client.uid("fetch", "1", "(BODYSTRUCTURE)")
        self.assertEqual(typ, "OK")
        info = b" ".join(part for part in data if isinstance(part, bytes))
        self.assertRegex(info, rb'BODYSTRUCTURE \("TEXT" "PLAIN" \("CHARSET" "UTF-8"\) NIL NIL "7BIT" \d+ \d+\)')

    def test_body_full_contains_boundary_and_base64_attachment(self) -> None:
        uid = self._deliver()
        client = self._client()
        client.select("INBOX")
        typ, data = client.uid("fetch", str(uid), "(BODY.PEEK[])")
        self.assertEqual(typ, "OK")
        literal = next(part[1] for part in data if isinstance(part, tuple))
        self.assertIn(b"multipart/mixed; boundary=", literal)
        boundary = re.search(rb'boundary="([^"]+)"', literal).group(1)
        self.assertIn(b"--" + boundary + b"--\r\n", literal)
        self.assertIn(b'Content-Disposition: attachment; filename="report.pdf"', literal)
        parsed = email.message_from_bytes(literal, policy=email.policy.default)
        attachment = list(parsed.iter_attachments())[0]
        self.assertEqual(attachment.get_payload(decode=True), PDF_BYTES)

    def test_numbered_part_fetch_returns_the_attachment(self) -> None:
        uid = self._deliver()
        client = self._client()
        client.select("INBOX")
        typ, data = client.uid("fetch", str(uid), "(BODY.PEEK[2])")
        self.assertEqual(typ, "OK")
        literal = next(part[1] for part in data if isinstance(part, tuple))
        parsed = email.message_from_bytes(literal, policy=email.policy.default)
        self.assertEqual(parsed.get_payload(decode=True), PDF_BYTES)
        self.assertEqual(parsed.get_content_type(), "application/octet-stream")

        typ, data = client.uid("fetch", str(uid), "(BODY.PEEK[1])")
        literal = next(part[1] for part in data if isinstance(part, tuple))
        self.assertIn(b"Report attached.", literal)


class TestOutboundAttachmentRelay(_EnvCase):
    def test_composed_attachment_is_relayed_as_signed_multipart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dkim-key-") as tmp:
            key_path = Path(tmp) / "dkim.pem"
            key_path.write_text(TEST_DKIM_PEM, encoding="ascii")
            self.set_env(INBOX_DKIM_DOMAIN="dirgha.mail",
                         INBOX_DKIM_PRIVATE_KEY_FILE=str(key_path))
            relay_server = _FakeRelay().start()
            self.addCleanup(relay_server.stop)
            relay = OutboundRelay(
                host="127.0.0.1", port=relay_server.port, security="none", timeout=5
            )

            store = InboxStore()
            code, meta = store.store_attachment(
                "invoice.pdf", "application/pdf", PDF_BYTES
            )
            self.assertEqual(code, 200)
            code, out = store.compose(
                "laptop@dirgha.mail", "billing@example.org", "Invoice",
                "Please find the invoice attached.", attachments=[meta["hash"]],
            )
            self.assertEqual(code, 200)
            thread = next(t for t in store.threads if t["id"] == out["thread"]["id"])
            message = thread["messages"][-1]
            delivery = deliver_outbound(
                store, thread, message, relay, recipients=["billing@example.org"]
            )
            self.assertEqual(delivery["status"], "sent")
            self.assertTrue(delivery["dkim"])

            captured = relay_server.captured()
            self.assertEqual(len(captured), 1)
            raw = captured[0]["data"]
            self.assertIn(b"multipart/mixed", raw)
            ok, tags = _i_verify(raw, int(TEST_N_HEX, 16), 65537)
            self.assertTrue(ok, tags)
            self.assertEqual(tags["d"], "dirgha.mail")

            parsed = email.message_from_bytes(raw, policy=email.policy.default)
            attachment = list(parsed.iter_attachments())[0]
            self.assertEqual(attachment.get_filename(), "invoice.pdf")
            self.assertEqual(attachment.get_payload(decode=True), PDF_BYTES)
            # The signed bytes are exactly the relayed bytes.
            self.assertTrue(raw.startswith(b"DKIM-Signature: v=1;"))
            self.assertEqual(store.get_attachment_bytes(meta["hash"]), PDF_BYTES)


class TestRsaHelpers(unittest.TestCase):
    def test_sign_and_reference_verify_roundtrip(self) -> None:
        from inbox.outbound import rsa_sign_digest, rsa_verify_digest

        key = parse_rsa_private_key(TEST_DKIM_PEM)
        digest = hashlib.sha256(b"payload").digest()
        signature = rsa_sign_digest(digest, key)
        self.assertEqual(len(signature), 128)
        self.assertTrue(rsa_verify_digest(digest, signature, key.n, key.e))
        self.assertFalse(rsa_verify_digest(hashlib.sha256(b"other").digest(), signature, key.n, key.e))
        self.assertFalse(rsa_verify_digest(digest, signature[:-1], key.n, key.e))

    def test_rsa_key_dataclass_reports_size(self) -> None:
        key = RsaPrivateKey(n=int(TEST_N_HEX, 16), e=65537, d=3)
        self.assertEqual(key.size_bytes, 128)


class TestDeliveryTiming(unittest.TestCase):
    def test_delivery_record_is_iso8601_utc(self) -> None:
        from inbox.outbound import _utc_now

        stamp = _utc_now()
        self.assertRegex(stamp, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$")
        parsed = time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")
        self.assertLessEqual(abs(time.mktime(parsed) - time.time()), 86400)


if __name__ == "__main__":
    unittest.main()
