"""Outbound SMTP relay, DKIM signing, MIME rendering and the persisted outbox.

Everything here is stdlib-only and opt-in. With no relay configured the Inbox
keeps its historical local-only behaviour: an external message is written to
the Sent folder and nothing leaves the machine.

Configuration (all read from the environment, never hardcoded)
-------------------------------------------------------------
``INBOX_OUTBOUND_RELAY``        ``host:port`` of a submission relay. Unset means
                                local-only. This is the only switch that turns
                                relaying on.
``INBOX_OUTBOUND_USER``         SMTP AUTH username (optional).
``INBOX_OUTBOUND_PASS``         SMTP AUTH password (optional).
``INBOX_OUTBOUND_TLS``          ``starttls`` (default), ``ssl`` or ``none``.
``INBOX_OUTBOUND_TIMEOUT``      socket timeout in seconds (default ``10``).
``INBOX_OUTBOUND_FROM``         optional envelope sender override.
``INBOX_DKIM_DOMAIN``           signing domain, e.g. ``dirgha.mail``.
``INBOX_DKIM_SELECTOR``         DNS selector, default ``mail``.
``INBOX_DKIM_PRIVATE_KEY_FILE`` PEM RSA private key (PKCS#1 or PKCS#8).

DKIM
----
``DkimSigner`` implements RSASSA-PKCS1-v1_5 with SHA-256 in pure Python big
integers: the PEM is base64-decoded, the DER is walked far enough to pull
``n``/``e``/``d`` out of an ``RSAPrivateKey`` structure (bare PKCS#1 or wrapped
in a PKCS#8 ``PrivateKeyInfo``), the SHA-256 ``DigestInfo`` is padded to the
modulus length and signed with ``pow(m, d, n)``. Headers are canonicalised with
the RFC 6376 *relaxed* algorithm on both sides (``c=relaxed/relaxed``); signing
covers ``from:to:subject:date:message-id`` in that order, the ``DKIM-Signature``
field itself is hashed with an empty ``b=`` tag and no ``l=`` length tag is
emitted.

A DKIM configuration error (missing/unreadable/malformed key) never silently
sends unsigned mail: the delivery is recorded as ``failed`` with the error text
so the operator sees it.

Delivery state
--------------
``thread["delivery"]`` carries the last attempt::

    {"status": "sent"|"failed"|"queued", "at": <iso8601 UTC>,
     "relay": "<host>", "dkim": true|false, "error": null|"<text>",
     "response": "<text>"}

A transient relay failure stores the message in Sent as ``queued`` and appends
an entry to the persisted ``store.outbox`` list. :func:`flush_outbox` retries
every queued entry and flips it to ``sent`` when the relay comes back.

MIME
----
:func:`render_message` is the single renderer behind IMAP ``RFC822`` /
``BODY[]``, the relay upload and the Sent copy, so what is signed, what is
relayed and what the client reads cannot drift. Messages without attachments
render byte-for-byte as before (single-part ``text/plain``); messages with
attachment blobs render ``multipart/mixed`` with a base64 attachment part.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import os
import re
import smtplib
import ssl
import time
from dataclasses import dataclass, field
from email.utils import formatdate
from pathlib import Path
from typing import Any

from .attachments import sanitise_filename, sanitise_mime

#: Headers covered by the signature, signed in this order (RFC 6376 ``h=``).
DEFAULT_SIGNED_HEADERS: tuple[str, ...] = ("from", "to", "subject", "date", "message-id")

#: ``DigestInfo`` DER prefix for SHA-256 (RFC 8017 §9.2, note 1).
SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

_UNSET = object()


class DkimConfigError(RuntimeError):
    """Raised when DKIM is configured but the key material cannot be used."""


# ---------------------------------------------------------------------------
# Small env helpers
# ---------------------------------------------------------------------------


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None
    if value <= 0:
        raise ValueError(f"{name} must be positive, got {value}")
    return value


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Relay
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OutboundRelay:
    """An SMTP submission relay (``smtplib``), configured from the environment."""

    host: str
    port: int
    security: str = "starttls"
    username: str = ""
    password: str = ""
    timeout: int = 10
    envelope_from: str = ""

    # ---- construction ----------------------------------------------------
    @classmethod
    def from_env(cls) -> "OutboundRelay | None":
        """Relay from ``INBOX_OUTBOUND_*``; ``None`` when no relay is configured."""
        spec = _env("INBOX_OUTBOUND_RELAY")
        if not spec:
            return None
        host, sep, port_text = spec.rpartition(":")
        if not sep or not host or not port_text.isdigit():
            raise ValueError(
                f"INBOX_OUTBOUND_RELAY must be host:port, got {spec!r}"
            )
        security = (_env("INBOX_OUTBOUND_TLS") or "starttls").lower()
        if security not in ("starttls", "ssl", "none"):
            raise ValueError(
                f"INBOX_OUTBOUND_TLS must be starttls, ssl or none, got {security!r}"
            )
        return cls(
            host=host.strip(),
            port=int(port_text),
            security=security,
            username=_env("INBOX_OUTBOUND_USER"),
            password=os.environ.get("INBOX_OUTBOUND_PASS") or "",
            timeout=_env_int("INBOX_OUTBOUND_TIMEOUT", 10),
            envelope_from=_env("INBOX_OUTBOUND_FROM"),
        )

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"

    # ---- sending ---------------------------------------------------------
    def send(
        self,
        message_bytes: bytes,
        envelope_from: str,
        recipients: list[str],
    ) -> tuple[bool, str]:
        """Deliver one message. Returns ``(ok, response_text)``; never raises."""
        rcpts = [r.strip() for r in recipients if r and r.strip()]
        if not rcpts:
            return False, "no recipients"
        sender = (envelope_from or self.envelope_from or "").strip()
        if not sender:
            return False, "no envelope sender"
        client: smtplib.SMTP | None = None
        try:
            if self.security == "ssl":
                client = smtplib.SMTP_SSL(
                    self.host, self.port, timeout=self.timeout,
                    context=ssl.create_default_context(),
                )
            else:
                client = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
            client.ehlo_or_helo_if_needed()
            if self.security == "starttls":
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
            if self.username:
                client.login(self.username, self.password)
            code, resp = client.mail(sender)
            if code != 250:
                return False, f"MAIL FROM refused: {code} {_text(resp)}"
            accepted: list[str] = []
            for rcpt in rcpts:
                rcode, rresp = client.rcpt(rcpt)
                if rcode in (250, 251):
                    accepted.append(rcpt)
                elif rcode in (421, 450, 451, 452):
                    # Transient recipient failure: keep the message queued.
                    return False, f"RCPT TO {rcpt} deferred: {rcode} {_text(rresp)}"
                else:
                    return False, f"RCPT TO {rcpt} refused: {rcode} {_text(rresp)}"
            code, resp = client.data(message_bytes)
            ok = 200 <= int(code) < 300
            return ok, f"{int(code)} {_text(resp)}"
        except (smtplib.SMTPException, ssl.SSLError, OSError, ValueError) as exc:
            return False, f"{type(exc).__name__}: {exc}"
        finally:
            if client is not None:
                try:
                    client.quit()
                except (smtplib.SMTPException, OSError):
                    try:
                        client.close()
                    except (smtplib.SMTPException, OSError):
                        pass


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value or "")


# ---------------------------------------------------------------------------
# RSA (RSASSA-PKCS1-v1_5, SHA-256) — pure Python, no dependencies
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RsaPrivateKey:
    """Just enough of an RSA key to sign: modulus, public/private exponent."""

    n: int
    e: int
    d: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


def _der_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one DER TLV at ``pos``; returns ``(tag, value, next_pos)``."""
    if pos + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[pos]
    pos += 1
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return tag, data[pos:end], end


def _der_int(value: bytes) -> int:
    raw = value.lstrip(b"\x00") or b"\x00"
    return int.from_bytes(raw, "big", signed=False)


def _pkcs1_from_der(der: bytes) -> RsaPrivateKey:
    tag, seq, _end = _der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("RSA private key is not a DER SEQUENCE")
    pos = 0
    numbers: list[int] = []
    while pos < len(seq) and len(numbers) < 4:
        child_tag, child, pos = _der_tlv(seq, pos)
        if child_tag != 0x02:
            raise ValueError("unexpected DER element in RSA private key")
        numbers.append(_der_int(child))
    if len(numbers) < 4:
        raise ValueError("RSA private key is missing n/e/d")
    _version, n, e, d = numbers[:4]
    if n <= 0 or e <= 0 or d <= 0:
        raise ValueError("RSA private key has a non-positive integer")
    return RsaPrivateKey(n=n, e=e, d=d)


def parse_rsa_private_key(pem: str) -> RsaPrivateKey:
    """Parse a PEM RSA private key (PKCS#1 or unencrypted PKCS#8)."""
    text = (pem or "").strip()
    if not text:
        raise DkimConfigError("DKIM private key is empty")
    if "ENCRYPTED" in text.splitlines()[0].upper():
        raise DkimConfigError("encrypted DKIM private keys are not supported")
    body = "".join(
        line.strip() for line in text.splitlines() if line and not line.startswith("-----")
    )
    if not body:
        raise DkimConfigError("DKIM private key has no base64 body")
    try:
        der = base64.b64decode(body, validate=True)
    except (ValueError, TypeError):
        raise DkimConfigError("DKIM private key is not valid base64") from None
    try:
        tag, seq, _end = _der_tlv(der, 0)
        if tag != 0x30:
            raise ValueError("not a DER SEQUENCE")
        head_tag, _head, _next = _der_tlv(seq, 0)
        if head_tag == 0x02 and "BEGIN RSA PRIVATE KEY" in text:
            return _pkcs1_from_der(der)
        if head_tag == 0x02:
            # PKCS#8 PrivateKeyInfo: version, AlgorithmIdentifier, OCTET STRING.
            pos = 0
            _tag, _version, pos = _der_tlv(seq, pos)
            _tag, _alg, pos = _der_tlv(seq, pos)
            octet_tag, inner, _pos = _der_tlv(seq, pos)
            if octet_tag != 0x04:
                raise ValueError("PKCS#8 key material is not an OCTET STRING")
            return _pkcs1_from_der(inner)
        return _pkcs1_from_der(der)
    except (IndexError, ValueError) as exc:
        raise DkimConfigError(f"unparseable DKIM private key: {exc}") from None


def _emsa_pkcs1_v15(digest: bytes, size: int) -> bytes:
    """EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo (RFC 8017 §9.2)."""
    encoded = SHA256_DIGEST_INFO_PREFIX + digest
    if size < len(encoded) + 11:
        raise ValueError("RSA modulus too small for SHA-256 DigestInfo")
    return b"\x00\x01" + b"\xff" * (size - len(encoded) - 3) + b"\x00" + encoded


def rsa_sign_digest(digest: bytes, key: RsaPrivateKey) -> bytes:
    """RSASSA-PKCS1-v1_5 signature over a 32-byte SHA-256 digest."""
    size = key.size_bytes
    message = int.from_bytes(_emsa_pkcs1_v15(digest, size), "big")
    return pow(message, key.d, key.n).to_bytes(size, "big")


def rsa_verify_digest(digest: bytes, signature: bytes, n: int, e: int) -> bool:
    """Reference verifier (``pow(sig, e, n)``) used by the tests."""
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    recovered = pow(int.from_bytes(signature, "big"), e, n)
    try:
        expected = _emsa_pkcs1_v15(digest, size)
    except ValueError:
        return False
    return recovered.to_bytes(size, "big") == expected


# ---------------------------------------------------------------------------
# DKIM canonicalisation + signing (RFC 6376, relaxed/relaxed)
# ---------------------------------------------------------------------------


def relaxed_header(name: bytes | str, value: bytes) -> bytes:
    """RFC 6376 §3.4.2 relaxed header canonicalisation for one field.

    The name is lower-cased, folds are removed, runs of WSP collapse to one SP,
    WSP around the colon and at the end of the value is dropped.
    """
    raw_name = name.encode("ascii") if isinstance(name, str) else name
    unfolded = value.replace(b"\r\n", b"").replace(b"\n", b"")
    collapsed = re.sub(rb"[ \t]+", b" ", unfolded).strip(b" \t")
    return raw_name.strip().lower() + b":" + collapsed


def relaxed_body(body: bytes) -> bytes:
    """RFC 6376 §3.4.4 relaxed body canonicalisation.

    WSP runs inside a line collapse to one SP, trailing WSP is dropped, empty
    lines at the end of the body are removed, and a non-empty body gains a
    final CRLF. An empty body canonicalises to zero octets.
    """
    normalised = body.replace(b"\r\n", b"\n")
    lines: list[bytes] = []
    for line in normalised.split(b"\n"):
        line = re.sub(rb"[ \t]+", b" ", line)
        lines.append(line.rstrip(b" "))
    while lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return b""
    return b"\r\n".join(lines) + b"\r\n"


def split_headers(raw: bytes) -> tuple[list[tuple[bytes, bytes]], bytes]:
    """Split raw RFC 5322 bytes into ``[(name, raw value), ...]`` and the body."""
    head, _sep, body = raw.partition(b"\r\n\r\n")
    fields: list[tuple[bytes, bytes]] = []
    name: bytes | None = None
    value: list[bytes] = []
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and name is not None:
            value.append(line)  # continuation of the current field
            continue
        if name is not None:
            fields.append((name, b"\r\n".join(value)))
        name, value = None, []
        field_name, colon, first = line.partition(b":")
        if not colon:
            continue  # malformed header line: ignore rather than sign it
        name, value = field_name, [first]
    if name is not None:
        fields.append((name, b"\r\n".join(value)))
    return fields, body


def _b64(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return base64.b64encode(raw).decode("ascii")


@dataclass(frozen=True)
class DkimSigner:
    """Signs an RFC 5322 message with ``a=rsa-sha256; c=relaxed/relaxed``."""

    domain: str
    selector: str
    key: RsaPrivateKey
    signed_headers: tuple[str, ...] = DEFAULT_SIGNED_HEADERS

    @classmethod
    def from_env(cls) -> "DkimSigner | None":
        """Signer from ``INBOX_DKIM_*``; ``None`` when DKIM is not configured."""
        domain = _env("INBOX_DKIM_DOMAIN")
        key_file = _env("INBOX_DKIM_PRIVATE_KEY_FILE")
        if not domain and not key_file:
            return None
        if not domain:
            raise DkimConfigError("INBOX_DKIM_DOMAIN is required for DKIM signing")
        if not key_file:
            raise DkimConfigError("INBOX_DKIM_PRIVATE_KEY_FILE is required for DKIM signing")
        selector = _env("INBOX_DKIM_SELECTOR") or "mail"
        try:
            pem = Path(key_file).read_text(encoding="ascii")
        except OSError as exc:
            raise DkimConfigError(f"cannot read DKIM private key {key_file!r}: {exc}") from None
        return cls(domain=domain, selector=selector, key=parse_rsa_private_key(pem))

    def sign_message(self, raw: bytes) -> bytes:
        """Return ``raw`` with a ``DKIM-Signature`` field prepended."""
        fields, body = split_headers(raw)
        by_name: dict[str, list[bytes]] = {}
        for name, value in fields:
            key = name.strip().lower().decode("ascii", "replace")
            by_name.setdefault(key, []).append(value)
        covered: list[bytes] = []
        h_names: list[str] = []
        for wanted in self.signed_headers:
            for value in by_name.get(wanted, []):
                covered.append(relaxed_header(wanted, value))
                h_names.append(wanted)
        if not h_names:
            raise ValueError("message has none of the headers this signer covers")
        body_hash = _b64(hashlib.sha256(relaxed_body(body)).digest())
        unsigned_value = (
            f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={self.domain}; "
            f"s={self.selector}; t={int(time.time())}; h={':'.join(h_names)}; "
            f"bh={body_hash}; b="
        )
        signature_input = b"".join(covered) + relaxed_header(
            b"DKIM-Signature", unsigned_value.encode("utf-8")
        )
        signature = rsa_sign_digest(hashlib.sha256(signature_input).digest(), self.key)
        header = (
            "DKIM-Signature: " + unsigned_value + base64.b64encode(signature).decode("ascii")
        )
        return header.encode("ascii") + b"\r\n" + raw


def verify_dkim(raw: bytes, *, n: int, e: int) -> tuple[bool, dict[str, str]]:
    """Check the first ``DKIM-Signature`` in ``raw`` (reference verifier)."""
    fields, body = split_headers(raw)
    tags: dict[str, str] = {}
    signature_value: bytes | None = None
    for name, value in fields:
        if name.strip().lower() != b"dkim-signature":
            continue
        signature_value = value
        for part in re.sub(r"\r\n", "", value.decode("ascii", "replace")).split(";"):
            key, _sep, val = part.partition("=")
            if key.strip():
                tags[key.strip()] = val.strip()
        break
    if signature_value is None:
        return False, tags
    covered: list[bytes] = []
    for wanted in (tags.get("h") or "").split(":"):
        if not wanted:
            continue
        for name, value in fields:
            if name.strip().lower() == wanted.encode("ascii").lower():
                covered.append(relaxed_header(name, value))
                break
    unsigned_text = signature_value.decode("ascii", "replace").replace("\r\n", "")
    cut = unsigned_text.rfind("; b=")
    if cut != -1:
        unsigned_text = unsigned_text[:cut] + "; b="
    signature_input = b"".join(covered) + relaxed_header(
        b"DKIM-Signature", unsigned_text.encode("ascii")
    )
    try:
        signature = base64.b64decode(tags.get("b", ""), validate=True)
    except (ValueError, TypeError):
        return False, tags
    ok = rsa_verify_digest(hashlib.sha256(signature_input).digest(), signature, n, e)
    body_ok = tags.get("bh") == _b64(hashlib.sha256(relaxed_body(body)).digest())
    return (ok and body_ok), tags


# ---------------------------------------------------------------------------
# Message rendering (single renderer: IMAP, relay, Sent copy)
# ---------------------------------------------------------------------------


@dataclass
class MimePart:
    """One rendered part, in the shape IMAP BODYSTRUCTURE needs."""

    maintype: str
    subtype: str
    params: dict[str, str]
    encoding: str
    size: int
    lines: int | None = None
    filename: str | None = None


@dataclass
class RenderedMessage:
    """Rendered bytes plus the structure derived while building them."""

    raw: bytes
    parts: list[MimePart] = field(default_factory=list)
    multipart: bool = False
    #: Raw MIME part blocks (headers + payload) for ``BODY[1]``..``BODY[n]``.
    part_raw: list[bytes] = field(default_factory=list)


def _body_text(message: dict[str, Any]) -> str:
    return (message.get("human_markdown") or "").replace("\r\n", "\n").replace("\n", "\r\n")


def _ensure_crlf(text: str) -> bytes:
    return text.encode("utf-8")


def _wrap_base64(data: bytes, width: int = 76) -> bytes:
    encoded = base64.b64encode(data)
    lines = [encoded[i:i + width] for i in range(0, len(encoded), width)]
    return b"\r\n".join(lines)


def _attachment_payloads(
    message: dict[str, Any], store: Any
) -> list[tuple[str, str, bytes]]:
    """``(filename, mime, bytes)`` for every attachment meta with a stored blob."""
    out: list[tuple[str, str, bytes]] = []
    for meta in message.get("attachments") or []:
        if not isinstance(meta, dict):
            continue
        content_hash = str(meta.get("hash") or "")
        if not content_hash:
            continue
        data: bytes | None = None
        if store is not None:
            getter = getattr(store, "get_attachment_bytes", None)
            if getter is not None:
                data = getter(content_hash)
            if data is None:
                attachments = getattr(store, "attachments", None)
                record = attachments.get(content_hash) if attachments is not None else None
                if record is not None:
                    data = record.get("data")
        if not data:
            continue
        filename = sanitise_filename(str(meta.get("filename") or "attachment.bin"))
        mime = sanitise_mime(str(meta.get("mime") or "application/octet-stream"))
        out.append((filename, mime, data))
    return out


def _safe_subject(subject: str) -> str:
    """Unfold a subject so it cannot inject extra headers."""
    return re.sub(r"[\r\n]+", " ", subject or "").strip()


def _message_timestamp(thread: dict[str, Any], message: dict[str, Any]) -> int:
    for raw in (message.get("created_at"), thread.get("created_at")):
        try:
            return int(raw)
        except (TypeError, ValueError):
            continue
    return 0


def render_message(
    thread: dict[str, Any], message: dict[str, Any], store: Any = None
) -> RenderedMessage:
    """Render one thread message as RFC 5322 bytes (multipart when it has files)."""
    from_addr = message.get("from") or thread.get("from") or "unknown@dirgha.mail"
    to_addr = message.get("to") or thread.get("to") or "laptop@dirgha.mail"
    headers = [
        f"From: {from_addr}",
        f"To: {to_addr}",
        f"Subject: {_safe_subject(str(thread.get('subject', '')))}",
        f"Date: {formatdate(_message_timestamp(thread, message), usegmt=True)}",
        f"Message-ID: <{message.get('id', 'msg')}@dirgha.mail>",
    ]
    body_bytes = _ensure_crlf(_body_text(message))
    attachments = _attachment_payloads(message, store)

    if not attachments:
        head = "\r\n".join(
            headers + ["MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"]
        ).encode("utf-8")
        raw = head + b"\r\n\r\n" + body_bytes + b"\r\n"
        return RenderedMessage(
            raw=raw,
            parts=[
                MimePart(
                    maintype="TEXT",
                    subtype="PLAIN",
                    params={"charset": "UTF-8"},
                    encoding="7BIT",
                    size=len(body_bytes) + 2,  # body + the trailing CRLF
                    lines=body_bytes.count(b"\n") + (0 if body_bytes.endswith(b"\n") else 1),
                )
            ],
        )

    boundary = "=_dirgha_" + re.sub(
        r"[^A-Za-z0-9._-]", "_", str(message.get("id") or "msg")
    )
    text_cte = "7bit" if body_bytes.isascii() else "8bit"
    blocks: list[bytes] = []
    parts: list[MimePart] = []

    text_block = (
        b"Content-Type: text/plain; charset=utf-8\r\n"
        + b"Content-Transfer-Encoding: "
        + text_cte.encode("ascii")
        + b"\r\n\r\n"
        + body_bytes
    )
    blocks.append(text_block)
    parts.append(
        MimePart(
            maintype="TEXT",
            subtype="PLAIN",
            params={"charset": "UTF-8"},
            encoding=text_cte.upper(),
            size=len(body_bytes),
            lines=body_bytes.count(b"\n") + (0 if body_bytes.endswith(b"\n") else 1),
        )
    )

    for filename, mime, data in attachments:
        encoded = _wrap_base64(data)
        maintype, _sep, subtype = mime.partition("/")
        block = (
            f'Content-Type: {mime}; name="{filename}"\r\n'
            "Content-Transfer-Encoding: base64\r\n"
            f'Content-Disposition: attachment; filename="{filename}"\r\n'
            "\r\n"
        ).encode("utf-8") + encoded
        blocks.append(block)
        parts.append(
            MimePart(
                maintype=maintype.upper() or "APPLICATION",
                subtype=(subtype or "octet-stream").upper(),
                params={"name": filename},
                encoding="BASE64",
                size=len(encoded),
                filename=filename,
            )
        )

    all_headers = headers + [
        "MIME-Version: 1.0",
        f'Content-Type: multipart/mixed; boundary="{boundary}"',
    ]
    body = b""
    for index, block in enumerate(blocks):
        body += (b"--" if index == 0 else b"\r\n--") + boundary.encode("ascii") + b"\r\n" + block
    body += b"\r\n--" + boundary.encode("ascii") + b"--\r\n"
    raw = "\r\n".join(all_headers).encode("utf-8") + b"\r\n\r\n" + body
    return RenderedMessage(
        raw=raw,
        parts=parts,
        multipart=True,
        part_raw=[block + b"\r\n" for block in blocks],
    )


# ---------------------------------------------------------------------------
# Delivery + persisted outbox
# ---------------------------------------------------------------------------


def _delivery(
    store: Any,
    thread: dict[str, Any],
    *,
    status: str,
    relay: OutboundRelay | None,
    dkim: bool,
    error: str | None,
    response: str,
) -> dict[str, Any]:
    """Build a delivery record and persist it on the thread."""
    record = {
        "status": status,
        "at": _utc_now(),
        "relay": relay.host if relay is not None else None,
        "dkim": bool(dkim),
        "error": error,
        "response": response,
    }
    thread_id = str(thread.get("id") or "")
    if thread_id:
        store.set_delivery(thread_id, record)
    if status == "sent" and thread_id:
        store.dequeue_outbound(thread_id)
    return record


def deliver_outbound(
    store: Any,
    thread: dict[str, Any],
    message: dict[str, Any],
    relay: OutboundRelay,
    *,
    dkim: Any = _UNSET,
    recipients: list[str] | None = None,
    envelope_from: str | None = None,
) -> dict[str, Any]:
    """Render (optionally sign) and relay one message; record the outcome.

    ``dkim`` is a :class:`DkimSigner`, ``None`` for unsigned mail, or omitted to
    resolve ``INBOX_DKIM_*`` here. A DKIM configuration error fails the attempt
    (status ``failed``) instead of silently sending unsigned mail.
    """
    if dkim is _UNSET:
        try:
            dkim = DkimSigner.from_env()
        except (DkimConfigError, ValueError) as exc:
            return _delivery(
                store, thread,
                status="failed", relay=relay, dkim=False,
                error=str(exc), response="DKIM configuration error: send aborted",
            )
    try:
        raw = render_message(thread, message, store).raw
        if dkim is not None:
            raw = dkim.sign_message(raw)
    except Exception as exc:  # noqa: BLE001 - rendering/signing failure is a delivery result
        return _delivery(
            store, thread,
            status="failed", relay=relay, dkim=dkim is not None,
            error=f"{type(exc).__name__}: {exc}", response="render/sign failed",
        )
    rcpts = [r for r in (recipients or []) if r] or [
        str(message.get("to") or thread.get("to") or "")
    ]
    sender = (
        (envelope_from or "").strip()
        or relay.envelope_from
        or str(message.get("from") or thread.get("from") or "")
    )
    ok, response = relay.send(raw, sender, rcpts)
    record = _delivery(
        store, thread,
        status="sent" if ok else "queued",
        relay=relay,
        dkim=dkim is not None,
        error=None if ok else response,
        response=response,
    )
    if not ok:
        thread_id = str(thread.get("id") or "")
        store.queue_outbound(
            {
                "thread_id": thread_id,
                "message_id": str(message.get("id") or ""),
                "from": sender,
                "to": list(rcpts),
                "at": record["at"],
                "error": response,
            }
        )
    return record


def flush_outbox(
    store: Any,
    relay: OutboundRelay | None = None,
    *,
    dkim: Any = _UNSET,
) -> dict[str, Any]:
    """Retry every queued outbound entry; returns a small summary."""
    if relay is None:
        relay = OutboundRelay.from_env()
    if relay is None:
        return {"attempted": 0, "sent": 0, "failed": 0, "remaining": len(store.outbox)}
    sent = failed = 0
    results: list[dict[str, Any]] = []
    for entry in list(getattr(store, "outbox", [])):
        thread_id = str(entry.get("thread_id") or "")
        thread = next((t for t in list(store.threads) if str(t.get("id")) == thread_id), None)
        if thread is None:
            store.dequeue_outbound(thread_id)
            continue
        message_id = str(entry.get("message_id") or "")
        message = next(
            (
                m for m in (thread.get("messages") or [])
                if str(m.get("id")) == message_id
            ),
            (thread.get("messages") or [None])[-1],
        )
        if message is None:
            store.dequeue_outbound(thread_id)
            continue
        record = deliver_outbound(
            store, thread, message, relay,
            dkim=dkim,
            recipients=list(entry.get("to") or []),
            envelope_from=str(entry.get("from") or ""),
        )
        results.append(record)
        if record["status"] == "sent":
            sent += 1
        else:
            failed += 1
    return {
        "attempted": len(results),
        "sent": sent,
        "failed": failed,
        "remaining": len(getattr(store, "outbox", [])),
        "results": results,
    }
