"""Inbound legacy-mail authentication: SPF, DKIM verification and DMARC alignment.

Everything here is stdlib-only and offline-testable: every DNS lookup goes
through :func:`dns_txt`, whose ``resolver`` argument can be replaced by a plain
callable (the tests pass a dict lookup), so no test touches the network.

Configuration (environment, never hardcoded)
--------------------------------------------
``INBOX_DNS_RESOLVER``          Resolver IP(s) for real DNS, comma or space
                                separated (default ``1.1.1.1`` then ``8.8.8.8``).
``INBOX_INBOUND_VERIFY``        Read by :mod:`inbox.mailgw`; ``1`` turns inbound
                                authentication on for SMTP delivery (default off).
``INBOX_INBOUND_STRICT``        ``1`` quarantines unauthenticated *legacy* mail
                                that has no DMARC policy at all (default off).
``INBOX_VERIFIED_SENDER_DOMAINS`` Optional comma list of domains whose mail is
                                not treated as "legacy" (did:key / MIMP peers).

DNS
---
:func:`build_query` / :func:`parse_txt_response` implement the TXT subset of
RFC 1035 wire format (name compression honoured on read, EDNS0 unused). UDP is
the transport; a truncated (TC) answer is retried over TCP so a large TXT set
still resolves. NXDOMAIN and NODATA both mean "no record"; SERVFAIL, timeouts
and malformed packets raise :class:`DnsTempError` (mapped to ``temperror``).

DKIM
----
``c=relaxed/relaxed``, ``relaxed/simple`` and ``simple/simple`` are supported
(the canonicalisation helpers are the same ones :mod:`inbox.outbound` signs
with, so signing and verification cannot drift). The RSA public key is fetched
from ``<selector>._domainkey.<domain>`` (``v=DKIM1; k=rsa; p=<base64>``) and
parsed with a small ASN.1 walk that accepts both the SubjectPublicKeyInfo DER
that real DNS publishes and a bare PKCS#1 ``RSAPublicKey``. Verification is
``pow(sig, e, n)`` compared against the padded SHA-256 ``DigestInfo``; there is
no dependency on ``cryptography`` or ``openssl``.

SPF / DMARC
-----------
SPF is an RFC 7208 subset: ``all``, ``ip4:``, ``ip6:``, ``include:`` (recursion
depth <= 5) and ``redirect=`` are evaluated; ``a``, ``mx``, ``ptr`` and
``exists`` are knowingly not evaluated (documented caveat: they never match, so
a sender authorised only by an ``a``/``mx`` mechanism resolves ``neutral``).
DMARC is policy evaluation only: ``p=``, ``sp=``, ``adkim=``, ``aspf=`` and
``pct=`` are parsed; alignment is relaxed (organisational domain approximated as
the last two labels, no public-suffix list) unless ``adkim``/``aspf`` say strict.

Policy
------
:func:`verify_inbound` returns one dict with per-mechanism results and a single
``verdict`` (``pass``/``fail``/``none``). :func:`quarantine_decision` turns that
plus the DMARC policy into ``"quarantine"`` or ``"accept"``: authenticated mail
and DMARC-monitored failure (``p=none``) is accepted, a hard failure under
``p=reject``/``p=quarantine`` is quarantined, and unauthenticated *legacy* mail
is quarantined only when ``INBOX_INBOUND_STRICT=1``.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import random
import re
import socket
import struct
import time
from email.utils import parseaddr
from typing import Any, Callable

from .outbound import (
    relaxed_body,
    relaxed_header,
    rsa_verify_digest,
    split_headers,
)

__all__ = [
    "DnsTempError",
    "DNS_TYPE_TXT",
    "DEFAULT_RESOLVERS",
    "DEFAULT_TIMEOUT",
    "build_query",
    "parse_txt_response",
    "build_response",
    "dns_txt",
    "is_legacy_sender",
    "parse_dkim_signatures",
    "parse_dkim_key",
    "parse_rsa_public_key",
    "dkim_verify",
    "spf_check",
    "dmarc_check",
    "parse_dmarc_record",
    "verify_inbound",
    "quarantine_decision",
]

DNS_TYPE_TXT = 16
DNS_CLASS_IN = 1

#: Used in order until one resolver answers. Overridden by ``INBOX_DNS_RESOLVER``.
DEFAULT_RESOLVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")

#: Default per-lookup timeout (seconds); ``verify_inbound`` divides this over the
#: whole run so one slow resolver cannot stall SMTP delivery.
DEFAULT_TIMEOUT = 3.0

#: Recursive ``include:`` / ``redirect=`` depth cap (RFC 7208 §4.6.4).
MAX_SPF_DEPTH = 5


class DnsTempError(RuntimeError):
    """A DNS lookup failed transiently (timeout, SERVFAIL, malformed packet)."""


# ---------------------------------------------------------------------------
# DNS wire format (TXT subset)
# ---------------------------------------------------------------------------


def _resolvers() -> list[str]:
    """Resolvers from ``INBOX_DNS_RESOLVER`` (comma/space separated) or defaults."""
    raw = (os.environ.get("INBOX_DNS_RESOLVER") or "").strip()
    if not raw:
        return list(DEFAULT_RESOLVERS)
    out = [part for part in re.split(r"[,\s]+", raw) if part]
    return out or list(DEFAULT_RESOLVERS)


def encode_name(name: str) -> bytes:
    """Encode a domain as DNS labels (IDNA for non-ASCII), root-terminated."""
    labels = [label for label in (name or "").strip().rstrip(".").split(".") if label]
    if not labels:
        raise DnsTempError("empty DNS name")
    out = b""
    for label in labels:
        try:
            raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        except UnicodeError as exc:  # pragma: no cover - exotic input
            raise DnsTempError(f"unencodable DNS label {label!r}: {exc}") from None
        if len(raw) > 63:
            raise DnsTempError(f"DNS label too long: {label!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: int = DNS_TYPE_TXT, txid: int | None = None) -> tuple[int, bytes]:
    """Build a recursion-desired query; returns ``(txid, packet)``."""
    if txid is None:
        txid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return txid, header + encode_name(name) + struct.pack("!HH", qtype, DNS_CLASS_IN)


def _read_name(data: bytes, pos: int) -> tuple[str, int]:
    """Read a (possibly compressed) domain name; returns ``(name, next_pos)``."""
    labels: list[str] = []
    end: int | None = None
    jumps = 0
    while True:
        if pos >= len(data):
            raise DnsTempError("truncated DNS name")
        length = data[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise DnsTempError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if end is None:
                end = pos + 2
            jumps += 1
            if jumps > 16 or pointer >= len(data):
                raise DnsTempError("invalid DNS compression pointer")
            pos = pointer
            continue
        if length == 0:
            return ".".join(labels), (end if end is not None else pos + 1)
        if length > 63:
            raise DnsTempError("invalid DNS label length")
        pos += 1
        labels.append(data[pos:pos + length].decode("ascii", "replace"))
        if len(labels) > 64:
            raise DnsTempError("DNS name too long")
        pos += length


def parse_txt_response(data: bytes, txid: int | None = None) -> tuple[int, list[str], bool]:
    """Parse a DNS answer; returns ``(rcode, txt_records, truncated)``.

    Each TXT record is the concatenation of its character-strings (RFC 7208
    §3.3 / DKIM ``p=`` keys are frequently split across several strings).
    """
    if len(data) < 12:
        raise DnsTempError("short DNS response")
    rid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if txid is not None and rid != txid:
        raise DnsTempError("DNS response id mismatch")
    if not flags & 0x8000:
        raise DnsTempError("DNS response is not an answer")
    rcode = flags & 0x000F
    truncated = bool(flags & 0x0200)
    pos = 12
    for _ in range(qdcount):
        _name, pos = _read_name(data, pos)
        pos += 4  # qtype + qclass
    records: list[str] = []
    for _ in range(ancount):
        _name, pos = _read_name(data, pos)
        if pos + 10 > len(data):
            raise DnsTempError("truncated DNS resource record")
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlength]
        pos += rdlength
        if len(rdata) != rdlength:
            raise DnsTempError("truncated DNS rdata")
        if rtype != DNS_TYPE_TXT or rclass != DNS_CLASS_IN:
            continue
        chunks: list[bytes] = []
        i = 0
        while i < len(rdata):
            size = rdata[i]
            i += 1
            chunks.append(rdata[i:i + size])
            i += size
        records.append(b"".join(chunks).decode("utf-8", "replace"))
    return rcode, records, truncated


def _encode_txt(value: str) -> bytes:
    raw = value.encode("utf-8")
    if not raw:
        return b"\x00"
    chunks = [raw[i:i + 255] for i in range(0, len(raw), 255)]
    return b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)


def build_response(
    name: str,
    records: list[str],
    *,
    txid: int = 0,
    rcode: int = 0,
    qtype: int = DNS_TYPE_TXT,
) -> bytes:
    """Encode a TXT answer.

    The symmetric counterpart of :func:`parse_txt_response`: used by the
    round-trip unit test and usable by a stub DNS server, so the encoder and
    decoder are proven against each other rather than against a hardcoded blob.
    """
    question = encode_name(name) + struct.pack("!HH", qtype, DNS_CLASS_IN)
    answers = b""
    for record in records:
        rdata = _encode_txt(record)
        answers += (
            b"\xc0\x0c"  # pointer to the question name
            + struct.pack("!HHIH", qtype, DNS_CLASS_IN, 60, len(rdata))
            + rdata
        )
    header = struct.pack(
        "!HHHHHH", txid, 0x8180 if rcode == 0 else 0x8180 | rcode, 1, len(records), 0, 0
    )
    return header + question + answers


def _answer_for(rcode: int, records: list[str]) -> list[str]:
    """Map a DNS rcode onto answers: NOERROR/NXDOMAIN are "no record" too."""
    if rcode in (0, 3):
        return records if rcode == 0 else []
    raise DnsTempError(f"DNS rcode {rcode}")


def _txt_udp(server: str, domain: str, timeout: float) -> tuple[list[str], bool]:
    txid, query = build_query(domain, DNS_TYPE_TXT)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(max(0.05, timeout))
        sock.sendto(query, (server, 53))
        data, _addr = sock.recvfrom(65535)
    rcode, records, truncated = parse_txt_response(data, txid)
    return _answer_for(rcode, records), truncated


def _txt_tcp(server: str, domain: str, timeout: float) -> list[str]:
    """RFC 1035 §4.2.2: retry a truncated answer over TCP (2-byte length prefix)."""
    txid, query = build_query(domain, DNS_TYPE_TXT)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(max(0.05, timeout))
        sock.connect((server, 53))
        sock.sendall(struct.pack("!H", len(query)) + query)
        prefix = _recv_exactly(sock, 2)
        size = struct.unpack("!H", prefix)[0]
        data = _recv_exactly(sock, size)
    rcode, records, _truncated = parse_txt_response(data, txid)
    return _answer_for(rcode, records)


def _recv_exactly(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise DnsTempError("DNS connection closed early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def dns_txt(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT,
    resolver: Callable[[str], Any] | None = None,
) -> list[str]:
    """TXT records for ``domain`` (``[]`` when the name has none).

    ``resolver`` replaces the network entirely: ``resolver(name)`` may return a
    list of strings, a single string or ``None``/``[]``. Tests inject a dict
    lookup; ``resolver=None`` uses UDP to ``INBOX_DNS_RESOLVER`` (then to the
    defaults) with a TCP retry on truncation.
    """
    if resolver is not None:
        answer = resolver(domain)
        if answer is None:
            return []
        if isinstance(answer, str):
            return [answer]
        return [str(item) for item in answer]
    error: DnsTempError | None = None
    for server in _resolvers():
        try:
            records, truncated = _txt_udp(server, domain, timeout)
            if truncated:
                return _txt_tcp(server, domain, timeout)
            return records
        except (DnsTempError, OSError) as exc:
            error = exc if isinstance(exc, DnsTempError) else DnsTempError(f"{server}: {exc}")
    raise error or DnsTempError("no DNS resolver configured")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _bounded_resolver(
    resolver: Callable[[str], Any] | None, budget: float
) -> Callable[[str], Any]:
    """Wrap a resolver with a total time budget and a per-run answer cache."""
    deadline = time.monotonic() + max(0.05, budget)
    cache: dict[str, list[str]] = {}
    errors: dict[str, DnsTempError] = {}

    def lookup(domain: str) -> list[str]:
        key = (domain or "").strip().lower().rstrip(".")
        if key in cache:
            return cache[key]
        if key in errors:
            raise errors[key]
        left = deadline - time.monotonic()
        if left <= 0:
            raise DnsTempError("DNS budget exhausted")
        try:
            answers = dns_txt(key, timeout=min(DEFAULT_TIMEOUT, left), resolver=resolver)
        except DnsTempError as exc:
            errors[key] = exc
            raise
        cache[key] = answers
        return answers

    return lookup


def _domain_of(address: str) -> str:
    """Lower-cased domain part of an addr-spec (``""`` when there is none)."""
    addr = (address or "").strip().strip("<>").strip()
    if "," in addr:  # a bare address list: take the first entry
        addr = addr.split(",", 1)[0].strip()
    _display, parsed = parseaddr(addr)
    addr = (parsed or addr).strip()
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().strip(".").lower()


def _from_header(raw: bytes) -> str:
    """Addr-spec of the RFC 5322 ``From`` field (``""`` when absent/unparsable)."""
    for name, value in split_headers(raw)[0]:
        if name.strip().lower() != b"from":
            continue
        text = value.replace(b"\r\n", b" ").decode("utf-8", "replace")
        _display, addr = parseaddr(text)
        return (addr or "").strip()
    return ""


def _org_domain(domain: str) -> str:
    """Approximate organisational domain: the last two labels.

    A real DMARC check needs the public suffix list; without it ``mail.sub.example.co.uk``
    maps to ``co.uk``, which is more permissive than a strict PSL match. Recorded
    as a caveat rather than hidden.
    """
    labels = [label for label in (domain or "").strip(".").lower().split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else "".join(labels)


def _aligned(left: str, right: str, mode: str) -> bool:
    """DMARC identifier alignment (``s`` strict, anything else relaxed)."""
    a, b = (left or "").strip(".").lower(), (right or "").strip(".").lower()
    if not a or not b:
        return False
    if mode == "s":
        return a == b
    return a == b or _org_domain(a) == _org_domain(b)


def _env_flag(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def is_legacy_sender(from_domain: str, verified_domains: list[str] | None = None) -> bool:
    """True when the From domain is not a verified machine-mail identity.

    A ``*.mimp`` domain is machine mail; ``verified_domains`` (default: the
    comma-separated ``INBOX_VERIFIED_SENDER_DOMAINS`` plus the local set) are
    did:key-verified peers. Everything else is legacy SMTP mail and subject to
    the strict-mode quarantine rule.
    """
    domain = (from_domain or "").strip().strip(".").lower()
    if not domain:
        return True
    if domain == "mimp" or domain.endswith(".mimp"):
        return False
    if verified_domains is None:
        raw = (os.environ.get("INBOX_VERIFIED_SENDER_DOMAINS") or "").strip().lower()
        verified_domains = [part for part in re.split(r"[,\s]+", raw) if part]
    return domain not in {part.strip(".").lower() for part in verified_domains}


# ---------------------------------------------------------------------------
# DKIM verification
# ---------------------------------------------------------------------------


def _der_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one DER TLV; returns ``(tag, value, next_pos)``."""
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


def _der_children(sequence: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(sequence):
        tag, value, pos = _der_tlv(sequence, pos)
        out.append((tag, value))
    return out


def parse_rsa_public_key(data: bytes) -> tuple[int, int]:
    """Return ``(n, e)`` from an RSA public key.

    Accepts the SubjectPublicKeyInfo DER published in DNS
    (``SEQUENCE { AlgorithmIdentifier, BIT STRING { RSAPublicKey } }``), a bare
    PKCS#1 ``RSAPublicKey``, and either of those PEM-wrapped.
    """
    der = (data or b"").strip()
    if not der:
        raise ValueError("empty RSA public key")
    if der.startswith(b"-----"):
        body = b"".join(
            line.strip() for line in der.splitlines()
            if line and not line.startswith(b"-----")
        )
        der = base64.b64decode(body, validate=True)
    tag, body, _end = _der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("RSA public key is not a DER SEQUENCE")
    children = _der_children(body)
    if children and children[0][0] == 0x30:  # SubjectPublicKeyInfo
        if len(children) < 2 or children[1][0] != 0x03:
            raise ValueError("SubjectPublicKeyInfo is missing the BIT STRING")
        bits = children[1][1]
        if not bits or bits[0] != 0:
            raise ValueError("BIT STRING carries unused bits")
        inner_tag, inner, _inner_end = _der_tlv(bits[1:], 0)
        if inner_tag != 0x30:
            raise ValueError("RSA key material is not a SEQUENCE")
        numbers = _der_children(inner)
    else:  # bare PKCS#1 RSAPublicKey
        numbers = children
    if len(numbers) < 2 or numbers[0][0] != 0x02 or numbers[1][0] != 0x02:
        raise ValueError("RSA public key is missing n/e")
    n = int.from_bytes(numbers[0][1].lstrip(b"\x00") or b"\x00", "big")
    e = int.from_bytes(numbers[1][1].lstrip(b"\x00") or b"\x00", "big")
    if n <= 0 or e <= 0:
        raise ValueError("RSA public key has a non-positive integer")
    return n, e


def _signature_tags(value: bytes) -> dict[str, str]:
    """Tag dict from one ``DKIM-Signature`` field value."""
    tags: dict[str, str] = {}
    text = re.sub(r"\r?\n", "", value.decode("latin-1"))
    for part in text.split(";"):
        key, sep, val = part.partition("=")
        if not sep:
            continue
        key = key.strip().lower()
        val = val.strip()
        if key in ("b", "bh"):  # folded base64: whitespace is not payload
            val = re.sub(r"\s+", "", val)
        tags[key] = val
    return tags


def _dkim_fields(raw: bytes) -> list[tuple[dict[str, str], bytes]]:
    """Every ``DKIM-Signature`` field in ``raw`` as ``(tags, raw value)``."""
    return [
        (_signature_tags(value), value)
        for name, value in split_headers(raw)[0]
        if name.strip().lower() == b"dkim-signature"
    ]


def parse_dkim_signatures(raw: bytes) -> list[dict[str, str]]:
    """Every ``DKIM-Signature`` field in ``raw`` as a tag dict (top to bottom)."""
    return [tags for tags, _value in _dkim_fields(raw)]


def parse_dkim_key(record: str) -> tuple[int, int]:
    """``(n, e)`` from a ``v=DKIM1; k=rsa; p=<base64>`` TXT record.

    Raises :class:`ValueError` for a revoked (empty ``p=``) or unsupported key
    and :class:`DnsTempError` for a key that cannot be decoded, so the caller can
    report ``fail`` versus ``temperror`` correctly.
    """
    tags: dict[str, str] = {}
    for part in (record or "").split(";"):
        key, sep, val = part.partition("=")
        if sep:
            tags[key.strip().lower()] = re.sub(r"\s+", "", val)
    if tags.get("v", "DKIM1").upper() not in ("DKIM1",):
        raise ValueError(f"unsupported DKIM key version {tags.get('v')!r}")
    if tags.get("k", "rsa").lower() != "rsa":
        raise ValueError(f"unsupported DKIM key type {tags.get('k')!r}")
    if "p" not in tags:
        raise ValueError("DKIM key record has no p= tag")
    if not tags["p"]:
        raise ValueError("DKIM key is revoked (empty p=)")
    try:
        der = base64.b64decode(tags["p"], validate=True)
    except (ValueError, TypeError):
        raise DnsTempError("DKIM key p= is not valid base64") from None
    try:
        return parse_rsa_public_key(der)
    except (ValueError, IndexError) as exc:
        raise DnsTempError(f"unparseable DKIM public key: {exc}") from None


_B_TAG_RE = re.compile(r"(?:;|^)[ \t\r\n]*b[ \t\r\n]*=", re.IGNORECASE)


def _blank_signature_value(text: str) -> str:
    """Drop the base64 payload of the ``b=`` tag (the signature itself)."""
    match = None
    for match in _B_TAG_RE.finditer(text):
        pass
    if match is None:
        return text
    start = match.end()
    end = text.find(";", start)
    if end < 0:
        end = len(text)
    return text[:start] + text[end:]


def _header_canon(mode: str, name: bytes, value: bytes) -> bytes:
    """Canonicalise one signed header field (``simple`` or ``relaxed``)."""
    if mode == "simple":
        return name + b":" + value + b"\r\n"
    return relaxed_header(name, value)


def _body_canon(mode: str, body: bytes) -> bytes:
    """Canonicalise the body (``simple`` or ``relaxed``)."""
    if mode != "simple":
        return relaxed_body(body)
    trimmed = body
    while trimmed.endswith(b"\r\n\r\n"):
        trimmed = trimmed[:-2]
    if not trimmed:
        return b"\r\n"
    if not trimmed.endswith(b"\r\n"):
        trimmed += b"\r\n"
    return trimmed


def _select_signed_headers(
    fields: list[tuple[bytes, bytes]], names: list[str]
) -> list[tuple[bytes, bytes]]:
    """Pick the fields covered by ``h=`` in signature order.

    RFC 6376 §5.4.2: a name that occurs more than once in ``h=`` consumes the
    *last* unused instance first, so a signed ``from`` cannot be shadowed by an
    injected copy above it.
    """
    by_name: dict[str, list[tuple[int, bytes, bytes]]] = {}
    for index, (name, value) in enumerate(fields):
        by_name.setdefault(name.strip().lower().decode("ascii", "replace"), []).append(
            (index, name, value)
        )
    used: set[int] = set()
    chosen: list[tuple[bytes, bytes]] = []
    for wanted in names:
        key = wanted.strip().lower()
        candidates = by_name.get(key) or []
        pick: tuple[int, bytes, bytes] | None = None
        for entry in reversed(candidates):
            if entry[0] not in used:
                pick = entry
                break
        if pick is None:
            # Oversigning: an h= name with no instance is legitimate (the signer
            # hashed zero occurrences too), so it contributes nothing.
            continue
        used.add(pick[0])
        chosen.append((pick[1], pick[2]))
    return chosen


def _verify_one_signature(
    raw: bytes,
    tags: dict[str, str],
    signature_value: bytes,
    resolver: Callable[[str], Any] | None,
) -> dict[str, Any]:
    """Verify one ``DKIM-Signature`` tag set; returns the result dict."""
    domain = (tags.get("d") or "").strip().lower()
    selector = (tags.get("s") or "").strip()
    verdict: dict[str, Any] = {
        "result": "fail",
        "domain": domain,
        "selector": selector,
        "reason": "",
    }
    if not domain or not selector:
        verdict["reason"] = "missing-domain-or-selector"
        return verdict
    if (tags.get("v") or "").strip() != "1":
        verdict["reason"] = "unsupported-version"
        return verdict
    algorithm = (tags.get("a") or "").strip().lower()
    if algorithm != "rsa-sha256":
        verdict["result"] = "none"
        verdict["reason"] = f"unsupported-algorithm:{algorithm or 'absent'}"
        return verdict
    canon = (tags.get("c") or "simple/simple").strip().lower()
    header_mode, _sep, body_mode = canon.partition("/")
    header_mode = header_mode or "simple"
    body_mode = body_mode or "simple"
    if header_mode not in ("simple", "relaxed") or body_mode not in ("simple", "relaxed"):
        verdict["result"] = "none"
        verdict["reason"] = f"unsupported-canonicalization:{canon}"
        return verdict

    signature_b64 = tags.get("b") or ""
    body_hash = tags.get("bh") or ""
    header_names = [part.strip() for part in (tags.get("h") or "").split(":") if part.strip()]
    if not signature_b64 or not body_hash or not header_names:
        verdict["reason"] = "missing-b-bh-or-h"
        return verdict

    fields, body = split_headers(raw)
    canonical_body = _body_canon(body_mode, body)
    length_tag = tags.get("l")
    if length_tag:
        try:
            limit = int(length_tag)
        except ValueError:
            verdict["reason"] = "invalid-l-tag"
            return verdict
        canonical_body = canonical_body[:max(0, limit)]
    expected_bh = base64.b64encode(hashlib.sha256(canonical_body).digest()).decode("ascii")
    if expected_bh != body_hash:
        verdict["reason"] = "body-hash-mismatch"
        return verdict

    raw_signature_value = signature_value
    if header_mode == "simple":
        unsigned_text = _blank_signature_value(raw_signature_value.decode("latin-1"))
        signature_header = raw_signature_value.split(b":", 1)[0] + b":" + unsigned_text.encode("latin-1") + b"\r\n"
    else:
        unfolded = re.sub(r"\r\n(?=[ \t])", "", raw_signature_value.decode("latin-1"))
        unsigned_text = _blank_signature_value(unfolded)
        signature_header = _header_canon("relaxed", b"DKIM-Signature", unsigned_text.encode("latin-1"))

    signing_input = b"".join(
        _header_canon(header_mode, name, value)
        for name, value in _select_signed_headers(fields, header_names)
    ) + signature_header

    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        verdict["reason"] = "signature-not-base64"
        return verdict

    try:
        records = dns_txt(f"{selector}._domainkey.{domain}", resolver=resolver)
    except DnsTempError as exc:
        verdict["result"] = "temperror"
        verdict["reason"] = f"dns:{exc}"
        return verdict
    key_records = [record for record in records if "p=" in record.lower()]
    if not key_records:
        verdict["result"] = "none"
        verdict["reason"] = "no-key-record"
        return verdict
    try:
        n, e = parse_dkim_key(key_records[0])
    except ValueError as exc:  # revoked / unsupported key: the signature cannot pass
        verdict["reason"] = f"key:{exc}"
        return verdict
    except DnsTempError as exc:
        verdict["result"] = "temperror"
        verdict["reason"] = f"key:{exc}"
        return verdict

    digest = hashlib.sha256(signing_input).digest()
    if rsa_verify_digest(digest, signature, n, e):
        verdict["result"] = "pass"
        verdict["reason"] = ""
        return verdict
    verdict["reason"] = "signature-mismatch"
    return verdict


def dkim_verify(
    raw: bytes,
    resolver: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Verify the ``DKIM-Signature`` field(s) of ``raw``.

    Returns ``{result, domain, selector, reason}`` with ``result`` one of
    ``pass``/``fail``/``none``/``temperror``. Every signature is tried and the
    first passing one wins, so a message signed by two selectors verifies when
    either key is published.
    """
    signatures = _dkim_fields(raw)
    if not signatures:
        return {"result": "none", "domain": "", "selector": "", "reason": "no-signature"}
    last: dict[str, Any] = {"result": "none", "domain": "", "selector": "", "reason": "no-signature"}
    for tags, value in signatures:
        last = _verify_one_signature(raw, tags, value, resolver)
        if last["result"] == "pass":
            return last
    return last


# ---------------------------------------------------------------------------
# SPF (RFC 7208 subset)
# ---------------------------------------------------------------------------

_SPF_QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


def _spf_records(records: list[str]) -> list[str]:
    """The records that are SPF policy (``v=spf1`` as the first tag)."""
    return [
        record.strip()
        for record in records
        if re.match(r"^\s*v\s*=\s*spf1(\s|$)", record, re.IGNORECASE)
    ]


def _spf_network(arg: str, version: int) -> ipaddress._BaseNetwork | None:
    """Parse ``ip4:192.0.2.0/24`` style argument into a network, or None."""
    text = (arg or "").strip()
    if not text:
        return None
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if network.version != version:
        return None
    return network


def _spf_eval(
    domain: str,
    ip: ipaddress._BaseAddress | None,
    resolver: Callable[[str], Any] | None,
    depth: int,
) -> dict[str, Any]:
    """Evaluate one domain's SPF record (recursive helper for ``include:``)."""
    result: dict[str, Any] = {"result": "none", "domain": domain, "record": "", "reason": ""}
    if not domain:
        result["reason"] = "no-domain"
        return result
    if depth > MAX_SPF_DEPTH:
        result.update(result="temperror", reason="include-depth-exceeded")
        return result
    try:
        records = _spf_records(dns_txt(domain, resolver=resolver))
    except DnsTempError as exc:
        result.update(result="temperror", reason=f"dns:{exc}")
        return result
    if not records:
        result["reason"] = "no-spf-record"
        return result
    if len(records) > 1:
        result.update(result="temperror", reason="multiple-spf-records")
        return result
    record = records[0]
    result["record"] = record
    redirect = ""
    for token in record.split()[1:]:
        if not token:
            continue
        qualifier = token[0] if token[0] in _SPF_QUALIFIERS else "+"
        body = token if token[0] not in _SPF_QUALIFIERS else token[1:]
        name, sep, arg = body.partition(":")
        lower = name.strip().lower()
        if lower in ("redirect", "exp"):  # modifiers, not mechanisms
            if sep and lower == "redirect":
                redirect = arg.strip()
            continue
        if lower == "all":
            result.update(result=_SPF_QUALIFIERS[qualifier], reason="all")
            return result
        if lower in ("ip4", "ip6"):
            version = 4 if lower == "ip4" else 6
            network = _spf_network(arg, version)
            if network is None:
                result.update(result="temperror", reason=f"invalid-{lower}:{arg}")
                return result
            if ip is not None and ip.version == version and ip in network:
                result.update(result=_SPF_QUALIFIERS[qualifier], reason=f"{lower}:{network}")
                return result
            continue
        if lower == "include":
            if not sep or not arg.strip():
                result.update(result="temperror", reason="include-without-domain")
                return result
            sub = _spf_eval(arg.strip().lower(), ip, resolver, depth + 1)
            if sub["result"] == "pass":
                result.update(result=_SPF_QUALIFIERS[qualifier], reason=f"include:{arg.strip()}")
                return result
            if sub["result"] == "temperror":
                result.update(result="temperror", reason=f"include:{arg.strip()}:{sub.get('reason')}")
                return result
            continue
        # a, mx, ptr, exists: knowingly not evaluated (documented subset) -> no match.
    if redirect:
        sub = _spf_eval(redirect.strip().lower(), ip, resolver, depth + 1)
        result.update(result=sub["result"], reason=sub.get("reason") or f"redirect:{redirect}")
        return result
    result.update(result="neutral", reason="no-mechanism-matched")
    return result


def spf_check(
    mail_from: str,
    client_ip: str | None = None,
    *,
    helo: str = "",
    resolver: Callable[[str], Any] | None = None,
    domain: str | None = None,
) -> dict[str, Any]:
    """Evaluate SPF for a MAIL FROM (falling back to the HELO domain).

    Returns ``{result, domain, record, reason}`` where ``result`` is one of
    ``pass``/``fail``/``softfail``/``neutral``/``none``/``temperror``. Without a
    ``client_ip`` the ``ip4:``/``ip6:`` mechanisms cannot match, so the result is
    ``none`` (the caller then relies on DKIM/DMARC).
    """
    target = (domain or "").strip().lower() or _domain_of(mail_from or "") or (
        (helo or "").strip().strip(".").lower()
    )
    result: dict[str, Any] = {"result": "none", "domain": target, "record": "", "reason": ""}
    if not target:
        result["reason"] = "no-domain"
        return result
    ip: ipaddress._BaseAddress | None = None
    if client_ip:
        try:
            ip = ipaddress.ip_address(str(client_ip).strip())
        except ValueError:
            result.update(result="temperror", reason=f"invalid-client-ip:{client_ip}")
            return result
    evaluated = _spf_eval(target, ip, resolver, 0)
    if ip is None:
        # Without the connecting IP the ip4:/ip6: mechanisms cannot match, so a
        # falling-through record must not be reported as a failure; report the
        # record but "none" as the result.
        result.update(
            result="none",
            record=evaluated.get("record") or "",
            reason=f"no-client-ip|{evaluated.get('reason') or ''}".strip("|"),
        )
        return result
    return evaluated


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------


def _dmarc_records(records: list[str]) -> list[str]:
    """Records whose first tag is ``v=DMARC1`` (RFC 7489 §6.6.1)."""
    return [
        record.strip()
        for record in records
        if re.match(r"^\s*v\s*=\s*DMARC1\s*(;|$)", record, re.IGNORECASE)
    ]


def parse_dmarc_record(record: str) -> dict[str, Any]:
    """Parse a DMARC TXT record into its policy tags (unknown tags ignored)."""
    tags: dict[str, str] = {}
    for part in (record or "").split(";"):
        key, sep, val = part.partition("=")
        if sep and key.strip():
            tags[key.strip().lower()] = val.strip().lower()
    policy = tags.get("p") or ""
    return {
        "policy": policy or None,
        "subdomain_policy": tags.get("sp") or None,
        "adkim": "s" if tags.get("adkim") == "s" else "r",
        "aspf": "s" if tags.get("aspf") == "s" else "r",
        "pct": int(tags["pct"]) if tags.get("pct", "").isdigit() else 100,
        "record": (record or "").strip(),
    }


def dmarc_check(
    from_domain: str,
    spf: dict[str, Any] | None = None,
    dkim: dict[str, Any] | None = None,
    resolver: Callable[[str], Any] | None = None,
    *,
    mail_from_domain: str = "",
) -> dict[str, Any]:
    """Evaluate DMARC for a From domain using the SPF and DKIM results.

    Returns ``{result, policy, aligned_spf, aligned_dkim, domain, record}`` plus
    the parsed ``adkim``/``aspf``/``pct``. ``result`` is ``pass`` when an aligned
    SPF *or* DKIM pass exists, ``fail`` when neither does, ``none`` when the
    domain publishes no DMARC record and ``temperror`` when the lookup failed.
    """
    domain = (from_domain or "").strip().strip(".").lower()
    verdict: dict[str, Any] = {
        "result": "none",
        "policy": None,
        "aligned_spf": False,
        "aligned_dkim": False,
        "domain": domain,
        "record": "",
        "adkim": "r",
        "aspf": "r",
        "pct": 100,
        "reason": "",
    }
    if not domain:
        verdict["reason"] = "no-from-domain"
        return verdict
    try:
        records = _dmarc_records(dns_txt(f"_dmarc.{domain}", resolver=resolver))
        if not records:
            # RFC 7489 §3.6.3: fall back to the organisational domain's policy.
            org = _org_domain(domain)
            if org and org != domain:
                records = _dmarc_records(dns_txt(f"_dmarc.{org}", resolver=resolver))
    except DnsTempError as exc:
        verdict.update(result="temperror", reason=f"dns:{exc}")
        return verdict
    if not records:
        verdict["reason"] = "no-dmarc-record"
        return verdict
    if len(records) > 1:
        verdict.update(result="temperror", reason="multiple-dmarc-records")
        return verdict
    parsed = parse_dmarc_record(records[0])
    verdict.update(
        policy=parsed["policy"],
        record=parsed["record"],
        adkim=parsed["adkim"],
        aspf=parsed["aspf"],
        pct=parsed["pct"],
        subdomain_policy=parsed["subdomain_policy"],
    )
    spf = spf or {}
    dkim = dkim or {}
    spf_domain = str(spf.get("domain") or mail_from_domain or "")
    dkim_domain = str(dkim.get("domain") or "")
    verdict["aligned_spf"] = (
        str(spf.get("result") or "") == "pass"
        and _aligned(spf_domain, domain, parsed["aspf"])
    )
    verdict["aligned_dkim"] = (
        str(dkim.get("result") or "") == "pass"
        and _aligned(dkim_domain, domain, parsed["adkim"])
    )
    verdict["result"] = "pass" if (verdict["aligned_spf"] or verdict["aligned_dkim"]) else "fail"
    verdict["reason"] = "aligned" if verdict["result"] == "pass" else "no-aligned-identity"
    return verdict


# ---------------------------------------------------------------------------
# Combined verdict + quarantine policy
# ---------------------------------------------------------------------------


def _verdict(spf: dict[str, Any], dkim: dict[str, Any], dmarc: dict[str, Any]) -> str:
    """Aggregate SPF/DKIM/DMARC into one of ``pass``/``fail``/``none``.

    DMARC is authoritative when a record exists; otherwise a hard SPF ``-all``
    failure (with no DKIM pass to compensate) is a failure, and any authenticated
    identity is a pass. Anything else is ``none``: no claim either way.
    """
    dmarc_result = str(dmarc.get("result") or "none")
    if dmarc_result == "fail":
        return "fail"
    if dmarc_result == "pass":
        return "pass"
    if str(spf.get("result") or "") == "fail":
        return "fail"
    if str(dkim.get("result") or "") == "pass":
        return "pass"
    if str(spf.get("result") or "") == "pass":
        return "pass"
    return "none"


def verify_inbound(
    raw_bytes: bytes,
    mail_from: str = "",
    client_ip: str | None = None,
    resolver: Callable[[str], Any] | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    verified_domains: list[str] | None = None,
) -> dict[str, Any]:
    """Authenticate one inbound message (SPF + DKIM + DMARC).

    Returns::

        {"verdict": "pass"|"fail"|"none",
         "spf": {...}, "dkim": {...}, "dmarc": {...},
         "from_domain": "...", "legacy_sender": true|false,
         "reasons": ["spf:...", "dkim:...", "dmarc:..."]}

    Total DNS time is capped at ``timeout`` seconds across every lookup (the
    resolvers share one deadline and one answer cache), so a dead resolver can
    never hold up SMTP delivery. All DNS failures become ``temperror`` component
    results instead of exceptions.
    """
    raw = bytes(raw_bytes or b"")
    clock_start = time.monotonic()
    lookup = _bounded_resolver(resolver, timeout)
    from_addr = _from_header(raw)
    from_domain = _domain_of(from_addr)
    envelope = (mail_from or "").strip() or from_addr

    spf = spf_check(envelope, client_ip, resolver=lookup)
    dkim = dkim_verify(raw, resolver=lookup)
    dmarc = dmarc_check(from_domain, spf=spf, dkim=dkim, resolver=lookup)
    verdict = _verdict(spf, dkim, dmarc)
    legacy = is_legacy_sender(from_domain, verified_domains)
    reasons = [
        f"spf:{spf.get('result')}({spf.get('domain') or '-'})",
        f"dkim:{dkim.get('result')}({dkim.get('domain') or '-'})",
        f"dmarc:{dmarc.get('result')}(policy={dmarc.get('policy') or '-'})",
    ]
    for part in (spf, dkim, dmarc):
        reason = str(part.get("reason") or "")
        if reason:
            reasons.append(f"{reason}")
    result = {
        "verdict": verdict,
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "from_domain": from_domain,
        "mail_from": envelope,
        "legacy_sender": legacy,
        "reasons": reasons,
        "elapsed_ms": int((time.monotonic() - clock_start) * 1000),
    }
    return result


def quarantine_decision(
    verdict: str,
    policy: str | None,
    *,
    legacy_sender: bool = True,
    strict: bool | None = None,
) -> str:
    """Map ``(verdict, DMARC policy)`` onto ``"quarantine"`` or ``"accept"``.

    * ``pass`` -> accept (authenticated mail is delivered as before).
    * ``fail`` + ``p=reject``/``p=quarantine`` -> quarantine.
    * ``fail`` + ``p=none`` (or no policy) -> accept; the domain is monitoring.
    * ``none`` + legacy sender -> quarantine only when ``INBOX_INBOUND_STRICT=1``
      (or ``strict=True``); a verified machine-mail sender is always accepted.
    * ``temperror`` -> accept: a DNS outage must not quarantine the world.
    """
    normalised = (verdict or "none").strip().lower()
    dmarc_policy = (policy or "").strip().lower()
    if normalised not in ("pass", "fail", "none"):
        # temperror / unknown: broken DNS is not a verdict, so keep delivering.
        return "accept"
    if normalised == "pass":
        return "accept"
    if normalised == "fail":
        return "quarantine" if dmarc_policy in ("reject", "quarantine") else "accept"
    if not legacy_sender:
        return "accept"
    if strict is None:
        strict = _env_flag("INBOX_INBOUND_STRICT")
    return "quarantine" if strict else "accept"
