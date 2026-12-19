"""
Email interoperability helpers (RFC 5322 / RFC 2047 / Autocrypt / OpenPGP keys)
==============================================================================
What is interoperable today with the standard library only
-----------------------------------------------------------
- Building plain-text MIME messages that any RFC 5322 client accepts:
  ASCII and RFC 2047 encoded (non-ASCII) subjects, UTF-8 bodies, a generated
  ``Message-ID`` (``<uuid@domain>``), ``Date``, ``MIME-Version`` and
  ``Content-Type: text/plain; charset=utf-8`` headers, plus
  ``References``/``In-Reply-To`` for threading.
- Parsing the headers of an incoming message: decoded Subject, Message-ID,
  References/In-Reply-To threading chain, thread root, and the Received trace.
- Header minimization before forwarding: drops client-fingerprint headers
  (``User-Agent``, ``X-Mailer`` and similar) while keeping threading and
  DKIM-relevant headers, mirroring the minimal-header philosophy of chatmail
  relays (chatmail/core is MPL-2.0; this module is an independent stdlib
  implementation and is not derived from its code).
- Autocrypt *presence* detection: the ``addr`` and ``keydata`` attributes of
  an ``Autocrypt:`` header, the decoded key-material length, the declared
  ``prefer-encrypt`` preference, and - when the key parses - the real
  OpenPGP fingerprint, key ID, algorithm and apparent self-signature presence.
- OpenPGP transferable public keys: ASCII-armor decoding with CRC-24
  verification, packet iteration (old and new format headers), and v4/v5/v6
  primary-key parsing with the fingerprint computed exactly as RFC 4880 /
  RFC 9580 define it.

What still needs an optional OpenPGP extra
-----------------------------------------
Full cryptographic verification remains out of scope for the standard library:
- verifying self-signatures and the Autocrypt ``prefer-encrypt`` claim,
- checking key validity, expiration and revocation,
- encrypt/decrypt RFC 3156 PGP/MIME or inline-PGP bodies,
- verifying DKIM signatures.

``self_signatures()`` only reports which signature packets *claim* to be
self-signatures (their issuer key ID/fingerprint matches the primary key); it
never verifies them. This module never claims that a key is authentic.

Section 6 provides the lazy hooks for these features:
``verify_openpgp_signature()``, ``decrypt_openpgp()`` and ``verify_dkim()``.
Each imports its library inside the call and raises
``OptionalDependencyError`` (an ``ImportError``) carrying the pip install
hint when the extra is absent, so importing this module and running the
daemon never require an extra (see docs/17-ADR-OPTIONAL-EXTRAS.md).
"""

from __future__ import annotations

import base64
import email
import email.header
import email.policy
import email.utils
import hashlib
import importlib
import re
import uuid
from collections.abc import Callable, Iterator
from typing import Any

DEFAULT_DOMAIN = "postboxd.local"

#: RFC 5322 field-name (printable ASCII except ':') followed by ':'
_FIELD_NAME_RE = re.compile(rb"^[!-9;-~]+:")
_MSG_ID_RE = re.compile(r"<([^<>]+)>")
_FOLD_RE = re.compile(r"\r?\n[ \t]+")

#: Headers build_mime_message() owns; extra_headers may not override them.
_MANAGED_HEADER_NAMES = frozenset(
    {
        "from",
        "to",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "content-type",
        "content-transfer-encoding",
        "references",
        "in-reply-to",
    }
)

#: Headers header_minimization() never removes, even if a future entry of the
#: fingerprint list would collide with them.
_PRESERVED_HEADER_NAMES = frozenset(
    {
        "from",
        "to",
        "cc",
        "bcc",
        "subject",
        "date",
        "reply-to",
        "sender",
        "message-id",
        "references",
        "in-reply-to",
        "received",
        "return-path",
        "dkim-signature",
        "authentication-results",
        "arc-seal",
        "arc-message-signature",
        "arc-authentication-results",
        "autocrypt",
        "mime-version",
        "content-type",
        "content-transfer-encoding",
        "content-disposition",
    }
)

#: Client-fingerprint headers removed by header_minimization(). Matching is
#: case-insensitive. This is a denylist on purpose: only headers known to be
#: client metadata are removed, so nothing a receiver relies on disappears.
_FINGERPRINT_HEADER_NAMES = frozenset(
    {
        "user-agent",
        "x-mailer",
        "x-newsreader",
        "x-mimeole",
        "x-client",
        "x-client-name",
        "x-client-version",
        "x-originating-ip",
        "x-originating-email",
        "x-source",
        "x-source-ip",
        "x-google-smtp-source",
        "x-google-dkim-signature",
        "x-universally-unique-identifier",
        "x-identity-keys",
        "x-chat-version",
        "x-msmail-priority",
    }
)
_FINGERPRINT_HEADER_PREFIXES = ("x-client-", "x-delta-chat-")

#: OpenPGP key version -> fingerprint length in bytes (v4: SHA-1, v5/v6: SHA-256).
_FINGERPRINT_LENGTH_BY_KEY_VERSION = {4: 20, 5: 32, 6: 32}


# ---------------------------------------------------------------------------
# Shared input handling
# ---------------------------------------------------------------------------

def _require_message_bytes(raw: bytes | bytearray, func_name: str) -> bytes:
    """Validates the argument type and returns an immutable copy."""
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError(f"{func_name}() expects bytes, got {type(raw).__name__}")
    data = bytes(raw)
    if not data.strip():
        raise ValueError(f"{func_name}(): empty message")
    return data


def _header_block_lines(data: bytes) -> list[bytes]:
    """Returns the raw header lines (with their line endings) before the first blank line."""
    block: list[bytes] = []
    for line in data.splitlines(keepends=True):
        if line.rstrip(b"\r\n") == b"":
            break
        block.append(line)
    return block


def _validate_header_block(data: bytes) -> None:
    """
    Raises ValueError when `data` does not start with a well-formed RFC 5322 header
    block. The body after the first blank line is never inspected.
    """
    block = _header_block_lines(data)
    if not block:
        raise ValueError("malformed message: no header block before the body")
    seen_header = False
    for line in block:
        content = line.rstrip(b"\r\n")
        if b"\x00" in content:
            raise ValueError("malformed message: NUL byte in the header block")
        if content[:1] in (b" ", b"\t"):
            if not seen_header:
                raise ValueError("malformed message: continuation line without a header")
            continue
        if _FIELD_NAME_RE.match(content) is None:
            raise ValueError(f"malformed message: invalid header line {content[:40]!r}")
        seen_header = True


def _unfold(value: str) -> str:
    """Removes RFC 5322 folding (CRLF/LF followed by whitespace)."""
    return _FOLD_RE.sub(" ", value).strip()


def _decode_header_value(value: str) -> str:
    """Decodes RFC 2047 encoded words using email.header.decode_header."""
    if not value:
        return ""
    parts: list[str] = []
    for chunk, charset in email.header.decode_header(_unfold(value)):
        if isinstance(chunk, bytes):
            try:
                parts.append(chunk.decode(charset or "ascii", errors="replace"))
            except LookupError:
                # Unknown charset label: fall back to UTF-8 with replacement.
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(chunk)
    return "".join(parts).strip()


def _extract_msg_ids(value: str | None) -> list[str]:
    """Extracts Message-ID tokens (without angle brackets) from a header value."""
    if not value:
        return []
    unfolded = _unfold(value)
    found = [match.group(1).strip() for match in _MSG_ID_RE.finditer(unfolded)]
    if found:
        return [item for item in found if item]
    # Tolerate clients that omit angle brackets entirely.
    return [token.strip("<>") for token in unfolded.split() if token.strip("<>")]


def _normalize_msg_id(value: str | None) -> str | None:
    """Returns a Message-ID wrapped in angle brackets, or None when absent/empty."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.startswith("<") and cleaned.endswith(">"):
        return cleaned
    inner = cleaned.strip("<> ").strip()
    return f"<{inner}>" if inner else None


def _domain_of(address: str) -> str:
    """Returns the domain part of an address, falling back to DEFAULT_DOMAIN."""
    _, parsed = email.utils.parseaddr(address)
    domain = parsed.rpartition("@")[2].strip()
    return domain or DEFAULT_DOMAIN


# ---------------------------------------------------------------------------
# 1. Build an RFC 5322 / RFC 2047 message
# ---------------------------------------------------------------------------

def build_mime_message(
    from_addr: str,
    to_addr: str,
    subject: str,
    body_text: str,
    thread_root_id: str | None = None,
    in_reply_to: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> str:
    """
    Builds a plain-text RFC 5322 message with an RFC 2047-encoded Subject when it
    contains non-ASCII text, a generated Message-ID ``<uuid@domain>`` (domain taken
    from ``from_addr``), Date, MIME-Version and UTF-8 text/plain Content-Type.

    Threading headers are emitted when given:
      - ``thread_root_id`` -> ``References`` (root id, plus ``in_reply_to`` when
        it differs), so a whole thread chain can be reconstructed.
      - ``in_reply_to`` -> ``In-Reply-To`` (and a single-entry ``References``
        when no thread root was supplied).

    ``extra_headers`` may add any header except the ones this function manages
    (From/To/Subject/Date/Message-ID/MIME-Version/Content-*/References/
    In-Reply-To); overriding those raises ValueError.
    """
    for field_name, address in (("from_addr", from_addr), ("to_addr", to_addr)):
        if not isinstance(address, str) or "@" not in email.utils.parseaddr(address)[1]:
            raise ValueError(f"{field_name} must be an email address, got {address!r}")
    if not isinstance(subject, str):
        raise ValueError("subject must be a str")
    if not isinstance(body_text, str):
        raise ValueError("body_text must be a str")

    msg = email.message.EmailMessage()
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(localtime=False, usegmt=True)
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@{_domain_of(from_addr)}>"
    msg["MIME-Version"] = "1.0"

    reference = _normalize_msg_id(thread_root_id)
    reply = _normalize_msg_id(in_reply_to)
    if reference:
        references = [reference]
        if reply and reply != reference:
            references.append(reply)
    elif reply:
        references = [reply]
    else:
        references = []
    if references:
        msg["References"] = " ".join(references)
    if reply:
        msg["In-Reply-To"] = reply

    for name, value in (extra_headers or {}).items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("extra header names must be non-empty strings")
        if name.strip().lower() in _MANAGED_HEADER_NAMES:
            raise ValueError(f"extra_headers may not override the managed header {name!r}")
        msg[name.strip()] = str(value)

    msg.set_content(body_text, subtype="plain", charset="utf-8")
    return msg.as_string()


# ---------------------------------------------------------------------------
# 2. Parse headers of an incoming message
# ---------------------------------------------------------------------------

def parse_mime_headers(raw: bytes) -> dict[str, Any]:
    """
    Parses the headers of an RFC 5322 message and returns a summary dict:

      - ``from`` / ``to`` / ``date``: unfolded raw header values ("" when absent)
      - ``subject``: RFC 2047-decoded subject
      - ``message_id``: Message-ID without angle brackets, or None
      - ``in_reply_to``: first In-Reply-To id, or None
      - ``references``: ordered References ids (thread chain), without brackets
      - ``thread_root_id``: References[0], else In-Reply-To, else Message-ID
      - ``received``: list of unfolded Received headers, in message order

    Raises ValueError for input that does not start with a well-formed header
    block; never raises for merely unusual header content.
    """
    data = _require_message_bytes(raw, "parse_mime_headers")
    _validate_header_block(data)

    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    references = _extract_msg_ids(msg.get("References"))
    in_reply_to_ids = _extract_msg_ids(msg.get("In-Reply-To"))
    message_id_ids = _extract_msg_ids(msg.get("Message-ID"))
    in_reply_to = in_reply_to_ids[0] if in_reply_to_ids else None
    message_id = message_id_ids[0] if message_id_ids else None

    return {
        "from": _unfold(msg.get("From", "")),
        "to": _unfold(msg.get("To", "")),
        "subject": _decode_header_value(msg.get("Subject", "")),
        "date": _unfold(msg.get("Date", "")),
        "message_id": message_id,
        "in_reply_to": in_reply_to,
        "references": references,
        "thread_root_id": references[0] if references else (in_reply_to or message_id),
        "received": [_unfold(str(value)) for value in (msg.get_all("Received") or [])],
    }


# ---------------------------------------------------------------------------
# 3. Minimal-header forwarding
# ---------------------------------------------------------------------------

def _is_fingerprint_header(header_name: str) -> bool:
    name = header_name.strip().lower()
    if name in _PRESERVED_HEADER_NAMES:
        return False
    if name in _FINGERPRINT_HEADER_NAMES:
        return True
    return any(name.startswith(prefix) for prefix in _FINGERPRINT_HEADER_PREFIXES)


def header_minimization(raw: bytes) -> bytes:
    """
    Strips client-fingerprint headers (User-Agent, X-Mailer, X-Client-*,
    X-Originating-IP, X-Google-* and similar) from the header block while
    keeping every other header byte-for-byte: Message-ID, References,
    In-Reply-To, DKIM-Signature, Received, Autocrypt, X-MIMP-* provenance, ...
    The body is returned untouched.

    Line endings and header folding of kept headers are preserved. Raises
    ValueError when the input does not start with a well-formed header block.

    Caveat: if a removed header had been covered by a DKIM signature, that
    signature will no longer verify - fingerprint headers are normally added
    after signing, but this function cannot check that without a DKIM
    verifier (an optional dependency).
    """
    data = _require_message_bytes(raw, "header_minimization")
    _validate_header_block(data)

    out: list[bytes] = []
    dropping = False
    in_headers = True
    for line in data.splitlines(keepends=True):
        if not in_headers:
            out.append(line)
            continue
        content = line.rstrip(b"\r\n")
        if content == b"":
            in_headers = False
            dropping = False
            out.append(line)
            continue
        if content[:1] in (b" ", b"\t"):
            if not dropping:  # continuation of a kept header
                out.append(line)
            continue
        name = content.partition(b":")[0]
        dropping = _is_fingerprint_header(name.decode("ascii", errors="replace"))
        if not dropping:
            out.append(line)
    return b"".join(out)


# ---------------------------------------------------------------------------
# 4. OpenPGP transferable public keys: ASCII armor, packets, fingerprints
# ---------------------------------------------------------------------------
# Pure-Python parsing as specified by RFC 4880 (OpenPGP) and RFC 9580
# (OpenPGP v6). No cryptography is performed: hashes are computed for
# fingerprints, but signatures are never verified.

#: CRC-24 parameters from RFC 4880 section 6.1 (poly x^24 + x^23 + x^18 +
#: x^17 + x^14 + x^11 + x^10 + x^7 + x^6 + x^5 + x^4 + x^3 + x + 1).
_CRC24_INIT = 0xB704CE
_CRC24_POLY = 0x1864CFB

_ARMOR_BEGIN_RE = re.compile(r"^-----BEGIN PGP (?P<label>[A-Z0-9 ]+)-----$")
_ARMOR_END_RE = re.compile(r"^-----END PGP (?P<label>[A-Z0-9 ]+)-----$")
_ARMOR_HEADER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:")


def crc24(data: bytes) -> int:
    """
    Computes the 24-bit CRC used by OpenPGP ASCII armor (RFC 4880 section 6.1).

    The armor checksum line (``=abcd``) carries these 24 bits big-endian, so
    ``crc24(armor_decode(block))`` must equal the integer value of the decoded
    checksum for an intact block.
    """
    crc = _CRC24_INIT
    for octet in data:
        crc ^= octet << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= _CRC24_POLY
    return crc & 0xFFFFFF


def armor_decode(text: str) -> bytes:
    """
    Decodes the first ASCII-armored OpenPGP block in `text` (RFC 4880
    section 6.2), e.g. a ``-----BEGIN PGP PUBLIC KEY BLOCK-----`` block, and
    verifies the CRC-24 checksum when the armor carries one.

    Armor headers (``Version:``, ``Comment:``) and blank lines are ignored;
    the base64 body is decoded strictly. Raises ValueError for a missing
    BEGIN/END line, mismatched armor labels, invalid base64, an empty body,
    body content after the checksum, or a CRC-24 mismatch.
    """
    if not isinstance(text, str):
        raise TypeError(f"armor_decode() expects str, got {type(text).__name__}")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    begin_index = None
    label = ""
    for index, line in enumerate(lines):
        match = _ARMOR_BEGIN_RE.match(line.strip())
        if match:
            begin_index = index
            label = match.group("label")
            break
    if begin_index is None:
        raise ValueError("no ASCII armor 'BEGIN PGP' line found")

    end_index = None
    for index in range(begin_index + 1, len(lines)):
        match = _ARMOR_END_RE.match(lines[index].strip())
        if match:
            if match.group("label") != label:
                raise ValueError(
                    f"armor END label {match.group('label')!r} does not match BEGIN {label!r}"
                )
            end_index = index
            break
    if end_index is None:
        raise ValueError(f"missing '-----END PGP {label}-----' line")

    body_lines: list[str] = []
    checksum_line: str | None = None
    in_body = False
    for line in lines[begin_index + 1:end_index]:
        stripped = line.strip()
        if not stripped:
            in_body = True  # a blank line ends the armor headers
            continue
        if not in_body and _ARMOR_HEADER_RE.match(stripped):
            continue
        if stripped.startswith("=") and len(stripped) == 5:
            checksum_line = stripped[1:]
            in_body = True
            continue
        if checksum_line is not None:
            raise ValueError("armor body continues after the CRC-24 checksum line")
        in_body = True
        body_lines.append(stripped)
    if not body_lines:
        raise ValueError("armor block has an empty body")

    try:
        data = base64.b64decode("".join(body_lines), validate=True)
    except ValueError as exc:  # binascii.Error is a ValueError subclass
        raise ValueError(f"armor body is not valid base64: {exc}") from exc
    if checksum_line is not None:
        try:
            expected = base64.b64decode(checksum_line, validate=True)
        except ValueError as exc:
            raise ValueError(f"armor checksum is not valid base64: {exc}") from exc
        if len(expected) != 3 or int.from_bytes(expected, "big") != crc24(data):
            raise ValueError("armor CRC-24 checksum mismatch")
    return data


def iter_packets(data: bytes) -> Iterator[tuple[int, bytes]]:
    """
    Iterates the OpenPGP packets of a binary stream, yielding ``(tag, body)``.

    Handles old-format headers (RFC 4880 section 4.2.1: 1-, 2-, 4-octet and
    indeterminate lengths) and new-format headers (section 4.2.2: 1-, 2-,
    5-octet lengths). New-format partial body lengths are rejected with
    ValueError: they exist for streaming data packets, and key material is
    never partial. Truncated headers or bodies also raise ValueError, as does
    the reserved tag 0.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"iter_packets() expects bytes, got {type(data).__name__}")
    buf = bytes(data)
    offset = 0
    while offset < len(buf):
        first = buf[offset]
        offset += 1
        if not first & 0x80:
            raise ValueError(f"not an OpenPGP packet at offset {offset - 1}: MSB not set")
        if first & 0x40:  # new-format header
            tag = first & 0x3F
            if tag == 0:
                raise ValueError("invalid OpenPGP packet tag 0")
            if offset >= len(buf):
                raise ValueError("truncated OpenPGP packet length")
            first_length = buf[offset]
            offset += 1
            if first_length < 192:
                length = first_length
            elif first_length < 224:
                if offset >= len(buf):
                    raise ValueError("truncated two-octet OpenPGP packet length")
                length = ((first_length - 192) << 8) + buf[offset] + 192
                offset += 1
            elif first_length == 255:
                if offset + 4 > len(buf):
                    raise ValueError("truncated five-octet OpenPGP packet length")
                length = int.from_bytes(buf[offset:offset + 4], "big")
                offset += 4
            else:
                raise ValueError(
                    "partial body length is not supported (it is only valid for data packets)"
                )
        else:  # old-format header
            tag = (first >> 2) & 0x0F
            if tag == 0:
                raise ValueError("invalid OpenPGP packet tag 0")
            length_type = first & 0x03
            if length_type == 3:  # indeterminate length: rest of the stream
                yield tag, buf[offset:]
                return
            length_size = (1, 2, 4)[length_type]
            if offset + length_size > len(buf):
                raise ValueError("truncated OpenPGP packet length")
            length = int.from_bytes(buf[offset:offset + length_size], "big")
            offset += length_size
        if offset + length > len(buf):
            raise ValueError(
                f"truncated OpenPGP packet body: header declares {length} bytes, "
                f"{len(buf) - offset} available"
            )
        yield tag, buf[offset:offset + length]
        offset += length


def _parse_primary_key_packet(body: bytes) -> dict[str, Any]:
    """Parses a tag-6 packet body into version/created/algorithm/fingerprint."""
    if not body:
        raise ValueError("empty public-key packet")
    version = body[0]
    if version == 4:
        if len(body) < 6:
            raise ValueError("truncated v4 public-key packet")
        if len(body) > 0xFFFF:
            raise ValueError("v4 public-key packet longer than the 2-octet length hash allows")
        created = int.from_bytes(body[1:5], "big")
        algorithm = body[5]
        material = body[6:]
        # RFC 4880 section 12.2: SHA-1 over 0x99 || 2-octet length || body.
        fingerprint = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).digest()
        key_id = fingerprint[-8:]  # v4 key ID: low-order 64 bits
    elif version in (5, 6):
        if len(body) < 10:
            raise ValueError(f"truncated v{version} public-key packet")
        created = int.from_bytes(body[1:5], "big")
        algorithm = body[5]
        material_length = int.from_bytes(body[6:10], "big")
        material = body[10:]
        if material_length != len(material):
            raise ValueError(
                f"v{version} public-key packet declares {material_length} key-material "
                f"bytes but carries {len(material)}"
            )
        # RFC 9580 section 5.5.4: SHA-256 over 0x9A || 8-octet length || body.
        fingerprint = hashlib.sha256(b"\x9a" + len(body).to_bytes(8, "big") + body).digest()
        key_id = fingerprint[:8]  # v5/v6 key ID: high-order 64 bits
    else:
        raise ValueError(f"unsupported OpenPGP public-key version {version}")
    return {
        "version": version,
        "created": created,
        "algorithm": algorithm,
        "key_material_length": len(material),
        "fingerprint": fingerprint.hex().upper(),
        "key_id": key_id.hex().upper(),
    }


def parse_public_key(data: bytes) -> dict[str, Any]:
    """
    Parses the first public-key packet (tag 6) of an OpenPGP key stream and
    returns metadata about the primary key:

      - ``version``: key version (4, 5 or 6)
      - ``created``: creation time as a Unix timestamp (int)
      - ``algorithm``: public-key algorithm id (e.g. 1 RSA, 22 EdDSA, 27 CV25519)
      - ``key_material_length``: length of the algorithm-specific key material
      - ``fingerprint``: uppercase hex fingerprint (v4: SHA-1 over
        ``0x99 || 2-octet length || body``; v5/v6: SHA-256 over
        ``0x9A || 8-octet length || body``)
      - ``key_id``: uppercase hex key ID (v4: last 8 fingerprint bytes;
        v5/v6: first 8 bytes, the high-order 64 bits per RFC 9580)

    This is parsing, not validation: a matching fingerprint only proves the
    bytes are self-consistent, not that the key is trusted. Raises ValueError
    when there is no tag-6 packet or it is malformed.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"parse_public_key() expects bytes, got {type(data).__name__}")
    for tag, body in iter_packets(data):
        if tag == 6:
            return _parse_primary_key_packet(body)
    raise ValueError("no OpenPGP public-key packet (tag 6) found")


def _scan_issuer_subpackets(data: bytes) -> tuple[bytes | None, bytes | None]:
    """
    Scans signature subpackets for Issuer Key ID (type 16) and Issuer
    Fingerprint (type 33). Returns ``(issuer_key_id, issuer_fingerprint)``,
    each None when absent. Raises ValueError on malformed subpacket framing.
    """
    issuer_key_id: bytes | None = None
    issuer_fingerprint: bytes | None = None
    offset = 0
    while offset < len(data):
        first = data[offset]
        offset += 1
        if first < 192:
            length = first
        elif first < 255:
            if offset >= len(data):
                raise ValueError("truncated signature subpacket length")
            length = ((first - 192) << 8) + data[offset] + 192
            offset += 1
        else:
            if offset + 4 > len(data):
                raise ValueError("truncated signature subpacket length")
            length = int.from_bytes(data[offset:offset + 4], "big")
            offset += 4
        if length == 0:
            raise ValueError("invalid zero-length signature subpacket")
        if offset + length > len(data):
            raise ValueError("truncated signature subpacket")
        subpacket = data[offset:offset + length]
        offset += length
        sub_type = subpacket[0] & 0x7F  # clear the "critical" bit
        sub_body = subpacket[1:]
        if sub_type == 16 and len(sub_body) >= 8 and issuer_key_id is None:
            issuer_key_id = sub_body[:8]
        elif sub_type == 33 and len(sub_body) >= 2 and issuer_fingerprint is None:
            issuer_fingerprint = sub_body[1:]  # skip the key version octet
    return issuer_key_id, issuer_fingerprint


def _parse_signature_packet(body: bytes) -> dict[str, Any]:
    """Extracts version/type/algorithms/issuer from a tag-2 packet body."""
    if not body:
        raise ValueError("empty signature packet")
    version = body[0]
    info: dict[str, Any] = {"version": version}
    issuer_key_id: bytes | None = None
    issuer_fingerprint: bytes | None = None
    if version == 3:
        if len(body) < 19:
            raise ValueError("truncated v3 signature packet")
        info["signature_type"] = body[2]
        info["pubkey_algorithm"] = body[15]
        info["hash_algorithm"] = body[16]
        issuer_key_id = body[7:15]
    elif version == 4:
        if len(body) < 6:
            raise ValueError("truncated v4 signature packet")
        info["signature_type"] = body[1]
        info["pubkey_algorithm"] = body[2]
        info["hash_algorithm"] = body[3]
        hashed_length = int.from_bytes(body[4:6], "big")
        if 6 + hashed_length > len(body):
            raise ValueError("truncated hashed signature subpackets")
        hashed = body[6:6 + hashed_length]
        rest = body[6 + hashed_length:]
        if len(rest) < 2:
            raise ValueError("truncated unhashed signature subpacket length")
        unhashed_length = int.from_bytes(rest[:2], "big")
        if 2 + unhashed_length > len(rest):
            raise ValueError("truncated unhashed signature subpackets")
        issuer_key_id, issuer_fingerprint = _scan_issuer_subpackets(
            hashed + rest[2:2 + unhashed_length]
        )
    elif version == 6:
        if len(body) < 8:
            raise ValueError("truncated v6 signature packet")
        info["signature_type"] = body[1]
        info["pubkey_algorithm"] = body[2]
        info["hash_algorithm"] = body[3]
        hashed_length = int.from_bytes(body[4:8], "big")
        if 8 + hashed_length > len(body):
            raise ValueError("truncated hashed signature subpackets")
        hashed = body[8:8 + hashed_length]
        rest = body[8 + hashed_length:]
        if len(rest) < 4:
            raise ValueError("truncated unhashed signature subpacket length")
        unhashed_length = int.from_bytes(rest[:4], "big")
        if 4 + unhashed_length > len(rest):
            raise ValueError("truncated unhashed signature subpackets")
        issuer_key_id, issuer_fingerprint = _scan_issuer_subpackets(
            hashed + rest[4:4 + unhashed_length]
        )
    else:
        raise ValueError(f"unsupported OpenPGP signature version {version}")
    info["issuer_key_id"] = issuer_key_id.hex().upper() if issuer_key_id else None
    info["issuer_fingerprint"] = (
        issuer_fingerprint.hex().upper() if issuer_fingerprint else None
    )
    return info


def self_signatures(data: bytes, primary_fingerprint_hex: str) -> list[dict[str, Any]]:
    """
    Reports every signature packet (tag 2) in `data` and whether it *appears*
    to be a self-signature of the primary key, i.e. its issuer key ID (or
    issuer fingerprint, when present) equals the primary key's.

    NO cryptographic verification is performed: neither the hash nor the
    signature over the key is checked, so ``is_self_signature`` is only a hint
    that the packet claims to come from the primary key - a forged packet can
    claim the same issuer ID. It is None when the signature carries no issuer
    information at all, and True/False otherwise.

    `primary_fingerprint_hex` is the hex fingerprint from parse_public_key().
    Returns dicts with version, signature_type, pubkey_algorithm,
    hash_algorithm, issuer_key_id, issuer_fingerprint and is_self_signature.
    Raises ValueError for a malformed fingerprint or packet stream.
    """
    if not isinstance(primary_fingerprint_hex, str):
        raise TypeError("primary_fingerprint_hex must be a str")
    try:
        primary_fingerprint = bytes.fromhex(primary_fingerprint_hex.strip())
    except ValueError as exc:
        raise ValueError("primary_fingerprint_hex must be a hex fingerprint") from exc
    if len(primary_fingerprint) == 20:  # v4
        primary_key_id = primary_fingerprint[-8:]
    elif len(primary_fingerprint) == 32:  # v5/v6
        primary_key_id = primary_fingerprint[:8]
    else:
        raise ValueError("primary fingerprint must be 20 (v4) or 32 (v5/v6) bytes")

    results: list[dict[str, Any]] = []
    for tag, body in iter_packets(data):
        if tag != 2:
            continue
        info = _parse_signature_packet(body)
        issuer_fingerprint = info["issuer_fingerprint"]
        issuer_key_id = info["issuer_key_id"]
        if issuer_fingerprint is not None:
            is_self: bool | None = (
                bytes.fromhex(issuer_fingerprint) == primary_fingerprint
            )
        elif issuer_key_id is not None:
            is_self = bytes.fromhex(issuer_key_id) == primary_key_id
        else:
            is_self = None
        info["is_self_signature"] = is_self
        results.append(info)
    return results


# ---------------------------------------------------------------------------
# 5. Autocrypt presence detection (key parsed, never verified)
# ---------------------------------------------------------------------------

def _openpgp_primary_key_info(keydata: bytes) -> dict[str, Any]:
    """
    Reads only the first OpenPGP packet header and the key version octet.
    No cryptography is performed: this reports the key version and the
    fingerprint length it implies (v4 -> 20 bytes, v5/v6 -> 32 bytes).
    Raises ValueError when the bytes are not an OpenPGP public-key packet.
    """
    if not keydata:
        raise ValueError("empty keydata")
    tag, body = next(iter_packets(keydata))
    if tag != 6:
        raise ValueError(f"first OpenPGP packet is not a public-key packet (tag {tag})")
    if not body:
        raise ValueError("truncated OpenPGP public-key packet")
    key_version = body[0]
    return {
        "key_version": key_version,
        "fingerprint_length": _FINGERPRINT_LENGTH_BY_KEY_VERSION.get(key_version),
    }


def detect_autocrypt(raw: bytes) -> dict[str, Any] | None:
    """
    Parses an ``Autocrypt:`` header (RFC 7440-style attributes) and reports what
    can be learned without cryptographic verification:

      - ``addr``: claimed address (None when the header omits it)
      - ``keydata``: the base64 key material exactly as transmitted
      - ``keydata_bytes``: decoded length, or None on failure
      - ``key_version`` / ``fingerprint_length``: from the first packet's
        version octet (length in bytes; None when unknown)
      - ``fingerprint`` / ``key_id`` / ``algorithm``: from parse_public_key(),
        None when the key does not parse
      - ``has_self_signature``: whether any signature packet claims to be a
        self-signature (issuer matches the primary key) - NOT verified
      - ``prefer_encrypt``: declared preference, or None
      - ``critical_attrs``: ``_``-prefixed attribute names (critical per spec)
      - ``parse_error``: None on success, else a message explaining what could
        not be read

    Returns None when the message carries no Autocrypt header. The key is
    NEVER verified or treated as authentic here - self-signature validation
    needs an optional OpenPGP dependency. A malformed Autocrypt header is
    reported through ``parse_error`` rather than rejected, because it is
    optional metadata and must not take down the SMTP bridge. Raises
    ValueError only when the input is not a message at all.
    """
    data = _require_message_bytes(raw, "detect_autocrypt")
    _validate_header_block(data)

    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    raw_header = msg.get("Autocrypt")
    if not raw_header:
        return None

    attrs: dict[str, str] = {}
    for part in _unfold(str(raw_header)).split(";"):
        part = part.strip()
        if not part:
            continue
        name, sep, value = part.partition("=")
        if sep:
            attrs[name.strip().lower()] = value.strip()

    keydata_b64 = "".join(attrs.get("keydata", "").split())
    result: dict[str, Any] = {
        "addr": attrs.get("addr"),
        "keydata": keydata_b64,
        "keydata_bytes": None,
        "key_version": None,
        "fingerprint_length": None,
        "fingerprint": None,
        "key_id": None,
        "algorithm": None,
        "has_self_signature": None,
        "prefer_encrypt": attrs.get("prefer-encrypt"),
        "critical_attrs": sorted(name for name in attrs if name.startswith("_")),
        "parse_error": None,
    }
    if not keydata_b64:
        result["parse_error"] = "Autocrypt header has no keydata attribute"
        return result
    try:
        keydata = base64.b64decode(keydata_b64, validate=True)
    except ValueError as exc:  # binascii.Error is a ValueError subclass
        result["parse_error"] = f"keydata is not valid base64: {exc}"
        return result

    result["keydata_bytes"] = len(keydata)
    try:
        result.update(_openpgp_primary_key_info(keydata))
        primary = parse_public_key(keydata)
        signatures = self_signatures(keydata, primary["fingerprint"])
    except ValueError as exc:
        result["parse_error"] = str(exc)
        return result
    result["fingerprint"] = primary["fingerprint"]
    result["key_id"] = primary["key_id"]
    result["algorithm"] = primary["algorithm"]
    result["has_self_signature"] = any(
        signature["is_self_signature"] for signature in signatures
    )
    return result


# ---------------------------------------------------------------------------
# 6. Optional extras: lazy imports, named errors and crypto hooks
# ---------------------------------------------------------------------------
# The core is stdlib-only. Everything below imports its library inside the
# function body, never at module load, so `import postboxd.email_interop`
# works on a machine with no extras installed. See
# docs/17-ADR-OPTIONAL-EXTRAS.md for the policy and the licence review.

#: Optional module name -> (extra group, distribution name on PyPI).
_OPTIONAL_EXTRAS: dict[str, tuple[str, str]] = {
    "pgpy": ("pgp", "PGPy"),
    "dkim": ("crypto", "dkimpy"),
}


class OptionalDependencyError(ImportError):
    """
    Raised when a feature needs an optional dependency that is not installed.

    Subclasses ImportError, so ``except ImportError`` keeps working and the
    failure reads as what it is: a missing import, not a protocol error.

    Attributes:
      - ``extra``: the pip extra that provides the dependency (None if unknown)
      - ``package``: the distribution name to install (None if unknown)
      - ``install_hint``: the exact pip command for the extra, or None
    """

    def __init__(
        self,
        message: str,
        *,
        extra: str | None = None,
        package: str | None = None,
    ) -> None:
        super().__init__(message)
        self.extra = extra
        self.package = package
        self.install_hint = f"pip install 'postboxd[{extra}]'" if extra else None


def _require_optional(
    module_name: str,
    func_name: str,
    required_attributes: tuple[str, ...],
) -> Any:
    """
    Imports an optional dependency lazily and feature-detects the API it needs.

    Only ever called from the hook functions below, never at module load.
    Raises OptionalDependencyError (an ImportError) with the install hint when
    the module is missing or the installed version lacks a required attribute.
    Any other import failure propagates unchanged.
    """
    extra, package = _OPTIONAL_EXTRAS[module_name]
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise OptionalDependencyError(
            f"{func_name}() needs the optional '{extra}' extra ({package}): "
            f"pip install 'postboxd[{extra}]' (or: pip install {package})",
            extra=extra,
            package=package,
        ) from exc
    missing = [name for name in required_attributes if not hasattr(module, name)]
    if missing:
        raise OptionalDependencyError(
            f"{func_name}() needs {module_name} providing {', '.join(missing)}; "
            f"the installed version is too old: pip install --upgrade {package}",
            extra=extra,
            package=package,
        )
    return module


def _optional_bytes(value: bytes | bytearray, argument: str, func_name: str) -> bytes:
    """Validates a binary hook argument and returns an immutable copy."""
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(
            f"{func_name}() expects {argument} as bytes, got {type(value).__name__}"
        )
    return bytes(value)


def verify_openpgp_signature(
    signed_data: bytes,
    public_key: bytes,
    signature: bytes,
) -> dict[str, Any]:
    """
    Verifies a detached OpenPGP signature over `signed_data` with `public_key`.

    Requires the optional ``pgp`` extra (PGPy), imported lazily. Returns a dict:

      - ``valid``: whether the signature verifies
      - ``signer_fingerprint``: the signer PGPy reports, or None
      - ``hash_algorithm``: signature hash algorithm name, or None
      - ``detail``: PGPy's verification result rendered as text

    Raises OptionalDependencyError (an ImportError) when PGPy is absent.
    Raises ValueError when the key or signature blob cannot be parsed; PGPy's
    own exceptions propagate unchanged.
    """
    pgpy = _require_optional(
        "pgpy", "verify_openpgp_signature", ("PGPKey", "PGPSignature")
    )
    payload = _optional_bytes(signed_data, "signed_data", "verify_openpgp_signature")
    key_blob = _optional_bytes(public_key, "public_key", "verify_openpgp_signature")
    signature_blob = _optional_bytes(signature, "signature", "verify_openpgp_signature")

    key, _ = pgpy.PGPKey.from_blob(key_blob)
    sig = pgpy.PGPSignature.from_blob(signature_blob)
    verified, result = key.verify(payload, sig)
    hash_algorithm = getattr(sig, "hash_algorithm", None)
    return {
        "valid": bool(verified),
        "signer_fingerprint": getattr(sig, "signer", None),
        "hash_algorithm": getattr(hash_algorithm, "name", None)
        or (str(hash_algorithm) if hash_algorithm is not None else None),
        "detail": getattr(result, "message", None) or str(result),
    }


def decrypt_openpgp(
    encrypted: bytes,
    private_key: bytes,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """
    Decrypts an OpenPGP message (ASCII armor or binary) with a private key.

    Requires the optional ``pgp`` extra (PGPy), imported lazily. When
    `passphrase` is given the key is unlocked for the duration of the call.
    Returns a dict:

      - ``plaintext``: decrypted literal data (bytes or str, as PGPy returns it)
      - ``filename``: literal-data filename, or None
      - ``is_signed``: whether the decrypted message carries signatures
      - ``signatures``: claimed signer identities PGPy exposes, as strings

    Raises OptionalDependencyError (an ImportError) when PGPy is absent.
    A wrong passphrase or a corrupt message raises PGPy's own exceptions.
    """
    pgpy = _require_optional("pgpy", "decrypt_openpgp", ("PGPKey", "PGPMessage"))
    key_blob = _optional_bytes(private_key, "private_key", "decrypt_openpgp")
    message_blob = _optional_bytes(encrypted, "encrypted", "decrypt_openpgp")
    if passphrase is not None and not isinstance(passphrase, str):
        raise TypeError("decrypt_openpgp() expects passphrase as str or None")

    key, _ = pgpy.PGPKey.from_blob(key_blob)
    message = pgpy.PGPMessage.from_blob(message_blob)
    if passphrase is None:
        decrypted = key.decrypt(message)
    else:
        if not hasattr(key, "unlock"):
            raise OptionalDependencyError(
                "decrypt_openpgp() cannot unlock this key: the installed PGPy has "
                "no unlock(); pip install --upgrade PGPy",
                extra="pgp",
                package="PGPy",
            )
        with key.unlock(passphrase):
            decrypted = key.decrypt(message)

    signatures: list[str] = []
    for sig in getattr(decrypted, "signatures", None) or []:
        signer = getattr(sig, "signer", None)
        if signer is not None:
            signatures.append(str(signer))
    return {
        "plaintext": getattr(decrypted, "message", None),
        "filename": getattr(decrypted, "filename", None),
        "is_signed": bool(getattr(decrypted, "is_signed", False)),
        "signatures": signatures,
    }


def _dkim_signature_tags(raw: bytes) -> dict[str, str]:
    """Parses the first DKIM-Signature header into lowercase tag -> value (stdlib only)."""
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    header = msg.get("DKIM-Signature")
    if not header:
        return {}
    tags: dict[str, str] = {}
    for part in _unfold(str(header)).split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name.strip():
            tags[name.strip().lower()] = value.strip()
    return tags


def verify_dkim(
    raw: bytes,
    dnsfunc: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """
    Verifies the first DKIM signature of an RFC 5322 message.

    Requires the optional ``crypto`` extra (dkimpy), imported lazily. The
    default DNS lookup needs dkimpy's DNS dependency (dnspython); tests and
    offline callers can inject `dnsfunc`, with the same contract as
    ``dkim.verify``: a callable returning the TXT record strings for a name.

    Returns a dict:

      - ``valid``: whether the signature verified
      - ``signature_domain`` / ``signature_selector``: the ``d=``/``s=`` tags
        of the signature header being checked (parsed with the stdlib)
      - ``detail``: human-readable outcome

    Raises OptionalDependencyError (an ImportError) when dkimpy is absent.
    DNS failures and dkimpy errors other than a malformed message propagate
    unchanged.
    """
    dkim = _require_optional("dkim", "verify_dkim", ("verify",))
    data = _require_message_bytes(raw, "verify_dkim")
    tags = _dkim_signature_tags(data)
    if not tags:
        return {
            "valid": False,
            "signature_domain": None,
            "signature_selector": None,
            "detail": "message has no DKIM-Signature header",
        }
    kwargs: dict[str, Any] = {"dnsfunc": dnsfunc} if dnsfunc is not None else {}
    try:
        valid = bool(dkim.verify(data, **kwargs))
    except Exception as exc:
        message_format_error = getattr(dkim, "MessageFormatError", None)
        if message_format_error is None or not isinstance(exc, message_format_error):
            raise
        valid = False
        detail = str(exc)
    else:
        detail = "signature verified" if valid else "signature did not verify"
    return {
        "valid": valid,
        "signature_domain": tags.get("d"),
        "signature_selector": tags.get("s"),
        "detail": detail,
    }
