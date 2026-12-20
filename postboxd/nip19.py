"""NIP-19 bech32 entities with strict TLV validation (stdlib only).

Implements the six common NIP-19 entities:
  - ``npub`` / ``nsec`` / ``note``: bare 32-byte keys and event ids.
  - ``nprofile`` / ``nevent`` / ``naddr``: TLV payloads with relay hints,
    author, kind and (for ``naddr``) the addressable-event identifier.

Notes and limits:
  - Bech32 (BIP-173 checksum constant 1) only; bech32m payloads are rejected.
  - Bare keys/ids must decode to exactly 32 bytes.
  - Unknown TLV types are ignored per NIP-19, while truncated, duplicate
    singleton or wrongly-sized known TLVs are rejected.
  - Strings are limited to 5000 characters as recommended by NIP-19.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

MAX_NIP19_LENGTH = 5000
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CHARSET_INDEX = {c: i for i, c in enumerate(_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_BARE_PREFIXES = {"npub", "nsec", "note"}
_TLV_PREFIXES = {"nprofile", "nevent", "naddr"}
_SUPPORTED_PREFIXES = _BARE_PREFIXES | _TLV_PREFIXES


class Nip19Error(ValueError):
    """Raised for malformed or unsupported NIP-19 strings."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


# ---------------------------------------------------------------------------
# Bech32 (BIP-173) primitives
# ---------------------------------------------------------------------------

def _bech32_polymod(values: Iterable[int]) -> int:
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_encode(hrp: str, data: list[int]) -> str:
    values = _hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ _BECH32_CONST
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)


def _bech32_decode(bech: str) -> tuple[str, list[int]]:
    if not isinstance(bech, str):
        raise Nip19Error("INVALID_TYPE", "NIP-19 value must be a string")
    if len(bech) == 0:
        raise Nip19Error("EMPTY", "empty NIP-19 string")
    if len(bech) > MAX_NIP19_LENGTH:
        raise Nip19Error("TOO_LONG", f"NIP-19 string exceeds {MAX_NIP19_LENGTH} characters")
    if any(ord(c) < 33 or ord(c) > 126 for c in bech):
        raise Nip19Error("INVALID_CHARACTER", "NIP-19 string contains non-printable/ASCII characters")
    if bech.lower() != bech and bech.upper() != bech:
        raise Nip19Error("MIXED_CASE", "bech32 strings must not mix upper and lower case")
    bech = bech.lower()
    pos = bech.rfind("1")
    if pos < 1 or pos + 7 > len(bech):
        raise Nip19Error("INVALID_FORMAT", "missing bech32 separator or checksum")
    hrp = bech[:pos]
    data_part = bech[pos + 1 :]
    data: list[int] = []
    for ch in data_part:
        if ch not in _CHARSET_INDEX:
            raise Nip19Error("INVALID_CHARACTER", f"invalid bech32 character: {ch!r}")
        data.append(_CHARSET_INDEX[ch])
    polymod = _bech32_polymod(_hrp_expand(hrp) + data)
    if polymod == _BECH32M_CONST:
        raise Nip19Error("BECH32M_NOT_ALLOWED", "NIP-19 uses bech32, not bech32m")
    if polymod != _BECH32_CONST:
        raise Nip19Error("BAD_CHECKSUM", "bech32 checksum mismatch")
    return hrp, data[:-6]


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise Nip19Error("INVALID_DATA", "value out of range for bit conversion")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise Nip19Error("INVALID_PADDING", "non-zero padding in bech32 data")
    return ret


def _encode_raw(hrp: str, payload: bytes) -> str:
    data = _convertbits(payload, 8, 5, pad=True)
    encoded = _bech32_encode(hrp, data)
    if len(encoded) > MAX_NIP19_LENGTH:
        raise Nip19Error("TOO_LONG", f"encoded NIP-19 value exceeds {MAX_NIP19_LENGTH} characters")
    return encoded


def _decode_raw(bech: str) -> tuple[str, bytes]:
    hrp, data = _bech32_decode(bech)
    if hrp not in _SUPPORTED_PREFIXES:
        raise Nip19Error("UNSUPPORTED_PREFIX", f"unsupported NIP-19 prefix: {hrp!r}")
    payload = bytes(_convertbits(data, 5, 8, pad=False))
    return hrp, payload


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _normalize_hex32(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise Nip19Error("INVALID_HEX", f"{field_name} must be 32-byte lowercase hex")
    return value


def _decode_utf8(raw: bytes, field_name: str, *, allow_empty: bool = False) -> str:
    if not raw and not allow_empty:
        raise Nip19Error("INVALID_TLV", f"{field_name} must not be empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Nip19Error("INVALID_TLV", f"{field_name} is not valid UTF-8") from exc
    if any(ord(c) < 32 or ord(c) > 126 for c in text):
        raise Nip19Error("INVALID_TLV", f"{field_name} contains non-ASCII/control characters")
    return text


def _tlv_item(tlv_type: int, value: bytes) -> bytes:
    if not (0 <= tlv_type <= 255):
        raise Nip19Error("INVALID_TLV_TYPE", "TLV type must fit in one byte")
    if len(value) > 255:
        raise Nip19Error("INVALID_TLV_LENGTH", "TLV value exceeds 255 bytes")
    return bytes([tlv_type, len(value)]) + value


def _encode_relays(relays: Iterable[str]) -> list[bytes]:
    out: list[bytes] = []
    for relay in relays:
        if not isinstance(relay, str) or not relay:
            raise Nip19Error("INVALID_RELAY", "relay hint must be a non-empty string")
        try:
            raw = relay.encode("ascii")
        except UnicodeEncodeError as exc:
            raise Nip19Error("INVALID_RELAY", "relay hint must be ASCII") from exc
        if any(b < 32 or b > 126 for b in raw):
            raise Nip19Error("INVALID_RELAY", "relay hint contains control characters")
        out.append(_tlv_item(1, raw))
    return out


def _parse_tlv(payload: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    i = 0
    while i < len(payload):
        if i + 2 > len(payload):
            raise Nip19Error("TRUNCATED_TLV", "truncated TLV header")
        t = payload[i]
        length = payload[i + 1]
        i += 2
        if i + length > len(payload):
            raise Nip19Error("TRUNCATED_TLV", "TLV length exceeds payload")
        items.append((t, payload[i : i + length]))
        i += length
    return items


def _split_tlv(payload: bytes, prefix: str) -> tuple[dict[int, bytes], list[str]]:
    special: dict[int, bytes] = {}
    relays: list[str] = []
    singleton_types = {0, 2, 3}
    for t, value in _parse_tlv(payload):
        if t == 1:
            relays.append(_decode_utf8(value, "relay"))
        elif t in singleton_types:
            if t in special:
                raise Nip19Error("DUPLICATE_TLV", f"duplicate TLV type {t} in {prefix}")
            special[t] = value
        # Unknown TLV types are ignored per NIP-19.
    return special, relays


# ---------------------------------------------------------------------------
# Bare entities
# ---------------------------------------------------------------------------

def encode_npub(pubkey_hex: str) -> str:
    return _encode_raw("npub", bytes.fromhex(_normalize_hex32(pubkey_hex, "pubkey")))


def decode_npub(value: str) -> str:
    hrp, payload = _decode_raw(value)
    if hrp != "npub":
        raise Nip19Error("WRONG_PREFIX", f"expected npub, got {hrp}")
    if len(payload) != 32:
        raise Nip19Error("INVALID_LENGTH", "npub payload must be exactly 32 bytes")
    return payload.hex()


def encode_nsec(privkey_hex: str) -> str:
    return _encode_raw("nsec", bytes.fromhex(_normalize_hex32(privkey_hex, "private key")))


def decode_nsec(value: str) -> str:
    hrp, payload = _decode_raw(value)
    if hrp != "nsec":
        raise Nip19Error("WRONG_PREFIX", f"expected nsec, got {hrp}")
    if len(payload) != 32:
        raise Nip19Error("INVALID_LENGTH", "nsec payload must be exactly 32 bytes")
    return payload.hex()


def encode_note(event_id_hex: str) -> str:
    return _encode_raw("note", bytes.fromhex(_normalize_hex32(event_id_hex, "event id")))


def decode_note(value: str) -> str:
    hrp, payload = _decode_raw(value)
    if hrp != "note":
        raise Nip19Error("WRONG_PREFIX", f"expected note, got {hrp}")
    if len(payload) != 32:
        raise Nip19Error("INVALID_LENGTH", "note payload must be exactly 32 bytes")
    return payload.hex()


# ---------------------------------------------------------------------------
# TLV entities
# ---------------------------------------------------------------------------

def encode_nprofile(pubkey_hex: str, relays: Iterable[str] = ()) -> str:
    pubkey = _normalize_hex32(pubkey_hex, "pubkey")
    payload = b"".join([_tlv_item(0, bytes.fromhex(pubkey)), *_encode_relays(relays)])
    return _encode_raw("nprofile", payload)


def decode_nprofile(value: str) -> dict[str, Any]:
    hrp, payload = _decode_raw(value)
    if hrp != "nprofile":
        raise Nip19Error("WRONG_PREFIX", f"expected nprofile, got {hrp}")
    special, relays = _split_tlv(payload, "nprofile")
    if 0 not in special:
        raise Nip19Error("MISSING_TLV", "nprofile requires a pubkey TLV (type 0)")
    if len(special[0]) != 32:
        raise Nip19Error("INVALID_LENGTH", "nprofile pubkey TLV must be 32 bytes")
    return {"type": "nprofile", "pubkey": special[0].hex(), "relays": relays}


def encode_nevent(
    event_id_hex: str,
    relays: Iterable[str] = (),
    author: str | None = None,
    kind: int | None = None,
) -> str:
    event_id = _normalize_hex32(event_id_hex, "event id")
    parts: list[bytes] = [_tlv_item(0, bytes.fromhex(event_id))]
    parts.extend(_encode_relays(relays))
    if author is not None:
        parts.append(_tlv_item(2, bytes.fromhex(_normalize_hex32(author, "author"))))
    if kind is not None:
        if not isinstance(kind, int) or isinstance(kind, bool) or not (0 <= kind <= 0xFFFFFFFF):
            raise Nip19Error("INVALID_KIND", "kind must be an unsigned 32-bit integer")
        parts.append(_tlv_item(3, kind.to_bytes(4, "big")))
    return _encode_raw("nevent", b"".join(parts))


def decode_nevent(value: str) -> dict[str, Any]:
    hrp, payload = _decode_raw(value)
    if hrp != "nevent":
        raise Nip19Error("WRONG_PREFIX", f"expected nevent, got {hrp}")
    special, relays = _split_tlv(payload, "nevent")
    if 0 not in special:
        raise Nip19Error("MISSING_TLV", "nevent requires an event-id TLV (type 0)")
    if len(special[0]) != 32:
        raise Nip19Error("INVALID_LENGTH", "nevent id TLV must be 32 bytes")
    author: str | None = None
    if 2 in special:
        if len(special[2]) != 32:
            raise Nip19Error("INVALID_LENGTH", "nevent author TLV must be 32 bytes")
        author = special[2].hex()
    kind: int | None = None
    if 3 in special:
        if len(special[3]) != 4:
            raise Nip19Error("INVALID_LENGTH", "nevent kind TLV must be 4 bytes")
        kind = int.from_bytes(special[3], "big")
    return {
        "type": "nevent",
        "id": special[0].hex(),
        "relays": relays,
        "author": author,
        "kind": kind,
    }


def encode_naddr(
    identifier: str,
    pubkey_hex: str,
    kind: int,
    relays: Iterable[str] = (),
) -> str:
    if not isinstance(identifier, str):
        raise Nip19Error("INVALID_IDENTIFIER", "identifier must be a string")
    try:
        ident_bytes = identifier.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise Nip19Error("INVALID_IDENTIFIER", "identifier is not valid UTF-8") from exc
    if len(ident_bytes) > 255:
        raise Nip19Error("INVALID_TLV_LENGTH", "identifier exceeds 255 bytes")
    pubkey = _normalize_hex32(pubkey_hex, "pubkey")
    if not isinstance(kind, int) or isinstance(kind, bool) or not (0 <= kind <= 0xFFFFFFFF):
        raise Nip19Error("INVALID_KIND", "kind must be an unsigned 32-bit integer")
    parts: list[bytes] = [
        _tlv_item(0, ident_bytes),
        *_encode_relays(relays),
        _tlv_item(2, bytes.fromhex(pubkey)),
        _tlv_item(3, kind.to_bytes(4, "big")),
    ]
    return _encode_raw("naddr", b"".join(parts))


def decode_naddr(value: str) -> dict[str, Any]:
    hrp, payload = _decode_raw(value)
    if hrp != "naddr":
        raise Nip19Error("WRONG_PREFIX", f"expected naddr, got {hrp}")
    special, relays = _split_tlv(payload, "naddr")
    if 0 not in special:
        raise Nip19Error("MISSING_TLV", "naddr requires an identifier TLV (type 0)")
    if 2 not in special:
        raise Nip19Error("MISSING_TLV", "naddr requires an author TLV (type 2)")
    if 3 not in special:
        raise Nip19Error("MISSING_TLV", "naddr requires a kind TLV (type 3)")
    if len(special[2]) != 32:
        raise Nip19Error("INVALID_LENGTH", "naddr author TLV must be 32 bytes")
    if len(special[3]) != 4:
        raise Nip19Error("INVALID_LENGTH", "naddr kind TLV must be 4 bytes")
    identifier = _decode_utf8(special[0], "identifier", allow_empty=True)
    return {
        "type": "naddr",
        "identifier": identifier,
        "pubkey": special[2].hex(),
        "kind": int.from_bytes(special[3], "big"),
        "relays": relays,
    }


def decode_nip19(value: str) -> dict[str, Any]:
    """Decode any supported NIP-19 entity into a typed dictionary."""
    hrp, payload = _decode_raw(value)
    if hrp == "npub":
        if len(payload) != 32:
            raise Nip19Error("INVALID_LENGTH", "npub payload must be exactly 32 bytes")
        return {"type": "npub", "pubkey": payload.hex()}
    if hrp == "nsec":
        if len(payload) != 32:
            raise Nip19Error("INVALID_LENGTH", "nsec payload must be exactly 32 bytes")
        return {"type": "nsec", "privkey": payload.hex()}
    if hrp == "note":
        if len(payload) != 32:
            raise Nip19Error("INVALID_LENGTH", "note payload must be exactly 32 bytes")
        return {"type": "note", "id": payload.hex()}
    if hrp == "nprofile":
        return decode_nprofile(value)
    if hrp == "nevent":
        return decode_nevent(value)
    if hrp == "naddr":
        return decode_naddr(value)
    raise Nip19Error("UNSUPPORTED_PREFIX", f"unsupported NIP-19 prefix: {hrp!r}")
