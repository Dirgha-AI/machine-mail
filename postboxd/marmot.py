"""
Marmot (MLS-over-Nostr) transport-envelope compatibility for postboxd
=====================================================================

Why this module exists
----------------------
``docs/13-LANDSCAPE-AUDIT.md`` requires Machine Mail groups to interoperate
with Marmot (https://github.com/marmot-protocol/marmot, MIT) or the groups
fragment from the wider Nostr ecosystem. Embedding OpenMLS (Rust) in this
stdlib-only Python daemon is out of scope for this wave, so this module
implements *spec-level envelope compatibility*: it produces and validates the
cleartext Nostr transport objects Marmot defines, and treats the MLS security
bytes they carry as opaque.

Wire-compatible today (envelope shape only)
-------------------------------------------
* ``kind 30443`` KeyPackage publication: addressable event with ``d`` (slot),
  ``i`` (KeyPackageRef), ``mls_protocol_version`` (``1.0``), and one id-list
  tag each for ``mls_ciphersuite``, ``mls_extensions``, ``mls_proposals`` and
  ``app_components``; optional ``client``; content is
  ``base64(MLSMessage(mls_key_package))``.
* ``kind 445`` group-message delivery: exactly one ``h`` tag carrying the
  32-byte ``nostr_group_id`` in lowercase hex, optional NIP-40 ``expiration``
  and no other tags; content is ``base64(nonce || ChaCha20-Poly1305(...))``.
* Welcome delivery through NIP-59 (``kind 1059`` gift wrap -> ``kind 13``
  seal -> unsigned Welcome rumor): ``kind 444`` (legacy classical) with
  ``e`` xor ``i``, one ``relays`` tag and optional ``ratchet_tree``; or
  ``kind 442`` (``MarmotPqWelcomeV1``) with strictly empty tags and
  ``base64(MarmotPqWelcomeV1)`` content.
* The unsigned, Nostr-shaped inner application payload (six members, no
  ``sig``) and its NIP-44 v2 encrypted application-message roundtrip.
* KeyPackage publication-slot derivation, slot/publication deletion requests
  (``kind 5``), and the Marmot message id ``SHA-256(mls_message_bytes)``.
* A payload budget planner for BLE (500 B) and LoRa (98-512 B) bearers.

NOT wire-compatible yet (needs real MLS)
---------------------------------------
This module does not generate or verify actual MLS bytes. It cannot create or
consume KeyPackages, Welcomes, MLS application messages or group secrets, it
cannot derive the MLS exporter key behind the ``kind 445`` ChaCha20-Poly1305
layer, and it cannot open or produce the ``MLKEM768-X25519`` HPKE blob inside
``MarmotPqWelcomeV1`` (``kind 442``). All of that is RFC 9420 MLS plus HPKE,
which stdlib Python does not provide; a stdlib-only daemon reaches it through
an OpenMLS sidecar/FFI boundary. A real Marmot client will reject the MLS
payloads carried here as group state, and this module never claims a group was
joined: it only guarantees that the envelopes carrying those payloads have the
kinds, tags, cardinalities and size checks the spec defines.

References (Marmot spec, ``master`` as read for this implementation):
``transports/nostr.md``, ``foundation/wire-envelopes.md``,
``foundation/key-packages.md``, ``foundation/application-messages.md``,
``app-components/nostr-routing-v1.md`` and
``app-components/nostr-welcome-wrap-key-v1.md``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from .crypto_hal import (
    compute_event_id,
    nip44_conv_key,
    nip44_decrypt,
    nip44_encrypt,
    schnorr_derive_pubkey,
    schnorr_sign,
    schnorr_verify,
)

# ---------------------------------------------------------------------------
# Registry constants (Marmot transports/nostr.md)
# ---------------------------------------------------------------------------

KIND_DELETION = 5
KIND_SEAL = 13
KIND_WELCOME_PQ = 442
KIND_WELCOME_LEGACY = 444
KIND_GROUP_MESSAGE = 445
KIND_GIFT_WRAP = 1059
KIND_KEYPACKAGE = 30443

#: ``marmot.member.account-identity-proof.v2`` - mandatory in every KeyPackage.
APP_COMPONENT_ACCOUNT_IDENTITY_PROOF_V2 = 0x8009
#: ``marmot.member.account-identity-proof.v3`` - advertised by v3-capable clients.
APP_COMPONENT_ACCOUNT_IDENTITY_PROOF_V3 = 0x8011

#: ``nostr_group_id`` is exactly 32 bytes (MarmotNostrRoutingV1).
NOSTR_GROUP_ID_BYTES = 32
#: A kind 445 content is ``nonce(12) || AEAD ciphertext incl. tag(16)``.
MIN_GROUP_EVENT_CONTENT_BYTES = 28

# Local resource limits. The spec lets relays/clients apply their own limits;
# these are generous compared with current profiles (a 0x0020 KeyPackage is
# ~15.4 KB, an inline Welcome ~21 KB) and are not protocol maximums.
MAX_KEYPACKAGE_BYTES = 65_536
MAX_WELCOME_BYTES = 2_097_152
MAX_GROUP_EVENT_CONTENT_BYTES = 2_097_152
MAX_RELAY_URLS = 16
MAX_RELAY_URL_BYTES = 512
MAX_CLIENT_TAG_BYTES = 64

# MarmotPqWelcomeV1 (kind 442), fixed fields for MLKEM768-X25519 (0x647a).
PQ_WELCOME_VERSION = 0x01
PQ_WELCOME_KEM_ID = 0x647A
PQ_WELCOME_ENC_BYTES = 1_120
PQ_WELCOME_MIN_CIPHERTEXT_BYTES = 52  # padded plaintext >= 36 + 16-byte AEAD tag
PQ_WELCOME_MIN_BYTES = 3 + PQ_WELCOME_ENC_BYTES + PQ_WELCOME_MIN_CIPHERTEXT_BYTES  # 1,175

#: NIP-59 randomized timestamp window (two days into the past).
NIP59_FUZZ_SECONDS = 2 * 86_400

# Bearer MTUs this codebase already assumes.
BLE_GATT_MTU_BYTES = 500  # postboxd.bitchat_ble_bridge.BLE_GATT_MTU_BYTES
LORA_MIN_MTU_BYTES = 98
LORA_MAX_MTU_BYTES = 512

_HEX_CHARS = frozenset("0123456789abcdef")
_APP_EVENT_MEMBERS = ("id", "pubkey", "created_at", "kind", "tags", "content")


class MarmotValidationError(ValueError):
    """Raised when a Marmot transport object is malformed or unsupported."""


# ---------------------------------------------------------------------------
# Small validation helpers
# ---------------------------------------------------------------------------

def _is_lower_hex(value: Any, length: int | None = None) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if length is not None and len(value) != length:
        return False
    if len(value) % 2:
        return False
    return all(ch in _HEX_CHARS for ch in value)


def _hex32(value: str | bytes, what: str) -> str:
    """Normalize a 32-byte value to 64 lowercase hex characters."""
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 32:
            raise MarmotValidationError(f"{what} must be exactly 32 bytes")
        return raw.hex()
    if isinstance(value, str):
        normalized = value.lower()
        if len(normalized) != 64 or any(ch not in _HEX_CHARS for ch in normalized):
            raise MarmotValidationError(f"{what} must be 64 hex characters")
        return normalized
    raise MarmotValidationError(f"{what} must be 32 bytes or 64 hex characters")


def _check_tags(tags: Any) -> None:
    if not isinstance(tags, list):
        raise MarmotValidationError("tags must be a list of string arrays")
    for tag in tags:
        if not isinstance(tag, list) or not tag:
            raise MarmotValidationError("each tag must be a non-empty array")
        for value in tag:
            if not isinstance(value, str):
                raise MarmotValidationError("tag values must be strings")


def _require_single_tag(tags: Sequence[Sequence[str]], name: str) -> list[str]:
    matches = [list(tag) for tag in tags if tag[0] == name]
    if len(matches) != 1:
        raise MarmotValidationError(
            f"expected exactly one {name!r} tag, found {len(matches)}"
        )
    return matches[0]


def _require_singleton_tag(tags: Sequence[Sequence[str]], name: str) -> str:
    tag = _require_single_tag(tags, name)
    if len(tag) != 2:
        raise MarmotValidationError(f"{name!r} tag must carry exactly one value")
    return tag[1]


def _id_list_tag(name: str, ids: Iterable[int]) -> list[str]:
    values: list[str] = []
    for raw in ids:
        number = int(raw)
        if not 0 <= number <= 0xFFFF:
            raise MarmotValidationError(f"{name} id out of uint16 range: {raw!r}")
        values.append(f"0x{number:04x}")
    if not values:
        raise MarmotValidationError(f"{name} needs at least one id")
    return [name, *values]


def _parse_id_list(
    tags: Sequence[Sequence[str]], name: str, *, exactly_one_value: bool = False
) -> tuple[int, ...]:
    tag = _require_single_tag(tags, name)
    values = tag[1:]
    if not values:
        raise MarmotValidationError(f"{name!r} tag must carry at least one id")
    ids: list[int] = []
    for value in values:
        if (
            len(value) != 6
            or not value.startswith("0x")
            or any(ch not in _HEX_CHARS for ch in value[2:])
        ):
            raise MarmotValidationError(
                f"{name!r} values must be 0x-prefixed lowercase 16-bit hex ids"
            )
        number = int(value, 16)
        if number in ids:
            raise MarmotValidationError(f"{name!r} tag repeats id {value}")
        ids.append(number)
    if exactly_one_value and len(ids) != 1:
        raise MarmotValidationError(f"{name!r} tag must carry exactly one id")
    return tuple(ids)


def _is_uint_decimal(value: str) -> bool:
    return (
        value.isascii()
        and value.isdigit()
        and (value == "0" or not value.startswith("0"))
    )


def _validate_relay_url(url: str) -> None:
    if not isinstance(url, str) or not 1 <= len(url.encode("utf-8")) <= MAX_RELAY_URL_BYTES:
        raise MarmotValidationError("relay URL must be 1..512 UTF-8 bytes")
    if not (url.startswith("wss://") or url.startswith("ws://")):
        raise MarmotValidationError("relay URL must use ws:// or wss://")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in url):
        raise MarmotValidationError("relay URL must not contain whitespace/control chars")


def _decode_b64(content: str, what: str) -> bytes:
    if not content:
        raise MarmotValidationError(f"{what}: content must not be empty")
    try:
        return base64.b64decode(content.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise MarmotValidationError(f"{what}: content is not standard base64") from exc


def _check_mls_bytes(env: "MarmotEnvelope", decoded: bytes) -> None:
    if env.mls_message_bytes and bytes(env.mls_message_bytes) != decoded:
        raise MarmotValidationError(
            "mls_message_bytes does not match the decoded event content"
        )


def _fuzzed_timestamp(base: int) -> int:
    return int(base) - secrets.randbelow(NIP59_FUZZ_SECONDS)


def _default_rumor_timestamp(created_at: int | None) -> int:
    if created_at is not None:
        return int(created_at)
    return _fuzzed_timestamp(int(time.time()))


# ---------------------------------------------------------------------------
# Kind-specific envelope validation
# ---------------------------------------------------------------------------

def _validate_keypackage(env: "MarmotEnvelope") -> None:
    tags = env.tags
    slot = _require_singleton_tag(tags, "d")
    if not _is_lower_hex(slot, 64):
        raise MarmotValidationError("'d' slot id must be 64 lowercase hex characters")
    if _require_singleton_tag(tags, "mls_protocol_version") != "1.0":
        raise MarmotValidationError("mls_protocol_version must be '1.0'")
    ref = _require_singleton_tag(tags, "i")
    if not _is_lower_hex(ref) or len(ref) < 64:
        raise MarmotValidationError("'i' KeyPackageRef must be lowercase hex, >= 32 bytes")
    _parse_id_list(tags, "mls_ciphersuite", exactly_one_value=True)
    _parse_id_list(tags, "mls_extensions")
    _parse_id_list(tags, "mls_proposals")
    app_components = _parse_id_list(tags, "app_components")
    if APP_COMPONENT_ACCOUNT_IDENTITY_PROOF_V2 not in app_components:
        raise MarmotValidationError("app_components must advertise 0x8009")
    decoded = _decode_b64(env.content, "kind 30443")
    if len(decoded) > MAX_KEYPACKAGE_BYTES:
        raise MarmotValidationError(
            f"kind 30443 content exceeds the local {MAX_KEYPACKAGE_BYTES}-byte limit"
        )
    _check_mls_bytes(env, decoded)


def _validate_group_message(env: "MarmotEnvelope") -> None:
    tags = env.tags
    group_id = _require_singleton_tag(tags, "h")
    if not _is_lower_hex(group_id, 64):
        raise MarmotValidationError("'h' must carry a 32-byte lowercase-hex group id")
    expirations = [tag for tag in tags if tag[0] == "expiration"]
    if len(expirations) > 1:
        raise MarmotValidationError("at most one 'expiration' tag is allowed")
    if expirations:
        if len(expirations[0]) != 2 or not _is_uint_decimal(expirations[0][1]):
            raise MarmotValidationError("'expiration' must carry one Unix timestamp")
    for tag in tags:
        if tag[0] not in ("h", "expiration"):
            raise MarmotValidationError(f"kind 445 must not carry a {tag[0]!r} tag")
    decoded = _decode_b64(env.content, "kind 445")
    if len(decoded) < MIN_GROUP_EVENT_CONTENT_BYTES:
        raise MarmotValidationError(
            "kind 445 content must hold a 12-byte nonce and 16-byte AEAD tag"
        )
    if len(decoded) > MAX_GROUP_EVENT_CONTENT_BYTES:
        raise MarmotValidationError(
            f"kind 445 content exceeds the local {MAX_GROUP_EVENT_CONTENT_BYTES}-byte limit"
        )


def _validate_ratchet_tree_tag(tag: Sequence[str]) -> None:
    if not 5 <= len(tag) <= 8:
        raise MarmotValidationError("'ratchet_tree' must carry 5..8 values")
    if tag[1] != "1":
        raise MarmotValidationError("'ratchet_tree' version must be '1'")
    if not _is_lower_hex(tag[2], 64):
        raise MarmotValidationError("'ratchet_tree' blob_sha256 must be 64 lowercase hex")
    if not _is_uint_decimal(tag[3]) or not 64 <= int(tag[3]) < 2**32:
        raise MarmotValidationError("'ratchet_tree' blob_size out of range")
    if not _is_uint_decimal(tag[4]) or int(tag[4]) >= 2**64:
        raise MarmotValidationError("'ratchet_tree' available_until out of range")
    locators = tag[5:]
    if not 1 <= len(locators) <= 4:
        raise MarmotValidationError("'ratchet_tree' needs 1..4 locators")
    if len(set(locators)) != len(locators):
        raise MarmotValidationError("'ratchet_tree' locators must be unique")
    for locator in locators:
        kind, separator, value = locator.partition(" ")
        if not separator:
            raise MarmotValidationError("'ratchet_tree' locator must be '<kind> <value>'")
        if (
            not 1 <= len(kind) <= 64
            or not kind.isascii()
            or not all(ch.islower() or ch.isdigit() or ch == "-" for ch in kind)
        ):
            raise MarmotValidationError("'ratchet_tree' locator kind is invalid")
        if not 1 <= len(value.encode("utf-8")) <= 2176:
            raise MarmotValidationError("'ratchet_tree' locator value is out of bounds")


def _validate_legacy_welcome(env: "MarmotEnvelope") -> None:
    tags = env.tags
    e_tags = [tag for tag in tags if tag[0] == "e"]
    i_tags = [tag for tag in tags if tag[0] == "i"]
    if len(e_tags) + len(i_tags) != 1:
        raise MarmotValidationError("kind 444 needs exactly one of an 'e' or 'i' tag")
    if e_tags:
        if len(e_tags[0]) != 2 or not _is_lower_hex(e_tags[0][1], 64):
            raise MarmotValidationError("'e' must carry one lowercase-hex event id")
    elif not _is_lower_hex(i_tags[0][1]) or len(i_tags[0][1]) < 64:
        raise MarmotValidationError("'i' must carry a lowercase-hex KeyPackageRef")
    relays = _require_single_tag(tags, "relays")[1:]
    if not 1 <= len(relays) <= MAX_RELAY_URLS:
        raise MarmotValidationError(f"'relays' must carry 1..{MAX_RELAY_URLS} URLs")
    if len(set(relays)) != len(relays):
        raise MarmotValidationError("'relays' values must be unique")
    for url in relays:
        _validate_relay_url(url)
    ratchet_trees = [tag for tag in tags if tag[0] == "ratchet_tree"]
    if len(ratchet_trees) > 1:
        raise MarmotValidationError("at most one 'ratchet_tree' tag is allowed")
    if ratchet_trees:
        _validate_ratchet_tree_tag(ratchet_trees[0])
    decoded = _decode_b64(env.content, "kind 444")
    if len(decoded) > MAX_WELCOME_BYTES:
        raise MarmotValidationError(
            f"kind 444 content exceeds the local {MAX_WELCOME_BYTES}-byte limit"
        )
    _check_mls_bytes(env, decoded)


def _validate_pq_welcome(env: "MarmotEnvelope") -> None:
    if env.tags:
        raise MarmotValidationError("kind 442 tags MUST be empty")
    if env.mls_message_bytes:
        raise MarmotValidationError(
            "kind 442 carries HPKE-encrypted bytes, not a plaintext MLSMessage"
        )
    decoded = _decode_b64(env.content, "kind 442")
    if len(decoded) < PQ_WELCOME_MIN_BYTES:
        raise MarmotValidationError(
            f"MarmotPqWelcomeV1 must be at least {PQ_WELCOME_MIN_BYTES} bytes"
        )
    if len(decoded) > MAX_WELCOME_BYTES:
        raise MarmotValidationError(
            f"kind 442 content exceeds the local {MAX_WELCOME_BYTES}-byte limit"
        )
    if decoded[0] != PQ_WELCOME_VERSION:
        raise MarmotValidationError("MarmotPqWelcomeV1 version must be 0x01")
    if int.from_bytes(decoded[1:3], "big") != PQ_WELCOME_KEM_ID:
        raise MarmotValidationError("MarmotPqWelcomeV1 kem_id must be 0x647a")


def _validate_gift_wrap(env: "MarmotEnvelope") -> None:
    recipient = _require_singleton_tag(env.tags, "p")
    if not _is_lower_hex(recipient, 64):
        raise MarmotValidationError("'p' must carry a lowercase-hex account pubkey")
    if len(env.tags) != 1:
        raise MarmotValidationError("kind 1059 Marmot gift wrap carries only a 'p' tag")
    if not env.content:
        raise MarmotValidationError("kind 1059 content must not be empty")


def _validate_seal(env: "MarmotEnvelope") -> None:
    if env.tags:
        raise MarmotValidationError("kind 13 seal tags MUST be empty")
    if not env.content:
        raise MarmotValidationError("kind 13 content must not be empty")


def _validate_by_kind(env: "MarmotEnvelope") -> None:
    if env.kind == KIND_KEYPACKAGE:
        _validate_keypackage(env)
    elif env.kind == KIND_GROUP_MESSAGE:
        _validate_group_message(env)
    elif env.kind == KIND_WELCOME_LEGACY:
        _validate_legacy_welcome(env)
    elif env.kind == KIND_WELCOME_PQ:
        _validate_pq_welcome(env)
    elif env.kind == KIND_GIFT_WRAP:
        _validate_gift_wrap(env)
    elif env.kind == KIND_SEAL:
        _validate_seal(env)
    else:
        raise MarmotValidationError(f"unsupported Marmot transport kind: {env.kind}")


# ---------------------------------------------------------------------------
# MarmotEnvelope
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MarmotEnvelope:
    """One Marmot transport object: kind, tags, content and (optionally) MLS bytes.

    ``mls_message_bytes`` is the transport-independent MLS security bytes when
    they are recoverable without MLS processing (kinds 30443 and 444). For
    kind 445 it stays empty because the content is encrypted, and for kind 442
    the MLS Welcome is HPKE-encrypted inside ``MarmotPqWelcomeV1``.
    """

    kind: int
    tags: list[list[str]]
    content: str
    mls_message_bytes: bytes = b""

    def validate(self) -> None:
        """Raise :class:`MarmotValidationError` unless this object matches the spec."""
        if not isinstance(self.kind, int) or isinstance(self.kind, bool):
            raise MarmotValidationError("kind must be an integer")
        _check_tags(self.tags)
        if not isinstance(self.content, str):
            raise MarmotValidationError("content must be a string")
        if not isinstance(self.mls_message_bytes, (bytes, bytearray)):
            raise MarmotValidationError("mls_message_bytes must be bytes")
        _validate_by_kind(self)

    def to_nostr_event(
        self, pubkey: str, priv_hex: str, created_at: int | None = None
    ) -> dict[str, Any]:
        """Return a signed NIP-01 event (canonical id + BIP-340 signature).

        Kinds 442/444 are unsigned rumors by spec; use :meth:`to_rumor` for
        them instead, they are never published as standalone relay events.
        """
        if self.kind in (KIND_WELCOME_PQ, KIND_WELCOME_LEGACY):
            raise MarmotValidationError(
                f"kind {self.kind} is an unsigned Welcome rumor; use to_rumor()"
            )
        self.validate()
        normalized_pubkey = _hex32(pubkey, "pubkey")
        if schnorr_derive_pubkey(priv_hex) != normalized_pubkey:
            raise MarmotValidationError("priv_hex does not match pubkey")
        event: dict[str, Any] = {
            "pubkey": normalized_pubkey,
            "created_at": int(time.time()) if created_at is None else int(created_at),
            "kind": self.kind,
            "tags": [list(tag) for tag in self.tags],
            "content": self.content,
        }
        event["id"] = compute_event_id(event)
        event["sig"] = schnorr_sign(priv_hex, event["id"])
        return event

    def to_rumor(
        self, pubkey: str, created_at: int | None = None
    ) -> dict[str, Any]:
        """Return the unsigned inner Welcome rumor (kinds 442/444) for NIP-59."""
        self.validate()
        if self.kind not in (KIND_WELCOME_PQ, KIND_WELCOME_LEGACY):
            raise MarmotValidationError(
                f"kind {self.kind} is not an unsigned Welcome rumor"
            )
        normalized_pubkey = _hex32(pubkey, "pubkey")
        rumor: dict[str, Any] = {
            "pubkey": normalized_pubkey,
            "created_at": _default_rumor_timestamp(created_at),
            "kind": self.kind,
            "tags": [list(tag) for tag in self.tags],
            "content": self.content,
        }
        rumor["id"] = compute_event_id(rumor)
        return rumor

    @classmethod
    def from_nostr_event(
        cls, event: Any, *, verify_sig: bool = True
    ) -> "MarmotEnvelope":
        """Validate one Nostr transport event or Welcome rumor.

        Following ``transports/nostr.md``, the NIP-01 id is always verified
        before any field is trusted; the BIP-340 signature is verified unless
        ``verify_sig`` is false. Kinds 442/444 are rumors and MUST NOT carry a
        ``sig`` member at all.
        """
        if not isinstance(event, dict):
            raise MarmotValidationError("event must be a JSON object")
        kind = event.get("kind")
        if not isinstance(kind, int) or isinstance(kind, bool):
            raise MarmotValidationError("kind must be an integer")
        pubkey = event.get("pubkey")
        if not _is_lower_hex(pubkey, 64):
            raise MarmotValidationError("pubkey must be 64 lowercase hex characters")
        created_at = event.get("created_at")
        if not isinstance(created_at, int) or isinstance(created_at, bool):
            raise MarmotValidationError("created_at must be an integer")
        content = event.get("content")
        if not isinstance(content, str):
            raise MarmotValidationError("content must be a string")
        _check_tags(event.get("tags"))
        event_id = event.get("id")
        if not _is_lower_hex(event_id, 64):
            raise MarmotValidationError("id must be 64 lowercase hex characters")
        if compute_event_id(event) != event_id:
            raise MarmotValidationError("event id does not match canonical NIP-01 serialization")
        sig = event.get("sig")
        is_rumor = kind in (KIND_WELCOME_PQ, KIND_WELCOME_LEGACY)
        if is_rumor:
            if sig is not None:
                raise MarmotValidationError("Welcome rumors MUST NOT carry a 'sig' member")
        else:
            if not _is_lower_hex(sig, 128):
                raise MarmotValidationError("sig must be 128 lowercase hex characters")
            if verify_sig and not schnorr_verify(pubkey, event_id, sig):
                raise MarmotValidationError("invalid BIP-340 signature")
        mls_bytes = b""
        if kind in (KIND_KEYPACKAGE, KIND_WELCOME_LEGACY):
            mls_bytes = _decode_b64(content, f"kind {kind}")
        envelope = cls(
            kind=kind,
            tags=[list(tag) for tag in event["tags"]],
            content=content,
            mls_message_bytes=mls_bytes,
        )
        envelope.validate()
        return envelope


# ---------------------------------------------------------------------------
# KeyPackage publication (kind 30443)
# ---------------------------------------------------------------------------

def derive_suite_slot(d_primary: str | bytes, ciphersuite: int) -> str:
    """Return ``SHA-256("marmot-kp-slot-suite" || d_primary || u16_be(ciphersuite))``.

    Spec test vector: ``d_primary`` = ``0x11`` * 32 and ciphersuite ``0x0020``
    yields ``065cc2a7849248d2be4b28e06b083a9806350804eab30a9f928b463851e014a2``.
    """
    slot = _hex32(d_primary, "d_primary")
    suite = int(ciphersuite)
    if not 0 <= suite <= 0xFFFF:
        raise MarmotValidationError("ciphersuite must be a uint16")
    return hashlib.sha256(
        b"marmot-kp-slot-suite" + bytes.fromhex(slot) + suite.to_bytes(2, "big")
    ).hexdigest()


@dataclass(frozen=True)
class KeyPackagePublication:
    """Parsed kind 30443 fields (transport metadata only, not decoded MLS)."""

    pubkey: str
    created_at: int
    event_id: str
    slot_id: str
    keypackage_ref: str
    ciphersuite: int
    extensions: tuple[int, ...]
    proposals: tuple[int, ...]
    app_components: tuple[int, ...]
    client: str | None
    mls_message_bytes: bytes


def build_keypackage_event(
    pubkey: str,
    priv_hex: str,
    *,
    slot_id: str | bytes,
    keypackage_ref: str,
    ciphersuite: int,
    extensions: Sequence[int],
    proposals: Sequence[int],
    app_components: Sequence[int],
    mls_message_bytes: bytes,
    client: str | None = None,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build a signed kind 30443 KeyPackage publication event.

    ``mls_message_bytes`` must already be a serialized ``MLSMessage`` whose
    wire format is ``mls_key_package``; producing it needs OpenMLS. This
    function only frames and publishes the opaque bytes.
    """
    tags = [
        ["d", _hex32(slot_id, "slot id")],
        ["mls_protocol_version", "1.0"],
        ["i", str(keypackage_ref).lower()],
        _id_list_tag("mls_ciphersuite", [ciphersuite]),
        _id_list_tag("mls_extensions", extensions),
        _id_list_tag("mls_proposals", proposals),
        _id_list_tag("app_components", app_components),
    ]
    if client is not None:
        tags.append(["client", str(client)])
    raw = bytes(mls_message_bytes)
    envelope = MarmotEnvelope(
        kind=KIND_KEYPACKAGE,
        tags=tags,
        content=base64.b64encode(raw).decode("ascii"),
        mls_message_bytes=raw,
    )
    return envelope.to_nostr_event(pubkey, priv_hex, created_at)


def _optional_client_name(tags: Sequence[Sequence[str]]) -> str | None:
    clients = [tag for tag in tags if tag[0] == "client"]
    if len(clients) != 1 or len(clients[0]) < 2:
        return None
    name = clients[0][1]
    if not 1 <= len(name.encode("utf-8")) <= MAX_CLIENT_TAG_BYTES:
        return None
    return name


def parse_keypackage_event(
    event: Any, *, verify_sig: bool = True
) -> KeyPackagePublication:
    """Validate a kind 30443 event and return its transport-level fields."""
    envelope = MarmotEnvelope.from_nostr_event(event, verify_sig=verify_sig)
    if envelope.kind != KIND_KEYPACKAGE:
        raise MarmotValidationError("expected a kind 30443 KeyPackage event")
    tags = envelope.tags
    ciphersuite = _parse_id_list(
        tags, "mls_ciphersuite", exactly_one_value=True
    )[0]
    return KeyPackagePublication(
        pubkey=event["pubkey"],
        created_at=event["created_at"],
        event_id=event["id"],
        slot_id=_require_singleton_tag(tags, "d"),
        keypackage_ref=_require_singleton_tag(tags, "i"),
        ciphersuite=ciphersuite,
        extensions=_parse_id_list(tags, "mls_extensions"),
        proposals=_parse_id_list(tags, "mls_proposals"),
        app_components=_parse_id_list(tags, "app_components"),
        client=_optional_client_name(tags),
        mls_message_bytes=envelope.mls_message_bytes,
    )


def _signed_event(
    pubkey: str,
    priv_hex: str,
    created_at: int,
    kind: int,
    tags: list[list[str]],
    content: str,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "pubkey": pubkey,
        "created_at": int(created_at),
        "kind": kind,
        "tags": tags,
        "content": content,
    }
    event["id"] = compute_event_id(event)
    event["sig"] = schnorr_sign(priv_hex, event["id"])
    return event


def slot_deletion_event(
    pubkey: str,
    priv_hex: str,
    slot_id: str | bytes,
    *,
    created_at: int | None = None,
) -> dict[str, Any]:
    """NIP-09 kind 5 request deleting one KeyPackage publication slot."""
    author = _hex32(pubkey, "pubkey")
    if schnorr_derive_pubkey(priv_hex) != author:
        raise MarmotValidationError("priv_hex does not match pubkey")
    tags = [
        ["a", f"{KIND_KEYPACKAGE}:{author}:{_hex32(slot_id, 'slot id')}"],
        ["k", str(KIND_KEYPACKAGE)],
    ]
    return _signed_event(
        author,
        priv_hex,
        int(time.time()) if created_at is None else int(created_at),
        KIND_DELETION,
        tags,
        "",
    )


def publication_deletion_event(
    pubkey: str,
    priv_hex: str,
    event_id: str,
    *,
    created_at: int | None = None,
) -> dict[str, Any]:
    """NIP-09 kind 5 request deleting one kind 30443 publication by id."""
    author = _hex32(pubkey, "pubkey")
    if schnorr_derive_pubkey(priv_hex) != author:
        raise MarmotValidationError("priv_hex does not match pubkey")
    tags = [["e", str(event_id).lower()], ["k", str(KIND_KEYPACKAGE)]]
    return _signed_event(
        author,
        priv_hex,
        int(time.time()) if created_at is None else int(created_at),
        KIND_DELETION,
        tags,
        "",
    )


# ---------------------------------------------------------------------------
# Group message delivery (kind 445)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GroupMessage:
    """Parsed kind 445 transport fields; ``ciphertext`` is still encrypted."""

    pubkey: str
    event_id: str
    nostr_group_id: str
    ciphertext: bytes
    expiration: int | None


def group_message_event(
    ephemeral_priv_hex: str,
    nostr_group_id: str | bytes,
    content: bytes,
    *,
    expiration: int | None = None,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build a signed kind 445 event carrying already-encrypted content bytes.

    ``content`` is ``nonce(12) || ChaCha20-Poly1305(mls_message_bytes)``
    produced with the MLS exporter key; this module cannot derive that key.
    The caller MUST use a fresh ephemeral key that is not the account identity.
    """
    group_id = _hex32(nostr_group_id, "nostr_group_id")
    raw = bytes(content)
    if len(raw) < MIN_GROUP_EVENT_CONTENT_BYTES:
        raise MarmotValidationError(
            "kind 445 content must hold a 12-byte nonce and 16-byte AEAD tag"
        )
    tags = [["h", group_id]]
    if expiration is not None:
        if int(expiration) < 0:
            raise MarmotValidationError("expiration must be a Unix timestamp")
        tags.append(["expiration", str(int(expiration))])
    envelope = MarmotEnvelope(
        kind=KIND_GROUP_MESSAGE,
        tags=tags,
        content=base64.b64encode(raw).decode("ascii"),
    )
    return envelope.to_nostr_event(
        schnorr_derive_pubkey(ephemeral_priv_hex), ephemeral_priv_hex, created_at
    )


def parse_group_message_event(
    event: Any, *, verify_sig: bool = True
) -> GroupMessage:
    """Validate a kind 445 event and return its transport fields."""
    envelope = MarmotEnvelope.from_nostr_event(event, verify_sig=verify_sig)
    if envelope.kind != KIND_GROUP_MESSAGE:
        raise MarmotValidationError("expected a kind 445 group message event")
    expirations = [tag for tag in envelope.tags if tag[0] == "expiration"]
    return GroupMessage(
        pubkey=event["pubkey"],
        event_id=event["id"],
        nostr_group_id=_require_singleton_tag(envelope.tags, "h"),
        ciphertext=_decode_b64(envelope.content, "kind 445"),
        expiration=int(expirations[0][1]) if expirations else None,
    )


# ---------------------------------------------------------------------------
# Welcome delivery (NIP-59: kind 1059 -> kind 13 -> kind 444/442 rumor)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WelcomeEnvelope:
    """Parsed Welcome rumor (kind 444 legacy classical or kind 442 PQ)."""

    kind: int
    pubkey: str
    created_at: int
    rumor_id: str
    mls_welcome_bytes: bytes = b""
    pq_welcome_bytes: bytes = b""
    keypackage_event_id: str | None = None
    reinit_keypackage_ref: str | None = None
    relays: tuple[str, ...] = ()
    ratchet_tree: tuple[str, ...] | None = None


def build_legacy_welcome_rumor(
    pubkey: str,
    welcome_mls_bytes: bytes,
    *,
    relays: Sequence[str],
    keypackage_event_id: str | None = None,
    reinit_keypackage_ref: str | None = None,
    ratchet_tree: Sequence[str] | None = None,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build an unsigned kind 444 rumor around opaque ``mls_welcome`` bytes."""
    if (keypackage_event_id is None) == (reinit_keypackage_ref is None):
        raise MarmotValidationError(
            "exactly one of keypackage_event_id or reinit_keypackage_ref is required"
        )
    tags: list[list[str]] = []
    if keypackage_event_id is not None:
        tags.append(["e", str(keypackage_event_id).lower()])
    else:
        tags.append(["i", str(reinit_keypackage_ref).lower()])
    tags.append(["relays", *[str(url) for url in relays]])
    if ratchet_tree is not None:
        tags.append(list(ratchet_tree))
    raw = bytes(welcome_mls_bytes)
    envelope = MarmotEnvelope(
        kind=KIND_WELCOME_LEGACY,
        tags=tags,
        content=base64.b64encode(raw).decode("ascii"),
        mls_message_bytes=raw,
    )
    return envelope.to_rumor(pubkey, created_at)


def build_pq_welcome_rumor(
    pubkey: str,
    marmot_pq_welcome_bytes: bytes,
    *,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build an unsigned kind 442 rumor around a ``MarmotPqWelcomeV1`` blob.

    The blob must already be a valid HPKE (``MLKEM768-X25519``) structure;
    producing or opening it needs a post-quantum HPKE implementation.
    """
    envelope = MarmotEnvelope(
        kind=KIND_WELCOME_PQ,
        tags=[],
        content=base64.b64encode(bytes(marmot_pq_welcome_bytes)).decode("ascii"),
    )
    return envelope.to_rumor(pubkey, created_at)


def parse_welcome_rumor(rumor: Any) -> WelcomeEnvelope:
    """Validate an unsigned kind 444/442 rumor and return its fields."""
    envelope = MarmotEnvelope.from_nostr_event(rumor, verify_sig=False)
    if envelope.kind == KIND_WELCOME_LEGACY:
        e_tags = [tag for tag in envelope.tags if tag[0] == "e"]
        i_tags = [tag for tag in envelope.tags if tag[0] == "i"]
        ratchet_trees = [tag for tag in envelope.tags if tag[0] == "ratchet_tree"]
        return WelcomeEnvelope(
            kind=envelope.kind,
            pubkey=rumor["pubkey"],
            created_at=rumor["created_at"],
            rumor_id=rumor["id"],
            mls_welcome_bytes=envelope.mls_message_bytes,
            keypackage_event_id=e_tags[0][1] if e_tags else None,
            reinit_keypackage_ref=i_tags[0][1] if i_tags else None,
            relays=tuple(_require_single_tag(envelope.tags, "relays")[1:]),
            ratchet_tree=tuple(ratchet_trees[0][1:]) if ratchet_trees else None,
        )
    if envelope.kind == KIND_WELCOME_PQ:
        return WelcomeEnvelope(
            kind=envelope.kind,
            pubkey=rumor["pubkey"],
            created_at=rumor["created_at"],
            rumor_id=rumor["id"],
            pq_welcome_bytes=_decode_b64(envelope.content, "kind 442"),
        )
    raise MarmotValidationError("expected a kind 444 or kind 442 Welcome rumor")


def _verify_signed_event(event: Any, what: str) -> None:
    if not isinstance(event, dict):
        raise MarmotValidationError(f"{what} must be a JSON object")
    if (
        not _is_lower_hex(event.get("pubkey"), 64)
        or not _is_lower_hex(event.get("id"), 64)
        or not _is_lower_hex(event.get("sig"), 128)
    ):
        raise MarmotValidationError(f"{what} has malformed id/pubkey/sig")
    if compute_event_id(event) != event["id"]:
        raise MarmotValidationError(f"{what} id does not match canonical NIP-01 serialization")
    if not schnorr_verify(event["pubkey"], event["id"], event["sig"]):
        raise MarmotValidationError(f"{what} has an invalid BIP-340 signature")


def wrap_welcome_gift(
    rumor: dict[str, Any],
    recipient_pubkey: str,
    seal_signer_priv_hex: str,
    *,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Wrap a Welcome rumor in a NIP-59 seal + gift wrap.

    For kind 444 the seal is signed by the sender's account identity; for
    kind 442 it is signed by the fresh ephemeral key ``E2`` that also appears
    as the rumor pubkey. All NIP-59 timestamps are fuzzed into the past.
    """
    parse_welcome_rumor(rumor)
    recipient = _hex32(recipient_pubkey, "recipient pubkey")
    seal_pubkey = schnorr_derive_pubkey(seal_signer_priv_hex)
    if rumor.get("pubkey") != seal_pubkey:
        raise MarmotValidationError(
            "Welcome rumor pubkey must equal the kind 13 seal signer pubkey"
        )
    base = int(time.time()) if created_at is None else int(created_at)

    conversation = nip44_conv_key(seal_signer_priv_hex, recipient)
    seal_content = nip44_encrypt(
        conversation,
        json.dumps(rumor, separators=(",", ":"), ensure_ascii=False),
    )
    seal = _signed_event(
        seal_pubkey,
        seal_signer_priv_hex,
        _fuzzed_timestamp(base),
        KIND_SEAL,
        [],
        seal_content,
    )

    ephemeral_priv = secrets.token_hex(32)
    ephemeral_pub = schnorr_derive_pubkey(ephemeral_priv)
    wrap_conversation = nip44_conv_key(ephemeral_priv, recipient)
    wrap_content = nip44_encrypt(
        wrap_conversation,
        json.dumps(seal, separators=(",", ":"), ensure_ascii=False),
    )
    return _signed_event(
        ephemeral_pub,
        ephemeral_priv,
        _fuzzed_timestamp(base),
        KIND_GIFT_WRAP,
        [["p", recipient]],
        wrap_content,
    )


def unwrap_welcome_gift(
    gift_wrap: Any, recipient_priv_hex: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Unwrap kind 1059 -> kind 13 and return ``(welcome rumor, seal)``."""
    recipient_pubkey = schnorr_derive_pubkey(recipient_priv_hex)
    if not isinstance(gift_wrap, dict) or gift_wrap.get("kind") != KIND_GIFT_WRAP:
        raise MarmotValidationError("expected a kind 1059 gift wrap")
    if gift_wrap.get("tags") != [["p", recipient_pubkey]]:
        raise MarmotValidationError(
            "gift wrap must address this account with exactly one 'p' tag"
        )
    _verify_signed_event(gift_wrap, "gift wrap")
    try:
        seal_bytes = nip44_decrypt(
            nip44_conv_key(recipient_priv_hex, gift_wrap["pubkey"]),
            gift_wrap["content"],
        )
        seal = json.loads(seal_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise MarmotValidationError("cannot decrypt the gift wrap") from exc
    if seal.get("kind") != KIND_SEAL or seal.get("tags") != []:
        raise MarmotValidationError("gift wrap must contain one kind 13 seal")
    _verify_signed_event(seal, "seal")
    try:
        rumor_bytes = nip44_decrypt(
            nip44_conv_key(recipient_priv_hex, seal["pubkey"]),
            seal["content"],
        )
        rumor = json.loads(rumor_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise MarmotValidationError("cannot decrypt the seal") from exc
    if "sig" in rumor:
        raise MarmotValidationError("Welcome rumor MUST NOT carry a 'sig' member")
    if rumor.get("pubkey") != seal["pubkey"]:
        raise MarmotValidationError("Welcome rumor pubkey must equal seal pubkey")
    if compute_event_id(rumor) != rumor.get("id"):
        raise MarmotValidationError("Welcome rumor id does not match its content")
    parse_welcome_rumor(rumor)
    return rumor, seal


# ---------------------------------------------------------------------------
# Inner application payloads (unsigned Nostr-shaped event inside MLS)
# ---------------------------------------------------------------------------

def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise MarmotValidationError(f"duplicate JSON member: {key!r}")
        result[key] = value
    return result


def build_app_event(
    pubkey: str,
    content: str,
    *,
    kind: int = 9,
    tags: Sequence[Sequence[str]] = (),
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build the unsigned Nostr-shaped Marmot app event (no ``sig``)."""
    event: dict[str, Any] = {
        "pubkey": _hex32(pubkey, "pubkey"),
        "created_at": int(time.time()) if created_at is None else int(created_at),
        "kind": int(kind),
        "tags": [list(tag) for tag in tags],
        "content": content,
    }
    event["id"] = compute_event_id(event)
    return parse_app_event(event)


def parse_app_event(payload: bytes | str | dict[str, Any]) -> dict[str, Any]:
    """Validate a Marmot app payload and return its six members.

    Rejects a ``sig`` member, unknown members, duplicate object keys (when
    parsing serialized input) and an ``id`` that does not match the canonical
    NIP-01 serialization, as ``foundation/application-messages.md`` requires.
    """
    if isinstance(payload, (bytes, bytearray)):
        try:
            payload = bytes(payload).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MarmotValidationError("app payload is not UTF-8") from exc
    if isinstance(payload, str):
        try:
            data = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
        except MarmotValidationError:
            raise
        except json.JSONDecodeError as exc:
            raise MarmotValidationError("app payload is not valid JSON") from exc
    else:
        data = payload
    if not isinstance(data, dict):
        raise MarmotValidationError("app payload must be a JSON object")
    if "sig" in data:
        raise MarmotValidationError("Marmot app payload MUST NOT carry a Nostr 'sig'")
    if set(data) != set(_APP_EVENT_MEMBERS):
        raise MarmotValidationError(
            "app payload must have exactly id, pubkey, created_at, kind, tags, content"
        )
    if not _is_lower_hex(data.get("id"), 64):
        raise MarmotValidationError("app event id must be 64 lowercase hex characters")
    if not _is_lower_hex(data.get("pubkey"), 64):
        raise MarmotValidationError("app event pubkey must be 64 lowercase hex characters")
    if not isinstance(data.get("created_at"), int) or isinstance(data["created_at"], bool):
        raise MarmotValidationError("app event created_at must be an integer")
    if not isinstance(data.get("kind"), int) or isinstance(data["kind"], bool):
        raise MarmotValidationError("app event kind must be an integer")
    _check_tags(data.get("tags"))
    if not isinstance(data.get("content"), str):
        raise MarmotValidationError("app event content must be a string")
    if data["id"] != compute_event_id(data):
        raise MarmotValidationError("app event id does not match canonical NIP-01 serialization")
    return {name: data[name] for name in _APP_EVENT_MEMBERS}


def seal_app_event(event: dict[str, Any], conversation_key: bytes) -> str:
    """NIP-44 v2 encrypt a Marmot app event for an MLS application message."""
    validated = parse_app_event(event)
    return nip44_encrypt(
        conversation_key,
        json.dumps(validated, separators=(",", ":"), ensure_ascii=False),
    )


def open_app_event(payload: str, conversation_key: bytes) -> dict[str, Any]:
    """Decrypt and validate a NIP-44 sealed Marmot app event."""
    if not isinstance(payload, str):
        raise MarmotValidationError("sealed app payload must be a string")
    try:
        plaintext = nip44_decrypt(conversation_key, payload)
    except ValueError as exc:
        raise MarmotValidationError("cannot decrypt app payload") from exc
    return parse_app_event(plaintext)


# ---------------------------------------------------------------------------
# Marmot message id
# ---------------------------------------------------------------------------

def mls_message_id(mls_message_bytes: bytes) -> bytes:
    """Marmot message id: raw ``SHA-256(mls_message_bytes)`` (32 bytes)."""
    return hashlib.sha256(bytes(mls_message_bytes)).digest()


# ---------------------------------------------------------------------------
# Bearer payload budget (BLE / LoRa)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PayloadBudget:
    """How much MLS payload one transport frame can carry.

    ``usable_payload_bytes = mtu_bytes - mls_overhead_bytes``. Use
    :meth:`plan` with a concrete KeyPackage/Welcome size to learn whether it
    fits one frame or must be fragmented, and into what fragment sizes.
    """

    mtu_bytes: int
    mls_overhead_bytes: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.mtu_bytes, int) or self.mtu_bytes <= 0:
            raise MarmotValidationError("mtu_bytes must be a positive integer")
        if not isinstance(self.mls_overhead_bytes, int) or self.mls_overhead_bytes < 0:
            raise MarmotValidationError("mls_overhead_bytes must be a non-negative integer")

    @property
    def usable_payload_bytes(self) -> int:
        return max(0, self.mtu_bytes - self.mls_overhead_bytes)

    def fits(self, payload_bytes: int) -> bool:
        """True when ``payload_bytes`` fits one frame."""
        if payload_bytes < 0:
            raise MarmotValidationError("payload_bytes must be non-negative")
        return payload_bytes <= self.usable_payload_bytes

    def fragment_sizes(self, payload_bytes: int) -> tuple[int, ...]:
        """Split ``payload_bytes`` into frame-sized fragments (the last may be short)."""
        if payload_bytes < 0:
            raise MarmotValidationError("payload_bytes must be non-negative")
        if payload_bytes == 0:
            return ()
        capacity = self.usable_payload_bytes
        if capacity <= 0:
            raise MarmotValidationError(
                "no usable payload space: mls_overhead_bytes >= mtu_bytes"
            )
        count = -(-payload_bytes // capacity)
        return tuple(
            capacity if index < count - 1 else payload_bytes - capacity * (count - 1)
            for index in range(count)
        )

    def plan(self, payload_bytes: int) -> dict[str, Any]:
        """Report fit and fragmentation for one payload size."""
        fragments = self.fragment_sizes(payload_bytes)
        return {
            "mtu_bytes": self.mtu_bytes,
            "mls_overhead_bytes": self.mls_overhead_bytes,
            "usable_payload_bytes": self.usable_payload_bytes,
            "payload_bytes": payload_bytes,
            "fits_one_frame": self.fits(payload_bytes),
            "fragment_count": len(fragments),
            "fragment_sizes": list(fragments),
        }


def payload_budget(mtu_bytes: int, mls_overhead_bytes: int = 0) -> PayloadBudget:
    """Return the MLS payload budget for one bearer frame.

    BLE: ``payload_budget(BLE_GATT_MTU_BYTES, 94)`` -> 406 usable bytes.
    LoRa: ``payload_budget(255, 16)`` -> 239 usable bytes; the LoRa MTU range
    this codebase accounts for is 98..512 bytes.
    """
    return PayloadBudget(mtu_bytes, mls_overhead_bytes)


__all__ = [
    "APP_COMPONENT_ACCOUNT_IDENTITY_PROOF_V2",
    "APP_COMPONENT_ACCOUNT_IDENTITY_PROOF_V3",
    "BLE_GATT_MTU_BYTES",
    "GroupMessage",
    "KIND_DELETION",
    "KIND_GIFT_WRAP",
    "KIND_GROUP_MESSAGE",
    "KIND_KEYPACKAGE",
    "KIND_SEAL",
    "KIND_WELCOME_LEGACY",
    "KIND_WELCOME_PQ",
    "KeyPackagePublication",
    "LORA_MAX_MTU_BYTES",
    "LORA_MIN_MTU_BYTES",
    "MarmotEnvelope",
    "MarmotValidationError",
    "PayloadBudget",
    "WelcomeEnvelope",
    "build_app_event",
    "build_keypackage_event",
    "build_legacy_welcome_rumor",
    "build_pq_welcome_rumor",
    "derive_suite_slot",
    "group_message_event",
    "mls_message_id",
    "open_app_event",
    "parse_app_event",
    "parse_group_message_event",
    "parse_keypackage_event",
    "parse_welcome_rumor",
    "payload_budget",
    "publication_deletion_event",
    "seal_app_event",
    "slot_deletion_event",
    "unwrap_welcome_gift",
    "wrap_welcome_gift",
]
