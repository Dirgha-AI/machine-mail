"""
Pairwise Double Ratchet for MIMP (postboxd).
============================================

Double Ratchet modelled on Signal's specification; not RFC 9420 MLS.

A pairwise session between two machines:

  * a root key KDF (HKDF-SHA256, info ``b"MIMP_DR_ROOT"``) mixes every new
    Diffie-Hellman output into a fresh root key and chain key,
  * separate sending/receiving chain keys are advanced with HMAC-SHA256
    (``0x01`` -> message key, ``0x02`` -> next chain key),
  * a DH ratchet step runs whenever a header carries a new remote ratchet
    public key, bumping ``pn`` and resetting ``n``,
  * out-of-order messages are decrypted from a bounded store of skipped
    message keys (oldest evicted past ``MAX_SKIP_STORE``),
  * payloads are encrypted with an HMAC-SHA256 keystream and authenticated
    with HMAC-SHA256 Encrypt-then-MAC (keys HKDF-expanded from the message key).

Only the primitives already in :mod:`postboxd.crypto_hal` are used
(secp256k1 ECDH, x-only pubkey derivation, HKDF-SHA256); the symmetric steps
use stdlib ``hmac``/``hashlib`` directly. No new dependencies.

Initialisation follows the Signal spec: Alice (initiator) knows Bob's initial
ratchet public key and immediately performs a DH ratchet step; Bob starts with
a root key equal to the shared secret and performs his first DH ratchet step
when Alice's first message arrives.

Header confidentiality is provided by the transport (the whole envelope,
header included, is encrypted by NIP-44 inside NIP-59), not by this module.
The header is authenticated as associated data by the per-message MAC.

``dh_key_factory`` is a test/vector seam: production callers never pass it and
the default is `secrets.token_hex(32)`. Deterministic factories let
``tests/test_ratchet_vectors.py`` pin a reproducible transcript.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from typing import Any

from postboxd.crypto_hal import (
    hkdf_expand,
    hkdf_extract,
    nip44_decrypt,
    nip44_encrypt,
    schnorr_derive_pubkey,
    secp256k1_ecdh,
)

#: HKDF info string for the root-key KDF.
ROOT_INFO = b"MIMP_DR_ROOT"

#: Maximum forward gap (in messages) accepted while skipping keys.
MAX_SKIP = 1000

#: Maximum number of skipped message keys retained (oldest evicted first).
MAX_SKIP_STORE = 100

#: Exclusive 32-bit message counter bound; a counter reaching it is exhausted.
MAX_COUNTER = 2**32

#: Schema version written by :meth:`DoubleRatchetSession.to_dict`.
STATE_SCHEMA_VERSION = 1

_HEADER_SEP = b":"  # dh is fixed-width hex, so "dh:pn:n" is unambiguous


def _generate_dh_priv() -> str:
    """Fresh 32-byte secp256k1 ratchet private key as hex (the default DH source)."""
    return secrets.token_hex(32)


# ---------------------------------------------------------------------------
# Key-derivation helpers (HKDF-SHA256 root KDF, HMAC-SHA256 chain KDF)
# ---------------------------------------------------------------------------

def _kdf_rk(root_key: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    """Root KDF: HKDF-SHA256(salt=root_key, ikm=dh_out) -> (new root key, chain key)."""
    prk = hkdf_extract(salt=root_key, ikm=dh_out)
    okm = hkdf_expand(prk, ROOT_INFO, 64)
    return okm[:32], okm[32:]


def _kdf_ck(chain_key: bytes) -> tuple[bytes, bytes]:
    """Chain KDF: (next chain key, message key) = (HMAC(CK, 0x02), HMAC(CK, 0x01))."""
    message_key = hmac.new(chain_key, b"\x01", hashlib.sha256).digest()
    next_chain_key = hmac.new(chain_key, b"\x02", hashlib.sha256).digest()
    return next_chain_key, message_key


def _message_keys(message_key: bytes) -> tuple[bytes, bytes]:
    """Expand a message key into (encryption key, MAC key)."""
    enc_key = hkdf_expand(message_key, b"MIMP_DR_ENC", 32)
    mac_key = hkdf_expand(message_key, b"MIMP_DR_MAC", 32)
    return enc_key, mac_key


def _keystream_xor(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256 keystream XOR (symmetric: same call encrypts and decrypts)."""
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream += hmac.new(
            key, b"MIMP_DR_STREAM" + counter.to_bytes(8, "big"), hashlib.sha256
        ).digest()
        counter += 1
    return bytes(byte ^ key_byte for byte, key_byte in zip(data, stream))


def _header_bytes(dh: str, pn: int, n: int) -> bytes:
    return dh.encode("ascii") + _HEADER_SEP + str(pn).encode("ascii") + _HEADER_SEP + str(n).encode("ascii")


def _check_shared_secret(shared_secret: bytes) -> bytes:
    if not isinstance(shared_secret, (bytes, bytearray, memoryview)) or len(shared_secret) == 0:
        raise ValueError("shared_secret must be non-empty bytes")
    return bytes(shared_secret)


def _parse_hex32(value: Any, field_name: str) -> bytes:
    """Strictly decode one 32-byte hex value from serialized session state."""
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(f"invalid ratchet state: {field_name} must be 32-byte hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"invalid ratchet state: {field_name} is not hex") from exc
    if len(raw) != 32:
        raise ValueError(f"invalid ratchet state: {field_name} must be 32 bytes")
    return raw


# ---------------------------------------------------------------------------
# Double Ratchet session
# ---------------------------------------------------------------------------

class DoubleRatchetSession:
    """One side of a pairwise Double Ratchet.

    Double Ratchet modelled on Signal's specification; not RFC 9420 MLS.

    Construct with :meth:`init_as_alice` (initiator, knows the peer's initial
    ratchet public key) or :meth:`init_as_bob` (responder, owns the initial
    ratchet key pair). The responder cannot send until it has received a
    message, matching the Signal specification.
    """

    def __init__(self, dh_key_factory: Callable[[], str] | None = None) -> None:
        # Test/vector seam only: production always uses the default CSPRNG source.
        self._dh_key_factory: Callable[[], str] = dh_key_factory or _generate_dh_priv
        self.dh_priv: str = ""
        self.dh_pub: str = ""
        self.remote_pub: str | None = None
        self.root_key: bytes = b""
        self.ck_s: bytes | None = None
        self.ck_r: bytes | None = None
        self.ns: int = 0
        self.nr: int = 0
        self.pn: int = 0
        # (remote ratchet pubkey hex, message number) -> message key
        self.skipped_keys: dict[tuple[str, int], bytes] = {}

    # -- construction -------------------------------------------------------

    @classmethod
    def init_as_alice(
        cls,
        shared_secret: bytes,
        remote_pub_x_hex: str,
        dh_key_factory: Callable[[], str] | None = None,
    ) -> "DoubleRatchetSession":
        """Initiator: immediately performs a DH ratchet step against the peer's ratchet key."""
        secret = _check_shared_secret(shared_secret)
        self = cls(dh_key_factory=dh_key_factory)
        self.dh_priv = self._dh_key_factory()
        self.dh_pub = schnorr_derive_pubkey(self.dh_priv)
        self.remote_pub = remote_pub_x_hex
        self.root_key, self.ck_s = _kdf_rk(
            secret, secp256k1_ecdh(self.dh_priv, remote_pub_x_hex)
        )
        return self

    @classmethod
    def init_as_bob(
        cls,
        shared_secret: bytes,
        own_priv_hex: str,
        dh_key_factory: Callable[[], str] | None = None,
    ) -> "DoubleRatchetSession":
        """Responder: owns the initial ratchet key pair; the root key starts at the shared secret."""
        secret = _check_shared_secret(shared_secret)
        self = cls(dh_key_factory=dh_key_factory)
        self.dh_priv = own_priv_hex
        self.dh_pub = schnorr_derive_pubkey(own_priv_hex)
        self.root_key = secret
        return self

    # -- persistence --------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full session state to a JSON-compatible dict.

        Includes a schema version, the private DH ratchet key, the root key,
        both chain keys and all skipped message keys (32-byte values as hex).

        SECURITY: persisted state contains private key material and is as
        sensitive as the device's long-term keys. Store it only in encrypted
        storage (e.g. ``PostboxStorage.save_ratchet_session`` on an encrypted
        volume), never in logs, and treat a leaked state file as a compromised
        session.
        """
        return {
            "v": STATE_SCHEMA_VERSION,
            "dh_priv": self.dh_priv,
            "dh_pub": self.dh_pub,
            "remote_pub": self.remote_pub,
            "root_key": self.root_key.hex(),
            "ck_s": self.ck_s.hex() if self.ck_s is not None else None,
            "ck_r": self.ck_r.hex() if self.ck_r is not None else None,
            "ns": self.ns,
            "nr": self.nr,
            "pn": self.pn,
            "skipped_keys": [
                {"dh": dh, "n": n, "key": key.hex()}
                for (dh, n), key in sorted(self.skipped_keys.items())
            ],
        }

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        max_skipped: int = MAX_SKIP_STORE,
        dh_key_factory: Callable[[], str] | None = None,
    ) -> "DoubleRatchetSession":
        """Restore a session from :meth:`to_dict`.

        Rejects unknown schema versions, malformed keys/counters, a public key
        that does not match its private key, and states holding more than
        ``max_skipped`` skipped keys (default :data:`MAX_SKIP_STORE`).

        SECURITY: restored state contains private DH and chain keys - it is as
        sensitive as the device's long-term keys; keep it in encrypted storage.
        """
        if not isinstance(data, dict):
            raise ValueError("ratchet state must be a dict")
        if data.get("v") != STATE_SCHEMA_VERSION:
            raise ValueError(f"unsupported ratchet state version: {data.get('v')!r}")
        if not isinstance(max_skipped, int) or isinstance(max_skipped, bool) or max_skipped < 0:
            raise ValueError("max_skipped must be a non-negative int")

        session = cls(dh_key_factory=dh_key_factory)
        session.dh_priv = _parse_hex32(data.get("dh_priv"), "dh_priv").hex()
        session.dh_pub = _parse_hex32(data.get("dh_pub"), "dh_pub").hex()
        if schnorr_derive_pubkey(session.dh_priv) != session.dh_pub:
            raise ValueError("invalid ratchet state: dh_pub does not match dh_priv")
        remote_pub = data.get("remote_pub")
        session.remote_pub = (
            None if remote_pub is None else _parse_hex32(remote_pub, "remote_pub").hex()
        )
        session.root_key = _parse_hex32(data.get("root_key"), "root_key")
        ck_s = data.get("ck_s")
        session.ck_s = None if ck_s is None else _parse_hex32(ck_s, "ck_s")
        ck_r = data.get("ck_r")
        session.ck_r = None if ck_r is None else _parse_hex32(ck_r, "ck_r")
        for name in ("ns", "nr", "pn"):
            value = data.get(name)
            if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= MAX_COUNTER):
                raise ValueError(f"invalid ratchet state: {name} out of range")
            setattr(session, name, value)

        raw_skipped = data.get("skipped_keys", [])
        if not isinstance(raw_skipped, list):
            raise ValueError("invalid ratchet state: skipped_keys must be a list")
        if len(raw_skipped) > max_skipped:
            raise ValueError(
                f"ratchet state holds {len(raw_skipped)} skipped keys, "
                f"exceeding max_skipped ({max_skipped})"
            )
        for entry in raw_skipped:
            if not isinstance(entry, dict):
                raise ValueError("invalid ratchet state: skipped key entry must be a dict")
            dh = _parse_hex32(entry.get("dh"), "skipped dh").hex()
            n = entry.get("n")
            if not isinstance(n, int) or isinstance(n, bool) or not (0 <= n < MAX_COUNTER):
                raise ValueError("invalid ratchet state: skipped n out of range")
            key = _parse_hex32(entry.get("key"), "skipped key")
            if (dh, n) in session.skipped_keys:
                raise ValueError("invalid ratchet state: duplicate skipped key")
            session.skipped_keys[(dh, n)] = key
        return session

    # -- state snapshot (decrypt is transactional: failures leave state intact) --

    _STATE_FIELDS = (
        "dh_priv", "dh_pub", "remote_pub", "root_key", "ck_s", "ck_r",
        "ns", "nr", "pn", "skipped_keys",
    )

    def _snapshot(self) -> dict[str, Any]:
        snap: dict[str, Any] = {}
        for name in self._STATE_FIELDS:
            value = getattr(self, name)
            snap[name] = dict(value) if name == "skipped_keys" else value
        return snap

    def _restore(self, snap: dict[str, Any]) -> None:
        for name, value in snap.items():
            setattr(self, name, value)

    # -- sending ------------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> dict[str, Any]:
        """Encrypt one message; returns a flat envelope ``{dh, pn, n, ct, mac}``."""
        if not isinstance(plaintext, (bytes, bytearray, memoryview)):
            raise TypeError("plaintext must be bytes-like")
        if self.ck_s is None:
            raise ValueError("sending chain is not initialized: receive a message first")
        if self.ns >= MAX_COUNTER:
            raise ValueError("sending message counter exhausted")

        self.ck_s, message_key = _kdf_ck(self.ck_s)
        header = (self.dh_pub, self.pn, self.ns)
        self.ns += 1

        enc_key, mac_key = _message_keys(message_key)
        ct = _keystream_xor(enc_key, bytes(plaintext))
        mac = hmac.new(mac_key, _header_bytes(*header) + ct, hashlib.sha256).digest()
        return {"dh": header[0], "pn": header[1], "n": header[2], "ct": ct.hex(), "mac": mac.hex()}

    # -- receiving ----------------------------------------------------------

    def decrypt(self, envelope: dict[str, Any]) -> bytes:
        """Decrypt and authenticate one envelope; raises ``ValueError`` on any mismatch."""
        dh, pn, n, ct, mac = self._parse_envelope(envelope)
        if not self.dh_priv:
            raise ValueError("ratchet session is not initialized")
        snapshot = self._snapshot()
        try:
            return self._decrypt_validated(dh, pn, n, ct, mac)
        except Exception:
            self._restore(snapshot)
            raise

    @staticmethod
    def _validate_header(dh: Any, pn: Any, n: Any) -> tuple[str, int, int]:
        if not isinstance(dh, str) or len(dh) != 64:
            raise ValueError("malformed ratchet envelope: dh must be 32-byte hex")
        try:
            int(dh, 16)
        except ValueError as exc:
            raise ValueError("malformed ratchet envelope: dh is not hex") from exc
        for label, value in (("pn", pn), ("n", n)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"malformed ratchet envelope: {label} must be a non-negative int")
            if value >= MAX_COUNTER:
                raise ValueError("message counter exhausted")
        return dh, pn, n

    @staticmethod
    def _parse_envelope(envelope: dict[str, Any]) -> tuple[str, int, int, bytes, bytes]:
        if not isinstance(envelope, dict):
            raise ValueError("ratchet envelope must be a dict")
        try:
            dh = envelope["dh"]
            pn = envelope["pn"]
            n = envelope["n"]
            ct = bytes.fromhex(envelope["ct"])
            mac = bytes.fromhex(envelope["mac"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("malformed ratchet envelope") from exc
        dh, pn, n = DoubleRatchetSession._validate_header(dh, pn, n)
        if len(mac) != 32:
            raise ValueError("malformed ratchet envelope: mac must be 32 bytes")
        return dh, pn, n, ct, mac

    def _decrypt_validated(self, dh: str, pn: int, n: int, ct: bytes, mac: bytes) -> bytes:
        skipped_key = self.skipped_keys.pop((dh, n), None)
        if skipped_key is not None:
            return self._decrypt_with_key(skipped_key, dh, pn, n, ct, mac)

        if dh != self.remote_pub:
            self._skip_message_keys(pn)
            self._dh_ratchet(dh)
        self._skip_message_keys(n)

        if self.ck_r is None:
            raise ValueError("receiving chain is not initialized")
        self.ck_r, message_key = _kdf_ck(self.ck_r)
        self.nr += 1
        return self._decrypt_with_key(message_key, dh, pn, n, ct, mac)

    @staticmethod
    def _decrypt_with_key(message_key: bytes, dh: str, pn: int, n: int, ct: bytes, mac: bytes) -> bytes:
        enc_key, mac_key = _message_keys(message_key)
        expected = hmac.new(mac_key, _header_bytes(dh, pn, n) + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, mac):
            raise ValueError("ratchet MAC mismatch: wrong key or tampered message")
        return _keystream_xor(enc_key, ct)

    def _skip_message_keys(self, until: int) -> None:
        if until >= MAX_COUNTER:
            raise ValueError("message counter exhausted")
        if self.nr + MAX_SKIP < until:
            raise ValueError(f"message gap exceeds MAX_SKIP ({MAX_SKIP})")
        if self.ck_r is None:
            return
        while self.nr < until:
            self.ck_r, message_key = _kdf_ck(self.ck_r)
            self.skipped_keys[(self.remote_pub, self.nr)] = message_key  # type: ignore[index]
            self.nr += 1
            while len(self.skipped_keys) > MAX_SKIP_STORE:
                del self.skipped_keys[next(iter(self.skipped_keys))]

    def _dh_ratchet(self, remote_pub: str) -> None:
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.remote_pub = remote_pub
        self.root_key, self.ck_r = _kdf_rk(
            self.root_key, secp256k1_ecdh(self.dh_priv, remote_pub)
        )
        self.dh_priv = self._dh_key_factory()
        self.dh_pub = schnorr_derive_pubkey(self.dh_priv)
        self.root_key, self.ck_s = _kdf_rk(
            self.root_key, secp256k1_ecdh(self.dh_priv, remote_pub)
        )

    # -- low-level chain steps (compose with an external AEAD) ---------------

    def next_sending_key(self) -> tuple[dict[str, Any], bytes]:
        """Advance the sending chain and return ``(header, message_key)``.

        Low-level hook for composing the ratchet with an external AEAD;
        :meth:`encrypt_content` uses it for NIP-44. The message key is
        single-use: callers MUST discard it immediately. Retaining, logging or
        persisting it breaks forward secrecy.
        """
        if self.ck_s is None:
            raise ValueError("sending chain is not initialized: receive a message first")
        if self.ns >= MAX_COUNTER:
            raise ValueError("sending message counter exhausted")
        self.ck_s, message_key = _kdf_ck(self.ck_s)
        header = {"dh": self.dh_pub, "pn": self.pn, "n": self.ns}
        self.ns += 1
        return header, message_key

    def next_receiving_key(self, header: dict[str, Any]) -> bytes:
        """Derive the message key for ``header`` (DH ratchet + skipped keys as in :meth:`decrypt`).

        Low-level counterpart of :meth:`next_sending_key`; consumes a skipped
        key when one matches. State changes are not rolled back if the caller
        fails afterwards - use :meth:`decrypt_content` for all-or-nothing
        behaviour.
        """
        if not isinstance(header, dict):
            raise ValueError("ratchet header must be a dict")
        dh, pn, n = self._validate_header(header.get("dh"), header.get("pn"), header.get("n"))
        if not self.dh_priv:
            raise ValueError("ratchet session is not initialized")
        skipped_key = self.skipped_keys.pop((dh, n), None)
        if skipped_key is not None:
            return skipped_key
        if dh != self.remote_pub:
            self._skip_message_keys(pn)
            self._dh_ratchet(dh)
        self._skip_message_keys(n)
        if self.ck_r is None:
            raise ValueError("receiving chain is not initialized")
        self.ck_r, message_key = _kdf_ck(self.ck_r)
        self.nr += 1
        return message_key

    # -- NIP-44 content encryption keyed by the ratchet ----------------------

    def encrypt_content(self, plaintext: bytes) -> dict[str, Any]:
        """Encrypt ``plaintext`` with the next message key into a content dict.

        Returns ``{"v": "2", "payload": <NIP-44 v2 payload>, "ratchet": {dh, pn, n}}``:
        the ratchet header travels next to the NIP-44 payload so the peer can
        derive the same one-time message key.
        """
        if not isinstance(plaintext, (bytes, bytearray, memoryview)):
            raise TypeError("plaintext must be bytes-like")
        header, message_key = self.next_sending_key()
        return {
            "v": "2",
            "payload": nip44_encrypt(message_key, bytes(plaintext)),
            "ratchet": header,
        }

    def decrypt_content(self, content: dict[str, Any]) -> bytes:
        """Decrypt a :meth:`encrypt_content` dict; transactional: failures leave state intact."""
        if not isinstance(content, dict):
            raise ValueError("ratchet content must be a dict")
        if content.get("v") != "2":
            raise ValueError("unknown ratchet content version")
        header = content.get("ratchet")
        payload = content.get("payload")
        if not isinstance(header, dict) or not isinstance(payload, str):
            raise ValueError("malformed ratchet content")
        snapshot = self._snapshot()
        try:
            message_key = self.next_receiving_key(header)
            return nip44_decrypt(message_key, payload)
        except Exception:
            self._restore(snapshot)
            raise
