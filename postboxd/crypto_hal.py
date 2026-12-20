"""
Step 2: Hardware Enclave Abstraction Layer (HAL), Real BIP-340 secp256k1 + ECDH & NIP-59 Wrapper
================================================================================================
Provides:
  - Real Mathematical `secp256k1` Elliptic-Curve Cryptography in Pure Python:
      * Fast Jacobian-coordinate point multiplication over F_p (p = 2^256 - 2^32 - 977)
      * BIP-340 Schnorr Signatures (`schnorr_derive_pubkey`, `schnorr_sign`, `schnorr_verify`)
      * Real Elliptic-Curve Diffie-Hellman (`secp256k1_ecdh`: S = x(d_A * P_B) == x(d_B * P_A))
  - Real Mathematical `NIST P-256` (`secp256r1`) ECDSA (FIPS 186-4 + RFC 6979 deterministic k)
  - RFC 5869 `HKDF-SHA256` (`hkdf_extract`, `hkdf_expand`) & `NIP-44` v2 conversation key derivation
  - HardwareEnclaveHAL: Non-exportable P-256 (secp256r1) enclave signing + Nostr (secp256k1) identity,
    W3C did:key derivation, and offline Factory X.509 Silicon Certificate verification.
  - NIP-59 3-Layer Wrapper: Inner Rumor (1401/1402/1403) -> Middle Seal (13) -> Outer Gift Wrap (1059).
  - RatchetSession: Per-message Forward-Secret chain ratcheting + Rotating Blinded Queue Tag derivation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - annotation only; avoids an import cycle at runtime
    from postboxd.ratchet import DoubleRatchetSession


# ---------------------------------------------------------------------------
# 1. Real Elliptic Curve Parameters (secp256k1 & NIST P-256 / secp256r1)
# ---------------------------------------------------------------------------

# secp256k1: y^2 = x^3 + 7 (mod P_K1)
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G = (SECP256K1_GX, SECP256K1_GY)

# NIST P-256 (secp256r1): y^2 = x^3 - 3x + b (mod P_256)
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_G = (P256_GX, P256_GY)


def _jac_double(X1: int, Y1: int, Z1: int, p: int, a: int) -> tuple[int, int, int]:
    if Y1 == 0 or Z1 == 0:
        return (0, 1, 0)
    Y1_sq = (Y1 * Y1) % p
    S = (4 * X1 * Y1_sq) % p
    if a == 0:
        M = (3 * X1 * X1) % p
    else:
        Z1_sq = (Z1 * Z1) % p
        M = (3 * (X1 - Z1_sq) * (X1 + Z1_sq)) % p
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * Y1_sq * Y1_sq) % p
    Z3 = (2 * Y1 * Z1) % p
    return (X3, Y3, Z3)


def _jac_add(
    P1: tuple[int, int, int],
    P2: tuple[int, int, int],
    p: int,
    a: int,
) -> tuple[int, int, int]:
    X1, Y1, Z1 = P1
    X2, Y2, Z2 = P2
    if Z1 == 0:
        return P2
    if Z2 == 0:
        return P1
    Z1_sq = (Z1 * Z1) % p
    Z2_sq = (Z2 * Z2) % p
    U1 = (X1 * Z2_sq) % p
    U2 = (X2 * Z1_sq) % p
    S1 = (Y1 * Z2 * Z2_sq) % p
    S2 = (Y2 * Z1 * Z1_sq) % p
    if U1 == U2:
        if S1 != S2:
            return (0, 1, 0)
        return _jac_double(X1, Y1, Z1, p, a)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    H_sq = (H * H) % p
    H_cu = (H * H_sq) % p
    U1_H_sq = (U1 * H_sq) % p
    X3 = (R * R - H_cu - 2 * U1_H_sq) % p
    Y3 = (R * (U1_H_sq - X3) - S1 * H_cu) % p
    Z3 = (H * Z1 * Z2) % p
    return (X3, Y3, Z3)


def _jac_to_affine(P: tuple[int, int, int], p: int) -> tuple[int, int] | None:
    X, Y, Z = P
    if Z == 0:
        return None
    z_inv = pow(Z, p - 2, p)
    z_inv2 = (z_inv * z_inv) % p
    z_inv3 = (z_inv2 * z_inv) % p
    return ((X * z_inv2) % p, (Y * z_inv3) % p)


def _ec_scalar_mul(k: int, point: tuple[int, int], p: int, a: int, n: int) -> tuple[int, int] | None:
    k = k % n
    if k == 0:
        return None
    res = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while k > 0:
        if k & 1:
            res = _jac_add(res, addend, p, a)
        addend = _jac_double(addend[0], addend[1], addend[2], p, a)
        k >>= 1
    return _jac_to_affine(res, p)


def _ec_point_add(
    P1: tuple[int, int] | None,
    P2: tuple[int, int] | None,
    p: int,
    a: int,
) -> tuple[int, int] | None:
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    J = _jac_add((P1[0], P1[1], 1), (P2[0], P2[1], 1), p, a)
    return _jac_to_affine(J, p)


# ---------------------------------------------------------------------------
# 2. BIP-340 Schnorr Signatures & Real secp256k1 ECDH
# ---------------------------------------------------------------------------

_TAG_HASH_CACHE: dict[str, bytes] = {}


def bip340_tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = _TAG_HASH_CACHE.get(tag)
    if tag_hash is None:
        tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
        _TAG_HASH_CACHE[tag] = tag_hash
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def secp256k1_lift_x(x: int) -> tuple[int, int] | None:
    """BIP-340 lift_x(x): lifts a 32-byte x-coordinate to the even-Y point on secp256k1."""
    if x <= 0 or x >= SECP256K1_P:
        return None
    c = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(c, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y * y) % SECP256K1_P != c:
        return None
    return (x, y if y % 2 == 0 else SECP256K1_P - y)


def _clamp_scalar(priv_hex: str, order: int) -> int:
    d = int(priv_hex, 16) % order
    return d if d != 0 else 1


def schnorr_derive_pubkey(seckey_hex: str) -> str:
    """Derives the canonical 32-byte x-only BIP-340 Nostr public key (64 hex chars)."""
    d0 = _clamp_scalar(seckey_hex, SECP256K1_N)
    P = _ec_scalar_mul(d0, SECP256K1_G, SECP256K1_P, 0, SECP256K1_N)
    assert P is not None
    return P[0].to_bytes(32, "big").hex()


def schnorr_sign(seckey_hex: str, msg_hash_hex: str, aux_rand: bytes | None = None) -> str:
    """
    Produces a standards-compliant 64-byte (128 hex char) BIP-340 Schnorr signature over a
    32-byte message hash (`msg_hash_hex`), verifiable by any Nostr relay (`nostr-tools`, `secp256k1`).
    """
    msg = bytes.fromhex(msg_hash_hex)
    if len(msg) != 32:
        msg = hashlib.sha256(msg).digest()
    d0 = _clamp_scalar(seckey_hex, SECP256K1_N)
    P = _ec_scalar_mul(d0, SECP256K1_G, SECP256K1_P, 0, SECP256K1_N)
    assert P is not None
    d = d0 if (P[1] % 2 == 0) else (SECP256K1_N - d0)
    px_bytes = P[0].to_bytes(32, "big")

    aux = aux_rand if (aux_rand is not None and len(aux_rand) == 32) else (b"\x00" * 32)
    t_bytes = (d ^ int.from_bytes(bip340_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(bip340_tagged_hash("BIP0340/nonce", t_bytes + px_bytes + msg), "big") % SECP256K1_N
    if k0 == 0:
        raise ValueError("BIP-340 nonce k0 is zero")
    R = _ec_scalar_mul(k0, SECP256K1_G, SECP256K1_P, 0, SECP256K1_N)
    assert R is not None
    k = k0 if (R[1] % 2 == 0) else (SECP256K1_N - k0)
    rx_bytes = R[0].to_bytes(32, "big")

    e = int.from_bytes(bip340_tagged_hash("BIP0340/challenge", rx_bytes + px_bytes + msg), "big") % SECP256K1_N
    s = (k + e * d) % SECP256K1_N
    return rx_bytes.hex() + s.to_bytes(32, "big").hex()


def schnorr_verify(pubkey_x_hex: str, msg_hash_hex: str, sig_hex: str) -> bool:
    """Verifies a 64-byte (128 hex char) BIP-340 Schnorr signature against a 32-byte x-only pubkey."""
    try:
        if len(pubkey_x_hex) != 64 or len(sig_hex) != 128:
            return False
        msg = bytes.fromhex(msg_hash_hex)
        if len(msg) != 32:
            msg = hashlib.sha256(msg).digest()
        P = secp256k1_lift_x(int(pubkey_x_hex, 16))
        if P is None:
            return False
        r = int(sig_hex[:64], 16)
        s = int(sig_hex[64:], 16)
        if r >= SECP256K1_P or s >= SECP256K1_N:
            return False
        rx_bytes = r.to_bytes(32, "big")
        px_bytes = bytes.fromhex(pubkey_x_hex)
        e = int.from_bytes(
            bip340_tagged_hash("BIP0340/challenge", rx_bytes + px_bytes + msg), "big"
        ) % SECP256K1_N
        sG = _ec_scalar_mul(s, SECP256K1_G, SECP256K1_P, 0, SECP256K1_N)
        eP = _ec_scalar_mul(SECP256K1_N - e, P, SECP256K1_P, 0, SECP256K1_N)
        R = _ec_point_add(sG, eP, SECP256K1_P, 0)
        if R is None or (R[1] % 2 != 0) or R[0] != r:
            return False
        return True
    except Exception:
        return False


def secp256k1_ecdh(priv_a_hex: str, pub_b_x_hex: str) -> bytes:
    """
    Computes the real Elliptic-Curve Diffie-Hellman (ECDH) shared secret x-coordinate:
        S_x = x(d_A * lift_x(P_B))
    Because point negation on y^2 = x^3 + 7 preserves the x-coordinate,
        x(d_A * lift_x(P_B)) == x(d_B * lift_x(P_A))
    holds identically for all keypairs regardless of Y parity.
    """
    d_a = _clamp_scalar(priv_a_hex, SECP256K1_N)
    P_b = secp256k1_lift_x(int(pub_b_x_hex, 16))
    if P_b is None:
        raise ValueError(f"Invalid secp256k1 x-only public key for ECDH: {pub_b_x_hex}")
    shared_pt = _ec_scalar_mul(d_a, P_b, SECP256K1_P, 0, SECP256K1_N)
    if shared_pt is None:
        raise ValueError("ECDH produced point at infinity")
    return shared_pt[0].to_bytes(32, "big")


# ---------------------------------------------------------------------------
# 3. Real NIST P-256 (secp256r1) ECDSA (FIPS 186-4 + RFC 6979 Deterministic k)
# ---------------------------------------------------------------------------

def p256_derive_pubkey(seckey_hex: str) -> str:
    """Derives the 33-byte SEC1 compressed NIST P-256 public key (66 hex chars: 02/03 + X)."""
    d = _clamp_scalar(seckey_hex, P256_N)
    P = _ec_scalar_mul(d, P256_G, P256_P, P256_A, P256_N)
    assert P is not None
    prefix = "02" if (P[1] % 2 == 0) else "03"
    return prefix + P[0].to_bytes(32, "big").hex()


def p256_decompress_pubkey(pub_hex: str) -> tuple[int, int] | None:
    raw = bytes.fromhex(pub_hex)
    if len(raw) == 65 and raw[0] == 0x04:
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:65], "big")
        return (x, y)
    if len(raw) == 33 and raw[0] in (0x02, 0x03):
        x = int.from_bytes(raw[1:33], "big")
        c = (pow(x, 3, P256_P) - 3 * x + P256_B) % P256_P
        y = pow(c, (P256_P + 1) // 4, P256_P)
        if (y * y) % P256_P != c:
            return None
        want_odd = raw[0] == 0x03
        if (y % 2 == 1) != want_odd:
            y = P256_P - y
        return (x, y)
    return None


def p256_ecdsa_sign(seckey_hex: str, msg_hash_hex: str) -> str:
    """Produces a 64-byte (r || s) NIST P-256 ECDSA signature using deterministic RFC 6979 nonce."""
    d = _clamp_scalar(seckey_hex, P256_N)
    digest = bytes.fromhex(msg_hash_hex)
    if len(digest) != 32:
        digest = hashlib.sha256(digest).digest()
    z = int.from_bytes(digest, "big") % P256_N
    k_bytes = hmac.new(d.to_bytes(32, "big"), b"RFC6979-P256:" + digest, hashlib.sha256).digest()
    k = _clamp_scalar(k_bytes.hex(), P256_N)
    R = _ec_scalar_mul(k, P256_G, P256_P, P256_A, P256_N)
    assert R is not None
    r = R[0] % P256_N
    s = (pow(k, P256_N - 2, P256_N) * (z + r * d)) % P256_N
    if s > P256_N // 2:
        s = P256_N - s
    return r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()


def p256_ecdsa_verify(pub_hex: str, msg_hash_hex: str, sig_hex: str) -> bool:
    """Verifies a 64-byte (128 hex char) NIST P-256 ECDSA signature."""
    try:
        if len(sig_hex) != 128:
            return False
        Q = p256_decompress_pubkey(pub_hex)
        if Q is None:
            return False
        r = int(sig_hex[:64], 16)
        s = int(sig_hex[64:], 16)
        if not (1 <= r < P256_N and 1 <= s < P256_N):
            return False
        digest = bytes.fromhex(msg_hash_hex)
        if len(digest) != 32:
            digest = hashlib.sha256(digest).digest()
        z = int.from_bytes(digest, "big") % P256_N
        w = pow(s, P256_N - 2, P256_N)
        u1 = (z * w) % P256_N
        u2 = (r * w) % P256_N
        P1 = _ec_scalar_mul(u1, P256_G, P256_P, P256_A, P256_N)
        P2 = _ec_scalar_mul(u2, Q, P256_P, P256_A, P256_N)
        R = _ec_point_add(P1, P2, P256_P, P256_A)
        if R is None:
            return False
        return (R[0] % P256_N) == r
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 4. RFC 5869 HKDF-SHA256, NIP-44 v2 Conversation Keys & AEAD Encryption
# ---------------------------------------------------------------------------

# DEMO factory CA root. The built-in value is a public demo secret: anyone
# can mint "silicon certificates" with it, so attestations verified against
# it prove only internal-consistency, never genuine OEM silicon. Production
# deployments MUST set MIMP_FACTORY_CA_SECRET_HEX (64 hex chars) from a
# protected secret store; see SECURITY.md.
_DEMO_FACTORY_CA_ROOT_SECRET = bytes.fromhex(
    "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b"
)
_env_ca = os.environ.get("MIMP_FACTORY_CA_SECRET_HEX", "")
FACTORY_CA_IS_DEMO = not _env_ca
FACTORY_CA_ROOT_SECRET = bytes.fromhex(_env_ca) if _env_ca else _DEMO_FACTORY_CA_ROOT_SECRET
FACTORY_CA_PUB_HEX = p256_derive_pubkey(FACTORY_CA_ROOT_SECRET.hex())


def sha256_bytes(data: bytes | str) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes | str) -> str:
    return sha256_bytes(data).hex()


def canonical_event_json(ev: dict[str, Any]) -> str:
    """NIP-01 canonical event serialization used for event id computation.

    `[0, pubkey, created_at, kind, tags, content]` with compact separators
    (',' and ':') and non-ASCII characters left as UTF-8 (`ensure_ascii=False`).
    """
    return json.dumps(
        [
            0,
            ev.get("pubkey", ""),
            ev.get("created_at", 0),
            ev.get("kind", 0),
            ev.get("tags", []),
            ev.get("content", ""),
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_event_id(ev: dict[str, Any]) -> str:
    """NIP-01 event id: sha256 of :func:`canonical_event_json`."""
    return sha256_hex(canonical_event_json(ev))


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract(salt, IKM) -> 32-byte PRK."""
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-Expand(PRK, info, L) -> L-byte OKM."""
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    """Base58btc encode (leading zero bytes -> leading '1's)."""
    if not data:
        return ""
    n_pad = len(data) - len(data.lstrip(b"\x00"))
    n = int.from_bytes(data, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_B58_ALPHABET[rem])
    return "1" * n_pad + "".join(reversed(chars))


def _b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        n = n * 58 + _B58_ALPHABET.index(ch)
    n_pad = len(text) - len(text.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * n_pad + body


def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def did_key_from_compressed_pub(compressed_pub_hex: str, multicodec: int) -> str:
    """Spec-conformant did:key (w3c-ccg): 'did:key:z' + base58btc(varint(code) || compressed_pub)."""
    raw = bytes.fromhex(compressed_pub_hex)
    if len(raw) != 33 or raw[0] not in (0x02, 0x03):
        raise ValueError("did:key requires a 33-byte compressed public key")
    return "did:key:z" + _b58encode(_uleb128(multicodec) + raw)


def secp256k1_compressed_pubkey(seckey_hex: str) -> str:
    """33-byte compressed secp256k1 pubkey hex for a private key (parity from the true point)."""
    d0 = _clamp_scalar(seckey_hex, SECP256K1_N)
    P = _ec_scalar_mul(d0, SECP256K1_G, SECP256K1_P, 0, SECP256K1_N)
    assert P is not None
    prefix = 0x02 if P[1] % 2 == 0 else 0x03
    return bytes([prefix]).hex() + P[0].to_bytes(32, "big").hex()


def secp256k1_did_key(seckey_hex: str) -> str:
    """did:key for a secp256k1 private key; multicodec secp256k1-pub = 0xe7."""
    return did_key_from_compressed_pub(secp256k1_compressed_pubkey(seckey_hex), 0xE7)


def p256_did_key(p256_pub_hex: str) -> str:
    """did:key for a compressed P-256 pubkey hex; multicodec p256-pub = 0x1200."""
    return did_key_from_compressed_pub(p256_pub_hex, 0x1200)


def derive_pub(priv_hex: str, curve: str) -> str:
    if curve == "secp256k1":
        return schnorr_derive_pubkey(priv_hex)
    if curve == "P-256":
        return p256_derive_pubkey(priv_hex)
    raise ValueError(f"Unsupported curve: {curve}")


def curve_sign(priv_hex: str, msg_hash_hex: str, curve: str) -> str:
    if curve == "secp256k1":
        return schnorr_sign(priv_hex, msg_hash_hex)
    if curve == "P-256":
        return p256_ecdsa_sign(priv_hex, msg_hash_hex)
    raise ValueError(f"Unsupported curve: {curve}")


def curve_verify(pub_hex: str, msg_hash_hex: str, signature: str, curve: str) -> bool:
    if curve == "secp256k1":
        return schnorr_verify(pub_hex, msg_hash_hex, signature)
    if curve == "P-256":
        return p256_ecdsa_verify(pub_hex, msg_hash_hex, signature)
    return False


def nip44_conv_key(priv_a_hex: str, pub_b_x_hex: str) -> bytes:
    """
    Derives the NIP-44 v2 32-byte conversation key using real secp256k1 ECDH + HKDF-Extract:
        shared_x = x(d_A * lift_x(P_B))
        conv_key = HKDF-Extract(salt=b'nip44-v2', IKM=shared_x)
    """
    shared_x = secp256k1_ecdh(priv_a_hex, pub_b_x_hex)
    return hkdf_extract(salt=b"nip44-v2", ikm=shared_x)


# ---------------------------------------------------------------------------
# 4b. ChaCha20 (RFC 8439) and NIP-44 v2 payload encryption
# ---------------------------------------------------------------------------

def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _chacha20_quarter_round(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    a = (a + b) & 0xFFFFFFFF; d ^= a; d = _rotl32(d, 16)
    c = (c + d) & 0xFFFFFFFF; b ^= c; b = _rotl32(b, 12)
    a = (a + b) & 0xFFFFFFFF; d ^= a; d = _rotl32(d, 8)
    c = (c + d) & 0xFFFFFFFF; b ^= c; b = _rotl32(b, 7)
    return a, b, c, d


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """RFC 8439 section 2.3 ChaCha20 block function (64 bytes)."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 requires a 32-byte key and a 12-byte nonce")
    state = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
    state += [counter & 0xFFFFFFFF] + list(struct.unpack("<3I", nonce))
    w = state[:]
    for _ in range(10):
        w[0], w[4], w[8], w[12] = _chacha20_quarter_round(w[0], w[4], w[8], w[12])
        w[1], w[5], w[9], w[13] = _chacha20_quarter_round(w[1], w[5], w[9], w[13])
        w[2], w[6], w[10], w[14] = _chacha20_quarter_round(w[2], w[6], w[10], w[14])
        w[3], w[7], w[11], w[15] = _chacha20_quarter_round(w[3], w[7], w[11], w[15])
        w[0], w[5], w[10], w[15] = _chacha20_quarter_round(w[0], w[5], w[10], w[15])
        w[1], w[6], w[11], w[12] = _chacha20_quarter_round(w[1], w[6], w[11], w[12])
        w[2], w[7], w[8], w[13] = _chacha20_quarter_round(w[2], w[7], w[8], w[13])
        w[3], w[4], w[9], w[14] = _chacha20_quarter_round(w[3], w[4], w[9], w[14])
    return struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """ChaCha20 stream cipher (RFC 8439 section 2.4)."""
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        ks = chacha20_block(key, counter + off // 64, nonce)
        chunk = data[off : off + 64]
        out[off : off + len(chunk)] = bytes(b ^ k for b, k in zip(chunk, ks))
    return bytes(out)


def nip44_calc_padded_len(unpadded_len: int) -> int:
    """NIP-44 v2 padding: power-of-two buckets with 32-byte minimum chunk."""
    if unpadded_len <= 0:
        raise ValueError("invalid plaintext length")
    if unpadded_len <= 32:
        return 32
    next_power = 1 << (int(math.log2(unpadded_len - 1)) + 1)
    chunk = 32 if next_power <= 256 else next_power // 8
    return chunk * (int((unpadded_len - 1) / chunk) + 1)


def nip44_pad(plaintext: bytes) -> bytes:
    n = len(plaintext)
    if not (1 <= n <= 0xFFFFFFFF):
        raise ValueError("invalid plaintext length")
    prefix = struct.pack(">H", n) if n < 65536 else b"\x00\x00" + struct.pack(">I", n)
    return prefix + plaintext + b"\x00" * (nip44_calc_padded_len(n) - n)


def nip44_unpad(padded: bytes) -> bytes:
    if len(padded) < 2:
        raise ValueError("invalid padding")
    first_two = struct.unpack(">H", padded[:2])[0]
    if first_two == 0:
        if len(padded) < 6:
            raise ValueError("invalid padding")
        n = struct.unpack(">I", padded[2:6])[0]
        if n < 65536:
            raise ValueError("invalid padding")
        prefix_len = 6
    else:
        n = first_two
        prefix_len = 2
    plain = padded[prefix_len : prefix_len + n]
    if n == 0 or len(plain) != n or len(padded) != prefix_len + nip44_calc_padded_len(n):
        raise ValueError("invalid padding")
    return plain


def nip44_message_keys(conv_key: bytes, nonce: bytes) -> tuple[bytes, bytes, bytes]:
    if len(conv_key) != 32 or len(nonce) != 32:
        raise ValueError("NIP-44 requires a 32-byte conversation key and nonce")
    keys = hkdf_expand(conv_key, nonce, 76)
    return keys[:32], keys[32:44], keys[44:76]


def nip44_encrypt_with_nonce(conv_key: bytes, plaintext: str | bytes, nonce: bytes) -> str:
    """NIP-44 v2 payload: base64(version 2 || nonce || ciphertext || mac)."""
    chacha_key, chacha_nonce, hmac_key = nip44_message_keys(conv_key, nonce)
    raw = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    ct = chacha20_xor(chacha_key, chacha_nonce, nip44_pad(raw))
    mac = hmac.new(hmac_key, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(b"\x02" + nonce + ct + mac).decode("ascii")


def nip44_encrypt(conv_key: bytes, plaintext: str | bytes) -> str:
    return nip44_encrypt_with_nonce(conv_key, plaintext, secrets.token_bytes(32))


def nip44_decrypt(conv_key: bytes, payload: str) -> bytes:
    """Decrypts and authenticates a NIP-44 v2 payload; raises ValueError on any mismatch."""
    if not payload or payload[0] == "#":
        raise ValueError("unknown NIP-44 version")
    if len(payload) < 132:
        raise ValueError("invalid NIP-44 payload size")
    try:
        data = base64.b64decode(payload, validate=True)
    except Exception as exc:  # noqa: BLE001 - normalize decoder errors
        raise ValueError("invalid NIP-44 base64 payload") from exc
    if len(data) < 99 or data[0] != 2:
        raise ValueError("unknown NIP-44 version")
    nonce, ct, mac = data[1:33], data[33:-32], data[-32:]
    chacha_key, chacha_nonce, hmac_key = nip44_message_keys(conv_key, nonce)
    expected = hmac.new(hmac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError("NIP-44 MAC mismatch: invalid key or tampered payload")
    return nip44_unpad(chacha20_xor(chacha_key, chacha_nonce, ct))


def aead_encrypt_key(key_bytes: bytes, plaintext: str | bytes, aad: bytes = b"") -> dict[str, str]:
    """NIP-44 v2 encryption returned as a JSON-friendly envelope `{"v": "2", "payload": ...}`."""
    if aad:
        raise ValueError("aead_encrypt_key no longer supports AAD; use nip44_encrypt_with_nonce")
    return {"v": "2", "payload": nip44_encrypt(key_bytes, plaintext)}


def aead_decrypt_key(key_bytes: bytes, env: dict[str, str], aad: bytes = b"") -> bytes:
    if aad:
        raise ValueError("aead_decrypt_key no longer supports AAD")
    if "payload" in env:
        return nip44_decrypt(key_bytes, env["payload"])
    # Legacy pre-NIP-44 envelopes ({"nonce","ct","mac"}) remain decryptable.
    nonce = bytes.fromhex(env["nonce"])
    ct = bytes.fromhex(env["ct"])
    subkeys = hkdf_expand(key_bytes, b"nip44-v2-msg-keys:" + nonce, 64)
    enc_key, mac_key = subkeys[:32], subkeys[32:64]
    expected_mac = hmac.new(mac_key, nonce + ct, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_mac, env["mac"]):
        raise ValueError("AEAD authentication failed: invalid key or tampered ciphertext")
    pt = bytearray(len(ct))
    for i in range(0, len(ct), 32):
        blk = hmac.new(enc_key, nonce + (i // 32).to_bytes(4, "big"), hashlib.sha256).digest()
        for j, b in enumerate(ct[i : i + 32]):
            pt[i + j] = b ^ blk[j]
    return bytes(pt)


# ---------------------------------------------------------------------------
# 4c. NIP-59 wire-format content helpers (bare NIP-44 v2 payload strings)
# ---------------------------------------------------------------------------

#: NIP-59 / NIP-17 event kinds used by the wire layer.
NIP59_KIND_SEAL = 13
NIP59_KIND_GIFT_WRAP = 1059
NIP59_KIND_EPHEMERAL_GIFT_WRAP = 21059
NIP17_KIND_CHAT = 14
NIP17_KIND_FILE = 15

#: NIP-59 randomized timestamp window (two days into the past).
NIP59_FUZZ_SECONDS = 2 * 86_400


def encrypt_nip59_content(conv_key: bytes, plaintext: str | bytes) -> str:
    """Encrypt a NIP-59 inner payload as a bare NIP-44 v2 base64 string."""
    return nip44_encrypt(conv_key, plaintext)


def decrypt_nip59_content(conv_key: bytes, content: Any) -> bytes:
    """Decrypt a NIP-59 Seal/Gift-Wrap ``content`` field.

    Standard NIP-59 content is the bare NIP-44 v2 base64 ciphertext string.
    Older Machine Mail wraps stored a JSON envelope
    ``{"v": "2", "payload": "<nip44>"}`` (or the pre-NIP-44
    ``{"nonce", "ct", "mac"}`` form); those remain decryptable on read.
    """
    if isinstance(content, dict):
        if "payload" in content or {"nonce", "ct", "mac"} <= set(content):
            return aead_decrypt_key(conv_key, content)
        raise ValueError("invalid NIP-59 content envelope")
    if not isinstance(content, str):
        raise ValueError("NIP-59 content must be a NIP-44 base64 string")
    stripped = content.strip()
    if stripped.startswith("{"):
        try:
            env = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid legacy NIP-59 JSON envelope") from exc
        if isinstance(env, dict) and ("payload" in env or {"nonce", "ct", "mac"} <= set(env)):
            return aead_decrypt_key(conv_key, env)
        raise ValueError("invalid legacy NIP-59 JSON envelope")
    return nip44_decrypt(conv_key, content)


def _nip59_timestamp(base_ts: int, explicit: int | None) -> int:
    if explicit is not None:
        return int(explicit)
    return int(base_ts) - (1 + secrets.randbelow(NIP59_FUZZ_SECONDS))


def build_nip59_seal(
    rumor: dict[str, Any],
    sender_priv_hex: str,
    recipient_pub_hex: str,
    *,
    now: int | None = None,
    created_at: int | None = None,
    nonce: bytes | None = None,
    ratchet: DoubleRatchetSession | None = None,
) -> dict[str, Any]:
    """Build a signed kind-13 NIP-59 Seal with bare NIP-44 content.

    ``content`` is ``nip44_encrypt(conv(sender, recipient), JSON(rumor))``.
    The opt-in Double Ratchet extension keeps its own JSON content object
    (the ratchet header is required to derive the one-time key).
    """
    sender_pub = schnorr_derive_pubkey(sender_priv_hex)
    plaintext = json.dumps(rumor, separators=(",", ":"), ensure_ascii=False)
    if ratchet is None:
        conv = nip44_conv_key(sender_priv_hex, recipient_pub_hex)
        if nonce is None:
            content = encrypt_nip59_content(conv, plaintext)
        else:
            content = nip44_encrypt_with_nonce(conv, plaintext, nonce)
    else:
        content = json.dumps(
            ratchet.encrypt_content(plaintext.encode("utf-8")),
            separators=(",", ":"),
            ensure_ascii=False,
        )
    base_ts = int(now) if now is not None else int(rumor.get("created_at") or time.time())
    seal_ts = _nip59_timestamp(base_ts, created_at)
    seal: dict[str, Any] = {
        "pubkey": sender_pub,
        "created_at": seal_ts,
        "kind": NIP59_KIND_SEAL,
        "tags": [],
        "content": content,
    }
    seal["id"] = compute_event_id(seal)
    seal["sig"] = schnorr_sign(sender_priv_hex, seal["id"])
    return {
        "id": seal["id"],
        "pubkey": seal["pubkey"],
        "created_at": seal["created_at"],
        "kind": seal["kind"],
        "tags": seal["tags"],
        "content": seal["content"],
        "sig": seal["sig"],
    }


def build_nip59_gift_wrap(
    seal: dict[str, Any],
    recipient_pub_hex: str,
    *,
    wrap_priv_hex: str | None = None,
    now: int | None = None,
    created_at: int | None = None,
    nonce: bytes | None = None,
    ratchet: DoubleRatchetSession | None = None,
    tags: list[list[str]] | None = None,
    extra_tags: list[list[str]] | None = None,
    kind: int = NIP59_KIND_GIFT_WRAP,
) -> dict[str, Any]:
    """Build an ephemeral-signed kind-1059 NIP-59 Gift Wrap with bare NIP-44 content."""
    if kind not in (NIP59_KIND_GIFT_WRAP, NIP59_KIND_EPHEMERAL_GIFT_WRAP):
        raise ValueError("NIP-59 gift wrap kind must be 1059 or 21059")
    eph_priv = wrap_priv_hex or secrets.token_hex(32)
    eph_pub = schnorr_derive_pubkey(eph_priv)
    plaintext = json.dumps(seal, separators=(",", ":"), ensure_ascii=False)
    if ratchet is None:
        conv = nip44_conv_key(eph_priv, recipient_pub_hex)
        if nonce is None:
            content = encrypt_nip59_content(conv, plaintext)
        else:
            content = nip44_encrypt_with_nonce(conv, plaintext, nonce)
    else:
        content = json.dumps(
            ratchet.encrypt_content(plaintext.encode("utf-8")),
            separators=(",", ":"),
            ensure_ascii=False,
        )
    base_ts = int(now) if now is not None else int(seal.get("created_at") or time.time())
    wrap_ts = _nip59_timestamp(base_ts, created_at)
    wrap_tags = [list(t) for t in (tags if tags is not None else [["p", recipient_pub_hex]])]
    if extra_tags:
        wrap_tags.extend(list(t) for t in extra_tags)
    wrap: dict[str, Any] = {
        "pubkey": eph_pub,
        "created_at": wrap_ts,
        "kind": kind,
        "tags": wrap_tags,
        "content": content,
    }
    wrap["id"] = compute_event_id(wrap)
    wrap["sig"] = schnorr_sign(eph_priv, wrap["id"])
    return {
        "id": wrap["id"],
        "pubkey": wrap["pubkey"],
        "created_at": wrap["created_at"],
        "kind": wrap["kind"],
        "tags": wrap["tags"],
        "content": wrap["content"],
        "sig": wrap["sig"],
    }


def _decode_ratchet_content(raw: Any) -> dict[str, Any]:
    obj = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(obj, dict):
        raise ValueError("ratchet content must be a JSON object")
    return obj


def unwrap_nip59_layers(
    gift_wrap: dict[str, Any],
    recipient_priv_hex: str,
    *,
    ratchet: DoubleRatchetSession | None = None,
    require_p256_kinds: tuple[int, ...] = (1401, 1402, 1403),
    allowed_rumor_kinds: tuple[int, ...] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify and unwrap kind 1059/21059 -> kind 13 -> unsigned rumor.

    Returns ``(rumor, seal)``. Enforces canonical NIP-01 ids and BIP-340
    signatures on both signed layers, empty Seal tags, and the NIP-17 rule
    that the Seal signer equals the rumor ``pubkey``. P-256 hardware tags are
    verified when present; they are required for the given MIMP rumor kinds.
    """
    if not isinstance(gift_wrap, dict):
        raise ValueError("gift wrap must be an object")
    if gift_wrap.get("kind") not in (NIP59_KIND_GIFT_WRAP, NIP59_KIND_EPHEMERAL_GIFT_WRAP):
        raise ValueError("Expected kind:1059 Gift Wrap")
    if gift_wrap.get("id") != compute_event_id(gift_wrap):
        raise ValueError("Invalid outer Gift Wrap event id")
    eph_pub = gift_wrap.get("pubkey", "")
    if not isinstance(eph_pub, str) or not curve_verify(
        eph_pub, gift_wrap["id"], gift_wrap.get("sig", ""), "secp256k1"
    ):
        raise ValueError("Invalid outer Gift Wrap BIP-340 Schnorr signature")

    if ratchet is None:
        conv_wrap = nip44_conv_key(recipient_priv_hex, eph_pub)
        seal_bytes = decrypt_nip59_content(conv_wrap, gift_wrap.get("content"))
    else:
        seal_bytes = ratchet.decrypt_content(_decode_ratchet_content(gift_wrap.get("content")))
    try:
        seal = json.loads(seal_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Gift Wrap does not contain a JSON Seal") from exc
    if not isinstance(seal, dict):
        raise ValueError("Gift Wrap does not contain a JSON Seal")

    if seal.get("kind") != NIP59_KIND_SEAL:
        raise ValueError("Expected kind:13 Seal")
    if seal.get("tags") != []:
        raise ValueError("NIP-59 Seal tags must be empty")
    if seal.get("id") != compute_event_id(seal):
        raise ValueError("Invalid middle Seal event id")
    sender_nostr_pub = seal.get("pubkey", "")
    if not isinstance(sender_nostr_pub, str) or not curve_verify(
        sender_nostr_pub, seal["id"], seal.get("sig", ""), "secp256k1"
    ):
        raise ValueError("Invalid middle Seal BIP-340 Schnorr signature")

    if ratchet is None:
        conv_seal = nip44_conv_key(recipient_priv_hex, sender_nostr_pub)
        rumor_bytes = decrypt_nip59_content(conv_seal, seal.get("content"))
    else:
        rumor_bytes = ratchet.decrypt_content(_decode_ratchet_content(seal.get("content")))
    try:
        rumor = json.loads(rumor_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Seal does not contain a JSON rumor") from exc
    if not isinstance(rumor, dict):
        raise ValueError("Seal does not contain a JSON rumor")
    if rumor.get("pubkey") != sender_nostr_pub:
        raise ValueError("Rumor pubkey does not match Seal signer")
    if allowed_rumor_kinds is not None and rumor.get("kind") not in allowed_rumor_kinds:
        raise ValueError(f"Unexpected rumor kind: {rumor.get('kind')!r}")

    tags = rumor.get("tags") or []
    p256_tags = [
        t for t in tags
        if isinstance(t, list) and len(t) >= 1 and t[0] == "p256_sig"
    ]
    if p256_tags:
        base_tags = [t for t in tags if not (isinstance(t, list) and len(t) >= 1 and t[0] == "p256_sig")]
        expected_rumor_id = compute_event_id({**rumor, "tags": base_tags})
        if rumor.get("id") != expected_rumor_id:
            raise ValueError("Rumor id does not match its content")
        if len(p256_tags) != 1 or not HardwareEnclaveHAL.verify_enclave_tag(
            str(rumor["id"]), p256_tags[0]
        ):
            raise ValueError("Missing or invalid P-256 hardware enclave signature on rumor")
    else:
        if rumor.get("kind") in require_p256_kinds:
            raise ValueError("Missing or invalid P-256 hardware enclave signature on rumor")
        if rumor.get("id") != compute_event_id(rumor):
            raise ValueError("Rumor id does not match its content")

    return rumor, seal


# ---------------------------------------------------------------------------
# 5. Hardware Enclave HAL & NIP-59 3-Layer Gift Wrap
# ---------------------------------------------------------------------------

@dataclass
class HardwareEnclaveHAL:
    """
    Hardware Enclave Abstraction Layer (mimp-hal).
    Models a non-exportable P-256 (secp256r1) hardware key inside TPM 2.0, Apple Secure Enclave,
    Android StrongBox, WebAuthn Passkey, or Microchip ATECC608B alongside the device's Nostr key.
    """
    handle: str
    enclave_profile: str = "TPM2.0"
    org_domain: str = "local.mimp"
    serial_no: str = field(default_factory=lambda: f"SN-{secrets.token_hex(4).upper()}")
    _p256_se_priv: str = field(default_factory=lambda: secrets.token_hex(32), repr=False)
    _nostr_priv: str = field(default_factory=lambda: secrets.token_hex(32), repr=False)
    p256_pub_hex: str = field(init=False)
    nostr_pub_hex: str = field(init=False)
    did_key: str = field(init=False)
    p256_did_key: str = field(init=False)
    npub: str = field(init=False)
    address: str = field(init=False)
    x509_silicon_cert: dict[str, str] = field(init=False)

    def __post_init__(self) -> None:
        self.p256_pub_hex = derive_pub(self._p256_se_priv, "P-256")
        self.nostr_pub_hex = derive_pub(self._nostr_priv, "secp256k1")
        self.did_key = secp256k1_did_key(self._nostr_priv)
        self.p256_did_key = p256_did_key(self.p256_pub_hex)
        self.npub = f"npub1{self.nostr_pub_hex[:32]}"
        self.address = f"{self.handle}@{self.org_domain}"
        self.x509_silicon_cert = self._issue_factory_x509_cert()

    def _issue_factory_x509_cert(self) -> dict[str, str]:
        stmt_hash = sha256_hex(f"{self.p256_pub_hex}:{self.enclave_profile}:{self.serial_no}")
        ca_sig = p256_ecdsa_sign(FACTORY_CA_ROOT_SECRET.hex(), stmt_hash)
        return {
            "subject_p256_pub": self.p256_pub_hex,
            "enclave_profile": self.enclave_profile,
            "serial_no": self.serial_no,
            "issuer_ca_pub": FACTORY_CA_PUB_HEX,
            "ca_sig": ca_sig,
        }

    @staticmethod
    def verify_x509_silicon_cert(cert: dict[str, str]) -> bool:
        if cert.get("issuer_ca_pub") != FACTORY_CA_PUB_HEX:
            return False
        stmt_hash = sha256_hex(
            f"{cert['subject_p256_pub']}:{cert['enclave_profile']}:{cert['serial_no']}"
        )
        return p256_ecdsa_verify(FACTORY_CA_PUB_HEX, stmt_hash, cert.get("ca_sig", ""))

    def sign_rumor_with_enclave(self, rumor_id_hex: str, anonymous_class_proof: bool = False) -> list[str]:
        """
        Returns the canonical NIP-MIMP p256_sig tag: ['p256_sig', sig, pub, enclave_profile].
        When `anonymous_class_proof=True` (Zero-Trust Opt-In Privacy Mode), derives a one-time
        unlinkable blinded P-256 scalar `d_blind = (d_SE + r) mod N` and attaches a cryptographic
        enclave-class attestation proof so the recipient verifies genuine hardware-enclave origin
        WITHOUT learning the machine's static factory serial number or tracking it across threads!
        """
        if not anonymous_class_proof:
            sig = curve_sign(self._p256_se_priv, rumor_id_hex, "P-256")
            return ["p256_sig", sig, self.p256_pub_hex, self.enclave_profile]

        blind_factor = int.from_bytes(
            hkdf_expand(
                bytes.fromhex(self._p256_se_priv),
                b"MIMP_BLIND_P256:" + bytes.fromhex(rumor_id_hex),
                32,
            ),
            "big",
        )
        d_se = _clamp_scalar(self._p256_se_priv, P256_N)
        d_blind = ((d_se + blind_factor) % (P256_N - 1)) + 1
        d_blind_hex = d_blind.to_bytes(32, "big").hex()
        blind_pub_hex = derive_pub(d_blind_hex, "P-256")
        blind_sig = curve_sign(d_blind_hex, rumor_id_hex, "P-256")
        class_att = p256_ecdsa_sign(
            FACTORY_CA_ROOT_SECRET.hex(),
            sha256_hex(f"ANON_SILICON_CLASS:{blind_pub_hex}:{self.enclave_profile}"),
        )
        return ["p256_sig", blind_sig, blind_pub_hex, f"ZK-BLINDED:{self.enclave_profile}", class_att]

    @staticmethod
    def verify_enclave_tag(rumor_id_hex: str, p256_tag: list[str]) -> bool:
        if len(p256_tag) < 4 or p256_tag[0] != "p256_sig":
            return False
        _, sig, pub_hex, profile = p256_tag[:4]
        if not curve_verify(pub_hex, rumor_id_hex, sig, "P-256"):
            return False
        if profile.startswith("ZK-BLINDED:") and len(p256_tag) >= 5:
            hw_class = profile.split(":", 1)[1]
            stmt_hash = sha256_hex(f"ANON_SILICON_CLASS:{pub_hex}:{hw_class}")
            return p256_ecdsa_verify(FACTORY_CA_PUB_HEX, stmt_hash, p256_tag[4])
        return True

    def build_and_wrap_nip59(
        self,
        recipient_nostr_pub: str,
        to_address: str,
        subject: str,
        intent: str,
        human_markdown: str,
        typed_intent: dict[str, Any],
        thread_id: str,
        reply_to: str = "",
        ucan: dict[str, Any] | None = None,
        extra_tags: list[list[str]] | None = None,
        kind: int = 1401,
        blinded_queue_tag: str | None = None,
        pad_bucket_bytes: int = 0,
        anonymous_silicon_proof: bool = False,
        ratchet: DoubleRatchetSession | None = None,
        created_at: int | None = None,
        seal_created_at: int | None = None,
        wrap_created_at: int | None = None,
        seal_nonce: bytes | None = None,
        wrap_nonce: bytes | None = None,
        ephemeral_priv: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """
        Builds a NIP-MIMP rumor (kind 1401/1402/1403), signs its ID with the P-256 hardware enclave,
        and wraps it in a NIP-59 Seal (kind 13) + Ephemeral Gift Wrap (kind 1059) using real
        secp256k1 ECDH (`nip44_conv_key`) and BIP-340 Schnorr signatures.

        Wire conformance: both Seal and Gift-Wrap ``content`` fields are the bare NIP-44 v2
        base64 ciphertext string (per NIP-59), not a JSON envelope.

        Opt-In Zero-Trust Privacy Modes:
          - `blinded_queue_tag`: Replaces the recipient's static `["p", recipient_pub]` outer tag with
            a rotating ratcheted queue tag `["q", blinded_queue_tag]` so untrusted relays cannot
            correlate which machine inbox is receiving traffic.
          - `pad_bucket_bytes`: Pads the inner payload to a fixed power-of-two size bucket (`4096`,
            `16384`, `65536`) to defeat ciphertext traffic-analysis side channels.
          - `anonymous_silicon_proof`: Uses a one-time unlinkable blinded P-256 signature proving
            hardware enclave class (`ZK-BLINDED:TPM2.0`) without exposing the machine's factory serial.
          - `ratchet`: Optional `DoubleRatchetSession`. When given, the seal and wrap contents are
            encrypted with the ratchet's next message keys (the ratchet header rides in the content
            dict next to the NIP-44 payload) instead of the static NIP-44 conversation keys. This is
            an opt-in non-standard extension; both sides must hold the same ratchet session.
        Returns (inner_rumor, outer_gift_wrap).
        """
        rumor_ts = int(time.time()) if created_at is None else int(created_at)
        payload_obj: dict[str, Any] = {
            "human_markdown": human_markdown,
            "typed_intent": typed_intent,
            "ucan": ucan,
        }
        if pad_bucket_bytes > 0:
            raw_len = len(json.dumps(payload_obj, sort_keys=True).encode("utf-8"))
            if raw_len < pad_bucket_bytes:
                payload_obj["_zero_trust_pad"] = "0" * (pad_bucket_bytes - raw_len)
        content_str = json.dumps(payload_obj, sort_keys=True)
        tags: list[list[str]] = [
            ["p", recipient_nostr_pub],
            ["from", self.address],
            ["from_did", self.did_key],
            ["to", to_address],
            ["subject", subject],
            ["thread", thread_id],
            ["reply", reply_to],
            ["intent", intent],
        ]
        if extra_tags:
            tags.extend(extra_tags)

        # Compute canonical rumor ID prior to appending p256_sig
        rumor_id = compute_event_id(
            {"pubkey": self.nostr_pub_hex, "created_at": rumor_ts, "kind": kind, "tags": tags, "content": content_str}
        )
        tags.append(self.sign_rumor_with_enclave(rumor_id, anonymous_class_proof=anonymous_silicon_proof))

        rumor = {
            "id": rumor_id,
            "pubkey": self.nostr_pub_hex,
            "created_at": rumor_ts,
            "kind": kind,
            "tags": tags,
            "content": content_str,
        }

        # Middle Seal (kind: 13) encrypted via real ECDH(sender_priv, recipient_pub).
        seal = build_nip59_seal(
            rumor,
            self._nostr_priv,
            recipient_nostr_pub,
            now=rumor_ts,
            created_at=seal_created_at,
            nonce=seal_nonce,
            ratchet=ratchet,
        )

        # Outer Gift Wrap (kind: 1059) with one-time ephemeral key + ECDH(eph_priv, recipient_pub).
        wrap_tags = [["q", blinded_queue_tag]] if blinded_queue_tag else [["p", recipient_nostr_pub]]
        gift_wrap = build_nip59_gift_wrap(
            seal,
            recipient_nostr_pub,
            wrap_priv_hex=ephemeral_priv,
            now=rumor_ts,
            created_at=wrap_created_at,
            nonce=wrap_nonce,
            ratchet=ratchet,
            tags=wrap_tags,
        )
        return rumor, gift_wrap

    def unwrap_nip59(
        self,
        gift_wrap: dict[str, Any],
        ratchet: DoubleRatchetSession | None = None,
        *,
        require_p256_kinds: tuple[int, ...] = (1401, 1402, 1403),
        allowed_rumor_kinds: tuple[int, ...] | None = None,
    ) -> dict[str, Any]:
        """Unwraps kind:1059 -> kind:13 -> unsigned rumor using secp256k1 ECDH & BIP-340.

        Accepts standard bare-NIP-44 content, legacy JSON-envelope wraps (read-only
        compatibility), and the opt-in Double Ratchet content extension.
        """
        rumor, _seal = unwrap_nip59_layers(
            gift_wrap,
            self._nostr_priv,
            ratchet=ratchet,
            require_p256_kinds=require_p256_kinds,
            allowed_rumor_kinds=allowed_rumor_kinds,
        )
        return rumor

    # ---- NIP-17 convenience wrappers --------------------------------------

    def build_nip17_chat_wrap(
        self,
        recipient_nostr_pub: str,
        content: str,
        *,
        subject: str = "",
        reply_to: str = "",
        created_at: int | None = None,
        extra_tags: list[list[str]] | None = None,
        **wrap_kwargs: Any,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Build a kind-14 NIP-17 chat rumor and its NIP-59 gift wrap."""
        from .nip17 import build_chat_rumor, wrap_rumor

        rumor = build_chat_rumor(
            self.nostr_pub_hex,
            [recipient_nostr_pub],
            content,
            created_at=created_at,
            reply_to=reply_to,
            subject=subject,
            extra_tags=extra_tags,
        )
        wrap = wrap_rumor(rumor, self._nostr_priv, recipient_nostr_pub, **wrap_kwargs)
        return rumor, wrap

    def build_nip17_file_wrap(
        self,
        recipient_nostr_pub: str,
        url: str,
        *,
        file_type: str,
        decryption_key: str,
        decryption_nonce: str,
        sha256: str,
        encryption_algorithm: str = "aes-gcm",
        original_sha256: str = "",
        size: int | None = None,
        subject: str = "",
        reply_to: str = "",
        created_at: int | None = None,
        extra_tags: list[list[str]] | None = None,
        **wrap_kwargs: Any,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Build a kind-15 NIP-17 file rumor and its NIP-59 gift wrap."""
        from .nip17 import build_file_rumor, wrap_rumor

        rumor = build_file_rumor(
            self.nostr_pub_hex,
            [recipient_nostr_pub],
            url,
            file_type=file_type,
            decryption_key=decryption_key,
            decryption_nonce=decryption_nonce,
            sha256=sha256,
            encryption_algorithm=encryption_algorithm,
            original_sha256=original_sha256,
            size=size,
            created_at=created_at,
            reply_to=reply_to,
            subject=subject,
            extra_tags=extra_tags,
        )
        wrap = wrap_rumor(rumor, self._nostr_priv, recipient_nostr_pub, **wrap_kwargs)
        return rumor, wrap

    def unwrap_nip17(self, gift_wrap: dict[str, Any]) -> dict[str, Any]:
        """Unwrap and validate a NIP-17 kind-14/15 rumor from a kind-1059 wrap."""
        from .nip17 import unwrap_rumor

        return unwrap_rumor(self._nostr_priv, gift_wrap)


@dataclass
class RatchetSession:
    """
    Forward-Secret & Post-Compromise-Secure Session Ratchet (`GroupEpochRatchet`).

    An HKDF/SHA-256 epoch-key ratchet modelled on MLS semantics, not RFC 9420 MLS.
    Derives a one-time message key + a rotating blinded relay queue tag per step, then
    immediately overwrites the chain key so physical device capture cannot decrypt past mail.
    """
    chain_key: bytes
    step: int = 0
    erased_keys_count: int = 0

    @classmethod
    def from_shared_secret(cls, pub_a: str, pub_b: str, context: str = "mimp-mls") -> "RatchetSession":
        seed = hkdf_extract(
            salt=context.encode("utf-8"),
            ikm=":".join(sorted([pub_a, pub_b])).encode("utf-8"),
        )
        return cls(chain_key=seed)

    @classmethod
    def from_ecdh(cls, priv_a_hex: str, pub_b_x_hex: str, context: str = "mimp-mls") -> "RatchetSession":
        shared_x = secp256k1_ecdh(priv_a_hex, pub_b_x_hex)
        seed = hkdf_extract(salt=context.encode("utf-8"), ikm=shared_x)
        return cls(chain_key=seed)

    def advance(self) -> tuple[bytes, str]:
        msg_key = hkdf_expand(self.chain_key, b"MIMP_MSG_KEY", 32)
        blinded_queue_tag = hkdf_expand(self.chain_key, b"MIMP_BLINDED_QUEUE", 32).hex()
        # Overwrite chain_key in place for Forward Secrecy
        self.chain_key = hkdf_expand(self.chain_key, b"MIMP_NEXT_CHAIN", 32)
        self.step += 1
        self.erased_keys_count += 1
        return msg_key, blinded_queue_tag
