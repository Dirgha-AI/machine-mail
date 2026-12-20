"""Pure-Python Ed25519 (RFC 8032) for stdlib-only environments.

Used by signed tool receipts (`postboxd/tool_receipts.py`). This is the
straightforward RFC 8032 reference algorithm in extended coordinates: it is
correct and dependency-free but NOT constant-time, so it must not be used
where an attacker can time signatures over a local side channel. The
permitted pure-Python curve code in this project (secp256k1, P-256) carries
the same documented limitation.

API:
    ed25519_public_key(seed_hex) -> hex str
    ed25519_sign(seed_hex, message) -> hex str (64-byte signature)
    ed25519_verify(public_key_hex, message, signature_hex) -> bool (never raises)
    ed25519_keypair() -> (seed_hex, public_key_hex)
"""
from __future__ import annotations

import hashlib
import secrets
from typing import Any

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

# Extended-coordinate identity element (X, Y, Z, T).
_IDENTITY = (0, 1, 1, 0)


def _x_recover(y: int) -> int:
    """Recover the (even) x coordinate for a curve y coordinate."""
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _SQRT_M1) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_B_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE = (_x_recover(_B_Y), _B_Y, 1, _x_recover(_B_Y) * _B_Y % _P)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Unified extended-coordinate addition (RFC 8032 reference formulation)."""
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mult(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % _P != 0:
        return False
    if (p[1] * q[2] - q[1] * p[2]) % _P != 0:
        return False
    return True


def _point_compress(point: tuple[int, int, int, int]) -> bytes:
    z_inv = pow(point[2], _P - 2, _P)
    x = point[0] * z_inv % _P
    y = point[1] * z_inv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _point_decompress(data: bytes) -> tuple[int, int, int, int]:
    if len(data) != 32:
        raise ValueError("ed25519 point must be 32 bytes")
    raw = int.from_bytes(data, "little")
    y = raw & ((1 << 255) - 1)
    sign = raw >> 255
    x = _x_recover(y)
    if x & 1 != sign:
        x = _P - x
    point = (x, y, 1, x * y % _P)
    # Reject non-canonical y and points that are not on the curve.
    if y >= _P or (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        raise ValueError("invalid ed25519 point")
    return point


def _hash(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    digest = _hash(seed)
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def _seed_from_hex(seed_hex: str) -> bytes:
    if not isinstance(seed_hex, str):
        raise ValueError("ed25519 seed must be a hex string")
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as exc:
        raise ValueError("ed25519 seed must be valid hex") from exc
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    return seed


def ed25519_public_key(seed_hex: str) -> str:
    """Derive the 32-byte public key (hex) from a 32-byte seed (hex)."""
    scalar, _ = _expand_seed(_seed_from_hex(seed_hex))
    return _point_compress(_scalar_mult(scalar, _BASE)).hex()


def ed25519_sign(seed_hex: str, message: bytes) -> str:
    """Sign `message` with the seed's key; returns the 64-byte signature (hex)."""
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("ed25519 message must be bytes")
    seed = _seed_from_hex(seed_hex)
    scalar, prefix = _expand_seed(seed)
    public = _point_compress(_scalar_mult(scalar, _BASE))
    nonce = int.from_bytes(_hash(prefix + bytes(message)), "little") % _L
    r_point = _point_compress(_scalar_mult(nonce, _BASE))
    challenge = int.from_bytes(_hash(r_point + public + bytes(message)), "little") % _L
    s = (nonce + challenge * scalar) % _L
    return (r_point + int.to_bytes(s, 32, "little")).hex()


def ed25519_verify(public_key_hex: Any, message: Any, signature_hex: Any) -> bool:
    """Verify a signature. Returns False (never raises) on malformed input."""
    try:
        if not isinstance(public_key_hex, str) or not isinstance(signature_hex, str):
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        public = bytes.fromhex(public_key_hex)
        signature = bytes.fromhex(signature_hex)
        if len(public) != 32 or len(signature) != 64:
            return False
        a_point = _point_decompress(public)
        r_point = _point_decompress(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        challenge = int.from_bytes(_hash(signature[:32] + public + bytes(message)), "little") % _L
        return _point_equal(_scalar_mult(s, _BASE), _point_add(r_point, _scalar_mult(challenge, a_point)))
    except Exception:
        return False


def ed25519_keypair() -> tuple[str, str]:
    """Generate a random (seed_hex, public_key_hex) pair."""
    seed_hex = secrets.token_hex(32)
    return seed_hex, ed25519_public_key(seed_hex)
