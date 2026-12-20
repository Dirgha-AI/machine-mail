"""Pure-Python Ed25519 (RFC 8032) for signed settlement receipts.

The repository is stdlib-only, so this is a from-the-spec implementation of
EdDSA over edwards25519 (extended coordinates, SHA-512). It exists to make
settlement receipts publicly verifiable, not to protect long-lived secrets:
the arithmetic is **not constant-time**, so treat the signing seed as a test /
operator key and keep it out of untrusted processes. RFC 8032 test vectors are
exercised in ``tests/test_payment_receipts.py``.

Wire helpers use hex strings so receipts stay JSON-friendly.
"""

from __future__ import annotations

import hashlib
import secrets

_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


_D = (-121665 * _inv(121666)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _P - x
    return x


_BY = 4 * _inv(5) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
# Extended coordinates (X, Y, Z, T): x = X/Z, y = Y/Z, x*y = T/Z.
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * _D * t1 * t2 % _P
    d = 2 * z1 * z2 % _P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = p
    a = x1 * x1 % _P
    b = y1 * y1 % _P
    c = 2 * z1 * z1 % _P
    d = -a % _P
    e = ((x1 + y1) * (x1 + y1) - a - b) % _P
    g = d + b
    f = g - c
    h = d - b
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def _encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = _inv(z)
    x = x * z_inv % _P
    y = y * z_inv % _P
    raw = bytearray(y.to_bytes(32, "little"))
    raw[31] |= (x & 1) << 7
    return bytes(raw)


def _decode(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    sign = raw[31] >> 7
    y = int.from_bytes(bytes(raw[:31]) + bytes([raw[31] & 0x7F]), "little")
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = _sha512(seed)
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def generate_seed() -> bytes:
    """Return a fresh 32-byte Ed25519 seed."""
    return secrets.token_bytes(32)


def public_key(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte seed."""
    scalar, _ = _expand(seed)
    return _encode(_scalar_mult(_BASE, scalar))


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` (64-byte signature: R || S)."""
    scalar, prefix = _expand(seed)
    pub = _encode(_scalar_mult(_BASE, scalar))
    r = int.from_bytes(_sha512(prefix + message), "little") % _Q
    r_encoded = _encode(_scalar_mult(_BASE, r))
    k = int.from_bytes(_sha512(r_encoded + pub + message), "little") % _Q
    s = (r + k * scalar) % _Q
    return r_encoded + s.to_bytes(32, "little")


def verify(pub: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a signature; returns ``False`` for any malformed input."""
    if len(pub) != 32 or len(signature) != 64:
        return False
    point = _decode(pub)
    if point is None:
        return False
    r_encoded = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    r_point = _decode(r_encoded)
    if r_point is None:
        return False
    k = int.from_bytes(_sha512(r_encoded + pub + message), "little") % _Q
    expected = _encode(_add(r_point, _scalar_mult(point, k)))
    return expected == _encode(_scalar_mult(_BASE, s))


def public_key_hex(seed_hex: str) -> str:
    return public_key(bytes.fromhex(seed_hex)).hex()


def sign_hex(seed_hex: str, message: bytes) -> str:
    return sign(bytes.fromhex(seed_hex), message).hex()


def verify_hex(pub_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        return verify(bytes.fromhex(pub_hex), message, bytes.fromhex(signature_hex))
    except ValueError:
        return False
