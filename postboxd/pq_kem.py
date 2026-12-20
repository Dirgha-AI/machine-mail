"""Post-quantum hybrid KEM spike (X-Wing / ML-KEM-768) - interface only.

Honest status
-------------
The stdlib-only core has **no** ML-KEM implementation and no permissive
pure-Python ML-KEM primitive is vendored in this repository, so PQ key
establishment is *not available* here. This module defines the stable KEM
interface, the parameter sizes and the X-Wing hybrid combiner so an optional
provider (a future ``crypto`` extra backed by OpenSSL 3.5+, liboqs, ...) can be
plugged in without changing callers. Until then every operation fails closed
with :class:`KemUnavailable`.

References (specifications, no code copied):
  * ML-KEM: FIPS 203 (NIST, August 2024), ML-KEM-768 parameter set.
  * X-Wing: draft-connolly-cfrg-xwing-kem (X25519 + ML-KEM-768 hybrid).

Scope and threat model are documented in ``docs/31-FORWARD-SECRECY-AND-PQ.md``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

#: Shared-secret length for both ML-KEM-768 and X-Wing.
SHARED_SECRET_BYTES = 32


@dataclass(frozen=True)
class KemSpec:
    """Wire sizes for one KEM, in bytes (provenance: FIPS 203 / X-Wing draft)."""

    name: str
    public_key_bytes: int
    secret_key_bytes: int
    ciphertext_bytes: int
    shared_secret_bytes: int = SHARED_SECRET_BYTES


#: ML-KEM-768 (FIPS 203): encapsulation key, decapsulation key, ciphertext, shared secret.
ML_KEM_768 = KemSpec(
    name="ML-KEM-768",
    public_key_bytes=1184,
    secret_key_bytes=2400,
    ciphertext_bytes=1088,
)

#: X-Wing (draft-connolly-cfrg-xwing-kem): 32-byte X25519 pk + ML-KEM-768 ek, 32-byte seed sk,
#: 32-byte X25519 ct + ML-KEM-768 ct, 32-byte combined secret.
X_WING = KemSpec(
    name="X-Wing",
    public_key_bytes=1216,
    secret_key_bytes=32,
    ciphertext_bytes=1120,
)

SPECS: dict[str, KemSpec] = {spec.name: spec for spec in (ML_KEM_768, X_WING)}

#: Why the spike cannot do real PQ encapsulation in this tree.
UNAVAILABLE_REASON = (
    "no ML-KEM implementation in the stdlib-only core; "
    "install an optional provider to enable post-quantum KEMs"
)


class KemUnavailable(RuntimeError):
    """Raised when a KEM has no registered provider (never silently downgraded)."""


@runtime_checkable
class Kem(Protocol):
    """Minimal provider interface an optional extra must implement."""

    @property
    def spec(self) -> KemSpec: ...

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Return ``(ciphertext, shared_secret)``."""

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Return the shared secret, or raise ``ValueError`` on a bad ciphertext."""


_PROVIDERS: dict[str, Kem] = {}


def register_kem(provider: Kem) -> None:
    """Register an optional provider for its spec name (idempotent per name)."""
    if provider.spec.name not in SPECS:
        raise ValueError(f"unknown KEM spec: {provider.spec.name!r}")
    _PROVIDERS[provider.spec.name] = provider


def available(name: str) -> bool:
    """True only when a provider for ``name`` is registered."""
    return name in _PROVIDERS


def get_kem(name: str) -> Kem:
    """Return the provider for ``name`` or raise :class:`KemUnavailable`."""
    if name not in SPECS:
        raise ValueError(f"unknown KEM: {name!r}")
    try:
        return _PROVIDERS[name]
    except KeyError:
        raise KemUnavailable(f"{name}: {UNAVAILABLE_REASON}") from None


def encapsulate(name: str, public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate to ``public_key``; fails closed while unavailable."""
    kem = get_kem(name)
    if len(public_key) != kem.spec.public_key_bytes:
        raise ValueError(f"{name}: public key must be {kem.spec.public_key_bytes} bytes")
    return kem.encapsulate(public_key)


def decapsulate(name: str, secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate ``ciphertext``; fails closed while unavailable."""
    kem = get_kem(name)
    if len(secret_key) != kem.spec.secret_key_bytes:
        raise ValueError(f"{name}: secret key must be {kem.spec.secret_key_bytes} bytes")
    if len(ciphertext) != kem.spec.ciphertext_bytes:
        raise ValueError(f"{name}: ciphertext must be {kem.spec.ciphertext_bytes} bytes")
    return kem.decapsulate(secret_key, ciphertext)


def xwing_combine(
    mlkem_shared_secret: bytes,
    x25519_shared_secret: bytes,
    x25519_ciphertext: bytes,
    x25519_public_key: bytes,
) -> bytes:
    """X-Wing combiner: ``SHA3-256(ss_M || ss_X || ct_X || pk_X)`` (draft-connolly-cfrg-xwing-kem).

    This is the deterministic half of X-Wing and is fully testable now; it is
    not a KEM by itself and provides no security without real ML-KEM-768 and
    X25519 components.
    """
    for label, value in (
        ("mlkem shared secret", mlkem_shared_secret),
        ("x25519 shared secret", x25519_shared_secret),
        ("x25519 ciphertext", x25519_ciphertext),
        ("x25519 public key", x25519_public_key),
    ):
        if not isinstance(value, (bytes, bytearray, memoryview)) or len(value) != 32:
            raise ValueError(f"X-Wing combiner: {label} must be 32 bytes")
    return hashlib.sha3_256(
        bytes(mlkem_shared_secret)
        + bytes(x25519_shared_secret)
        + bytes(x25519_ciphertext)
        + bytes(x25519_public_key)
    ).digest()


def check_vector(name: str, vector: dict[str, Any]) -> bool:
    """Check a KEM test vector; raises :class:`KemUnavailable` until a provider exists.

    The vector shape is ``{"pk": hex, "sk": hex, "ct": hex, "ss": hex}``. No
    official ML-KEM/X-Wing vector file is vendored in this repository, so this
    entry point exists for the future provider's conformance tests and fails
    closed today instead of pretending to pass.
    """
    if name not in SPECS:
        raise ValueError(f"unknown KEM: {name!r}")
    if not isinstance(vector, dict) or not {"pk", "sk", "ct", "ss"} <= set(vector):
        raise ValueError("KEM vector must contain pk, sk, ct and ss")
    kem = get_kem(name)
    spec = kem.spec
    public_key = bytes.fromhex(vector["pk"])
    secret_key = bytes.fromhex(vector["sk"])
    ciphertext = bytes.fromhex(vector["ct"])
    if len(public_key) != spec.public_key_bytes or len(secret_key) != spec.secret_key_bytes:
        return False
    if len(ciphertext) != spec.ciphertext_bytes:
        return False
    # Encapsulation is randomized, so the checkable direction is decapsulation.
    return kem.decapsulate(secret_key, ciphertext) == bytes.fromhex(vector["ss"])
