"""Factory CA trust decisions and silicon-certificate issue/verify.

The built-in demo CA root is a public constant: anyone can mint
certificates with it, so a certificate verified against it proves only
internal consistency, never genuine hardware.  This module therefore fails
closed by default: :meth:`FactoryCA.from_environment` refuses the demo root
unless the caller explicitly opts in with ``dev=True`` (CLI ``--dev``) or
``MIMP_DEV_DEMO_CA=1``.  A real root supplied through
``MIMP_FACTORY_CA_SECRET_HEX`` is always accepted.

Certificates carry an explicit validity window and bind the subject P-256
public key, the enclave profile and a serial number.  Verification reports a
machine-readable reason for every rejection (wrong CA, expired, key
mismatch, bad signature, malformed) so callers can surface honest errors.
"""

from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .crypto_hal import (
    DEMO_FACTORY_CA_ROOT_SECRET,
    p256_decompress_pubkey,
    p256_derive_pubkey,
    p256_did_key,
    p256_ecdsa_sign,
    p256_ecdsa_verify,
    sha256_hex,
)

CA_SECRET_ENV = "MIMP_FACTORY_CA_SECRET_HEX"
DEV_DEMO_CA_ENV = "MIMP_DEV_DEMO_CA"
SILICON_CERT_SCHEMA = "mimp.silicon-cert.v2"
DEFAULT_CERT_TTL_SECONDS = 86_400

_REQUIRED_CERT_FIELDS = (
    "schema",
    "subject_p256_pub",
    "enclave_profile",
    "serial_no",
    "issuer_ca_pub",
    "not_before",
    "not_after",
    "ca_sig",
)


class DemoCAError(RuntimeError):
    """Raised when the demo factory CA would be used without an explicit opt-in."""


@dataclass(frozen=True)
class CertCheck:
    """Outcome of verifying one silicon certificate."""

    ok: bool
    reason: str
    trust: str = "production"  # "production" | "demo"
    demo: bool = False
    expired: bool = False


class FactoryCA:
    """Issues and verifies P-256 silicon certificates for one factory root."""

    def __init__(self, root_secret_hex: str, *, is_demo: bool = False, dev: bool = False) -> None:
        secret = (root_secret_hex or "").strip().lower()
        if len(secret) != 64:
            raise ValueError(
                f"factory CA secret must be 64 hex characters (32 bytes); got {len(secret)}"
            )
        try:
            int(secret, 16)
        except ValueError as exc:
            raise ValueError("factory CA secret must be hexadecimal") from exc
        if int(secret, 16) == 0:
            raise ValueError("factory CA secret must be non-zero")
        self.root_secret_hex = secret
        self.is_demo = bool(is_demo)
        self.dev = bool(dev)
        self.pub_hex = p256_derive_pubkey(secret)
        self.did_key = p256_did_key(self.pub_hex)

    @property
    def trust(self) -> str:
        return "demo" if self.is_demo else "production"

    @classmethod
    def from_environment(cls, dev: bool = False) -> "FactoryCA":
        """Resolve the configured CA, failing closed on the demo root.

        Raises:
            DemoCAError: when only the built-in demo root is available and the
                caller did not opt in with ``dev=True`` or ``MIMP_DEV_DEMO_CA=1``.
        """
        env_secret = os.environ.get(CA_SECRET_ENV, "").strip()
        if env_secret:
            return cls(env_secret, is_demo=False, dev=dev)
        if dev or os.environ.get(DEV_DEMO_CA_ENV) == "1":
            return cls(DEMO_FACTORY_CA_ROOT_SECRET.hex(), is_demo=True, dev=True)
        raise DemoCAError(
            "refusing to use the built-in demo factory CA: set "
            f"{CA_SECRET_ENV} to a protected CA key, or pass --dev "
            f"(or {DEV_DEMO_CA_ENV}=1) for local development. "
            "Demo-CA certificates prove nothing about real hardware."
        )

    @classmethod
    def demo(cls) -> "FactoryCA":
        """Explicit demo CA for tests/local development."""
        return cls(DEMO_FACTORY_CA_ROOT_SECRET.hex(), is_demo=True, dev=True)

    # -- certificates -----------------------------------------------------

    @staticmethod
    def _statement_hash(cert: dict[str, Any]) -> str:
        return sha256_hex(
            f"{cert['subject_p256_pub']}:{cert['enclave_profile']}:{cert['serial_no']}:"
            f"{cert['not_before']}:{cert['not_after']}"
        )

    def issue_silicon_cert(
        self,
        subject_p256_pub: str,
        enclave_profile: str = "TPM2.0",
        serial_no: str | None = None,
        ttl_seconds: int = DEFAULT_CERT_TTL_SECONDS,
        not_before: int | None = None,
        not_after: int | None = None,
    ) -> dict[str, Any]:
        """Issue a certificate binding a subject P-256 key to a platform claim."""
        try:
            valid_subject = p256_decompress_pubkey(subject_p256_pub) is not None
        except (TypeError, ValueError):
            valid_subject = False
        if not valid_subject:
            raise ValueError(
                "invalid subject P-256 public key: expected SEC1 compressed (02/03) "
                "or uncompressed (04) hex"
            )
        if not enclave_profile:
            raise ValueError("enclave_profile must be a non-empty string")
        start = int(time.time()) if not_before is None else int(not_before)
        end = start + int(ttl_seconds) if not_after is None else int(not_after)
        if end <= start:
            raise ValueError(
                f"invalid certificate validity window: not_after ({end}) must be "
                f"after not_before ({start})"
            )
        cert: dict[str, Any] = {
            "schema": SILICON_CERT_SCHEMA,
            "subject_p256_pub": subject_p256_pub,
            "enclave_profile": enclave_profile,
            "serial_no": serial_no or f"SN-{secrets.token_hex(4).upper()}",
            "issuer_ca_pub": self.pub_hex,
            "not_before": start,
            "not_after": end,
        }
        cert["ca_sig"] = p256_ecdsa_sign(self.root_secret_hex, self._statement_hash(cert))
        return cert

    def verify_silicon_cert(
        self,
        cert: dict[str, Any],
        *,
        expected_subject_pub: str | None = None,
        now: int | None = None,
    ) -> CertCheck:
        """Verify a certificate against this CA; never raises for bad input."""
        trust = self.trust
        demo = self.is_demo
        if not isinstance(cert, dict):
            return CertCheck(False, "malformed certificate: expected an object", trust, demo)
        missing = [name for name in _REQUIRED_CERT_FIELDS if name not in cert]
        if missing:
            return CertCheck(
                False,
                f"malformed certificate: missing field(s) {', '.join(missing)}",
                trust,
                demo,
            )
        if cert.get("schema") != SILICON_CERT_SCHEMA:
            return CertCheck(
                False,
                f"unsupported certificate schema {cert.get('schema')!r}: expected {SILICON_CERT_SCHEMA}",
                trust,
                demo,
            )
        if cert.get("issuer_ca_pub") != self.pub_hex:
            return CertCheck(
                False,
                "untrusted CA: certificate was not issued by the configured factory CA",
                trust,
                demo,
            )
        try:
            not_before = int(cert["not_before"])
            not_after = int(cert["not_after"])
        except (TypeError, ValueError):
            return CertCheck(
                False, "malformed certificate: not_before/not_after must be integers", trust, demo
            )
        if not_after <= not_before:
            return CertCheck(
                False,
                f"malformed certificate: not_after ({not_after}) is not after not_before ({not_before})",
                trust,
                demo,
            )
        current = int(time.time()) if now is None else int(now)
        if current > not_after:
            return CertCheck(
                False,
                f"certificate expired at {not_after} (now {current})",
                trust,
                demo,
                expired=True,
            )
        if current < not_before:
            return CertCheck(
                False,
                f"certificate not valid before {not_before} (now {current})",
                trust,
                demo,
            )
        if expected_subject_pub is not None and cert.get("subject_p256_pub") != expected_subject_pub:
            return CertCheck(
                False,
                "key mismatch: certificate subject key does not match the device key",
                trust,
                demo,
            )
        if not p256_ecdsa_verify(self.pub_hex, self._statement_hash(cert), str(cert.get("ca_sig", ""))):
            return CertCheck(
                False,
                "invalid certificate signature: CA signature verification failed",
                trust,
                demo,
            )
        return CertCheck(True, "ok", trust, demo)


_CONFIGURED_CA_CACHE: dict[tuple[str, bool], FactoryCA] = {}


def configured_factory_ca() -> FactoryCA:
    """CA built from the process-wide crypto_hal configuration (cached)."""
    from . import crypto_hal

    key = (crypto_hal.FACTORY_CA_ROOT_SECRET.hex(), crypto_hal.FACTORY_CA_IS_DEMO)
    ca = _CONFIGURED_CA_CACHE.get(key)
    if ca is None:
        ca = FactoryCA(key[0], is_demo=key[1])
        _CONFIGURED_CA_CACHE[key] = ca
    return ca
