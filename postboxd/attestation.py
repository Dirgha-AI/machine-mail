"""Verifiable-credential-shaped hardware attestations.

Issues and verifies a W3C-VC-shaped document that binds a device's P-256
public key and platform claims to a factory CA, with evidence supplied by
the caller (for example a TPM quote, a Secure Enclave key report, or a
StrongBox key-attestation blob).  The signature covers the credential and
the proof options, so tampering with the subject, claims, evidence or
timestamps invalidates it.

This is deliberately shaped like a VC, not a certified VC implementation:
no JSON-LD canonisation, no status list / revocation, and no DID resolver.
The trust anchor is passed in explicitly by the verifier.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .ca import FactoryCA
from .crypto_hal import p256_did_key, p256_ecdsa_sign, p256_ecdsa_verify, sha256_hex

VC_CONTEXT = "https://www.w3.org/ns/credentials/v2"
ATTESTATION_TYPE = "MimpHardwareAttestation"
PROOF_TYPE = "DataIntegrityProof"
CRYPTOSUITE = "ecdsa-p256-sha256"

EvidenceVerifier = Callable[[dict[str, Any]], "bool | tuple[bool, str]"]


class AttestationError(ValueError):
    """Raised for malformed attestation input (never for a failed check)."""


@dataclass(frozen=True)
class AttestationCheck:
    """Outcome of verifying an attestation VC."""

    valid: bool
    reason: str
    issuer: str = ""
    subject: dict[str, Any] = field(default_factory=dict)


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> int:
    if not isinstance(value, str) or not value.strip():
        raise AttestationError("malformed attestation: timestamps must be ISO-8601 strings")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise AttestationError(
            f"malformed attestation timestamp {value!r}: expected ISO-8601"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _signing_payload(vc: dict[str, Any]) -> str:
    document = {key: value for key, value in vc.items() if key != "proof"}
    proof_options = {
        key: value for key, value in (vc.get("proof") or {}).items() if key != "proofValue"
    }
    return _canonical({"credential": document, "proofOptions": proof_options})


def issue_attestation_vc(
    ca: FactoryCA,
    subject_p256_pub: str,
    *,
    platform_claims: dict[str, Any] | None = None,
    enclave_profile: str = "TPM2.0",
    evidence: dict[str, Any] | None = None,
    subject_id: str | None = None,
    ttl_seconds: int = 86_400,
    now: int | None = None,
) -> dict[str, Any]:
    """Issue a signed attestation VC over ``subject_p256_pub`` and platform claims."""
    if not isinstance(ca, FactoryCA):
        raise AttestationError("issue_attestation_vc requires a FactoryCA instance")
    if int(ttl_seconds) <= 0:
        raise AttestationError("attestation ttl_seconds must be positive")
    issued_at = int(time.time()) if now is None else int(now)
    try:
        subject_key_id = subject_id or p256_did_key(subject_p256_pub)
    except (TypeError, ValueError) as exc:
        raise AttestationError(f"invalid subject P-256 public key: {exc}") from exc
    subject: dict[str, Any] = {
        "id": subject_key_id,
        "publicKeyP256": subject_p256_pub,
        "enclaveProfile": enclave_profile,
        "platformClaims": dict(platform_claims or {}),
        "evidence": dict(evidence or {}),
    }
    vc: dict[str, Any] = {
        "@context": [VC_CONTEXT],
        "type": ["VerifiableCredential", ATTESTATION_TYPE],
        "issuer": ca.did_key,
        "issuanceDate": _iso(issued_at),
        "expirationDate": _iso(issued_at + int(ttl_seconds)),
        "credentialSubject": subject,
        "proof": {
            "type": PROOF_TYPE,
            "cryptosuite": CRYPTOSUITE,
            "created": _iso(issued_at),
            "verificationMethod": f"{ca.did_key}#p256",
            "proofPurpose": "assertionMethod",
        },
    }
    vc["proof"]["proofValue"] = p256_ecdsa_sign(
        ca.root_secret_hex, sha256_hex(_signing_payload(vc))
    )
    return vc


def verify_attestation_vc(
    vc: dict[str, Any],
    issuer_pub_hex: str,
    *,
    expected_subject_pub: str | None = None,
    now: int | None = None,
    evidence_verifier: EvidenceVerifier | None = None,
) -> AttestationCheck:
    """Verify structure, issuer, validity window, subject binding and signature.

    ``issuer_pub_hex`` is the caller's trust anchor.  ``evidence_verifier`` is
    an injectable check for the evidence blob (for example a TPM quote
    verifier); it returns ``True``/``False`` or ``(accepted, reason)``.
    """
    if not isinstance(vc, dict):
        return AttestationCheck(False, "malformed attestation: expected an object")
    context = vc.get("@context")
    contexts = [context] if isinstance(context, str) else context if isinstance(context, list) else []
    if VC_CONTEXT not in contexts:
        return AttestationCheck(False, f"malformed attestation: missing @context {VC_CONTEXT!r}")
    types = vc.get("type")
    type_list = [types] if isinstance(types, str) else types if isinstance(types, list) else []
    missing_types = [name for name in ("VerifiableCredential", ATTESTATION_TYPE) if name not in type_list]
    if missing_types:
        return AttestationCheck(
            False, f"malformed attestation: missing type(s) {', '.join(missing_types)}"
        )
    for name in ("issuer", "issuanceDate", "expirationDate", "credentialSubject", "proof"):
        if name not in vc:
            return AttestationCheck(False, f"malformed attestation: missing field {name!r}")

    issuer = str(vc.get("issuer") or "")
    try:
        expected_issuer = p256_did_key(issuer_pub_hex)
    except (TypeError, ValueError):
        return AttestationCheck(
            False,
            "invalid trust anchor: issuer_pub_hex is not a valid P-256 public key",
            issuer=issuer,
        )
    if issuer != expected_issuer:
        return AttestationCheck(
            False,
            "untrusted issuer: attestation issuer does not match the expected CA key",
            issuer=issuer,
        )
    proof = vc.get("proof")
    if not isinstance(proof, dict):
        return AttestationCheck(False, "malformed attestation: proof must be an object", issuer=issuer)
    proof_value = proof.get("proofValue")
    if not isinstance(proof_value, str) or len(proof_value) != 128:
        return AttestationCheck(
            False,
            "malformed attestation: proof.proofValue must be a 128-hex-char P-256 signature",
            issuer=issuer,
        )
    subject = vc.get("credentialSubject")
    if not isinstance(subject, dict) or not isinstance(subject.get("publicKeyP256"), str):
        return AttestationCheck(
            False,
            "malformed attestation: credentialSubject.publicKeyP256 is required",
            issuer=issuer,
        )

    try:
        issued_at = _parse_iso(vc.get("issuanceDate"))
        expires_at = _parse_iso(vc.get("expirationDate"))
    except AttestationError as exc:
        return AttestationCheck(False, str(exc), issuer=issuer)
    current = int(time.time()) if now is None else int(now)
    if expires_at <= issued_at:
        return AttestationCheck(
            False, "malformed attestation: expirationDate must be after issuanceDate", issuer=issuer
        )
    if current > expires_at:
        return AttestationCheck(
            False, f"attestation expired at {_iso(expires_at)} (now {_iso(current)})", issuer=issuer
        )
    if current < issued_at:
        return AttestationCheck(
            False, f"attestation not valid before {_iso(issued_at)} (now {_iso(current)})", issuer=issuer
        )
    if expected_subject_pub is not None and subject.get("publicKeyP256") != expected_subject_pub:
        return AttestationCheck(
            False,
            "key mismatch: attestation subject key does not match the expected device key",
            issuer=issuer,
            subject=subject,
        )
    if not p256_ecdsa_verify(issuer_pub_hex, sha256_hex(_signing_payload(vc)), proof_value):
        return AttestationCheck(
            False,
            "invalid attestation signature: credential or proof options were tampered with",
            issuer=issuer,
            subject=subject,
        )
    if evidence_verifier is not None:
        outcome = evidence_verifier(subject.get("evidence") or {})
        if isinstance(outcome, tuple):
            accepted, detail = bool(outcome[0]), str(outcome[1]) if len(outcome) > 1 else ""
        else:
            accepted, detail = bool(outcome), ""
        if not accepted:
            suffix = f": {detail}" if detail else ""
            return AttestationCheck(
                False, f"evidence rejected{suffix}", issuer=issuer, subject=subject
            )
    return AttestationCheck(True, "ok", issuer=issuer, subject=subject)
