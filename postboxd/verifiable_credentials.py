"""Minimal W3C Verifiable Credentials checks with BIP-340 proofs (stdlib only).

Scope is deliberately small: the JSON data model (``@context``, ``type``,
``issuer``, ``issuanceDate``, ``expirationDate``, ``credentialSubject``,
``proof``), a secp256k1 ``did:key`` issuer, and a Schnorr proof over a
domain-separated JCS (sorted-key JSON) canonicalisation. No JSON-LD processing,
no RDF canonicalisation, no external resolver: ``did:key`` is decoded locally and
anything else is reported as unverified rather than fetched.

Two entry points are reused by the verification UX:

* ``verify_credential`` / ``verify_credential_chain`` return a structured verdict
  with a badge state (``verified`` / ``failed`` / ``unverified`` / ``stale``);
* ``credential_display`` turns that verdict into the words the UI shows.

This is attestation *checking*, not a claim that any issuer is honest: trust
roots are passed in explicitly (``trusted_issuers``).
"""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from .crypto_hal import _b58decode, curve_verify, sha256_hex, schnorr_derive_pubkey, schnorr_sign
from .verification import verification_badge

__all__ = [
    "CRYPTOSUITE",
    "PROOF_TYPE",
    "VC_CONTEXT",
    "credential_display",
    "credential_signing_hash",
    "did_key_to_xonly_pubkey",
    "issue_credential",
    "verify_credential",
    "verify_credential_chain",
]

VC_CONTEXT = "https://www.w3.org/ns/credentials/v2"
PROOF_TYPE = "DataIntegrityProof"
CRYPTOSUITE = "bip340-jcs-sha256-2026"

_SECP256K1_MULTICODEC = 0xE7
_DID_KEY_PREFIX = "did:key:"
_PROOF_DOMAIN = b"mimp-vc-v1"


# ---------------------------------------------------------------------------
# did:key decoding (secp256k1, multicodec 0xe7)
# ---------------------------------------------------------------------------


def _uleb128_decode(data: bytes) -> tuple[int, int]:
    value = 0
    shift = 0
    for i, byte in enumerate(data):
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, i + 1
        shift += 7
        if shift > 63:
            break
    raise ValueError("truncated or oversized uleb128")


def did_key_to_xonly_pubkey(did: Any) -> str | None:
    """Decode a secp256k1 ``did:key`` to its 32-byte x-only public key hex.

    Returns None for anything that is not a well-formed secp256k1 did:key:
    the DID string itself is never treated as key material.
    """
    if not isinstance(did, str) or not did.startswith(_DID_KEY_PREFIX + "z"):
        return None
    try:
        raw = _b58decode(did[len(_DID_KEY_PREFIX) + 1 :])
        multicodec, consumed = _uleb128_decode(raw)
        key = raw[consumed:]
    except Exception:
        return None
    if multicodec != _SECP256K1_MULTICODEC or len(key) != 33 or key[0] not in (0x02, 0x03):
        return None
    return key[1:].hex()


# ---------------------------------------------------------------------------
# Canonicalisation and proofs
# ---------------------------------------------------------------------------


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def credential_signing_hash(vc: dict[str, Any]) -> str:
    """SHA-256 hex of the domain-separated canonical credential without ``proof``."""
    if not isinstance(vc, dict):
        raise TypeError("credential must be a dict")
    unsigned = {key: value for key, value in vc.items() if key != "proof"}
    return sha256_hex(_PROOF_DOMAIN + b":" + _compact_json(unsigned).encode("utf-8"))


def _iso_now(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso8601(value: Any) -> int | None:
    """Parse a W3C date/date-time to epoch seconds; None when unparseable."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def issue_credential(
    issuer_did: str,
    issuer_priv_hex: str,
    subject_did: str,
    claims: dict[str, Any],
    *,
    types: Iterable[str] | None = None,
    issuance_date: int | None = None,
    expiration_date: int | None = None,
    credential_id: str | None = None,
) -> dict[str, Any]:
    """Issue a signed credential.

    The issuer must be a secp256k1 ``did:key`` and ``issuer_priv_hex`` must
    derive to exactly that public key (a DID never authorises a key by itself).
    ``issuance_date`` / ``expiration_date`` are epoch seconds.
    """
    xonly = did_key_to_xonly_pubkey(issuer_did)
    if xonly is None:
        raise ValueError(f"issuer is not a secp256k1 did:key: {issuer_did!r}")
    if schnorr_derive_pubkey(issuer_priv_hex) != xonly:
        raise ValueError("issuer signing key does not match the issuer did:key")
    if not isinstance(claims, dict) or not claims:
        raise ValueError("claims must be a non-empty dict")
    now = int(time.time()) if issuance_date is None else int(issuance_date)
    vc: dict[str, Any] = {
        "@context": [VC_CONTEXT],
        "id": credential_id or f"urn:uuid:{secrets.token_hex(16)}",
        "type": ["VerifiableCredential", *(types or [])],
        "issuer": issuer_did,
        "issuanceDate": _iso_now(now),
        "credentialSubject": {"id": subject_did, **claims},
    }
    if expiration_date is not None:
        vc["expirationDate"] = _iso_now(int(expiration_date))
    vc["proof"] = {
        "type": PROOF_TYPE,
        "cryptosuite": CRYPTOSUITE,
        "created": _iso_now(now),
        "verificationMethod": f"{issuer_did}#key-1",
        "proofPurpose": "assertionMethod",
        "proofValue": schnorr_sign(issuer_priv_hex, credential_signing_hash(vc)),
    }
    return vc


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def verify_credential(
    vc: Any,
    *,
    trusted_issuers: Iterable[str] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify one credential's structure, proof and expiry.

    ``trusted_issuers`` is an optional allowlist of issuer did:keys. Without it
    any correctly signed credential is ``verified``; with it, a valid proof from
    an unknown issuer is ``unverified`` (not failed). Returns a display-friendly
    verdict with ``badge`` from the shared verification vocabulary.
    """
    now_ts = int(time.time()) if now is None else int(now)
    errors: list[str] = []
    signature_valid = False
    expired = False
    issuer: str | None = None
    subject: str | None = None

    if not isinstance(vc, dict):
        errors.append("credential is not a JSON object")
    else:
        issuer = vc.get("issuer") if isinstance(vc.get("issuer"), str) else None
        subject_obj = vc.get("credentialSubject")
        subject = subject_obj.get("id") if isinstance(subject_obj, dict) else None
        if issuer is None:
            errors.append("missing issuer")
        elif did_key_to_xonly_pubkey(issuer) is None:
            errors.append("issuer is not a secp256k1 did:key")
        if not isinstance(subject_obj, dict):
            errors.append("missing credentialSubject")
        proof = vc.get("proof")
        if not isinstance(proof, dict):
            errors.append("missing proof")
        else:
            if proof.get("cryptosuite") != CRYPTOSUITE:
                errors.append(f"unsupported cryptosuite {proof.get('cryptosuite')!r}")
            sig = proof.get("proofValue")
            if not isinstance(sig, str) or len(sig) != 128:
                errors.append("proofValue is not a 128-hex BIP-340 signature")
            elif issuer is not None and did_key_to_xonly_pubkey(issuer) is not None:
                signature_valid = curve_verify(
                    did_key_to_xonly_pubkey(issuer), credential_signing_hash(vc), sig, "secp256k1"
                )
                if not signature_valid:
                    errors.append("proof does not verify against the issuer did:key")
        exp = _parse_iso8601(vc.get("expirationDate"))
        if vc.get("expirationDate") is not None and exp is None:
            errors.append("expirationDate is not a valid ISO-8601 date")
        elif exp is not None and exp <= now_ts:
            expired = True

    trusted = None if trusted_issuers is None else set(trusted_issuers)
    issuer_trusted = trusted is None or (issuer in trusted)

    if not signature_valid or any("not verify" in e or "unsupported" in e or "missing" in e or "not a JSON" in e for e in errors):
        state = "failed"
    elif expired:
        state = "stale"
    elif not issuer_trusted:
        state = "unverified"
        errors.append("issuer is not in the trusted issuers set")
    else:
        state = "verified"

    detail = {
        "verified": "Credential signature and issuer trust check passed.",
        "stale": "Credential signature is valid but the credential has expired.",
        "unverified": "Credential signature is valid but the issuer is not trusted here.",
        "failed": "; ".join(errors) or "Credential check failed.",
    }[state]
    return {
        "valid": state == "verified",
        "state": state,
        "signature_valid": signature_valid,
        "expired": expired,
        "issuer": issuer,
        "issuer_trusted": issuer_trusted,
        "subject": subject,
        "errors": errors,
        "detail": detail,
        "badge": verification_badge(state, detail=detail, source="credential"),
    }


def verify_credential_chain(
    credentials: Sequence[Any],
    *,
    trusted_issuers: Iterable[str],
    subject_did: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify an attestation chain ordered leaf-first.

    ``credentials[0]`` attests the leaf subject; each credential's issuer must be
    the subject of the next credential, and the final issuer must be in
    ``trusted_issuers`` (the root of trust). Returns the aggregate verdict plus
    per-credential results.
    """
    if not isinstance(credentials, (list, tuple)) or not credentials:
        return {
            "valid": False,
            "state": "failed",
            "errors": ["credential chain is empty"],
            "credentials": [],
            "badge": verification_badge("failed", detail="Credential chain is empty.", source="credential"),
        }
    trusted = set(trusted_issuers)
    results = [verify_credential(vc, now=now) for vc in credentials]
    errors: list[str] = []
    for index, result in enumerate(results):
        errors.extend(f"credential[{index}]: {err}" for err in result["errors"])
    link_broken = False
    for index in range(len(credentials) - 1):
        issuer = results[index]["issuer"]
        next_subject = results[index + 1]["subject"]
        if issuer is None or issuer != next_subject:
            link_broken = True
            errors.append(
                f"credential[{index}] issuer does not match credential[{index + 1}] subject"
            )
    root_issuer = results[-1]["issuer"]
    root_trusted = root_issuer in trusted
    if not root_trusted:
        errors.append("chain root issuer is not trusted")
    leaf_subject = results[0]["subject"]
    subject_ok = subject_did is None or leaf_subject == subject_did
    if not subject_ok:
        errors.append(f"leaf subject {leaf_subject!r} is not the expected {subject_did!r}")

    states = [result["state"] for result in results]
    if link_broken or not subject_ok or any(state == "failed" for state in states):
        state = "failed"
    elif any(state == "stale" for state in states):
        state = "stale"
    elif not root_trusted or any(state == "unverified" for state in states):
        state = "unverified"
    else:
        state = "verified"
    detail = {
        "verified": "Every credential verified and the chain reaches a trusted root.",
        "stale": "The chain is cryptographically valid but at least one credential expired.",
        "unverified": "The chain is valid but does not reach a trusted root.",
        "failed": "; ".join(errors[:3]) or "Credential chain check failed.",
    }[state]
    return {
        "valid": state == "verified",
        "state": state,
        "root_issuer": root_issuer,
        "leaf_subject": leaf_subject,
        "errors": errors,
        "credentials": results,
        "detail": detail,
        "badge": verification_badge(state, detail=detail, source="credential-chain"),
    }


def credential_display(vc: Any, result: dict[str, Any] | None = None) -> dict[str, Any]:
    """Display form for one credential, reusing its verification verdict.

    Returns ``{badge, state, title, subtitle, issuer, subject, types, fields}``
    where ``fields`` are the non-identity claims rendered as label/value rows.
    """
    verdict = result if isinstance(result, dict) and "badge" in result else verify_credential(vc)
    vc_dict = vc if isinstance(vc, dict) else {}
    subject_obj = vc_dict.get("credentialSubject")
    subject_obj = subject_obj if isinstance(subject_obj, dict) else {}
    fields = [
        {"label": str(key), "value": str(value)}
        for key, value in subject_obj.items()
        if key != "id"
    ]
    types = vc_dict.get("type")
    return {
        "badge": verdict["badge"],
        "state": verdict["state"],
        "issuer": verdict.get("issuer"),
        "subject": verdict.get("subject"),
        "types": list(types) if isinstance(types, list) else [],
        "title": str(types[1]) if isinstance(types, list) and len(types) > 1 else "Verifiable credential",
        "subtitle": f"{verdict['state']} credential from {verdict.get('issuer') or 'unknown issuer'}",
        "fields": fields,
    }
