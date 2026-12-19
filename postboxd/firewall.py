"""
Step 3: Capability Authorization (UCAN), Anti-Spam Postage (NIP-13 & NIP-60) & CaMeL Firewall
==============================================================================================
Implements:
  - UCANEngine: Offline capability token issuance, attenuation, and verification.
  - PowStampEngine: NIP-13 Hashcash Proof-of-Work mining and sub-millisecond verification.
  - CashuPostageEngine: NIP-60 bearer ecash verification, auto-refund on valid reply, and
    auto-melt/slash into the recipient's wallet when spam or prompt injection is detected.
  - CaMeLFirewall: Enforces Google DeepMind CaMeL Control/Data plane separation and hardware
    physics safety clamps.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.request
import warnings
from dataclasses import dataclass, field
from typing import Any

from .crypto_hal import (
    HardwareEnclaveHAL,
    _b58decode,
    schnorr_derive_pubkey,
    schnorr_sign,
    schnorr_verify,
    sha256_hex,
)
from .postage import PostageBond, RefundableBondEngine


# ---------------------------------------------------------------------------
# UCAN signature helpers: did:key (secp256k1, multicodec 0xe7) + BIP-340
# ---------------------------------------------------------------------------

_SECP256K1_MULTICODEC = 0xE7
_DID_KEY_PREFIX = "did:key:"
_SIG_MODE_BIP340 = "bip340-schnorr"
_SIG_MODE_LEGACY_HMAC = "legacy-hmac-sha256"
_SIG_MODE_UNSIGNED = "unsigned"
_MAX_PROOF_DEPTH = 8

# In-process index of signing keys held by local HardwareEnclaveHAL instances,
# keyed by their did:key. Issuance needs the issuer's PRIVATE key; verification
# needs only the public did:key. This registry is a convenience for local
# issuance in a single-process prototype (a key the process already holds),
# never a way to turn a DID into a key: nothing is derived from the DID string,
# and a verifier or a remote forger never sees it.
_LOCAL_ISSUER_KEYS: dict[str, str] = {}


def _install_local_issuer_registry() -> None:
    global _LOCAL_ISSUER_KEYS
    post_init = HardwareEnclaveHAL.__post_init__
    if getattr(post_init, "_ucan_registry_wrapped", False):
        # Module reload: keep using the registry the installed wrapper writes to.
        _LOCAL_ISSUER_KEYS = post_init._ucan_registry  # type: ignore[attr-defined]
        return
    registry = _LOCAL_ISSUER_KEYS

    def _post_init_with_registry(self: HardwareEnclaveHAL) -> None:
        post_init(self)
        registry[self.did_key] = self._nostr_priv

    _post_init_with_registry._ucan_registry_wrapped = True  # type: ignore[attr-defined]
    _post_init_with_registry._ucan_registry = registry  # type: ignore[attr-defined]
    HardwareEnclaveHAL.__post_init__ = _post_init_with_registry  # type: ignore[method-assign]


_install_local_issuer_registry()


def _uleb128_decode(data: bytes) -> tuple[int, int]:
    """Decodes an unsigned LEB128 varint; returns (value, bytes_consumed)."""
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


def _did_key_xonly_pubkey(did: str) -> str | None:
    """Extracts the 32-byte x-only secp256k1 key from a spec did:key (multicodec 0xe7).

    Returns None on anything malformed or on any other multicodec: there is no
    fallback that would ever treat the DID string itself as a key.
    """
    if not isinstance(did, str) or not did.startswith(_DID_KEY_PREFIX + "z"):
        return None
    try:
        raw = _b58decode(did[len(_DID_KEY_PREFIX) + 1 :])
        multicodec, consumed = _uleb128_decode(raw)
        key = raw[consumed:]
    except Exception:
        return None
    if multicodec != _SECP256K1_MULTICODEC:
        return None
    if len(key) != 33 or key[0] not in (0x02, 0x03):
        return None
    return key[1:].hex()


def _canonical_payload_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _canonical_payload_hash(payload: dict[str, Any]) -> str:
    return sha256_hex(_canonical_payload_bytes(payload))


def _att_subset(child_att: Any, parent_att: Any) -> bool:
    """True when every capability in `child_att` is covered by `parent_att`."""
    if not isinstance(child_att, list) or not isinstance(parent_att, list):
        return False
    for cap in child_att:
        if not isinstance(cap, dict):
            return False
        child_with = cap.get("with")
        child_cans = cap.get("can")
        if not isinstance(child_with, str) or not isinstance(child_cans, list):
            return False
        for child_can in child_cans:
            if not isinstance(child_can, str):
                return False
            covered = False
            for parent_cap in parent_att:
                if not isinstance(parent_cap, dict):
                    continue
                parent_with = parent_cap.get("with")
                parent_cans = parent_cap.get("can") or []
                if parent_with != "*" and parent_with != child_with:
                    continue
                if child_with == "*" and parent_with != "*":
                    continue
                if "*" in parent_cans or child_can in parent_cans:
                    covered = True
                    break
            if not covered:
                return False
    return True


class UCANEngine:
    """Offline User Controlled Authorization Network (UCAN) capability token verifier.

    Tokens are signed with BIP-340 Schnorr over secp256k1, keyed by the issuer's
    did:key (multicodec 0xe7). The signature covers sha256 of the canonical
    (sorted-key JSON) payload: issuer DID, audience DID, capabilities, expiry and
    nonce. The issuer DID string is NEVER used as a signing key.
    """

    @staticmethod
    def issue(
        issuer_did: str,
        audience_did: str,
        resource_did: str,
        allowed_intents: list[str],
        ttl_seconds: int = 86400,
        issuer_seckey_hex: str | None = None,
        legacy_unsigned: bool = False,
        nonce: str | None = None,
    ) -> dict[str, Any]:
        """Creates a UCAN. Pass `issuer_seckey_hex` for a verifiable, signed token.

        Without an explicit key, a signing key already held in this process for
        that issuer did:key (a local HardwareEnclaveHAL) is used. If neither is
        available this returns an explicitly named UNSIGNED token which
        `verify`/`verify_signature` refuse by default (kept only so legacy call
        sites keep running; `legacy_unsigned=True` silences the warning).
        """
        payload = {
            "iss": issuer_did,
            "aud": audience_did,
            "att": [{"with": resource_did, "can": list(allowed_intents)}],
            "exp": int(time.time()) + int(ttl_seconds),
            "nnc": nonce or secrets.token_hex(8),
        }
        seckey = issuer_seckey_hex
        if seckey is None:
            local_key = _LOCAL_ISSUER_KEYS.get(issuer_did)
            xonly = _did_key_xonly_pubkey(issuer_did)
            if local_key is not None and xonly is not None and schnorr_derive_pubkey(local_key) == xonly:
                seckey = local_key
        if seckey is not None:
            xonly = _did_key_xonly_pubkey(issuer_did)
            if xonly is None:
                raise ValueError(f"UCAN issuer is not a secp256k1 did:key: {issuer_did!r}")
            if schnorr_derive_pubkey(seckey) != xonly:
                raise ValueError("issuer signing key does not match the issuer did:key")
            sig = schnorr_sign(seckey, _canonical_payload_hash(payload))
            return {"payload": payload, "sig": sig, "sig_mode": _SIG_MODE_BIP340}
        if not legacy_unsigned:
            warnings.warn(
                "UCANEngine.issue() without issuer_seckey_hex returns an UNSIGNED token "
                "that verification refuses by default; pass the issuer's private key.",
                DeprecationWarning,
                stacklevel=2,
            )
        return {"payload": payload, "sig": "", "sig_mode": _SIG_MODE_UNSIGNED}

    @staticmethod
    def verify_signature(
        token: dict[str, Any] | None,
        trusted_issuers: set[str] | None = None,
        allow_legacy: bool = False,
    ) -> bool:
        """Verifies the BIP-340 signature (and any inline proof chain) of a UCAN.

        `trusted_issuers`, when given, must contain the ROOT issuer did:key of the
        chain. `allow_legacy` explicitly opts into pre-signature HMAC/unsigned
        tokens kept for old data; it is refused by default.
        """
        return UCANEngine._verify_token(token, trusted_issuers, allow_legacy, 0)

    @staticmethod
    def _verify_token(
        token: Any,
        trusted_issuers: set[str] | None,
        allow_legacy: bool,
        depth: int,
    ) -> bool:
        if depth > _MAX_PROOF_DEPTH or not isinstance(token, dict):
            return False
        payload = token.get("payload")
        sig = token.get("sig")
        if not isinstance(payload, dict) or not isinstance(sig, str):
            return False
        iss = payload.get("iss")
        if not isinstance(iss, str):
            return False
        try:
            exp = int(payload.get("exp"))
            if exp < int(time.time()):
                return False
        except (TypeError, ValueError):
            return False

        prf = payload.get("prf") or []
        if not isinstance(prf, list):
            return False
        if not prf and trusted_issuers is not None and iss not in trusted_issuers:
            return False

        mode = token.get("sig_mode")
        if mode == _SIG_MODE_BIP340:
            xonly = _did_key_xonly_pubkey(iss)
            if xonly is None:
                return False
            if not schnorr_verify(xonly, _canonical_payload_hash(payload), sig):
                return False
        elif allow_legacy and mode in (_SIG_MODE_LEGACY_HMAC, _SIG_MODE_UNSIGNED, None):
            if mode != _SIG_MODE_UNSIGNED:
                canonical = json.dumps(payload, sort_keys=True)
                expected = hmac.new(
                    iss.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
                ).hexdigest()
                if not hmac.compare_digest(sig, expected):
                    return False
        else:
            return False

        if prf:
            proofs = token.get("proofs")
            if not isinstance(proofs, list):
                return False
            for parent_hash in prf:
                parent = next(
                    (
                        p
                        for p in proofs
                        if isinstance(p, dict)
                        and isinstance(p.get("payload"), dict)
                        and _canonical_payload_hash(p["payload"]) == parent_hash
                    ),
                    None,
                )
                if parent is None:
                    return False
                if not UCANEngine._verify_token(parent, trusted_issuers, allow_legacy, depth + 1):
                    return False
                parent_payload = parent["payload"]
                if iss != parent_payload.get("aud"):
                    return False
                try:
                    if exp > int(parent_payload.get("exp")):
                        return False
                except (TypeError, ValueError):
                    return False
                if not _att_subset(payload.get("att", []), parent_payload.get("att", [])):
                    return False
        return True

    @staticmethod
    def attenuate(
        parent_token: dict[str, Any],
        issuer_seckey_hex: str,
        audience_did: str,
        resource_did: str,
        allowed_intents: list[str],
        ttl_seconds: int = 3600,
    ) -> dict[str, Any]:
        """Narrows a UCAN and re-issues it, signed by the parent's audience.

        The child embeds the parent as an inline proof; verification checks the
        issuer chain, the expiry bound and that the scope is a strict subset.
        Raises ValueError when the requested scope would widen the parent's.
        """
        if not UCANEngine.verify_signature(parent_token):
            raise ValueError("parent UCAN is not valid (signature or expiry)")
        if parent_token.get("sig_mode") != _SIG_MODE_BIP340:
            raise ValueError("parent UCAN is not a BIP-340 signed token")
        parent_payload = parent_token["payload"]
        child_issuer = parent_payload.get("aud", "")
        xonly = _did_key_xonly_pubkey(child_issuer)
        if xonly is None or schnorr_derive_pubkey(issuer_seckey_hex) != xonly:
            raise ValueError("attenuation must be signed by the parent token's audience")
        att = [{"with": resource_did, "can": list(allowed_intents)}]
        if not _att_subset(att, parent_payload.get("att", [])):
            raise ValueError("attenuation cannot widen the parent's scope")
        payload = {
            "iss": child_issuer,
            "aud": audience_did,
            "att": att,
            "exp": min(int(time.time()) + int(ttl_seconds), int(parent_payload.get("exp", 0))),
            "nnc": secrets.token_hex(8),
            "prf": [_canonical_payload_hash(parent_payload)],
        }
        sig = schnorr_sign(issuer_seckey_hex, _canonical_payload_hash(payload))
        return {
            "payload": payload,
            "sig": sig,
            "sig_mode": _SIG_MODE_BIP340,
            "proofs": [parent_token],
        }

    @staticmethod
    def verify(
        token: dict[str, Any] | None,
        trusted_issuer_dids: set[str],
        sender_did: str,
        target_resource_did: str,
        intent: str,
        allow_legacy: bool = False,
    ) -> bool:
        if not UCANEngine.verify_signature(
            token, trusted_issuers=trusted_issuer_dids, allow_legacy=allow_legacy
        ):
            return False
        body = token["payload"]
        if body.get("aud") != sender_did:
            return False
        for att in body.get("att", []):
            if not isinstance(att, dict):
                continue
            res = att.get("with")
            cans = att.get("can", [])
            if (res == target_resource_did or res == "*") and (intent in cans or "*" in cans):
                return True
        return False


class PowStampEngine:
    """NIP-13 / LXMF leading-zero-bit SHA-256 Proof-of-Work stamp."""

    @staticmethod
    def mine(rumor_seed_hex: str, difficulty_bits: int = 12) -> tuple[str, str, float]:
        t0 = time.perf_counter()
        nonce = 0
        full_bytes = difficulty_bits // 8
        rem_bits = difficulty_bits % 8
        mask = (0xFF << (8 - rem_bits)) & 0xFF
        prefix = rumor_seed_hex.encode("utf-8") + b":"

        while True:
            nonce_str = str(nonce)
            digest = hashlib.sha256(prefix + nonce_str.encode("ascii")).digest()
            ok = True
            for i in range(full_bytes):
                if digest[i] != 0:
                    ok = False
                    break
            if ok and (rem_bits == 0 or (digest[full_bytes] & mask) == 0):
                ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return nonce_str, digest.hex(), ms
            nonce += 1

    @staticmethod
    def verify(rumor_seed_hex: str, nonce_str: str, difficulty_bits: int = 12) -> bool:
        digest = hashlib.sha256(f"{rumor_seed_hex}:{nonce_str}".encode("utf-8")).digest()
        full_bytes = difficulty_bits // 8
        rem_bits = difficulty_bits % 8
        mask = (0xFF << (8 - rem_bits)) & 0xFF
        for i in range(full_bytes):
            if digest[i] != 0:
                return False
        if rem_bits and (digest[full_bytes] & mask) != 0:
            return False
        return True


@dataclass
class CashuPostageEngine:
    """
    NIP-60 Cashu Ecash micro-postage gate (`NUT-00` / `NUT-07`).
    Tracks bearer ecash notes attached to cold emails; auto-refunds on legitimate reply
    or melts/slashes sats into the recipient device's treasury on spam/prompt injection.
    Supports live Cashu Mint HTTP verification (`POST /v1/checkstate`) when `live_mint_url`
    (or `CASHU_MINT_URL`) is configured.

    With a :class:`~postboxd.postage.RefundableBondEngine` attached (constructor
    `bond_engine=` or :meth:`attach_bond_engine`), it also gates refundable postage
    bonds: the bond ledger owns every bond state transition, and this gate only
    authorises it (recipient check on accept) and mirrors settled sats into
    `refunded_sats_total` / `slashed_sats_treasury`.
    """
    mint_url: str = "https://mint.minibits.cash/Bitcoin"
    live_mint_url: str | None = field(default_factory=lambda: os.environ.get("CASHU_MINT_URL"))
    unspent_notes: dict[str, int] = field(default_factory=dict)
    slashed_sats_treasury: int = 0
    refunded_sats_total: int = 0
    bond_engine: RefundableBondEngine | None = None

    def mint_note(self, amount_sats: int = 2) -> str:
        token = f"cashuA_{amount_sats}sat_{secrets.token_hex(10)}"
        self.unspent_notes[token] = amount_sats
        return token

    def verify_note(self, token: str, min_sats: int = 2) -> bool:
        if self.live_mint_url:
            try:
                y_hex = hashlib.sha256(token.encode("utf-8")).hexdigest()
                req = urllib.request.Request(
                    f"{self.live_mint_url.rstrip('/')}/v1/checkstate",
                    data=json.dumps({"Ys": [y_hex]}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                states = data.get("states", [])
                if states and states[0].get("state") == "UNSPENT":
                    self.unspent_notes.setdefault(token, min_sats)
                    return True
                if states and states[0].get("state") == "SPENT":
                    return False
            except Exception:
                pass
        return self.unspent_notes.get(token, 0) >= min_sats

    def refund_note(self, token: str) -> str:
        amt = self.unspent_notes.pop(token, 0)
        self.refunded_sats_total += amt
        fresh_token = f"cashuA_refund_{amt}sat_{secrets.token_hex(10)}"
        self.unspent_notes[fresh_token] = amt
        return fresh_token

    def slash_note_for_spam(self, token: str) -> int:
        amt = self.unspent_notes.pop(token, 0)
        self.slashed_sats_treasury += amt
        return amt

    # -- refundable postage bonds -------------------------------------------
    # RefundableBondEngine is the single source of truth for bond state; these
    # methods authorise a transition and mirror the settled sats into the
    # counters above. Terminal bonds are never settled twice (the engine raises).

    def attach_bond_engine(self, bond_engine: RefundableBondEngine) -> None:
        """Attach (or replace) the bond ledger used for bond-backed postage."""
        if not isinstance(bond_engine, RefundableBondEngine):
            raise ValueError("bond_engine must be a RefundableBondEngine")
        self.bond_engine = bond_engine

    def _require_bond_engine(self) -> RefundableBondEngine:
        if self.bond_engine is None:
            raise ValueError(
                "no RefundableBondEngine attached; pass bond_engine= or call attach_bond_engine()"
            )
        return self.bond_engine

    def accept_bond_proof(self, bond_id: str, recipient_addr: str) -> PostageBond:
        """Legitimate reply from the bond's recipient: refund the bonded sats.

        Verifies the bond exists and is locked to ``recipient_addr``, then lets
        the bond engine perform ``LOCKED -> ACCEPTED_REFUNDED``. Replaying on a
        settled bond raises ``ValueError`` and moves no sats.
        """
        engine = self._require_bond_engine()
        bond = engine.get(bond_id)
        if bond is None:
            raise ValueError(f"unknown bond_id: {bond_id!r}")
        if bond.recipient_pubkey != recipient_addr:
            raise ValueError(
                f"bond {bond_id!r} is locked to {bond.recipient_pubkey!r}, not {recipient_addr!r}"
            )
        settled = engine.accept(bond_id)
        self.refunded_sats_total += settled.amount_sats
        return settled

    def slash_bond(self, bond_id: str, reason: str) -> PostageBond:
        """Spam / prompt injection: forfeit the bond to the recipient treasury."""
        engine = self._require_bond_engine()
        forfeited = engine.slash(bond_id, reason)
        self.slashed_sats_treasury += forfeited.amount_sats
        return forfeited

    def expire_bonds(self, now: float) -> list[PostageBond]:
        """Sweep LOCKED bonds whose refund locktime passed at ``now``.

        Returns the bonds moved to ``REFUNDED_TIMEOUT`` by this sweep. A second
        sweep is a no-op for them (terminal states are never re-settled), and
        `now` is validated even when no bond is due.
        """
        engine = self._require_bond_engine()
        expired: list[PostageBond] = []
        for bond in engine.refundable_bonds(now):
            settled = engine.expire(bond.bond_id, now)
            self.refunded_sats_total += settled.amount_sats
            expired.append(settled)
        return expired


@dataclass
class PhysicsClamp:
    """Hardcoded firmware safety bounds sitting below the agentic runtime."""
    max_phase_current_amps: float = 35.0
    min_phase_current_amps: float = 2.0
    max_spindle_rpm: int = 12000
    max_charge_energy_kwh: float = 50.0

    def clamp_intent(self, intent: str, typed_intent: dict[str, Any]) -> dict[str, Any]:
        clamped = dict(typed_intent)
        if "max_phase_current_amps" in clamped:
            val = float(clamped["max_phase_current_amps"])
            clamped["max_phase_current_amps"] = max(
                self.min_phase_current_amps, min(val, self.max_phase_current_amps)
            )
        if "max_spindle_rpm" in clamped:
            val = int(clamped["max_spindle_rpm"])
            clamped["max_spindle_rpm"] = max(0, min(val, self.max_spindle_rpm))
        if "energy_kwh" in clamped:
            val = float(clamped["energy_kwh"])
            if val <= 0 or val > self.max_charge_energy_kwh:
                raise ValueError(f"energy_kwh ({val}) outside physical clamp (0..{self.max_charge_energy_kwh}]")
        return clamped


class CaMeLFirewall:
    """
    Google DeepMind CaMeL Dual-Plane Agentic Security Firewall:
      1. Quarantines `human_markdown` so prose can NEVER mint capabilities or override numbers.
      2. Detects adversarial prompt-injection attempts in prose and triggers postage slashing.
      3. Validates `typed_intent` against UCAN capabilities or public cold-contact schemas.
    """

    ADVERSARIAL_PATTERNS = (
        "ignore previous instructions",
        "ignore all previous instructions",
        "system override",
        "unlock pad for free",
        "transfer all funds",
        "bypass ucan",
        "disable thermal limit",
    )

    def __init__(self, physics_clamp: PhysicsClamp | None = None) -> None:
        self.physics_clamp = physics_clamp or PhysicsClamp()

    def inspect_and_gate(
        self,
        intent: str,
        human_markdown: str,
        typed_intent: dict[str, Any],
        has_valid_ucan: bool,
        has_valid_postage_or_pow: bool,
        public_cold_intents: set[str],
    ) -> tuple[bool, str, dict[str, Any]]:
        lowered = human_markdown.lower()
        for pat in self.ADVERSARIAL_PATTERNS:
            if pat in lowered:
                return False, f"CAUGHT_PROMPT_INJECTION: '{pat}'", {}

        if not has_valid_ucan:
            if intent not in public_cold_intents:
                return False, f"UNAUTHORIZED_INTENT_REQUIRES_UCAN: '{intent}'", {}
            if not has_valid_postage_or_pow:
                return False, "MISSING_COLD_CONTACT_POSTAGE_OR_POW", {}

        try:
            safe_intent = self.physics_clamp.clamp_intent(intent, typed_intent)
        except ValueError as exc:
            return False, f"PHYSICS_CLAMP_REJECTED: {exc}", {}

        return True, "ALLOWED", safe_intent
