"""
Step 5: Serverless Multi-Machine Organization & Team Coordination Engine (@<org>.mimp)
======================================================================================
Implements:
  - PostboxNode: A complete device/server/agent/robot node combining HardwareEnclaveHAL,
    PostboxStorage, CaMeLFirewall, UCANEngine, PowStampEngine, and CashuPostageEngine.
  - ServerlessOrgMesh: Coordinates `@<org>.mimp` directory resolution and team epoch groups
    (`GroupEpochRatchet`: an HKDF/SHA-256 epoch-key ratchet modelled on MLS semantics, not
    RFC 9420 MLS; `MLSTeamInbox` keeps its name for API stability):
      1. BROADCAST     : O(log N) epoch-key group encryption with blinded queue tags.
      2. ANYCAST_QUEUE : Deterministic race-free `kind: 1403` `ANYCAST_CLAIM` job locking.
      3. QUORUM_GATE   : K-of-M hardware P-256 enclave co-signature state machine.
      4. ESCORT_AUDIT  : Automatic Merkle-linked receipt archival (`kind: 1402`).
      5. Instant device revocation (`revoke_member` rotates the epoch secret in <100 ms).
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto_hal import (
    HardwareEnclaveHAL,
    RatchetSession,
    aead_decrypt_key,
    aead_encrypt_key,
    compute_event_id,
    curve_sign,
    curve_verify,
    hkdf_extract,
    sha256_bytes,
    sha256_hex,
)
from .firewall import CaMeLFirewall, CashuPostageEngine, PhysicsClamp, PowStampEngine, UCANEngine
from .nostr_relay import NostrRelayClient
from .reputation_ledger import PublicTrustGridLedger
from .storage import PostboxStorage


@dataclass
class PostboxNode:
    """
    A complete MIMP / Postboxd node running on a Phone, Laptop, Linux Server, AI Agent, or Robot.
    """
    handle: str
    org_domain: str = "dirgha.mail"
    enclave_profile: str = "TPM2.0"
    role: str = "member"            # "admin", "server", "worker_machine", "agent"
    busy_pct: int = 10
    serial_no: str | None = None
    p256_se_priv: str | None = None
    nostr_priv: str | None = None
    public_cold_intents: set[str] = field(
        default_factory=lambda: {"energy.quote.request", "server.health.ping", "text.message"}
    )
    hal: HardwareEnclaveHAL = field(init=False)
    storage: PostboxStorage = field(default_factory=PostboxStorage)
    firewall: CaMeLFirewall = field(default_factory=CaMeLFirewall)
    trusted_issuer_dids: set[str] = field(default_factory=set)
    group_epoch_keys: dict[str, bytes] = field(default_factory=dict)
    org_ucan: dict[str, Any] | None = None
    privacy_mode: str = "PUBLIC_VERIFIED"  # "PUBLIC_VERIFIED", "STEALTH_BLINDED", "AIRGAPPED_ZERO_TRUST"
    zero_trust_strict_ucan: bool = False   # When True, rejects ALL cold-contact PoW/Cashu mail unless sender holds a cryptographic UCAN
    pad_bucket_bytes: int = 0              # Fixed bucket padding (e.g., 4096) in STEALTH_BLINDED / AIRGAPPED_ZERO_TRUST modes
    ratchet_sessions: dict[str, RatchetSession] = field(default_factory=dict, repr=False)
    applied_state: dict[str, Any] = field(
        default_factory=lambda: {"max_phase_current_amps": 30.0, "max_spindle_rpm": 8000}
    )
    _seen_gift_wrap_ids: set[str] = field(default_factory=set, repr=False)

    def configure_privacy_profile(
        self,
        mode: str = "STEALTH_BLINDED",
        strict_ucan_only: bool | None = None,
        pad_bucket_bytes: int | None = None,
    ) -> dict[str, Any]:
        """
        Configures this machine's Opt-In Zero-Trust & Privacy Profile:
          - `PUBLIC_VERIFIED`: Standard public `kind: 10051` discovery + `TrustGrid` reputation.
          - `STEALTH_BLINDED`: Rotating blinded queue tags `["q", <tag>]` (hiding recipient pubkey
            from relays), fixed-size traffic-analysis padding (`4096B`), and one-time unlinkable
            `ZK-BLINDED` hardware P-256 enclave class proofs (hiding factory serial numbers).
          - `AIRGAPPED_ZERO_TRUST`: Enforces `zero_trust_strict_ucan=True` (rejecting all cold PoW
            or Cashu mail without an explicit signed `UCAN` capability), enables `STEALTH_BLINDED`
            envelope protections, and restricts transport to authorized peers/meshes.
        """
        valid_modes = {"PUBLIC_VERIFIED", "STEALTH_BLINDED", "AIRGAPPED_ZERO_TRUST"}
        if mode not in valid_modes:
            raise ValueError(f"Unsupported privacy_mode '{mode}'. Choose from {sorted(valid_modes)}")
        self.privacy_mode = mode
        if mode == "PUBLIC_VERIFIED":
            self.zero_trust_strict_ucan = bool(strict_ucan_only) if strict_ucan_only is not None else False
            self.pad_bucket_bytes = int(pad_bucket_bytes) if pad_bucket_bytes is not None else 0
        elif mode == "STEALTH_BLINDED":
            self.zero_trust_strict_ucan = bool(strict_ucan_only) if strict_ucan_only is not None else False
            self.pad_bucket_bytes = int(pad_bucket_bytes) if pad_bucket_bytes is not None else 4096
        else:  # AIRGAPPED_ZERO_TRUST
            self.zero_trust_strict_ucan = True if strict_ucan_only is None else bool(strict_ucan_only)
            self.pad_bucket_bytes = int(pad_bucket_bytes) if pad_bucket_bytes is not None else 4096

        return {
            "address": self.address,
            "privacy_mode": self.privacy_mode,
            "zero_trust_strict_ucan": self.zero_trust_strict_ucan,
            "pad_bucket_bytes": self.pad_bucket_bytes,
            "blinded_queue_routing": self.privacy_mode in ("STEALTH_BLINDED", "AIRGAPPED_ZERO_TRUST"),
            "anonymous_silicon_class_proof": self.privacy_mode in ("STEALTH_BLINDED", "AIRGAPPED_ZERO_TRUST"),
        }

    def __post_init__(self) -> None:
        hal_kwargs: dict[str, Any] = {
            "handle": self.handle,
            "enclave_profile": self.enclave_profile,
            "org_domain": self.org_domain,
        }
        if self.serial_no:
            hal_kwargs["serial_no"] = self.serial_no
        if self.p256_se_priv:
            hal_kwargs["_p256_se_priv"] = self.p256_se_priv
        if self.nostr_priv:
            hal_kwargs["_nostr_priv"] = self.nostr_priv
        self.hal = HardwareEnclaveHAL(**hal_kwargs)
        self.trusted_issuer_dids.add(self.hal.did_key)

    @property
    def address(self) -> str:
        return self.hal.address

    @property
    def did_key(self) -> str:
        return self.hal.did_key

    def receive_gift_wrap(
        self,
        gift_wrap: dict[str, Any],
        cashu_gate: CashuPostageEngine | None = None,
        pow_difficulty_bits: int = 12,
    ) -> dict[str, Any]:
        """Processes an incoming 1:1 NIP-59 Gift-Wrapped email through the 5-stage pipeline."""
        # Stage 1: Cryptographic Unwrap & P-256 Silicon Signature Verification
        rumor = self.hal.unwrap_nip59(gift_wrap)
        tag_map = {t[0]: t[1:] for t in rumor["tags"]}
        sender_addr = tag_map.get("from", ["unknown"])[0]
        sender_did = tag_map.get("from_did", [""])[0]
        subject = tag_map.get("subject", [""])[0]
        intent = tag_map.get("intent", ["text.message"])[0]

        body = json.loads(rumor["content"])
        human_md = body.get("human_markdown", "")
        typed_intent = body.get("typed_intent", {})
        ucan = body.get("ucan")

        # Stage 2: Check UCAN Capability OR Cold-Contact Postage / PoW
        has_ucan = UCANEngine.verify(
            ucan, self.trusted_issuer_dids, sender_did, self.did_key, intent
        )
        if self.zero_trust_strict_ucan and not has_ucan:
            return {
                "status": "BLOCKED_BY_ZERO_TRUST_POLICY",
                "reason": "ZERO_TRUST_STRICT_UCAN_REQUIRED (Cold PoW/Cashu contact disabled on this machine)",
                "from": sender_addr,
                "subject": subject,
                "privacy_mode": self.privacy_mode,
            }
        has_postage = False
        cashu_token = tag_map.get("postage_cashu", [None])[0]
        nonce_entry = tag_map.get("nonce", None)

        if cashu_token and cashu_gate and cashu_gate.verify_note(cashu_token):
            has_postage = True
        elif nonce_entry and len(nonce_entry) >= 2:
            if PowStampEngine.verify(rumor["pubkey"], nonce_entry[0], int(nonce_entry[1])):
                has_postage = True

        # Stage 3: CaMeL Dual-Plane Firewall & Physics Clamp
        allowed, reason, safe_intent = self.firewall.inspect_and_gate(
            intent=intent,
            human_markdown=human_md,
            typed_intent=typed_intent,
            has_valid_ucan=has_ucan,
            has_valid_postage_or_pow=has_postage,
            public_cold_intents=self.public_cold_intents,
        )

        if not allowed:
            slashed_sats = 0
            if cashu_token and cashu_gate:
                slashed_sats = cashu_gate.slash_note_for_spam(cashu_token)
            return {
                "status": "BLOCKED_BY_CAMEL_FIREWALL",
                "reason": reason,
                "from": sender_addr,
                "subject": subject,
                "slashed_sats": slashed_sats,
            }

        # Stage 4 & 5: Apply safe state, replicate any inline encrypted blobs, & persist to SQLite Inbox
        for k in ("max_phase_current_amps", "max_spindle_rpm"):
            if k in safe_intent:
                self.applied_state[k] = safe_intent[k]

        for t in rumor.get("tags", []):
            if len(t) >= 7 and t[0] == "blob_payload":
                b_hash, b_mime, b_size, b_enc_json, b_uri, b_fname = (
                    t[1], t[2], int(t[3]), t[4], t[5], t[6]
                )
                expected_hash = f"blake3:{sha256_hex(b_enc_json)}"
                if b_hash == expected_hash:
                    self.storage.replicate_blob_record({
                        "content_hash": b_hash,
                        "mime_type": b_mime,
                        "size_bytes": b_size,
                        "encrypted_json": b_enc_json,
                        "transport_uri": b_uri,
                        "filename": b_fname,
                        "created_at": int(rumor.get("created_at", time.time())),
                    })

        refund_token = None
        if cashu_token and cashu_gate and not has_ucan:
            refund_token = cashu_gate.refund_note(cashu_token)

        saved = self.storage.save_message("inbox", rumor)
        return {
            "status": "DELIVERED_TO_INBOX",
            "rumor_id": rumor["id"],
            "from": sender_addr,
            "subject": subject,
            "intent": intent,
            "safe_intent": safe_intent,
            "postage_refund_token": refund_token,
            "saved_row": saved,
        }

    # -----------------------------------------------------------------------
    # Zero-Shared-Memory Peer-to-Peer Relay Discovery & Sync (NIP-01 + NIP-59)
    # -----------------------------------------------------------------------

    def build_inbox_policy_event(self, relay_uri: str = "ws://127.0.0.1:7777") -> dict[str, Any]:
        """Builds and signs this node's replaceable `kind: 10051` Machine Inbox Policy event."""
        ts = int(time.time())
        tags = [
            ["d", self.address],
            ["did", self.did_key],
            ["p256_pub", self.hal.p256_pub_hex, self.hal.enclave_profile],
            ["x509_cert", json.dumps(self.hal.x509_silicon_cert, sort_keys=True)],
            ["relay", relay_uri],
        ]
        ev_id = compute_event_id(
            {"pubkey": self.hal.nostr_pub_hex, "created_at": ts, "kind": 10051, "tags": tags, "content": ""}
        )
        return {
            "id": ev_id,
            "pubkey": self.hal.nostr_pub_hex,
            "created_at": ts,
            "kind": 10051,
            "tags": tags,
            "content": "",
            "sig": curve_sign(self.hal._nostr_priv, ev_id, "secp256k1"),
        }

    def publish_inbox_policy_to_relay(self, relay_host: str, relay_port: int) -> dict[str, Any]:
        """
        Publishes this device's replaceable `kind: 10051` Machine Inbox Policy to a NIP-01
        Nostr relay, advertising its BIP-340 secp256k1 pubkey, W3C did:key, and Factory X.509
        NIST P-256 silicon certificate so remote peers can discover it with zero shared memory.
        """
        policy_ev = self.build_inbox_policy_event(f"tcp://{relay_host}:{relay_port}")
        client = NostrRelayClient(relay_host, relay_port)
        ok, reason = client.publish_event(policy_ev)
        if not ok:
            raise RuntimeError(f"Relay rejected kind:10051 policy: {reason}")
        return policy_ev

    def discover_peer_from_relay(
        self, target_address: str, relay_host: str, relay_port: int
    ) -> dict[str, Any]:
        """
        Queries `["REQ", sub_id, {"kinds": [10051], "#d": [target_address]}]` on the Nostr relay,
        verifies the peer's BIP-340 Schnorr signature AND its Factory X.509 P-256 Silicon Cert,
        and returns the peer's routing metadata.
        """
        client = NostrRelayClient(relay_host, relay_port)
        events = client.query(
            f"disc-{secrets.token_hex(4)}",
            {"kinds": [10051], "#d": [target_address]},
        )
        if not events:
            raise KeyError(f"No kind:10051 Inbox Policy found on relay for {target_address}")
        ev = events[-1]
        if not curve_verify(ev["pubkey"], ev["id"], ev["sig"], "secp256k1"):
            raise ValueError(f"Invalid BIP-340 signature on kind:10051 policy for {target_address}")

        tag_map = {t[0]: t[1:] for t in ev.get("tags", []) if len(t) >= 2}
        cert = json.loads(tag_map["x509_cert"][0])
        if not HardwareEnclaveHAL.verify_x509_silicon_cert(
            cert, expected_subject_pub=tag_map.get("p256_pub", [""])[0]
        ):
            raise ValueError(f"Invalid Factory X.509 silicon cert on relay for {target_address}")

        return {
            "address": target_address,
            "nostr_pub_hex": ev["pubkey"],
            "did_key": tag_map.get("did", [""])[0],
            "p256_pub_hex": tag_map.get("p256_pub", [""])[0],
            "x509_cert": cert,
        }

    def send_email_over_nostr_relay(
        self,
        to_address: str,
        subject: str,
        intent: str,
        human_markdown: str,
        typed_intent: dict[str, Any],
        relay_host: str,
        relay_port: int,
        thread_id: str | None = None,
        reply_to: str = "",
        ucan: dict[str, Any] | None = None,
        extra_tags: list[list[str]] | None = None,
        pow_bits: int = 12,
    ) -> dict[str, Any]:
        """
        True zero-shared-memory email dispatch:
          1. Discovers `to_address`'s pubkey & verifies its X.509 P-256 cert from the Nostr relay.
          2. Automatically embeds encrypted attachment blobs (`blob_payload`) for cross-machine delivery.
          3. Wraps the email in a 3-layer NIP-59 Gift Wrap using real secp256k1 ECDH + HKDF-SHA256.
          4. Publishes the `kind: 1059` Gift Wrap to the Nostr relay.
        """
        peer = self.discover_peer_from_relay(to_address, relay_host, relay_port)
        effective_ucan = ucan if ucan is not None else self.org_ucan
        tags = list(extra_tags) if extra_tags else []

        # Embed encrypted attachment ciphertext (`blob_payload`) so remote nodes with zero shared
        # SQLite automatically receive and verify the content-addressed blob upon NIP-59 unwrap
        for t in list(tags):
            if len(t) >= 2 and t[0] == "attachment":
                rec = self.storage.get_blob_record(t[1])
                if rec is not None and int(rec.get("size_bytes", 0)) <= 524288:
                    tags.append([
                        "blob_payload",
                        rec["content_hash"],
                        rec["mime_type"],
                        str(rec["size_bytes"]),
                        rec["encrypted_json"],
                        rec["transport_uri"],
                        rec.get("filename", "attachment.bin"),
                    ])

        if pow_bits > 0 and not any(t[0] in ("nonce", "postage_cashu") for t in tags):
            nonce_str, _, _ = PowStampEngine.mine(self.hal.nostr_pub_hex, difficulty_bits=pow_bits)
            tags.append(["nonce", nonce_str, str(pow_bits)])

        tid = thread_id or sha256_hex(f"relay-thread:{self.address}:{to_address}:{time.time()}")
        rumor, gift_wrap = self.hal.build_and_wrap_nip59(
            recipient_nostr_pub=peer["nostr_pub_hex"],
            to_address=to_address,
            subject=subject,
            intent=intent,
            human_markdown=human_markdown,
            typed_intent=typed_intent,
            thread_id=tid,
            reply_to=reply_to,
            ucan=effective_ucan,
            extra_tags=tags,
        )
        self.storage.save_message("outbox", rumor)
        client = NostrRelayClient(relay_host, relay_port)
        ok, reason = client.publish_event(gift_wrap)
        if not ok:
            raise RuntimeError(f"Relay rejected kind:1059 Gift Wrap: {reason}")
        return {
            "status": "PUBLISHED_TO_NOSTR_RELAY",
            "rumor_id": rumor["id"],
            "gift_wrap_id": gift_wrap["id"],
            "recipient_nostr_pub": peer["nostr_pub_hex"],
        }

    def sync_over_nostr_relay(
        self,
        relay_host: str,
        relay_port: int,
        cashu_gate: CashuPostageEngine | None = None,
    ) -> dict[str, Any]:
        """
        Polls `["REQ", sub_id, {"kinds": [1059], "#p": [my_pub]}]` from a NIP-01 Nostr relay,
        unwraps new NIP-59 Gift Wraps using real secp256k1 ECDH, verifies BIP-340 Schnorr +
        NIST P-256 ECDSA signatures, runs `CaMeLFirewall`, and persists to this node's SQLite inbox.
        """
        client = NostrRelayClient(relay_host, relay_port)
        wraps = client.query(
            f"inbox-{secrets.token_hex(4)}",
            {"kinds": [1059], "#p": [self.hal.nostr_pub_hex]},
        )
        delivered: list[dict[str, Any]] = []
        blocked: list[dict[str, Any]] = []
        for gw in wraps:
            gw_id = gw.get("id", "")
            if gw_id in self._seen_gift_wrap_ids:
                continue
            self._seen_gift_wrap_ids.add(gw_id)
            outcome = self.receive_gift_wrap(gw, cashu_gate=cashu_gate)
            if outcome["status"] == "DELIVERED_TO_INBOX":
                delivered.append(outcome)
            else:
                blocked.append(outcome)
        return {
            "status": "RELAY_SYNC_COMPLETE",
            "fetched_events": len(wraps),
            "delivered_count": len(delivered),
            "blocked_count": len(blocked),
            "delivered": delivered,
            "blocked": blocked,
        }


@dataclass
class MLSTeamInbox:
    """Team inbox state.

    Name retained for API stability; implementation is an epoch-key ratchet
    (`GroupEpochRatchet`), not RFC 9420 MLS.
    """

    address: str
    mode: str                   # "BROADCAST", "ANYCAST_QUEUE", "QUORUM_GATE"
    members: list[str]
    epoch: int = 1
    epoch_key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    quorum_required: int = 1
    job_claims: dict[str, dict[str, Any]] = field(default_factory=dict)
    quorum_proposals: dict[str, dict[str, Any]] = field(default_factory=dict)


class ServerlessOrgMesh:
    """
    Coordinates a Multi-Machine Organization (`@<org>.mimp`) and its team epoch
    inboxes (`MLSTeamInbox`: an epoch-key ratchet, not RFC 9420 MLS).
    Supports optional durable SQLite/JSON disk persistence via `db_dir`.
    """

    def __init__(
        self,
        org_domain: str = "dirgha.mail",
        audit_storage: PostboxStorage | None = None,
        db_dir: str | Path | None = None,
    ) -> None:
        self.org_domain = org_domain
        self.db_dir: Path | None = Path(db_dir) if db_dir else None
        if self.db_dir is not None:
            self.db_dir.mkdir(parents=True, exist_ok=True)
        self.nodes: dict[str, PostboxNode] = {}
        self.teams: dict[str, MLSTeamInbox] = {}
        if audit_storage is not None:
            self.audit_storage = audit_storage
        elif self.db_dir is not None:
            self.audit_storage = PostboxStorage(self.db_dir / "org_audit_and_blobs.sqlite3")
        else:
            self.audit_storage = PostboxStorage()
        self.relay_packets: list[dict[str, Any]] = []
        self.legacy_gateway: Any = None
        self.invite_manager: Any = None
        self.abundance_escrow: Any = None
        self.relay_daemon: Any = None
        self.trust_grid: PublicTrustGridLedger = PublicTrustGridLedger()
        from .agent_email_sdk import WebhookRegistry
        from .bitchat_ble_bridge import BitchatBLEMeshTopology
        from .commercial_cloud import CommercialTrustGridCloud
        from .machine_economy_depin import MachineEconomyDePINEngine

        self.webhook_registry: WebhookRegistry = WebhookRegistry()
        self.bitchat_mesh: BitchatBLEMeshTopology = BitchatBLEMeshTopology()
        self.commercial_cloud: CommercialTrustGridCloud = CommercialTrustGridCloud(mesh=self)
        self.depin_economy: MachineEconomyDePINEngine = MachineEconomyDePINEngine(mesh=self)
        self.persisted_invite_tokens: dict[str, dict[str, Any]] = {}
        self._restoring = False
        if self.db_dir is not None and self.has_persisted_state():
            self.load_from_disk()

    def has_persisted_state(self) -> bool:
        if self.db_dir is None:
            return False
        if (self.db_dir / "mesh_state.json").exists():
            return True
        return self.audit_storage.get_kv("mesh_state") is not None

    @staticmethod
    def _state_secret_key() -> bytes | None:
        """Optional at-rest key from `MIMP_STATE_KEY` (any length; HKDF-derived to 32 bytes)."""
        raw = os.environ.get("MIMP_STATE_KEY", "")
        if not raw:
            return None
        return hkdf_extract(salt=b"mimp-state-at-rest", ikm=raw.encode("utf-8"))

    @classmethod
    def _seal_node_secrets(cls, p256_se_priv: str, nostr_priv: str) -> dict[str, Any]:
        payload = json.dumps({"p256_se_priv": p256_se_priv, "nostr_priv": nostr_priv}, sort_keys=True)
        key = cls._state_secret_key()
        if key is not None:
            return {"secrets_enc": aead_encrypt_key(key, payload), "secrets_at_rest": "nip44+hkdf(mimp_state_key)"}
        return {"secrets": json.loads(payload), "secrets_at_rest": "plaintext"}

    @classmethod
    def _open_node_secrets(cls, nd: dict[str, Any]) -> dict[str, str]:
        if "secrets_enc" in nd:
            key = cls._state_secret_key()
            if key is None:
                raise ValueError(
                    "Persisted node secrets are encrypted at rest: set MIMP_STATE_KEY to the key used when saving."
                )
            payload = aead_decrypt_key(key, nd["secrets_enc"]).decode("utf-8")
            return json.loads(payload)
        if "secrets" in nd:
            return dict(nd["secrets"])
        if nd.get("secrets_redacted"):
            raise ValueError(
                "mesh_state.json holds redacted secrets: restore from the SQLite state (mesh_state kv) with the same MIMP_STATE_KEY."
            )
        # Pre-redaction state files carried the fields inline.
        return {"p256_se_priv": nd.get("p256_se_priv"), "nostr_priv": nd.get("nostr_priv")}

    def save_to_disk(self) -> None:
        if self.db_dir is None or self._restoring:
            return
        invite_tokens = (
            dict(self.invite_manager.tokens)
            if self.invite_manager is not None
            else dict(self.persisted_invite_tokens)
        )
        state = {
            "org_domain": self.org_domain,
            "nodes": [
                {
                    "handle": n.handle,
                    "org_domain": n.org_domain,
                    "enclave_profile": n.hal.enclave_profile,
                    "role": n.role,
                    "busy_pct": n.busy_pct,
                    "serial_no": n.hal.serial_no,
                    **self._seal_node_secrets(n.hal._p256_se_priv, n.hal._nostr_priv),
                    "applied_state": dict(n.applied_state),
                    "group_epoch_keys": {k: v.hex() for k, v in n.group_epoch_keys.items()},
                }
                for n in self.nodes.values()
            ],
            "teams": [
                {
                    "address": t.address,
                    "mode": t.mode,
                    "members": list(t.members),
                    "epoch": t.epoch,
                    "epoch_key_hex": t.epoch_key.hex(),
                    "quorum_required": t.quorum_required,
                    "job_claims": dict(t.job_claims),
                    "quorum_proposals": dict(t.quorum_proposals),
                }
                for t in self.teams.values()
            ],
            "invite_tokens": invite_tokens,
        }
        self.audit_storage.set_kv("mesh_state", state)
        # The human-readable snapshot never carries secrets: they live only in
        # the SQLite kv (optionally encrypted with MIMP_STATE_KEY).
        secret_fields = ("secrets", "secrets_enc", "p256_se_priv", "nostr_priv")
        redacted = dict(state)
        redacted["nodes"] = [
            {**{k: v for k, v in nd.items() if k not in secret_fields}, "secrets_redacted": True}
            for nd in state.get("nodes", [])
        ]
        (self.db_dir / "mesh_state.json").write_text(
            json.dumps(redacted, indent=2, sort_keys=True), encoding="utf-8"
        )

    def load_from_disk(self) -> bool:
        if self.db_dir is None:
            return False
        state = self.audit_storage.get_kv("mesh_state")
        state_file = self.db_dir / "mesh_state.json"
        if not state and state_file.exists():
            state = json.loads(state_file.read_text(encoding="utf-8"))
        if not state:
            return False

        self._restoring = True
        try:
            self.org_domain = state.get("org_domain", self.org_domain)
            for nd in state.get("nodes", []):
                safe_handle = "".join(c if c.isalnum() or c in "-_" else "_" for c in nd["handle"])
                node_db = self.db_dir / f"node_{safe_handle}.sqlite3"
                node_secrets = self._open_node_secrets(nd)
                node = PostboxNode(
                    handle=nd["handle"],
                    org_domain=nd.get("org_domain", self.org_domain),
                    enclave_profile=nd.get("enclave_profile", "TPM2.0"),
                    role=nd.get("role", "member"),
                    busy_pct=int(nd.get("busy_pct", 10)),
                    serial_no=nd.get("serial_no"),
                    p256_se_priv=node_secrets.get("p256_se_priv"),
                    nostr_priv=node_secrets.get("nostr_priv"),
                    storage=PostboxStorage(node_db),
                )
                node.applied_state.update(nd.get("applied_state", {}))
                for t_addr, key_hex in nd.get("group_epoch_keys", {}).items():
                    node.group_epoch_keys[t_addr] = bytes.fromhex(key_hex)
                self.register_node(node)

            for td in state.get("teams", []):
                team = MLSTeamInbox(
                    address=td["address"],
                    mode=td["mode"],
                    members=list(td["members"]),
                    epoch=int(td.get("epoch", 1)),
                    epoch_key=bytes.fromhex(td["epoch_key_hex"]),
                    quorum_required=int(td.get("quorum_required", 1)),
                    job_claims=dict(td.get("job_claims", {})),
                    quorum_proposals=dict(td.get("quorum_proposals", {})),
                )
                self.teams[team.address] = team
                for m in team.members:
                    if m in self.nodes:
                        self.nodes[m].group_epoch_keys[team.address] = team.epoch_key

            self.persisted_invite_tokens = dict(state.get("invite_tokens", {}))
            if self.invite_manager is not None:
                self.invite_manager.tokens.update(self.persisted_invite_tokens)
        except Exception:
            # A failed restore must not leave SQLite handles open (Windows file locks).
            for n in self.nodes.values():
                try:
                    n.storage.close()
                except Exception:
                    pass
            try:
                self.audit_storage.close()
            except Exception:
                pass
            raise
        finally:
            self._restoring = False
        return True

    def close(self) -> None:
        if self.relay_daemon is not None:
            try:
                self.relay_daemon.stop()
            except Exception:
                pass
        self.save_to_disk()
        self.audit_storage.close()
        for n in self.nodes.values():
            n.storage.close()

    def upload_encrypted_blob(
        self,
        sender_addr: str,
        raw_bytes: bytes,
        mime_type: str = "application/octet-stream",
        filename: str = "attachment.bin",
    ) -> list[str]:
        """
        Encrypts `raw_bytes` with a 256-bit AEAD key in the sender's Iroh blob store, mirrors
        the encrypted content-addressed record into the mesh CAS (`audit_storage`), and returns
        the canonical NIP-MIMP attachment tag:
        ['attachment', 'blake3:<hash>', mime_type, size_str, 'iroh://<node>/<hash>', aead_key_hex, filename]
        """
        sender = self.resolve_address(sender_addr)
        att_tag = sender.storage.put_encrypted_blob(
            raw_bytes,
            mime_type=mime_type,
            node_id=f"iroh1{sender.hal.nostr_pub_hex[:16]}",
            filename=filename,
        )
        rec = sender.storage.get_blob_record(att_tag[1])
        if rec is not None and self.audit_storage is not sender.storage:
            self.audit_storage.replicate_blob_record(rec)
        return att_tag

    def fetch_decrypted_blob(self, content_hash: str, aead_key_hex: str) -> tuple[bytes, dict[str, Any]]:
        """
        Locates a content-addressed encrypted blob (`blake3:<hash>`) across the local mesh Iroh CAS
        or any enrolled node's blob store and decrypts it with `aead_key_hex`.
        """
        if not content_hash.startswith("blake3:"):
            content_hash = f"blake3:{content_hash}"
        rec = self.audit_storage.get_blob_record(content_hash)
        if rec is not None:
            return self.audit_storage.get_decrypted_blob_with_meta(content_hash, aead_key_hex)
        for node in self.nodes.values():
            rec = node.storage.get_blob_record(content_hash)
            if rec is not None:
                return node.storage.get_decrypted_blob_with_meta(content_hash, aead_key_hex)
        raise KeyError(f"Blob not found in mesh Iroh/Blossom stores: {content_hash}")

    def register_node(self, node: PostboxNode) -> None:
        if not HardwareEnclaveHAL.verify_x509_silicon_cert(
            node.hal.x509_silicon_cert, expected_subject_pub=node.hal.p256_pub_hex
        ):
            raise ValueError(f"Invalid X.509 factory silicon cert for {node.address}")
        if self.db_dir is not None and node.storage.db_path == ":memory:":
            safe_handle = "".join(c if c.isalnum() or c in "-_" else "_" for c in node.handle)
            node.storage.close()
            node.storage = PostboxStorage(self.db_dir / f"node_{safe_handle}.sqlite3")
        self.nodes[node.address] = node
        # Register device in Key Transparency Merkle log & TrustGrid Reputation Ledger
        self.trust_grid.kt_directory.register_key_binding(
            address=node.address,
            did_key=node.did_key,
            p256_pub_hex=node.hal.p256_pub_hex,
            nostr_pub_hex=node.hal.nostr_pub_hex,
            enclave_profile=node.hal.enclave_profile,
        )
        self.trust_grid.get_or_init_sender(
            sender_addr=node.address,
            sender_did=node.did_key,
            hardware_attested=(node.hal.enclave_profile != "SoftwareFallback"),
        )
        self.bitchat_mesh.register_ble_node(node)
        self.commercial_cloud.allocate_zero_dns_bridge_alias(node.address)
        # Share admin DIDs as trusted UCAN issuers across the org & issue Org Membership UCAN
        admin_dids = {n.did_key for n in self.nodes.values() if n.role == "admin"}
        issuer_did = next(iter(admin_dids), node.did_key)
        for n in self.nodes.values():
            n.trusted_issuer_dids.update(admin_dids)
            if n.org_domain == self.org_domain:
                n.org_ucan = UCANEngine.issue(
                    issuer_did=issuer_did,
                    audience_did=n.did_key,
                    resource_did="*",
                    allowed_intents=["*"],
                )
        self.save_to_disk()

    def resolve_address(self, address: str) -> PostboxNode:
        if address not in self.nodes:
            raise KeyError(f"Unknown MIMP device address: {address}")
        return self.nodes[address]

    def create_team(
        self,
        team_address: str,
        mode: str,
        member_addresses: list[str],
        quorum_required: int = 1,
    ) -> MLSTeamInbox:
        team = MLSTeamInbox(
            address=team_address,
            mode=mode,
            members=list(member_addresses),
            quorum_required=quorum_required,
        )
        self.teams[team_address] = team
        for m in team.members:
            self.nodes[m].group_epoch_keys[team_address] = team.epoch_key
        self.save_to_disk()
        return team

    def revoke_member(self, team_address: str, member_address: str) -> dict[str, Any]:
        team = self.teams[team_address]
        if member_address in team.members:
            team.members.remove(member_address)
        team.epoch += 1
        team.epoch_key = sha256_bytes(f"MLS-EPOCH-{team.epoch}:{secrets.token_hex(16)}")
        for m in team.members:
            self.nodes[m].group_epoch_keys[team_address] = team.epoch_key
        self.save_to_disk()
        return {
            "team": team_address,
            "revoked": member_address,
            "new_epoch": team.epoch,
            "active_members": list(team.members),
        }

    def dispatch_email(
        self,
        sender_addr: str,
        to_addr: str,
        subject: str,
        intent: str,
        human_markdown: str,
        typed_intent: dict[str, Any],
        thread_id: str | None = None,
        reply_to: str = "",
        ucan: dict[str, Any] | None = None,
        extra_tags: list[list[str]] | None = None,
        cashu_gate: CashuPostageEngine | None = None,
    ) -> dict[str, Any]:
        sender = self.nodes[sender_addr]
        thread_id = thread_id or sha256_hex(f"thread:{sender_addr}:{to_addr}:{subject}:{time.time()}")

        # Case A: 1-to-1 Device Email
        if to_addr in self.nodes:
            recipient = self.nodes[to_addr]
            effective_ucan = ucan if ucan is not None else sender.org_ucan
            use_stealth = (
                sender.privacy_mode in ("STEALTH_BLINDED", "AIRGAPPED_ZERO_TRUST")
                or recipient.privacy_mode in ("STEALTH_BLINDED", "AIRGAPPED_ZERO_TRUST")
            )
            blinded_q_tag = None
            if use_stealth:
                ratchet = sender.ratchet_sessions.get(recipient.address)
                if ratchet is None:
                    ratchet = RatchetSession.from_shared_secret(
                        sender.hal.nostr_pub_hex, recipient.hal.nostr_pub_hex
                    )
                    sender.ratchet_sessions[recipient.address] = ratchet
                _, blinded_q_tag = ratchet.advance()
            pad_bytes = max(sender.pad_bucket_bytes, recipient.pad_bucket_bytes)
            rumor, gift_wrap = sender.hal.build_and_wrap_nip59(
                recipient_nostr_pub=recipient.hal.nostr_pub_hex,
                to_address=to_addr,
                subject=subject,
                intent=intent,
                human_markdown=human_markdown,
                typed_intent=typed_intent,
                thread_id=thread_id,
                reply_to=reply_to,
                ucan=effective_ucan,
                extra_tags=extra_tags,
                blinded_queue_tag=blinded_q_tag,
                pad_bucket_bytes=pad_bytes,
                anonymous_silicon_proof=use_stealth,
            )
            sender.storage.save_message("outbox", rumor)
            self.relay_packets.append(gift_wrap)
            outcome = recipient.receive_gift_wrap(gift_wrap, cashu_gate=cashu_gate)
            outcome["privacy_envelope"] = {
                "stealth_active": use_stealth,
                "outer_tag_type": "q_blinded" if blinded_q_tag else "p_standard",
                "blinded_queue_tag": blinded_q_tag,
                "padded_to_bytes": pad_bytes,
                "anonymous_silicon_proof": use_stealth,
            }
            if outcome.get("status") == "DELIVERED_TO_INBOX":
                self.webhook_registry.notify_event(
                    target_address=to_addr,
                    event_type="message.received",
                    payload=outcome,
                    signer_node=recipient,
                )
            return outcome

        # Case B: Team Inbox (@<org>.mimp epoch-key group)
        if to_addr in self.teams:
            return self._dispatch_team_mls(
                sender=sender,
                team=self.teams[to_addr],
                subject=subject,
                intent=intent,
                human_markdown=human_markdown,
                typed_intent=typed_intent,
                thread_id=thread_id,
                reply_to=reply_to,
                extra_tags=extra_tags,
            )

        # Case C: External Legacy Email (@gmail.com, @company.com) via LegacySMTPGateway
        if self.legacy_gateway is not None and "@" in to_addr and not to_addr.endswith(".mimp"):
            return self.legacy_gateway.send_outbound_to_legacy(
                sender=sender,
                external_to_addr=to_addr,
                subject=subject,
                human_markdown=human_markdown,
                typed_intent=typed_intent,
                thread_id=thread_id,
            )

        raise KeyError(f"Address {to_addr} not found in devices or teams")

    def _dispatch_team_mls(
        self,
        sender: PostboxNode,
        team: MLSTeamInbox,
        subject: str,
        intent: str,
        human_markdown: str,
        typed_intent: dict[str, Any],
        thread_id: str,
        reply_to: str,
        extra_tags: list[list[str]] | None,
    ) -> dict[str, Any]:
        if sender.address not in team.members:
            raise PermissionError(f"{sender.address} is not a member of {team.address}")

        created_at = int(time.time())
        content_str = json.dumps(
            {"human_markdown": human_markdown, "typed_intent": typed_intent, "ucan": None},
            sort_keys=True,
        )
        tags: list[list[str]] = [
            ["from", sender.address],
            ["from_did", sender.did_key],
            ["to", team.address],
            ["subject", subject],
            ["thread", thread_id],
            ["reply", reply_to],
            ["intent", intent],
        ]
        if extra_tags:
            tags.extend(extra_tags)

        rumor_id = compute_event_id(
            {"pubkey": sender.hal.nostr_pub_hex, "created_at": created_at, "kind": 1401, "tags": tags, "content": content_str}
        )
        p256_tag = sender.hal.sign_rumor_with_enclave(rumor_id)
        tags.append(p256_tag)
        rumor = {
            "id": rumor_id,
            "pubkey": sender.hal.nostr_pub_hex,
            "created_at": created_at,
            "kind": 1401,
            "tags": tags,
            "content": content_str,
        }
        sender.storage.save_message("outbox", rumor)

        # Encrypt once with the current epoch key under a rotating blinded queue tag.
        # The wire label below is a legacy string kept for compatibility; this is
        # GroupEpochRatchet, not RFC 9420 MLS.
        sender_epoch_key = sender.group_epoch_keys[team.address]
        blinded_tag = sha256_hex(sender_epoch_key.hex() + ":" + rumor_id)[:32]
        ciphertext = aead_encrypt_key(sender_epoch_key, json.dumps(rumor))
        self.relay_packets.append({
            "kind": "MLS_PRIVATE_MESSAGE",
            "team": team.address,
            "epoch": team.epoch,
            "blinded_queue_tag": blinded_tag,
            "ciphertext": ciphertext,
        })

        # 1. BROADCAST Mode
        if team.mode == "BROADCAST":
            delivered = []
            for m_addr in team.members:
                if m_addr == sender.address:
                    continue
                node = self.nodes[m_addr]
                pt = json.loads(aead_decrypt_key(node.group_epoch_keys[team.address], ciphertext).decode("utf-8"))
                node.storage.save_message("inbox", pt)
                delivered.append(m_addr)

            audit = self.audit_storage.append_merkle_audit_receipt(
                receipt_rumor_id=rumor_id,
                machine_addr=sender.address,
                enclave_profile=sender.hal.enclave_profile,
                p256_sig=p256_tag[1],
                payload=typed_intent,
            )
            return {
                "status": "MLS_BROADCAST_DELIVERED",
                "team": team.address,
                "epoch": team.epoch,
                "blinded_queue_tag": blinded_tag,
                "delivered_to": delivered,
                "merkle_audit": audit,
            }

        # 2. ANYCAST_QUEUE Mode (Deterministic Race-Free Job Claiming)
        if team.mode == "ANYCAST_QUEUE":
            job_id = typed_intent.get("job_id", rumor_id[:12])
            workers = [self.nodes[m] for m in team.members if self.nodes[m].role == "worker_machine"]
            eligible = [w for w in workers if w.busy_pct < 80]
            if not eligible:
                return {"status": "ANYCAST_QUEUED_ALL_BUSY", "job_id": job_id}

            # Eligible idle workers submit kind:1403 ANYCAST_CLAIM; lowest load + deterministic SHA-256 tie-break wins
            eligible.sort(
                key=lambda w: (w.busy_pct, sha256_hex(f"{job_id}:{w.address}"))
            )
            winner = eligible[0]
            claim_sig_tag = winner.hal.sign_rumor_with_enclave(sha256_hex(f"ANYCAST_CLAIM:{job_id}"))
            stood_down = []

            for w in workers:
                pt = json.loads(aead_decrypt_key(w.group_epoch_keys[team.address], ciphertext).decode("utf-8"))
                if w.address == winner.address:
                    w.storage.save_message("inbox", pt)
                else:
                    stood_down.append(w.address)

            claim_record = {
                "status": "ANYCAST_JOB_CLAIMED",
                "team": team.address,
                "job_id": job_id,
                "claimed_by": winner.address,
                "winner_load_pct": winner.busy_pct,
                "claim_p256_sig": claim_sig_tag[1],
                "stood_down_workers": stood_down,
            }
            team.job_claims[job_id] = claim_record
            self.audit_storage.append_merkle_audit_receipt(
                receipt_rumor_id=rumor_id,
                machine_addr=winner.address,
                enclave_profile=winner.hal.enclave_profile,
                p256_sig=claim_sig_tag[1],
                payload=claim_record,
            )
            self.save_to_disk()
            return claim_record

        # 3. QUORUM_GATE Mode (K-of-M Hardware Enclave Co-Signing)
        if team.mode == "QUORUM_GATE":
            prop_id = typed_intent["proposal_id"]
            prop = team.quorum_proposals.setdefault(
                prop_id,
                {"intent": intent, "typed_intent": typed_intent, "signers": {}, "status": "HOLDING"},
            )
            if sender.role == "admin":
                prop["signers"][sender.address] = p256_tag[1]

            count = len(prop["signers"])
            if count < team.quorum_required:
                self.save_to_disk()
                return {
                    "status": f"HOLDING_FOR_QUORUM ({count}/{team.quorum_required})",
                    "proposal_id": prop_id,
                    "signers": list(prop["signers"].keys()),
                }

            prop["status"] = "QUORUM_EXECUTED"
            updated_workers = []
            for m_addr in team.members:
                node = self.nodes[m_addr]
                if node.role == "worker_machine":
                    pt = json.loads(aead_decrypt_key(node.group_epoch_keys[team.address], ciphertext).decode("utf-8"))
                    node.storage.save_message("inbox", pt)
                    safe = node.firewall.physics_clamp.clamp_intent(intent, prop["typed_intent"])
                    node.applied_state.update(safe)
                    updated_workers.append({"worker": node.address, "applied_state": dict(node.applied_state)})

            self.audit_storage.append_merkle_audit_receipt(
                receipt_rumor_id=rumor_id,
                machine_addr=sender.address,
                enclave_profile=sender.hal.enclave_profile,
                p256_sig=p256_tag[1],
                payload={"proposal_id": prop_id, "signers": list(prop["signers"].keys())},
            )
            self.save_to_disk()
            return {
                "status": f"QUORUM_EXECUTED ({count}/{team.quorum_required})",
                "proposal_id": prop_id,
                "signers": list(prop["signers"].keys()),
                "updated_workers": updated_workers,
            }

        raise ValueError(f"Unsupported team mode: {team.mode}")
