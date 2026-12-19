"""
Step 1: Reticulum / LXMF Compact Binary Mesh Bridge (`postboxd/lora_lxmf_bridge.py`)
====================================================================================
When WAN internet and Wi-Fi are severed (rural solar farms, underground mines, disaster zones,
or factory floors during ISP outages), MIMP messages fall back to a compact binary framing modeled
on Mark Qvist's Reticulum / LXMF (Lightweight Extensible Message Format) protocol so emails fit
inside 300-1200 bps sub-GHz LoRa (SX1262 / SX1276) or RS-485 serial frames.

Binary Frame Layout (98-byte fixed header + compressed payload):
  [0..16]   : 16-byte Destination Hash (truncated SHA-256 of recipient did:key / pubkey)
  [16..32]  : 16-byte Source Hash (truncated SHA-256 of sender did:key / pubkey)
  [32..96]  : 64-byte Hardware Enclave P-256 Signature (r || s) over (DestHash || SrcHash || Payload)
  [96..98]  : 2-byte uint16 big-endian PoW Stamp Nonce (NIP-13 / LXMF Stamp)
  [98..N]   : zlib-compressed canonical MIMP rumor JSON
"""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any

from .win_tpm_enclave import WindowsCNGP256Enclave, get_platform_p256_signer, verify_p256_signature


def compute_16b_dest_hash(address_or_did: str) -> bytes:
    return hashlib.sha256(address_or_did.encode("utf-8")).digest()[:16]


@dataclass
class LXMFLoRaPacket:
    dest_hash_16b: bytes
    src_hash_16b: bytes
    p256_sig_64b: bytes
    pow_nonce_u16: int
    compressed_payload: bytes

    @property
    def wire_bytes(self) -> bytes:
        header = (
            self.dest_hash_16b
            + self.src_hash_16b
            + self.p256_sig_64b
            + struct.pack(">H", self.pow_nonce_u16 & 0xFFFF)
        )
        assert len(header) == 98
        return header + self.compressed_payload

    @property
    def total_size_bytes(self) -> int:
        return 98 + len(self.compressed_payload)

    def airtime_seconds_at_bps(self, bps: int = 300) -> float:
        """Estimates radio airtime in seconds at a given bit rate (e.g. 300 bps long-range LoRa)."""
        return round((self.total_size_bytes * 8) / float(bps), 2)


class LoRaLXMFBridge:
    """
    Encodes and decodes MIMP rumors into compact 98-byte-header LXMF/LoRa binary packets
    signed by Windows CNG ECDSA-P256, and provides an offline Propagation Node store.
    """

    def __init__(self) -> None:
        self.propagation_store: dict[str, list[bytes]] = {}

    @staticmethod
    def pack_mimp_rumor(
        rumor: dict[str, Any],
        sender_enclave: WindowsCNGP256Enclave,
        pow_nonce: int = 0,
    ) -> LXMFLoRaPacket:
        tag_map = {t[0]: t[1:] for t in rumor.get("tags", [])}
        to_addr = tag_map.get("to", [""])[0]
        from_addr = tag_map.get("from", [""])[0]

        dest_hash = compute_16b_dest_hash(to_addr)
        src_hash = compute_16b_dest_hash(from_addr)

        # Strip verbose tags for ultra-compact LoRa payload
        compact_obj = {
            "id": rumor["id"],
            "k": rumor["kind"],
            "ts": rumor["created_at"],
            "f": from_addr,
            "t": to_addr,
            "s": tag_map.get("subject", [""])[0],
            "th": tag_map.get("thread", [""])[0],
            "in": tag_map.get("intent", ["text.message"])[0],
            "c": json.loads(rumor["content"]),
        }
        compressed = zlib.compress(
            json.dumps(compact_obj, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            level=9,
        )

        # Sign SHA-256(dest_hash || src_hash || compressed) with real NIST P-256 hardware key
        signing_digest = hashlib.sha256(dest_hash + src_hash + compressed).digest()
        sig_hex = sender_enclave.sign_sha256_digest(signing_digest)
        sig_bytes = bytes.fromhex(sig_hex)
        assert len(sig_bytes) == 64

        return LXMFLoRaPacket(
            dest_hash_16b=dest_hash,
            src_hash_16b=src_hash,
            p256_sig_64b=sig_bytes,
            pow_nonce_u16=pow_nonce,
            compressed_payload=compressed,
        )

    @staticmethod
    def unpack_and_verify(
        wire_bytes: bytes,
        sender_uncompressed_p256_pub_hex: str,
    ) -> dict[str, Any]:
        if len(wire_bytes) < 99:
            raise ValueError("Packet shorter than 98-byte LXMF-MIMP header")
        dest_hash = wire_bytes[0:16]
        src_hash = wire_bytes[16:32]
        sig_bytes = wire_bytes[32:96]
        (pow_nonce,) = struct.unpack(">H", wire_bytes[96:98])
        compressed = wire_bytes[98:]

        signing_digest = hashlib.sha256(dest_hash + src_hash + compressed).digest()
        if not verify_p256_signature(
            sender_uncompressed_p256_pub_hex, signing_digest, sig_bytes.hex()
        ):
            raise ValueError("LXMF-LoRa P-256 hardware signature verification failed")

        decompressed = zlib.decompress(compressed).decode("utf-8")
        obj = json.loads(decompressed)
        return {
            "dest_hash_hex": dest_hash.hex(),
            "src_hash_hex": src_hash.hex(),
            "pow_nonce": pow_nonce,
            "p256_sig_hex": sig_bytes.hex(),
            "rumor_id": obj["id"],
            "kind": obj["k"],
            "from": obj["f"],
            "to": obj["t"],
            "subject": obj["s"],
            "thread_id": obj["th"],
            "intent": obj["in"],
            "content": obj["c"],
        }

    def store_on_propagation_node(self, packet: LXMFLoRaPacket) -> str:
        dest_hex = packet.dest_hash_16b.hex()
        self.propagation_store.setdefault(dest_hex, []).append(packet.wire_bytes)
        return dest_hex

    def sync_from_propagation_node(self, recipient_address: str) -> list[bytes]:
        dest_hex = compute_16b_dest_hash(recipient_address).hex()
        packets = self.propagation_store.get(dest_hex, [])
        self.propagation_store[dest_hex] = []
        return packets
