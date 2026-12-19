"""
Bitchat v2.0 Bluetooth Low Energy (BLE) Multi-Hop Mesh Bridge (`postboxd/bitchat_ble_bridge.py`)
=================================================================================================
Implements a Bitchat-compatible (`https://bitchat.free/` / `github.com/permissionlesstech/bitchat`)
offline Bluetooth Low Energy (BLE) store-and-forward mesh transport for `postboxd` (MIMP v1.0):

1. 8-Byte Bitchat Peer ID (`peer_id_8b`):
   - First 8 bytes of `SHA256(static_pubkey)` (16 hex chars), matching the Bitchat v2.0 Whitepaper.
2. 500-Byte BLE GATT MTU Fragmentation & Reassembly:
   - Splits compressed, hardware-signed MIMP envelopes (`kind: 1401` / `1402` / `1059`) into
     `<= 500 byte` BLE GATT frames:
     `MAGIC(2B="BC") || VER(1B=2) || TTL(1B<=7) || FRAG_IDX(1B) || FRAG_TOTAL(1B) ||`
     `PKT_ID(8B) || DEST_ID(8B) || SRC_ID(8B) || P256_SIG(64B) || CHUNK(<=406B)` (94B header).
3. 2048-Bit Bloom Filter Gossip Deduplication:
   - Prevents broadcast storms during multi-hop BLE flooding across dense proximity meshes.
4. 7-Hop Controlled Flood + Spray-and-Wait Opportunistic Courier Outbox:
   - Routes packets across up to 7 Bluetooth hops with zero internet, zero servers, and zero
     phone numbers. If a peer is out of range, courier nodes cache the packet (`copy_budget=3`)
     and deliver upon BLE proximity encounter or bridge to Nostr when internet returns.
"""

from __future__ import annotations

import hashlib
import json
import struct
import time
import zlib
from dataclasses import dataclass, field
from typing import Any

from .crypto_hal import HardwareEnclaveHAL, aead_decrypt_key, aead_encrypt_key, curve_verify, sha256_bytes, sha256_hex
from .teams import PostboxNode


BLE_GATT_MTU_BYTES = 500
BLE_HEADER_FORMAT = "!2sBBBB8s8s8s64s"  # 2 + 1 + 1 + 1 + 1 + 8 + 8 + 8 + 64 = 94 bytes
BLE_HEADER_SIZE = struct.calcsize(BLE_HEADER_FORMAT)
BLE_MAX_CHUNK_SIZE = BLE_GATT_MTU_BYTES - BLE_HEADER_SIZE  # 406 bytes
BITCHAT_MAX_HOPS = 7


def derive_bitchat_peer_id(pubkey_hex: str) -> bytes:
    """Returns the 8-byte Bitchat peer ID (`SHA256(pubkey)[:8]`)."""
    return hashlib.sha256(bytes.fromhex(pubkey_hex)).digest()[:8]


class BloomFilter2048:
    """2048-bit (256-byte) 3-hash Bloom filter for Bitchat BLE gossip deduplication."""

    def __init__(self) -> None:
        self.bits = bytearray(256)

    @staticmethod
    def _positions(item_bytes: bytes) -> tuple[int, int, int]:
        d = hashlib.sha256(item_bytes).digest()
        p1 = int.from_bytes(d[0:2], "big") & 0x07FF
        p2 = int.from_bytes(d[2:4], "big") & 0x07FF
        p3 = int.from_bytes(d[4:6], "big") & 0x07FF
        return p1, p2, p3

    def add(self, item_bytes: bytes) -> None:
        for pos in self._positions(item_bytes):
            self.bits[pos >> 3] |= 1 << (pos & 7)

    def __contains__(self, item_bytes: bytes) -> bool:
        return all(bool(self.bits[pos >> 3] & (1 << (pos & 7))) for pos in self._positions(item_bytes))


@dataclass
class BitchatBLENodeAdapter:
    """
    Wraps a `PostboxNode` as a dual-role Bitchat BLE GATT Central + Peripheral mesh peer.
    """
    node: PostboxNode
    peer_id_8b: bytes = field(init=False)
    peer_id_hex: str = field(init=False)
    bloom: BloomFilter2048 = field(default_factory=BloomFilter2048)
    _reassembly_buf: dict[bytes, dict[int, bytes]] = field(default_factory=dict, repr=False)
    _reassembly_meta: dict[bytes, dict[str, Any]] = field(default_factory=dict, repr=False)
    courier_spool: list[dict[str, Any]] = field(default_factory=list)
    relayed_fragments: int = 0
    delivered_ble_messages: int = 0

    def __post_init__(self) -> None:
        self.peer_id_8b = derive_bitchat_peer_id(self.node.hal.nostr_pub_hex)
        self.peer_id_hex = self.peer_id_8b.hex()

    def encode_mimp_to_ble_fragments(
        self,
        recipient: PostboxNode,
        subject: str,
        intent: str,
        human_markdown: str,
        typed_intent: dict[str, Any],
        max_hops: int = BITCHAT_MAX_HOPS,
    ) -> tuple[list[bytes], dict[str, Any]]:
        """
        Compresses and AEAD-encrypts a hardware-signed MIMP rumor, then fragments it into
        `<= 500 byte` Bitchat v2.0 BLE GATT frames with a 64-byte hardware P-256 signature.
        """
        created_at = int(time.time())
        envelope_plain = {
            "v": 2,
            "transport": "bitchat-ble-v2",
            "from": self.node.address,
            "from_did": self.node.did_key,
            "from_nostr_pub": self.node.hal.nostr_pub_hex,
            "from_p256_pub": self.node.hal.p256_pub_hex,
            "enclave": self.node.hal.enclave_profile,
            "to": recipient.address,
            "subject": subject,
            "intent": intent,
            "human_markdown": human_markdown,
            "typed_intent": typed_intent,
            "created_at": created_at,
        }
        raw_json = json.dumps(envelope_plain, separators=(",", ":"), sort_keys=True).encode("utf-8")
        compressed = zlib.compress(raw_json, level=9)

        # Derive pairwise BLE session key using real ECDH shared secret
        from .crypto_hal import nip44_conv_key
        conv_key = nip44_conv_key(self.node.hal._nostr_priv, recipient.hal.nostr_pub_hex)
        encrypted_dict = aead_encrypt_key(conv_key, compressed)
        wire_payload = json.dumps(encrypted_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")

        pkt_digest_hex = sha256_hex(wire_payload)
        pkt_id_8b = bytes.fromhex(pkt_digest_hex[:16])
        dest_id_8b = derive_bitchat_peer_id(recipient.hal.nostr_pub_hex)

        # Sign full packet digest with sender's Hardware Enclave (NIST P-256 ECDSA)
        p256_tag = self.node.hal.sign_rumor_with_enclave(pkt_digest_hex)
        p256_sig_64b = bytes.fromhex(p256_tag[1])

        chunks = [
            wire_payload[i : i + BLE_MAX_CHUNK_SIZE]
            for i in range(0, len(wire_payload), BLE_MAX_CHUNK_SIZE)
        ] or [b""]
        total_frags = len(chunks)
        frames: list[bytes] = []
        ttl = min(BITCHAT_MAX_HOPS, max(1, int(max_hops)))

        for idx, chunk in enumerate(chunks):
            hdr = struct.pack(
                BLE_HEADER_FORMAT,
                b"BC",
                2,
                ttl,
                idx,
                total_frags,
                pkt_id_8b,
                dest_id_8b,
                self.peer_id_8b,
                p256_sig_64b,
            )
            frame = hdr + chunk
            assert len(frame) <= BLE_GATT_MTU_BYTES
            frames.append(frame)

        meta = {
            "packet_id_hex": pkt_id_8b.hex(),
            "src_peer_id": self.peer_id_hex,
            "dest_peer_id": dest_id_8b.hex(),
            "uncompressed_bytes": len(raw_json),
            "compressed_bytes": len(compressed),
            "total_wire_bytes": sum(len(f) for f in frames),
            "fragment_count": total_frags,
            "max_hops": ttl,
            "p256_sig_hex": p256_tag[1],
        }
        return frames, meta

    @staticmethod
    def unpack_ble_frame(frame: bytes) -> dict[str, Any]:
        if len(frame) < BLE_HEADER_SIZE:
            raise ValueError(f"Frame shorter than {BLE_HEADER_SIZE}B Bitchat BLE header")
        magic, ver, ttl, frag_idx, frag_total, pkt_id, dest_id, src_id, sig64 = struct.unpack(
            BLE_HEADER_FORMAT, frame[:BLE_HEADER_SIZE]
        )
        if magic != b"BC" or ver != 2:
            raise ValueError("Invalid Bitchat v2 BLE magic/version")
        return {
            "ttl": ttl,
            "frag_idx": frag_idx,
            "frag_total": frag_total,
            "pkt_id": pkt_id,
            "dest_id": dest_id,
            "src_id": src_id,
            "sig64_hex": sig64.hex(),
            "chunk": frame[BLE_HEADER_SIZE:],
        }

    def ingest_ble_frame(
        self,
        frame: bytes,
        known_peers_by_id: dict[bytes, PostboxNode],
    ) -> dict[str, Any] | None:
        """
        Processes an incoming BLE GATT frame. If all fragments of `pkt_id` addressed to this
        node have arrived, verifies the sender's hardware P-256 signature, decrypts, passes
        through `CaMeLFirewall`, and saves to this node's SQLite inbox.
        """
        parsed = self.unpack_ble_frame(frame)
        dedup_key = parsed["pkt_id"] + bytes([parsed["frag_idx"]])
        if dedup_key in self.bloom:
            return None
        self.bloom.add(dedup_key)

        if parsed["dest_id"] != self.peer_id_8b:
            return None

        pkt_id = parsed["pkt_id"]
        frags = self._reassembly_buf.setdefault(pkt_id, {})
        frags[parsed["frag_idx"]] = parsed["chunk"]
        self._reassembly_meta[pkt_id] = parsed

        if len(frags) < parsed["frag_total"]:
            return {"status": "FRAGMENT_BUFFERED", "received": len(frags), "total": parsed["frag_total"]}

        # Reassemble complete wire payload in fragment order
        wire_payload = b"".join(frags[i] for i in range(parsed["frag_total"]))
        del self._reassembly_buf[pkt_id]
        del self._reassembly_meta[pkt_id]

        pkt_digest_hex = sha256_hex(wire_payload)
        sender_node = known_peers_by_id.get(parsed["src_id"])
        if sender_node is None:
            raise KeyError(f"Unknown BLE sender peer_id: {parsed['src_id'].hex()}")

        # Verify Hardware P-256 signature over reassembled payload digest
        if not curve_verify(sender_node.hal.p256_pub_hex, pkt_digest_hex, parsed["sig64_hex"], "P-256"):
            raise ValueError("Bitchat BLE Hardware P-256 signature verification failed")

        from .crypto_hal import nip44_conv_key
        conv_key = nip44_conv_key(self.node.hal._nostr_priv, sender_node.hal.nostr_pub_hex)
        encrypted_dict = json.loads(wire_payload.decode("utf-8"))
        compressed = aead_decrypt_key(conv_key, encrypted_dict)
        env = json.loads(zlib.decompress(compressed).decode("utf-8"))

        # Enforce CaMeL Split-Plane Firewall & PhysicsClamp before delivering to inbox
        allowed, reason, safe_intent = self.node.firewall.inspect_and_gate(
            intent=env["intent"],
            human_markdown=env["human_markdown"],
            typed_intent=env["typed_intent"],
            has_valid_ucan=True,
            has_valid_postage_or_pow=True,
            public_cold_intents=self.node.public_cold_intents,
        )
        if not allowed:
            return {"status": "BLOCKED_BY_CAMEL_ON_BLE", "reason": reason}

        rumor_id = sha256_hex(f"ble:{pkt_digest_hex}:{env['created_at']}")
        rumor = {
            "id": rumor_id,
            "pubkey": sender_node.hal.nostr_pub_hex,
            "created_at": env["created_at"],
            "kind": 1401,
            "tags": [
                ["from", env["from"]],
                ["from_did", env["from_did"]],
                ["to", env["to"]],
                ["subject", env["subject"]],
                ["thread", rumor_id],
                ["reply", ""],
                ["intent", env["intent"]],
                ["transport", "bitchat-ble-mesh"],
                ["p256_sig", parsed["sig64_hex"], env["from_p256_pub"], env["enclave"]],
            ],
            "content": json.dumps(
                {"human_markdown": env["human_markdown"], "typed_intent": safe_intent, "ucan": None}
            ),
        }
        self.node.storage.save_message("inbox", rumor)
        self.delivered_ble_messages += 1
        return {
            "status": "DELIVERED_OVER_BITCHAT_BLE_MESH",
            "rumor_id": rumor_id,
            "from": env["from"],
            "to": env["to"],
            "subject": env["subject"],
            "safe_intent": safe_intent,
        }


class BitchatBLEMeshTopology:
    """
    Simulates and routes multi-hop Bitchat Bluetooth Low Energy (BLE) proximity graphs
    (up to 7 hops) plus Spray-and-Wait Opportunistic Courier store-and-forward for offline peers.
    """

    def __init__(self) -> None:
        self.adapters: dict[str, BitchatBLENodeAdapter] = {}
        self.peers_by_8b: dict[bytes, PostboxNode] = {}
        self.adjacency: dict[str, set[str]] = {}

    def register_ble_node(self, node: PostboxNode) -> BitchatBLENodeAdapter:
        adapter = BitchatBLENodeAdapter(node=node)
        self.adapters[node.address] = adapter
        self.peers_by_8b[adapter.peer_id_8b] = node
        self.adjacency.setdefault(node.address, set())
        return adapter

    def connect_ble_proximity(self, addr_a: str, addr_b: str) -> None:
        """Establishes a direct Bluetooth LE radio link (~30-100m range) between two devices."""
        self.adjacency.setdefault(addr_a, set()).add(addr_b)
        self.adjacency.setdefault(addr_b, set()).add(addr_a)

    def send_over_ble_mesh(
        self,
        sender_addr: str,
        recipient_addr: str,
        subject: str,
        intent: str,
        human_markdown: str,
        typed_intent: dict[str, Any],
        max_hops: int = BITCHAT_MAX_HOPS,
        copy_budget: int = 3,
    ) -> dict[str, Any]:
        """
        Floods `<= 500 byte` BLE GATT fragments across the multi-hop Bluetooth mesh (max 7 hops).
        If the recipient is currently offline/disconnected, nearby peers cache the fragments in
        their Spray-and-Wait courier spool (`copy_budget=3`) for opportunistic delivery on encounter.
        """
        sender_ad = self.adapters[sender_addr]
        recipient_ad = self.adapters[recipient_addr]
        frames, meta = sender_ad.encode_mimp_to_ble_fragments(
            recipient=recipient_ad.node,
            subject=subject,
            intent=intent,
            human_markdown=human_markdown,
            typed_intent=typed_intent,
            max_hops=max_hops,
        )

        # Multi-hop BFS flood with TTL decrement and Bloom-filter deduplication
        delivery_outcome: dict[str, Any] | None = None
        hops_traversed = 0

        for frame in frames:
            queue: list[tuple[str, bytes, int]] = [(sender_addr, frame, 0)]
            visited_for_frame: set[str] = {sender_addr}

            while queue:
                curr_addr, curr_frame, hop_count = queue.pop(0)
                parsed = BitchatBLENodeAdapter.unpack_ble_frame(curr_frame)
                ttl = parsed["ttl"]
                if ttl <= 0:
                    continue

                for neighbor_addr in self.adjacency.get(curr_addr, set()):
                    if neighbor_addr in visited_for_frame:
                        continue
                    visited_for_frame.add(neighbor_addr)
                    neighbor_ad = self.adapters[neighbor_addr]

                    if neighbor_addr == recipient_addr:
                        res = neighbor_ad.ingest_ble_frame(curr_frame, self.peers_by_8b)
                        hops_traversed = max(hops_traversed, hop_count + 1)
                        if res and res.get("status") == "DELIVERED_OVER_BITCHAT_BLE_MESH":
                            delivery_outcome = res
                    elif ttl > 1:
                        # Decrement TTL in binary header and relay to next hop
                        next_hdr = struct.pack(
                            BLE_HEADER_FORMAT,
                            b"BC",
                            2,
                            ttl - 1,
                            parsed["frag_idx"],
                            parsed["frag_total"],
                            parsed["pkt_id"],
                            parsed["dest_id"],
                            parsed["src_id"],
                            bytes.fromhex(parsed["sig64_hex"]),
                        )
                        next_frame = next_hdr + parsed["chunk"]
                        neighbor_ad.relayed_fragments += 1
                        queue.append((neighbor_addr, next_frame, hop_count + 1))

        if delivery_outcome is not None:
            return {
                **delivery_outcome,
                "hops_traversed": hops_traversed,
                "ble_meta": meta,
            }

        # Recipient was out of BLE range -> store in Spray-and-Wait Opportunistic Courier Spool
        neighbors = list(self.adjacency.get(sender_addr, set()))[:copy_budget]
        if not neighbors:
            neighbors = [sender_addr]
        for courier_addr in neighbors:
            self.adapters[courier_addr].courier_spool.append({
                "recipient_addr": recipient_addr,
                "frames": list(frames),
                "meta": meta,
            })
        return {
            "status": "QUEUED_IN_BLE_COURIER_SPOOL",
            "couriers": neighbors,
            "copy_budget": len(neighbors),
            "ble_meta": meta,
        }

    def sync_courier_encounter(self, courier_addr: str, encountered_addr: str) -> list[dict[str, Any]]:
        """
        Triggered when a moving person/drone/phone (`courier_addr`) comes within Bluetooth range
        of `encountered_addr`, flushing any queued Spray-and-Wait BLE packets.
        """
        self.connect_ble_proximity(courier_addr, encountered_addr)
        courier_ad = self.adapters[courier_addr]
        target_ad = self.adapters[encountered_addr]
        delivered: list[dict[str, Any]] = []
        remaining: list[dict[str, Any]] = []

        for item in courier_ad.courier_spool:
            if item["recipient_addr"] == encountered_addr:
                last_res = None
                for fr in item["frames"]:
                    last_res = target_ad.ingest_ble_frame(fr, self.peers_by_8b)
                if last_res:
                    delivered.append(last_res)
            else:
                remaining.append(item)
        courier_ad.courier_spool = remaining
        return delivered
