"""Append-only Key Transparency log (RFC 9162 Merkle tree) for did:key -> machine identity bindings.

Every ``bind`` / ``revoke`` operation is appended to a hash-chained, append-only log whose
Merkle root can be published and signed as a checkpoint. A client holding a binding, an
inclusion proof and a trusted checkpoint public key can verify offline that the binding
was committed in a log of a given size and root using nothing but SHA-256 and BIP-340.

Implemented
-----------
* RFC 9162 Merkle hashing: ``leaf_hash(data) = SHA256(0x00 || data)``,
  ``node_hash(l, r) = SHA256(0x01 || l || r)``, ``EMPTY_ROOT = SHA256(b"")``.
* Inclusion proofs (``inclusion_proof``) and offline verification (``verify_inclusion``)
  using the standard Certificate Transparency verification loop.
* Signed checkpoints: BIP-340 Schnorr over SHA-256 of the canonical checkpoint JSON
  *without* ``sig``, plus a prev-hash chain linking each checkpoint to the previous one.
* ``lookup``, ``revoke`` and split-view detection between same-size checkpoints.

Roadmap (NOT implemented here)
------------------------------
* Full RFC 9162 consistency proofs (``SUBPROOF`` / ``PROOF``) that let a client prove a
  newer checkpoint is an append-only extension of an older one without downloading leaves.
* A public witness / gossip service that monitors checkpoints and publishes split views.

Consistency here therefore means: recompute the Merkle root over the published leaves
(``entries_root`` / ``verify_checkpoint_consistency``) and compare it to the checkpoint.
"""

from __future__ import annotations

import json
import time
from typing import Any, Iterable, Sequence

from .crypto_hal import curve_sign, curve_verify, sha256_bytes, sha256_hex

__all__ = [
    "EMPTY_ROOT",
    "LEAF_PREFIX",
    "NODE_PREFIX",
    "KeyTransparencyLog",
    "canonical_checkpoint_json",
    "checkpoint_digest",
    "checkpoint_signing_hash",
    "entries_root",
    "entry_bytes",
    "leaf_hash",
    "node_hash",
    "verify_checkpoint_consistency",
    "verify_inclusion",
]

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


# ---------------------------------------------------------------------------
# 1. RFC 9162 Merkle hashing
# ---------------------------------------------------------------------------


def leaf_hash(data: bytes | str) -> bytes:
    """RFC 9162 leaf hash: SHA256(0x00 || data)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return sha256_bytes(LEAF_PREFIX + bytes(data))


def node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 9162 interior node hash: SHA256(0x01 || left || right)."""
    return sha256_bytes(NODE_PREFIX + bytes(left) + bytes(right))


#: Merkle Tree Hash of the empty list: SHA256(b"").
EMPTY_ROOT = sha256_bytes(b"")


def entry_bytes(entry: dict[str, Any]) -> bytes:
    """Canonical leaf payload for an entry: compact, sorted-key UTF-8 JSON."""
    return json.dumps(
        entry,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _largest_power_of_two_less_than(n: int) -> int:
    """Largest power of two strictly less than n (requires n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


def _mth_from_leaf_hashes(
    leaf_hashes: Sequence[bytes],
    start: int = 0,
    end: int | None = None,
) -> bytes:
    """RFC 9162 MTH over an already-hashed leaf slice ``leaf_hashes[start:end]``."""
    if end is None:
        end = len(leaf_hashes)
    n = end - start
    if n <= 0:
        return EMPTY_ROOT
    if n == 1:
        return leaf_hashes[start]
    k = _largest_power_of_two_less_than(n)
    return node_hash(
        _mth_from_leaf_hashes(leaf_hashes, start, start + k),
        _mth_from_leaf_hashes(leaf_hashes, start + k, end),
    )


def entries_root(entries: Iterable[dict[str, Any]]) -> bytes:
    """Recompute the Merkle root from published entries (consistency check today)."""
    leaf_hashes = [leaf_hash(entry_bytes(e)) for e in entries]
    return _mth_from_leaf_hashes(leaf_hashes)


# ---------------------------------------------------------------------------
# 2. Offline inclusion-proof verification (RFC 9162 section 2.1.3.2)
# ---------------------------------------------------------------------------


def verify_inclusion(
    leaf_bytes: bytes | str,
    index: int,
    tree_size: int,
    proof: Sequence[bytes],
    root: bytes,
) -> bool:
    """Verify an RFC 9162 inclusion proof offline.

    ``leaf_bytes`` is the canonical entry payload (``entry_bytes(entry)``; ``str`` is
    UTF-8 encoded), ``index`` is the entry's zero-based sequence number, ``tree_size``
    is the log size the proof was built for, ``proof`` is the sibling list from
    ``inclusion_proof`` (leaf level first) and ``root`` is the 32-byte Merkle root.
    Never raises; any malformed input returns ``False``.
    """
    try:
        if isinstance(leaf_bytes, str):
            leaf_bytes = leaf_bytes.encode("utf-8")
        if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size <= 0:
            return False
        if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= tree_size:
            return False
        if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
            return False
        root_bytes = bytes(root)
        h = leaf_hash(bytes(leaf_bytes))
        fn = index
        sn = tree_size - 1
        for sibling in proof:
            if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != 32:
                return False
            p = bytes(sibling)
            if sn == 0:
                return False
            if (fn & 1) or (fn == sn):
                h = node_hash(p, h)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                h = node_hash(h, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and h == root_bytes
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 3. Canonical checkpoint encoding
# ---------------------------------------------------------------------------

_CHECKPOINT_FIELDS = ("size", "root_hex", "ts", "prev_checkpoint_sha256")


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_checkpoint_json(ckpt: dict[str, Any]) -> str:
    """Canonical checkpoint JSON *without* ``sig`` (the signed payload)."""
    payload = {k: ckpt.get(k) for k in _CHECKPOINT_FIELDS}
    return _compact_json(payload)


def checkpoint_signing_hash(ckpt: dict[str, Any]) -> str:
    """SHA-256 hex of the canonical checkpoint JSON without ``sig``."""
    return sha256_hex(canonical_checkpoint_json(ckpt))


def checkpoint_digest(ckpt: dict[str, Any]) -> str:
    """SHA-256 hex of the full canonical checkpoint JSON including ``sig``.

    This is the value the next checkpoint stores as ``prev_checkpoint_sha256``.
    """
    return sha256_hex(_compact_json(ckpt))


# ---------------------------------------------------------------------------
# 4. Key Transparency log
# ---------------------------------------------------------------------------


class KeyTransparencyLog:
    """Append-only Merkle log of did:key -> machine identity bindings.

    Entry schema::

        {seq, address, did_key, p256_pub_hex, nostr_pub_hex,
         enclave_profile, ts, op: "bind" | "revoke"}

    Inclusion proofs and signed checkpoints are implemented. Full RFC 9162
    consistency proofs and a public witness are roadmap; consistency here means
    recomputing the root over the published leaves (``entries_root`` /
    ``verify_checkpoint_consistency``).
    """

    def __init__(self, entries: Iterable[dict[str, Any]] | None = None) -> None:
        self.entries: list[dict[str, Any]] = []
        self._leaf_hashes: list[bytes] = []
        self._latest_by_address: dict[str, dict[str, Any]] = {}
        self._checkpoints: list[dict[str, Any]] = []
        if entries is not None:
            for entry in entries:
                self.append(entry)

    # -- basic container protocol ------------------------------------------

    def __len__(self) -> int:
        return len(self.entries)

    @property
    def size(self) -> int:
        return len(self.entries)

    @property
    def checkpoints(self) -> list[dict[str, Any]]:
        return [dict(c) for c in self._checkpoints]

    # -- append / lookup / revoke ------------------------------------------

    def append(self, entry_without_seq: dict[str, Any]) -> dict[str, Any]:
        """Append an entry, assign ``seq = len(entries)`` and update the Merkle tree."""
        if not isinstance(entry_without_seq, dict):
            raise TypeError("entry must be a dict")
        op = entry_without_seq.get("op", "bind")
        if op not in ("bind", "revoke"):
            raise ValueError(f"unsupported op: {op!r}")
        address = entry_without_seq.get("address")
        if not isinstance(address, str) or not address:
            raise ValueError("entry requires a non-empty 'address'")
        ts = entry_without_seq.get("ts")
        if ts is None:
            ts = int(time.time())

        def _text(key: str) -> str:
            value = entry_without_seq.get(key)
            return "" if value is None else str(value)

        entry: dict[str, Any] = {
            "seq": len(self.entries),
            "address": address,
            "did_key": _text("did_key"),
            "p256_pub_hex": _text("p256_pub_hex"),
            "nostr_pub_hex": _text("nostr_pub_hex"),
            "enclave_profile": _text("enclave_profile"),
            "ts": int(ts),
            "op": op,
        }
        self.entries.append(entry)
        self._leaf_hashes.append(leaf_hash(entry_bytes(entry)))
        self._latest_by_address[address] = entry
        return dict(entry)

    def lookup(self, address: str) -> dict[str, Any] | None:
        """Return a copy of the latest entry for ``address`` (bind or revoke), or None."""
        entry = self._latest_by_address.get(address)
        return dict(entry) if entry is not None else None

    def revoke(self, address: str, ts: int | None = None, **fields: Any) -> dict[str, Any]:
        """Append an ``op="revoke"`` entry for ``address``."""
        if not isinstance(address, str) or not address:
            raise ValueError("revoke requires a non-empty 'address'")
        entry: dict[str, Any] = dict(fields)
        entry["address"] = address
        entry["op"] = "revoke"
        if ts is not None:
            entry["ts"] = ts
        return self.append(entry)

    # -- Merkle tree --------------------------------------------------------

    def root(self) -> bytes:
        """Current Merkle Tree Hash as 32 raw bytes (``EMPTY_ROOT`` when empty)."""
        return _mth_from_leaf_hashes(self._leaf_hashes)

    @property
    def root_hex(self) -> str:
        return self.root().hex()

    def inclusion_proof(self, index: int) -> list[bytes]:
        """RFC 9162 PATH for leaf ``index`` (leaf level first)."""
        n = len(self._leaf_hashes)
        if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= n:
            raise IndexError(f"index {index!r} out of range for tree of size {n}")
        return self._path(index, 0, n)

    def _path(self, index: int, start: int, end: int) -> list[bytes]:
        n = end - start
        if n <= 1:
            return []
        k = _largest_power_of_two_less_than(n)
        if index < k:
            return self._path(index, start, start + k) + [
                _mth_from_leaf_hashes(self._leaf_hashes, start + k, end)
            ]
        return self._path(index - k, start + k, end) + [
            _mth_from_leaf_hashes(self._leaf_hashes, start, start + k)
        ]

    @staticmethod
    def verify_inclusion(
        leaf_bytes: bytes | str,
        index: int,
        tree_size: int,
        proof: Sequence[bytes],
        root: bytes,
    ) -> bool:
        return verify_inclusion(leaf_bytes, index, tree_size, proof, root)

    # -- checkpoints --------------------------------------------------------

    def checkpoint(
        self,
        sign_priv_hex: str | None = None,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Create a checkpoint ``{size, root_hex, ts, prev_checkpoint_sha256, sig}``.

        With ``sign_priv_hex`` (secp256k1 secret, e.g. ``HardwareEnclaveHAL._nostr_priv``)
        ``sig`` is the BIP-340 signature over ``checkpoint_signing_hash``. Without it the
        checkpoint is recorded unsigned with ``sig == ""`` and will not verify.
        """
        prev_hash = checkpoint_digest(self._checkpoints[-1]) if self._checkpoints else None
        ckpt: dict[str, Any] = {
            "size": len(self.entries),
            "root_hex": self.root_hex,
            "ts": int(time.time()) if ts is None else int(ts),
            "prev_checkpoint_sha256": prev_hash,
            "sig": "",
        }
        if sign_priv_hex is not None:
            ckpt["sig"] = curve_sign(sign_priv_hex, checkpoint_signing_hash(ckpt), "secp256k1")
        self._checkpoints.append(ckpt)
        return dict(ckpt)

    @staticmethod
    def verify_checkpoint(ckpt: dict[str, Any], pub_hex: str) -> bool:
        """Verify a checkpoint's BIP-340 signature against a 64-hex x-only pubkey."""
        try:
            if not isinstance(ckpt, dict):
                return False
            for key in _CHECKPOINT_FIELDS:
                if key not in ckpt:
                    return False
            sig = ckpt.get("sig")
            if not isinstance(sig, str) or len(sig) != 128:
                return False
            if not isinstance(pub_hex, str) or len(pub_hex) != 64:
                return False
            return curve_verify(pub_hex, checkpoint_signing_hash(ckpt), sig, "secp256k1")
        except Exception:
            return False

    @staticmethod
    def verify_checkpoint_chain(
        checkpoints: Sequence[dict[str, Any]],
        pub_hex: str,
        expected_prev: str | None = None,
    ) -> bool:
        """Verify signatures and prev-hash links for a checkpoint sequence.

        ``expected_prev`` is the digest the first checkpoint must chain to; the default
        ``None`` means the sequence must start at genesis (first checkpoint has no prev).
        """
        prev_hash = expected_prev
        for ckpt in checkpoints:
            if not KeyTransparencyLog.verify_checkpoint(ckpt, pub_hex):
                return False
            if ckpt.get("prev_checkpoint_sha256") != prev_hash:
                return False
            prev_hash = checkpoint_digest(ckpt)
        return True

    # -- split-view detection ----------------------------------------------

    @staticmethod
    def detect_split_view(
        checkpoints: Sequence[dict[str, Any]],
    ) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        """Return conflicting checkpoint pairs (same size, different root).

        Returns ``[]`` when all checkpoints agree. Each conflict is ``(a, b)`` in
        input order with ``a`` appearing before ``b``.
        """
        ckpts = [c for c in checkpoints if isinstance(c, dict)]
        conflicts: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for i in range(len(ckpts)):
            a = ckpts[i]
            size_a = a.get("size")
            if isinstance(size_a, bool) or not isinstance(size_a, int):
                continue
            root_a = str(a.get("root_hex", "")).lower()
            for j in range(i + 1, len(ckpts)):
                b = ckpts[j]
                if b.get("size") != size_a:
                    continue
                if str(b.get("root_hex", "")).lower() != root_a:
                    conflicts.append((a, b))
        return conflicts


def verify_checkpoint_consistency(
    ckpt: dict[str, Any],
    entries: Sequence[dict[str, Any]],
) -> bool:
    """Check a checkpoint against published entries by recomputing the root.

    Current consistency model (compact RFC 9162 consistency proofs are roadmap): the
    caller supplies the published leaves; the root over the first ``ckpt["size"]``
    entries must equal ``ckpt["root_hex"]``. A longer log therefore also proves an
    older checkpoint as long as its prefix is unchanged.
    """
    try:
        if not isinstance(ckpt, dict):
            return False
        size = ckpt.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            return False
        if len(entries) < size:
            return False
        root_hex = str(ckpt.get("root_hex", "")).lower()
        if len(root_hex) != 64:
            return False
        return entries_root(list(entries)[:size]).hex() == root_hex
    except Exception:
        return False
