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
* RFC 9162 consistency proofs (``consistency_proof``) and offline verification
  (``verify_consistency``): a client holding two tree heads and the proof learns that
  the newer tree is an append-only extension of the older one without downloading leaves.
* Signed checkpoints: BIP-340 Schnorr over SHA-256 of the canonical checkpoint JSON
  *without* ``sig``, plus a prev-hash chain linking each checkpoint to the previous one.
* Witness cosignatures (``Witness`` / ``verify_witnessed_head``): a witness key signs the
  tree head (size + root), refuses unsigned, stale and forked heads, and a verifier
  accepts a head only with a valid cosignature from a configured witness.
* Public log mirror export/import as JSONL (``export_mirror_jsonl`` /
  ``import_mirror_jsonl``) with tamper detection: sequence continuity, header root,
  checkpoint prefix roots and checkpoint chain are all re-verified on import.
* ``lookup``, ``revoke`` and split-view detection between same-size checkpoints.

Consistency can also still be checked by recomputing the Merkle root over the published
leaves (``entries_root`` / ``verify_checkpoint_consistency``), which is what a mirror does.
"""

from __future__ import annotations

import json
import time
from typing import Any, Iterable, Sequence

from .crypto_hal import curve_sign, curve_verify, derive_pub, sha256_bytes, sha256_hex

__all__ = [
    "EMPTY_ROOT",
    "LEAF_PREFIX",
    "MIRROR_FORMAT",
    "MIRROR_VERSION",
    "NODE_PREFIX",
    "KeyTransparencyLog",
    "MirrorIntegrityError",
    "Witness",
    "WitnessError",
    "canonical_checkpoint_json",
    "checkpoint_digest",
    "checkpoint_signing_hash",
    "entries_root",
    "entry_bytes",
    "export_mirror_jsonl",
    "import_mirror_jsonl",
    "leaf_hash",
    "node_hash",
    "verify_checkpoint_consistency",
    "verify_consistency",
    "verify_inclusion",
    "verify_witness_cosignature",
    "verify_witnessed_head",
    "witness_signing_hash",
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
# 2b. Offline consistency-proof verification (RFC 9162 section 2.1.4.2)
# ---------------------------------------------------------------------------


def verify_consistency(
    old_size: int,
    old_root: bytes,
    new_size: int,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify an RFC 9162 consistency proof offline.

    Proves that the tree of ``new_size`` leaves is an append-only extension of the
    tree of ``old_size`` leaves: the first ``old_size`` leaves are unchanged.
    ``proof`` is the sibling list from ``KeyTransparencyLog.consistency_proof``.
    An empty tree is consistent with everything (RFC 9162 section 2.1.4.2), and
    identical sizes are consistent only when the roots match and the proof is empty.
    Never raises; any malformed input returns ``False``.
    """
    try:
        for value, name in ((old_size, "old_size"), (new_size, "new_size")):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return False
        if not isinstance(old_root, (bytes, bytearray)) or len(old_root) != 32:
            return False
        if not isinstance(new_root, (bytes, bytearray)) or len(new_root) != 32:
            return False
        old_root_b = bytes(old_root)
        new_root_b = bytes(new_root)
        siblings: list[bytes] = []
        for item in proof:
            if not isinstance(item, (bytes, bytearray)) or len(item) != 32:
                return False
            siblings.append(bytes(item))

        if old_size == 0:
            return True
        if old_size == new_size:
            return old_root_b == new_root_b and not siblings
        if old_size > new_size:
            return False

        first_node = old_size - 1
        last_node = new_size - 1
        while first_node & 1:
            first_node >>= 1
            last_node >>= 1

        if first_node == 0:
            # old_size is a power of two: the old root seeds both computations.
            first_hash = second_hash = old_root_b
        else:
            if not siblings:
                return False
            first_hash = second_hash = siblings.pop(0)

        for sibling in siblings:
            if last_node == 0:
                return False
            if (first_node & 1) or first_node == last_node:
                first_hash = node_hash(sibling, first_hash)
                second_hash = node_hash(sibling, second_hash)
                while first_node != 0 and not (first_node & 1):
                    first_node >>= 1
                    last_node >>= 1
            else:
                second_hash = node_hash(second_hash, sibling)
            first_node >>= 1
            last_node >>= 1

        return last_node == 0 and first_hash == old_root_b and second_hash == new_root_b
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

    plus an optional ``pgp_fingerprint`` (uppercase hex, no separators) when the
    entry also binds an OpenPGP/Autocrypt key to the address; it is included only
    when supplied so existing logs keep their exact entry shape.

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
        pgp_fingerprint = entry_without_seq.get("pgp_fingerprint")
        if pgp_fingerprint:
            entry["pgp_fingerprint"] = "".join(str(pgp_fingerprint).split()).replace(":", "").upper()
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

    def consistency_proof(self, old_size: int) -> list[bytes]:
        """RFC 9162 PROOF for the current tree as an extension of ``old_size`` leaves.

        Returns the sibling hashes (bottom-up) that ``verify_consistency`` needs to
        check that the first ``old_size`` leaves are unchanged. Empty when
        ``old_size`` is 0 (the empty tree is trivially a prefix) or equals the
        current size (nothing was appended).
        """
        n = len(self._leaf_hashes)
        if isinstance(old_size, bool) or not isinstance(old_size, int) or not 0 <= old_size <= n:
            raise ValueError(f"old_size {old_size!r} out of range for tree of size {n}")
        if old_size in (0, n):
            return []
        return self._subproof(old_size, 0, n, True)

    def _subproof(self, m: int, start: int, end: int, complete: bool) -> list[bytes]:
        """RFC 9162 SUBPROOF(m, D[start:end], complete)."""
        n = end - start
        if m == n:
            return [] if complete else [_mth_from_leaf_hashes(self._leaf_hashes, start, end)]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return self._subproof(m, start, start + k, complete) + [
                _mth_from_leaf_hashes(self._leaf_hashes, start + k, end)
            ]
        return self._subproof(m - k, start + k, end, False) + [
            _mth_from_leaf_hashes(self._leaf_hashes, start, start + k)
        ]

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

    The caller supplies the published leaves; the root over the first
    ``ckpt["size"]`` entries must equal ``ckpt["root_hex"]``. A longer log therefore
    also proves an older checkpoint as long as its prefix is unchanged. This is the
    mirror/auditor check; a client that only holds two heads uses the compact
    ``verify_consistency`` proof instead.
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


# ---------------------------------------------------------------------------
# 5. Witness cosignatures (tree-head pinning)
# ---------------------------------------------------------------------------
# A witness is an independent party that cosigns a tree head (size + root) it has
# seen, so a client that trusts a witness key refuses logos that show it a
# different history. This is the RFC 9162 witness model without the gossip
# network: a local mock witness with explicit accept/reject rules, no networking.

#: Domain separation for witness signatures: never the same message as a log
#: checkpoint signature or a leaf hash.
WITNESS_DOMAIN = b"mimp-witness-v1"

_WITNESS_HEAD_FIELDS = ("size", "root_hex")


class WitnessError(ValueError):
    """Raised when a witness refuses to cosign a head (unsigned, stale or forked)."""


def _valid_tree_head(head: Any) -> bool:
    if not isinstance(head, dict):
        return False
    size = head.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        return False
    root_hex = head.get("root_hex")
    if not isinstance(root_hex, str) or len(root_hex) != 64:
        return False
    try:
        bytes.fromhex(root_hex)
    except ValueError:
        return False
    return True


def witness_signing_hash(head: dict[str, Any]) -> str:
    """SHA-256 hex over a domain-separated canonical tree head (size + root).

    The witness signs the head itself, not the log checkpoint's timestamp,
    previous-hash link or log signature: it attests "this log had this root at
    this size", which is exactly what a fork contradicts.
    """
    if not _valid_tree_head(head):
        raise ValueError("witness head needs an integer size and a 64-hex root_hex")
    payload = f"{head['size']}:{str(head['root_hex']).lower()}"
    return sha256_hex(WITNESS_DOMAIN + b":" + payload.encode("ascii"))


class Witness:
    """In-memory mock witness with a key, a name and its last cosigned head.

    ``cosign`` implements the policy a real witness would enforce:
      * refuse an unsigned/invalid log checkpoint (only cosign what the log signed),
      * refuse a head older than the last cosigned one (rollback / staleness),
      * refuse a head with the same size but a different root (fork / split view).
    A newer head is accepted; callers that need the append-only proof verify
    ``verify_consistency`` between the two heads separately.
    """

    def __init__(self, name: str, priv_hex: str) -> None:
        if not isinstance(priv_hex, str) or not priv_hex:
            raise ValueError("witness needs a secp256k1 private key hex")
        self.name = str(name)
        self._priv_hex = priv_hex
        self.pub_hex = derive_pub(priv_hex, "secp256k1")
        self.last_head: dict[str, Any] | None = None

    def cosign(self, ckpt: dict[str, Any], log_pub_hex: str, now: int | None = None) -> dict[str, Any]:
        """Cosign a signed log checkpoint; raises WitnessError when refusing."""
        if not KeyTransparencyLog.verify_checkpoint(ckpt, log_pub_hex):
            raise WitnessError("refusing to cosign an unsigned or invalid log checkpoint")
        if not _valid_tree_head(ckpt):
            raise WitnessError("refusing to cosign a malformed tree head")
        head = {"size": ckpt["size"], "root_hex": str(ckpt["root_hex"]).lower()}
        if self.last_head is not None:
            if head["size"] < self.last_head["size"]:
                raise WitnessError(
                    f"stale tree head: size {head['size']} is older than the last cosigned "
                    f"head {self.last_head['size']}"
                )
            if head["size"] == self.last_head["size"] and head["root_hex"] != self.last_head["root_hex"]:
                raise WitnessError(
                    f"forked tree head: size {head['size']} has a different root than the "
                    "last cosigned head"
                )
        cosig = {
            "witness": self.name,
            "pub_hex": self.pub_hex,
            "size": head["size"],
            "root_hex": head["root_hex"],
            "ts": int(time.time()) if now is None else int(now),
            "sig": curve_sign(self._priv_hex, witness_signing_hash(head), "secp256k1"),
        }
        self.last_head = head
        return cosig


def verify_witness_cosignature(
    cosig: dict[str, Any],
    head: dict[str, Any],
    witness_pub_hex: str,
) -> bool:
    """Verify a witness cosignature over ``head`` for ``witness_pub_hex``."""
    try:
        if not isinstance(cosig, dict) or not _valid_tree_head(head):
            return False
        if str(cosig.get("root_hex", "")).lower() != str(head["root_hex"]).lower():
            return False
        if cosig.get("size") != head["size"]:
            return False
        if cosig.get("pub_hex") != witness_pub_hex:
            return False
        sig = cosig.get("sig")
        if not isinstance(sig, str) or len(sig) != 128:
            return False
        return curve_verify(witness_pub_hex, witness_signing_hash(head), sig, "secp256k1")
    except Exception:
        return False


def verify_witnessed_head(
    ckpt: dict[str, Any],
    log_pub_hex: str,
    cosignatures: Sequence[dict[str, Any]],
    witness_pub_hexes: Sequence[str],
    *,
    previous: dict[str, Any] | None = None,
    max_age_seconds: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Decide whether a checkpoint is a fresh, non-forked, witnessed head.

    Returns a display-friendly verdict::

        {"state": "verified" | "stale" | "failed",
         "ok": bool, "reasons": [...], "witnesses": [...],
         "size": int | None, "root_hex": str | None}

    Rejections: ``unsigned_log_head`` (missing/invalid log signature),
    ``no_valid_witness_cosignature`` (unsigned head), ``stale_head`` (older than
    ``previous``), ``forked_head`` (same size as ``previous``, different root) and
    ``expired_head`` (cosignature older than ``max_age_seconds``).
    """
    reasons: list[str] = []
    accepted: list[str] = []
    if not KeyTransparencyLog.verify_checkpoint(ckpt, log_pub_hex):
        reasons.append("unsigned_log_head")
    size = ckpt.get("size") if isinstance(ckpt, dict) else None
    root_hex = str(ckpt.get("root_hex", "")).lower() if isinstance(ckpt, dict) else None
    if previous is not None:
        prev_size = previous.get("size")
        if isinstance(prev_size, int) and isinstance(size, int):
            if size < prev_size:
                reasons.append("stale_head")
            elif size == prev_size and root_hex != str(previous.get("root_hex", "")).lower():
                reasons.append("forked_head")
    now_ts = int(time.time()) if now is None else int(now)
    for cosig in cosignatures or []:
        for pub in witness_pub_hexes or []:
            if not verify_witness_cosignature(cosig, ckpt, pub):
                continue
            if max_age_seconds is not None:
                ts = cosig.get("ts")
                if not isinstance(ts, int) or now_ts - ts > int(max_age_seconds) or ts - now_ts > 60:
                    continue
            if cosig.get("witness") not in accepted:
                accepted.append(str(cosig.get("witness")))
            break
    if not accepted:
        reasons.append("no_valid_witness_cosignature")
        if max_age_seconds is not None and cosignatures:
            reasons.append("expired_head")
    state = "verified" if not reasons else (
        "stale" if {"stale_head", "expired_head"} & set(reasons) else "failed"
    )
    return {
        "state": state,
        "ok": not reasons,
        "reasons": reasons,
        "witnesses": accepted,
        "size": size,
        "root_hex": root_hex,
    }


# ---------------------------------------------------------------------------
# 6. Public log mirror: JSONL export / import with tamper detection
# ---------------------------------------------------------------------------
# A mirror is a plain-text copy of the log anyone can host: one JSON object per
# line. The header pins size + root, so any edited, reordered, dropped or
# injected entry is caught on import by recomputing the Merkle root. Checkpoint
# records, when present, are checked against the entry prefix and against each
# other's prev-hash chain.

MIRROR_FORMAT = "mimp-kt-mirror"
MIRROR_VERSION = 1


class MirrorIntegrityError(ValueError):
    """Raised when a mirror is malformed, truncated or tampered with."""


def _mirror_line(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def export_mirror_jsonl(log: KeyTransparencyLog, *, include_checkpoints: bool = True) -> str:
    """Serialise a log to JSONL: header, one line per entry, then checkpoints."""
    if not isinstance(log, KeyTransparencyLog):
        raise TypeError("export_mirror_jsonl() expects a KeyTransparencyLog")
    lines = [
        {
            "type": "header",
            "format": MIRROR_FORMAT,
            "version": MIRROR_VERSION,
            "size": log.size,
            "root_hex": log.root_hex,
        }
    ]
    lines.extend({"type": "entry", "entry": entry} for entry in log.entries)
    if include_checkpoints:
        lines.extend({"type": "checkpoint", "checkpoint": ckpt} for ckpt in log.checkpoints)
    return "\n".join(_mirror_line(line) for line in lines) + "\n"


def import_mirror_jsonl(
    text: str,
    *,
    expected_root_hex: str | None = None,
    log_pub_hex: str | None = None,
    max_entries: int | None = None,
) -> dict[str, Any]:
    """Parse and verify a JSONL mirror; raises MirrorIntegrityError on any tamper.

    Verification performed:
      * exactly one header, first, with the supported format/version;
      * entry ``seq`` values are contiguous from 0 (catches reorder/duplication);
      * the Merkle root recomputed from the entries equals the header root
        (catches any edited, dropped or injected entry) and ``expected_root_hex``;
      * the header size equals the number of entries (catches truncation);
      * every checkpoint's root matches its entry prefix and the checkpoint
        prev-hash chain links (catches checkpoint edits);
      * when ``log_pub_hex`` is given, every checkpoint's log signature verifies.

    Returns ``{"log", "entries", "checkpoints", "size", "root_hex"}``.
    """
    if not isinstance(text, str):
        raise TypeError("import_mirror_jsonl() expects str")
    header: dict[str, Any] | None = None
    entries: list[dict[str, Any]] = []
    checkpoints: list[dict[str, Any]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise MirrorIntegrityError(f"line {lineno}: invalid JSON: {exc}") from exc
        if not isinstance(record, dict):
            raise MirrorIntegrityError(f"line {lineno}: record is not a JSON object")
        kind = record.get("type")
        if kind == "header":
            if header is not None or entries or checkpoints:
                raise MirrorIntegrityError(f"line {lineno}: header must be the first record")
            if record.get("format") != MIRROR_FORMAT:
                raise MirrorIntegrityError(f"line {lineno}: unknown mirror format {record.get('format')!r}")
            if record.get("version") != MIRROR_VERSION:
                raise MirrorIntegrityError(f"line {lineno}: unsupported mirror version {record.get('version')!r}")
            header = record
        elif kind == "entry":
            entry = record.get("entry")
            if not isinstance(entry, dict):
                raise MirrorIntegrityError(f"line {lineno}: entry record without an entry object")
            if entry.get("seq") != len(entries):
                raise MirrorIntegrityError(
                    f"line {lineno}: entry seq {entry.get('seq')!r} out of order "
                    f"(expected {len(entries)})"
                )
            entries.append(entry)
            if max_entries is not None and len(entries) > int(max_entries):
                raise MirrorIntegrityError(f"line {lineno}: mirror exceeds max_entries={max_entries}")
        elif kind == "checkpoint":
            ckpt = record.get("checkpoint")
            if not isinstance(ckpt, dict):
                raise MirrorIntegrityError(f"line {lineno}: checkpoint record without a checkpoint object")
            checkpoints.append(ckpt)
        else:
            raise MirrorIntegrityError(f"line {lineno}: unknown record type {kind!r}")
    if header is None:
        raise MirrorIntegrityError("missing mirror header")

    log = KeyTransparencyLog(entries)
    # Entries must already be canonical: a tampered mirror could otherwise smuggle
    # in extra JSON fields that the log normalisation silently drops, leaving the
    # recomputed root unchanged.
    for index, (raw_entry, canonical_entry) in enumerate(zip(entries, log.entries)):
        if raw_entry != canonical_entry:
            raise MirrorIntegrityError(f"entry {index} is not canonical (extra or missing fields)")
    root_hex = log.root_hex
    if header.get("size") != log.size:
        raise MirrorIntegrityError(
            f"mirror size mismatch: header says {header.get('size')!r}, entries give {log.size}"
        )
    if str(header.get("root_hex", "")).lower() != root_hex:
        raise MirrorIntegrityError("mirror root mismatch: entries do not reproduce the header root")
    if expected_root_hex is not None and root_hex != str(expected_root_hex).lower():
        raise MirrorIntegrityError("mirror root does not match the expected checkpoint root")

    prev: dict[str, Any] | None = None
    for index, ckpt in enumerate(checkpoints):
        if not verify_checkpoint_consistency(ckpt, entries):
            raise MirrorIntegrityError(f"checkpoint {index} does not match the mirrored entries")
        if prev is not None and ckpt.get("prev_checkpoint_sha256") != checkpoint_digest(prev):
            raise MirrorIntegrityError(f"checkpoint {index} does not chain to the previous checkpoint")
        if log_pub_hex is not None and not KeyTransparencyLog.verify_checkpoint(ckpt, log_pub_hex):
            raise MirrorIntegrityError(f"checkpoint {index} has an invalid log signature")
        prev = ckpt

    return {
        "log": log,
        "entries": entries,
        "checkpoints": checkpoints,
        "size": log.size,
        "root_hex": root_hex,
    }
