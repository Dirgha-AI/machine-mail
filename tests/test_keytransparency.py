"""Tests for the RFC 9162 Key Transparency log (postboxd.keytransparency)."""
from __future__ import annotations

import copy
import hashlib
import json
import unittest

from postboxd.crypto_hal import HardwareEnclaveHAL, curve_verify, derive_pub, sha256_hex
from postboxd.keytransparency import (
    EMPTY_ROOT,
    KeyTransparencyLog,
    MirrorIntegrityError,
    Witness,
    WitnessError,
    canonical_checkpoint_json,
    checkpoint_digest,
    entries_root,
    entry_bytes,
    export_mirror_jsonl,
    import_mirror_jsonl,
    leaf_hash,
    node_hash,
    verify_checkpoint_consistency,
    verify_consistency,
    verify_inclusion,
    verify_witness_cosignature,
    verify_witnessed_head,
)


def _make_entry(i: int) -> dict:
    return {
        "address": f"worker{i}@lab.mimp",
        "did_key": f"did:key:zQ3sh-test-{i}",
        "p256_pub_hex": f"02{i:064x}",
        "nostr_pub_hex": sha256_hex(f"nostr-{i}"),
        "enclave_profile": "TPM2.0",
        "ts": 1_700_000_000 + i,
        "op": "bind",
    }


def _flip(data: bytes, pos: int = 0) -> bytes:
    out = bytearray(data)
    out[pos] ^= 0x01
    return bytes(out)


class TestMerkleHashing(unittest.TestCase):
    def test_empty_root_is_sha256_of_empty(self) -> None:
        self.assertEqual(EMPTY_ROOT, hashlib.sha256(b"").digest())
        log = KeyTransparencyLog()
        self.assertEqual(log.root(), EMPTY_ROOT)
        self.assertEqual(log.root_hex, EMPTY_ROOT.hex())
        self.assertEqual(log.root(), entries_root([]))
        self.assertEqual(len(log), 0)
        self.assertEqual(log.size, 0)
        with self.assertRaises(IndexError):
            log.inclusion_proof(0)

    def test_leaf_and_node_hash_domains(self) -> None:
        data = b"hello"
        self.assertEqual(leaf_hash(data), hashlib.sha256(b"\x00" + data).digest())
        self.assertEqual(leaf_hash("hello"), leaf_hash(b"hello"))
        left, right = b"\x11" * 32, b"\x22" * 32
        self.assertEqual(node_hash(left, right), hashlib.sha256(b"\x01" + left + right).digest())
        # Domain separation: a leaf hash is never a plain SHA-256 or an interior node hash.
        self.assertNotEqual(leaf_hash(data), hashlib.sha256(data).digest())
        self.assertNotEqual(leaf_hash(left + right), node_hash(left, right))

    def test_mth_matches_rfc9162_recursion_for_small_tree(self) -> None:
        log = KeyTransparencyLog()
        for i in range(3):
            log.append(_make_entry(i))
        l0, l1, l2 = (leaf_hash(entry_bytes(e)) for e in log.entries)
        expected = node_hash(node_hash(l0, l1), l2)  # k = 2 for n = 3
        self.assertEqual(log.root(), expected)
        self.assertEqual(entries_root(log.entries), expected)

    def test_root_changes_on_append(self) -> None:
        log = KeyTransparencyLog()
        seen = {log.root()}
        for i in range(10):
            entry = log.append(_make_entry(i))
            self.assertEqual(entry["seq"], i)
            root = log.root()
            self.assertEqual(len(root), 32)
            self.assertNotIn(root, seen)
            seen.add(root)
            self.assertEqual(log.root_hex, root.hex())
        self.assertEqual(len(seen), 11)
        self.assertEqual(log.root(), entries_root(log.entries))


class TestInclusionProofs(unittest.TestCase):
    def test_inclusion_proofs_verify_for_sizes_1_to_17(self) -> None:
        for n in range(1, 18):
            log = KeyTransparencyLog()
            for i in range(n):
                log.append(_make_entry(i))
            root = log.root()
            self.assertEqual(root, entries_root(log.entries))
            for idx in range(n):
                leaf = entry_bytes(log.entries[idx])
                proof = log.inclusion_proof(idx)
                self.assertTrue(
                    verify_inclusion(leaf, idx, n, proof, root),
                    f"valid proof failed for size={n} index={idx}",
                )
                self.assertTrue(
                    KeyTransparencyLog.verify_inclusion(leaf, idx, n, proof, root),
                    f"staticmethod proof failed for size={n} index={idx}",
                )

    def test_tampering_fails_for_sizes_1_to_17(self) -> None:
        for n in range(1, 18):
            log = KeyTransparencyLog()
            for i in range(n):
                log.append(_make_entry(i))
            root = log.root()
            for idx in range(n):
                leaf = entry_bytes(log.entries[idx])
                proof = log.inclusion_proof(idx)
                self.assertTrue(verify_inclusion(leaf, idx, n, proof, root))
                tag = f"size={n} index={idx}"

                # 1. tampered leaf payload
                bad_leaf = _flip(leaf, 0)
                self.assertFalse(verify_inclusion(bad_leaf, idx, n, proof, root), f"leaf {tag}")
                # 2. tampered index (different in-range index, or out-of-range for n == 1)
                bad_index = (idx + 1) % n if n > 1 else 1
                self.assertFalse(verify_inclusion(leaf, bad_index, n, proof, root), f"index {tag}")
                self.assertFalse(verify_inclusion(leaf, -1, n, proof, root), f"neg index {tag}")
                # 3. tampered proof: corrupted sibling, truncated, extended
                if proof:
                    corrupted = list(proof)
                    corrupted[0] = _flip(corrupted[0])
                    self.assertFalse(verify_inclusion(leaf, idx, n, corrupted, root), f"proof-flip {tag}")
                    self.assertFalse(verify_inclusion(leaf, idx, n, proof[:-1], root), f"proof-short {tag}")
                extended = list(proof) + [node_hash(b"x", b"y")]
                self.assertFalse(verify_inclusion(leaf, idx, n, extended, root), f"proof-long {tag}")
                # 4. tampered root
                bad_root = _flip(root)
                self.assertFalse(verify_inclusion(leaf, idx, n, proof, bad_root), f"root {tag}")
                # 5. invalid tree size
                self.assertFalse(verify_inclusion(leaf, idx, 0, proof, root), f"zero size {tag}")

    def test_inclusion_proof_rejects_bad_arguments(self) -> None:
        log = KeyTransparencyLog()
        log.append(_make_entry(0))
        with self.assertRaises(IndexError):
            log.inclusion_proof(1)
        with self.assertRaises(IndexError):
            log.inclusion_proof(-1)
        leaf = entry_bytes(log.entries[0])
        self.assertFalse(verify_inclusion(leaf, 0, 1, [], b"short"))
        self.assertFalse(verify_inclusion(leaf, 0, 1, [b"short"], log.root()))

    def test_single_leaf_proof_is_empty_and_self_verifying(self) -> None:
        log = KeyTransparencyLog()
        log.append(_make_entry(0))
        proof = log.inclusion_proof(0)
        self.assertEqual(proof, [])
        self.assertEqual(log.root(), leaf_hash(entry_bytes(log.entries[0])))
        self.assertTrue(verify_inclusion(entry_bytes(log.entries[0]), 0, 1, proof, log.root()))


class TestLookupRevoke(unittest.TestCase):
    def test_lookup_and_revoke(self) -> None:
        log = KeyTransparencyLog()
        self.assertIsNone(log.lookup("worker0@lab.mimp"))

        e0 = log.append(_make_entry(0))
        addr = e0["address"]
        self.assertEqual(e0["seq"], 0)
        self.assertEqual(e0["op"], "bind")
        self.assertEqual(log.lookup(addr), e0)
        other_entry = log.append(_make_entry(1))
        other_addr = other_entry["address"]

        # Key rotation: a newer bind wins.
        e1 = log.append(
            {
                "address": addr,
                "did_key": "did:key:zQ3sh-rotated",
                "p256_pub_hex": "02" + "ab" * 32,
                "nostr_pub_hex": "cd" * 32,
                "enclave_profile": "SecureEnclave",
                "ts": 1_700_000_100,
                "op": "bind",
            }
        )
        self.assertEqual(e1["seq"], 2)
        self.assertEqual(log.lookup(addr)["seq"], 2)
        self.assertEqual(log.lookup(addr)["did_key"], "did:key:zQ3sh-rotated")

        rev = log.revoke(addr, ts=1_700_000_200)
        self.assertEqual(rev["op"], "revoke")
        self.assertEqual(rev["seq"], 3)
        self.assertEqual(rev["address"], addr)
        self.assertEqual(rev["ts"], 1_700_000_200)
        self.assertEqual(log.lookup(addr), rev)
        self.assertEqual(log.lookup(addr)["op"], "revoke")

        # The revoke entry is committed in the Merkle tree like any other op.
        idx = rev["seq"]
        self.assertTrue(
            verify_inclusion(entry_bytes(rev), idx, log.size, log.inclusion_proof(idx), log.root())
        )
        # Unknown and unrelated addresses are unaffected.
        self.assertIsNone(log.lookup("nobody@lab.mimp"))
        self.assertEqual(log.lookup(other_addr), other_entry)
        self.assertEqual(log.lookup(other_addr)["op"], "bind")
        # lookup returns a copy; mutating it cannot corrupt the log.
        got = log.lookup(addr)
        got["op"] = "bind"
        self.assertEqual(log.lookup(addr)["op"], "revoke")

    def test_append_validation_and_defaults(self) -> None:
        log = KeyTransparencyLog()
        with self.assertRaises(ValueError):
            log.append({"address": "a@lab.mimp", "op": "delete"})
        with self.assertRaises(ValueError):
            log.append({"op": "bind"})
        with self.assertRaises(TypeError):
            log.append("not-a-dict")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            log.revoke("")
        # seq supplied by the caller is overwritten with len(entries); missing fields default.
        e0 = log.append({"seq": 99, "address": "a@lab.mimp", "ts": 123})
        self.assertEqual(e0["seq"], 0)
        self.assertEqual(e0["op"], "bind")
        self.assertEqual(e0["did_key"], "")
        self.assertEqual(e0["p256_pub_hex"], "")
        self.assertEqual(e0["nostr_pub_hex"], "")
        self.assertEqual(e0["enclave_profile"], "")
        self.assertEqual(e0["ts"], 123)
        self.assertEqual(
            set(e0.keys()),
            {"seq", "address", "did_key", "p256_pub_hex", "nostr_pub_hex", "enclave_profile", "ts", "op"},
        )
        self.assertEqual(len(log.entries), 1)

    def test_replay_from_entries_reproduces_root(self) -> None:
        log = KeyTransparencyLog()
        for i in range(6):
            log.append(_make_entry(i))
        log.revoke("worker2@lab.mimp", ts=1_700_000_500)
        replayed = KeyTransparencyLog(copy.deepcopy(log.entries))
        self.assertEqual(replayed.root(), log.root())
        self.assertEqual(replayed.entries, log.entries)


class TestCheckpoints(unittest.TestCase):
    def _hal(self, handle: str) -> HardwareEnclaveHAL:
        return HardwareEnclaveHAL(handle=handle, enclave_profile="TPM2.0", org_domain="lab.mimp")

    def test_checkpoint_signing_and_verification_with_hal_secp256k1(self) -> None:
        hal = self._hal("kt-witness")
        log = KeyTransparencyLog()
        for i in range(5):
            log.append(_make_entry(i))
        ckpt = log.checkpoint(sign_priv_hex=hal._nostr_priv)
        self.assertEqual(ckpt["size"], 5)
        self.assertEqual(ckpt["root_hex"], log.root_hex)
        self.assertIsNone(ckpt["prev_checkpoint_sha256"])
        self.assertEqual(len(ckpt["sig"]), 128)
        self.assertTrue(KeyTransparencyLog.verify_checkpoint(ckpt, hal.nostr_pub_hex))

        # Signature is BIP-340 over sha256 of canonical checkpoint JSON without sig.
        payload = {k: ckpt[k] for k in ("size", "root_hex", "ts", "prev_checkpoint_sha256")}
        expected_canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(canonical_checkpoint_json(ckpt), expected_canon)
        signing_hash = sha256_hex(expected_canon)
        self.assertTrue(curve_verify(hal.nostr_pub_hex, signing_hash, ckpt["sig"], "secp256k1"))
        self.assertEqual(
            derive_pub(hal._nostr_priv, "secp256k1"),
            hal.nostr_pub_hex,
        )

        # Wrong public key is rejected.
        other = self._hal("other-witness")
        self.assertFalse(KeyTransparencyLog.verify_checkpoint(ckpt, other.nostr_pub_hex))
        # Malformed inputs never raise.
        self.assertFalse(KeyTransparencyLog.verify_checkpoint(ckpt, "zz"))  # type: ignore[arg-type]
        self.assertFalse(KeyTransparencyLog.verify_checkpoint("not-a-dict", hal.nostr_pub_hex))  # type: ignore[arg-type]

    def test_tampered_checkpoint_rejected(self) -> None:
        hal = self._hal("kt-witness")
        log = KeyTransparencyLog()
        log.append(_make_entry(0))
        log.append(_make_entry(1))
        ckpt = log.checkpoint(sign_priv_hex=hal._nostr_priv)
        self.assertTrue(KeyTransparencyLog.verify_checkpoint(ckpt, hal.nostr_pub_hex))

        tampers: list[dict] = []
        t = dict(ckpt)
        t["size"] = 3
        tampers.append(t)
        t = dict(ckpt)
        t["root_hex"] = _flip(bytes.fromhex(ckpt["root_hex"])).hex()
        tampers.append(t)
        t = dict(ckpt)
        t["ts"] = ckpt["ts"] + 1
        tampers.append(t)
        t = dict(ckpt)
        t["prev_checkpoint_sha256"] = "00" * 32
        tampers.append(t)
        t = dict(ckpt)
        t["sig"] = _flip(bytes.fromhex(ckpt["sig"])).hex()
        tampers.append(t)
        t = dict(ckpt)
        t["sig"] = ""
        tampers.append(t)
        tampers.append({k: v for k, v in ckpt.items() if k != "sig"})
        tampers.append({k: v for k, v in ckpt.items() if k != "root_hex"})
        for i, bad in enumerate(tampers):
            self.assertFalse(
                KeyTransparencyLog.verify_checkpoint(bad, hal.nostr_pub_hex),
                f"tamper case {i} was accepted",
            )

        # Unsigned checkpoints are recorded but never verify.
        unsigned = log.checkpoint()
        self.assertEqual(unsigned["sig"], "")
        self.assertFalse(KeyTransparencyLog.verify_checkpoint(unsigned, hal.nostr_pub_hex))

    def test_checkpoint_chain_links_prev_hash(self) -> None:
        hal = self._hal("kt-witness")
        log = KeyTransparencyLog()
        c0 = log.checkpoint(sign_priv_hex=hal._nostr_priv)
        self.assertIsNone(c0["prev_checkpoint_sha256"])
        self.assertEqual(c0["size"], 0)
        self.assertEqual(c0["root_hex"], EMPTY_ROOT.hex())

        log.append(_make_entry(0))
        c1 = log.checkpoint(sign_priv_hex=hal._nostr_priv)
        log.append(_make_entry(1))
        log.append(_make_entry(2))
        c2 = log.checkpoint(sign_priv_hex=hal._nostr_priv)

        self.assertEqual([c0["size"], c1["size"], c2["size"]], [0, 1, 3])
        self.assertEqual(c1["prev_checkpoint_sha256"], checkpoint_digest(c0))
        self.assertEqual(c2["prev_checkpoint_sha256"], checkpoint_digest(c1))
        # Independent recomputation: digest is sha256 of full signed checkpoint JSON.
        full = json.dumps(c0, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(c1["prev_checkpoint_sha256"], hashlib.sha256(full.encode("utf-8")).hexdigest())

        self.assertTrue(KeyTransparencyLog.verify_checkpoint_chain([c0, c1, c2], hal.nostr_pub_hex))
        # Dropping, reordering or re-signing with another key breaks the chain.
        self.assertFalse(KeyTransparencyLog.verify_checkpoint_chain([c0, c2], hal.nostr_pub_hex))
        self.assertFalse(KeyTransparencyLog.verify_checkpoint_chain([c1, c0], hal.nostr_pub_hex))
        other = self._hal("other-witness")
        self.assertFalse(KeyTransparencyLog.verify_checkpoint_chain([c0, c1, c2], other.nostr_pub_hex))
        # Resuming from a known earlier digest works.
        self.assertTrue(
            KeyTransparencyLog.verify_checkpoint_chain(
                [c1, c2], hal.nostr_pub_hex, expected_prev=checkpoint_digest(c0)
            )
        )

    def test_consistency_by_recomputing_root_over_published_leaves(self) -> None:
        log = KeyTransparencyLog()
        for i in range(6):
            log.append(_make_entry(i))
        old = log.checkpoint()
        for i in range(6, 10):
            log.append(_make_entry(i))
        new = log.checkpoint()

        self.assertTrue(verify_checkpoint_consistency(old, log.entries))
        self.assertTrue(verify_checkpoint_consistency(new, log.entries))
        # Older checkpoint still matches the prefix of the longer published log.
        self.assertTrue(verify_checkpoint_consistency(old, log.entries[: old["size"]]))
        # A tampered published leaf breaks consistency with both checkpoints.
        bad_entries = copy.deepcopy(log.entries)
        bad_entries[2]["did_key"] = "did:key:zQ3sh-evil"
        self.assertFalse(verify_checkpoint_consistency(new, bad_entries))
        self.assertFalse(verify_checkpoint_consistency(old, bad_entries))
        # A truncated log cannot satisfy a larger checkpoint.
        self.assertFalse(verify_checkpoint_consistency(new, log.entries[:5]))


class TestSplitView(unittest.TestCase):
    def _hal(self) -> HardwareEnclaveHAL:
        return HardwareEnclaveHAL(handle="kt-witness", enclave_profile="TPM2.0", org_domain="lab.mimp")

    def test_detect_split_view(self) -> None:
        hal = self._hal()
        log_a = KeyTransparencyLog()
        log_b = KeyTransparencyLog()
        for i in range(4):
            log_a.append(_make_entry(i))
            log_b.append(_make_entry(i))
        a1 = log_a.checkpoint(sign_priv_hex=hal._nostr_priv)
        b1 = log_b.checkpoint(sign_priv_hex=hal._nostr_priv)
        self.assertEqual(a1["size"], b1["size"])
        self.assertEqual(a1["root_hex"], b1["root_hex"])
        self.assertEqual(KeyTransparencyLog.detect_split_view([a1, b1]), [])

        # The logs diverge at the next entry: same size, different root.
        log_a.append(_make_entry(4))
        log_b.append(
            {
                "address": "evil@lab.mimp",
                "did_key": "did:key:zQ3sh-evil",
                "op": "bind",
                "ts": 1_700_000_999,
            }
        )
        a2 = log_a.checkpoint(sign_priv_hex=hal._nostr_priv)
        b2 = log_b.checkpoint(sign_priv_hex=hal._nostr_priv)
        self.assertEqual(a2["size"], b2["size"])
        self.assertNotEqual(a2["root_hex"], b2["root_hex"])

        conflicts = KeyTransparencyLog.detect_split_view([a1, a2, b1, b2])
        self.assertEqual(conflicts, [(a2, b2)])
        # Works via an instance too.
        self.assertEqual(log_a.detect_split_view([a1, a2, b1, b2]), [(a2, b2)])
        # Each individual log's chain is internally consistent.
        self.assertEqual(KeyTransparencyLog.detect_split_view([a1, a2]), [])
        self.assertEqual(KeyTransparencyLog.detect_split_view([b1, b2]), [])
        self.assertEqual(KeyTransparencyLog.detect_split_view([]), [])
        # Signatures on both conflicting checkpoints are valid; the conflict is the root.
        self.assertTrue(KeyTransparencyLog.verify_checkpoint(a2, hal.nostr_pub_hex))
        self.assertTrue(KeyTransparencyLog.verify_checkpoint(b2, hal.nostr_pub_hex))
        self.assertTrue(KeyTransparencyLog.verify_checkpoint_chain([a1, a2], hal.nostr_pub_hex))
        self.assertTrue(KeyTransparencyLog.verify_checkpoint_chain([b1, b2], hal.nostr_pub_hex))


class TestConsistencyProofs(unittest.TestCase):
    @staticmethod
    def _log(n: int) -> KeyTransparencyLog:
        log = KeyTransparencyLog()
        for i in range(n):
            log.append(_make_entry(i))
        return log

    def test_every_prefix_verifies_for_small_trees(self) -> None:
        for n in range(1, 18):
            new = self._log(n)
            for m in range(0, n + 1):
                old = self._log(m)
                proof = new.consistency_proof(m)
                self.assertTrue(
                    verify_consistency(m, old.root(), n, new.root(), proof),
                    f"valid proof failed for old={m} new={n}",
                )

    def test_empty_and_equal_size_edges(self) -> None:
        log = self._log(4)
        self.assertEqual(log.consistency_proof(0), [])
        self.assertEqual(log.consistency_proof(4), [])
        # The empty tree is consistent with any root (RFC 9162).
        self.assertTrue(verify_consistency(0, EMPTY_ROOT, 4, log.root(), []))
        self.assertTrue(verify_consistency(0, b"\x00" * 32, 4, log.root(), []))
        # Same size: consistent only with the same root and an empty proof.
        self.assertTrue(verify_consistency(4, log.root(), 4, log.root(), []))
        self.assertFalse(verify_consistency(4, _flip(log.root()), 4, log.root(), []))
        self.assertFalse(verify_consistency(4, log.root(), 4, log.root(), [b"\x11" * 32]))

    def test_tampered_proofs_and_roots_rejected(self) -> None:
        old = self._log(6)
        new = self._log(11)
        proof = new.consistency_proof(6)
        self.assertTrue(verify_consistency(6, old.root(), 11, new.root(), proof))
        for i in range(len(proof)):
            bad = list(proof)
            bad[i] = _flip(bad[i])
            self.assertFalse(verify_consistency(6, old.root(), 11, new.root(), bad), f"sibling {i}")
        self.assertFalse(verify_consistency(6, old.root(), 11, new.root(), proof[:-1]))
        self.assertFalse(verify_consistency(6, old.root(), 11, new.root(), proof + [b"\x22" * 32]))
        self.assertFalse(verify_consistency(6, _flip(old.root()), 11, new.root(), proof))
        self.assertFalse(verify_consistency(6, old.root(), 11, _flip(new.root()), proof))
        self.assertFalse(verify_consistency(11, new.root(), 6, old.root(), proof))
        self.assertFalse(verify_consistency(-1, old.root(), 11, new.root(), proof))
        self.assertFalse(verify_consistency(6, b"short", 11, new.root(), proof))
        self.assertFalse(verify_consistency(6, old.root(), 11, new.root(), [b"short"]))

    def test_forked_tree_does_not_prove_consistency(self) -> None:
        honest = self._log(8)
        forked = KeyTransparencyLog()
        for i in range(8):
            forked.append(_make_entry(i) if i != 3 else {**_make_entry(i), "did_key": "did:key:zQ3sh-evil"})
        proof = forked.consistency_proof(5)
        self.assertFalse(verify_consistency(5, honest.root(), 8, honest.root(), proof))
        self.assertTrue(verify_consistency(5, forked.entries and KeyTransparencyLog(forked.entries[:5]).root(), 8, forked.root(), proof))

    def test_out_of_range(self) -> None:
        log = self._log(3)
        for bad in (-1, 4, True, "2"):
            with self.assertRaises(ValueError):
                log.consistency_proof(bad)  # type: ignore[arg-type]


class TestWitness(unittest.TestCase):
    def _hal(self, handle: str = "log") -> HardwareEnclaveHAL:
        return HardwareEnclaveHAL(handle=handle, enclave_profile="TPM2.0", org_domain="lab.mimp")

    def _setup(self, n: int = 4):
        log_hal = self._hal("log")
        wit_hal = self._hal("witness")
        log = KeyTransparencyLog()
        for i in range(n):
            log.append(_make_entry(i))
        ckpt = log.checkpoint(sign_priv_hex=log_hal._nostr_priv)
        witness = Witness("witness-1", wit_hal._nostr_priv)
        return log, log_hal, ckpt, witness

    def test_cosign_and_verify(self) -> None:
        log, log_hal, ckpt, witness = self._setup()
        cosig = witness.cosign(ckpt, log_hal.nostr_pub_hex, now=1_700_000_000)
        self.assertEqual(cosig["size"], ckpt["size"])
        self.assertEqual(cosig["root_hex"], ckpt["root_hex"].lower())
        self.assertEqual(cosig["witness"], "witness-1")
        self.assertTrue(verify_witness_cosignature(cosig, ckpt, witness.pub_hex))
        # Wrong witness key, tampered head, tampered signature.
        other = Witness("witness-2", HardwareEnclaveHAL(handle="w2", enclave_profile="TPM2.0", org_domain="lab.mimp")._nostr_priv)
        self.assertFalse(verify_witness_cosignature(cosig, ckpt, other.pub_hex))
        self.assertFalse(verify_witness_cosignature(cosig, {**ckpt, "root_hex": _flip(log.root()).hex()}, witness.pub_hex))
        self.assertFalse(verify_witness_cosignature({**cosig, "sig": _flip(bytes.fromhex(cosig["sig"])).hex()}, ckpt, witness.pub_hex))

        verdict = verify_witnessed_head(ckpt, log_hal.nostr_pub_hex, [cosig], [witness.pub_hex])
        self.assertEqual(verdict["state"], "verified")
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["witnesses"], ["witness-1"])
        # Unsigned head / no cosignature.
        unsigned_verdict = verify_witnessed_head(log.checkpoint(), log_hal.nostr_pub_hex, [], [witness.pub_hex])
        self.assertEqual(unsigned_verdict["state"], "failed")
        self.assertIn("unsigned_log_head", unsigned_verdict["reasons"])
        self.assertIn("no_valid_witness_cosignature", unsigned_verdict["reasons"])
        self.assertEqual(
            verify_witnessed_head(ckpt, log_hal.nostr_pub_hex, [], [witness.pub_hex])["reasons"],
            ["no_valid_witness_cosignature"],
        )

    def test_refuses_unsigned_stale_and_forked_heads(self) -> None:
        log, log_hal, ckpt, witness = self._setup(4)
        with self.assertRaises(WitnessError):
            witness.cosign(log.checkpoint(), log_hal.nostr_pub_hex)  # unsigned
        witness.cosign(ckpt, log_hal.nostr_pub_hex)
        # Grow, cosign the newer head, then a smaller head is stale.
        log.append(_make_entry(4))
        newer = log.checkpoint(sign_priv_hex=log_hal._nostr_priv)
        witness.cosign(newer, log_hal.nostr_pub_hex)
        older = KeyTransparencyLog(log.entries[:2]).checkpoint(sign_priv_hex=log_hal._nostr_priv)
        with self.assertRaises(WitnessError) as ctx:
            witness.cosign(older, log_hal.nostr_pub_hex)
        self.assertIn("stale", str(ctx.exception))
        # Same size as the last cosigned head, different root: a fork.
        forked = KeyTransparencyLog()
        for i in range(5):
            forked.append({**_make_entry(i), "did_key": f"did:key:zQ3sh-fork-{i}"})
        fork_head = forked.checkpoint(sign_priv_hex=log_hal._nostr_priv)
        self.assertEqual(fork_head["size"], witness.last_head["size"])
        self.assertNotEqual(fork_head["root_hex"], witness.last_head["root_hex"])
        with self.assertRaises(WitnessError) as ctx:
            witness.cosign(fork_head, log_hal.nostr_pub_hex)
        self.assertIn("forked", str(ctx.exception))
        # Re-cosigning the exact head is idempotent, not a fork.
        again = witness.cosign(newer, log_hal.nostr_pub_hex)
        self.assertTrue(verify_witness_cosignature(again, newer, witness.pub_hex))

    def test_witnessed_head_flags_stale_fork_and_expiry(self) -> None:
        log, log_hal, ckpt, witness = self._setup(3)
        cosig = witness.cosign(ckpt, log_hal.nostr_pub_hex, now=1_000)
        previous = {"size": ckpt["size"] + 1, "root_hex": ckpt["root_hex"]}
        stale = verify_witnessed_head(ckpt, log_hal.nostr_pub_hex, [cosig], [witness.pub_hex], previous=previous)
        self.assertEqual(stale["state"], "stale")
        self.assertIn("stale_head", stale["reasons"])
        forked_prev = {"size": ckpt["size"], "root_hex": _flip(log.root()).hex()}
        forked = verify_witnessed_head(ckpt, log_hal.nostr_pub_hex, [cosig], [witness.pub_hex], previous=forked_prev)
        self.assertEqual(forked["state"], "failed")
        self.assertIn("forked_head", forked["reasons"])
        expired = verify_witnessed_head(
            ckpt, log_hal.nostr_pub_hex, [cosig], [witness.pub_hex], max_age_seconds=60, now=2_000
        )
        self.assertEqual(expired["state"], "stale")
        self.assertIn("expired_head", expired["reasons"])


class TestMirror(unittest.TestCase):
    def _hal(self) -> HardwareEnclaveHAL:
        return HardwareEnclaveHAL(handle="log", enclave_profile="TPM2.0", org_domain="lab.mimp")

    def _log(self, n: int = 5, checkpoints: int = 2) -> tuple[KeyTransparencyLog, HardwareEnclaveHAL]:
        hal = self._hal()
        log = KeyTransparencyLog()
        for i in range(n):
            log.append({**_make_entry(i), "pgp_fingerprint": f"ab{i:02d}"})
            if i == 2:
                for _ in range(checkpoints):
                    log.checkpoint(sign_priv_hex=hal._nostr_priv, ts=1_700_000_000 + i)
        log.checkpoint(sign_priv_hex=hal._nostr_priv, ts=1_700_000_100)
        return log, hal

    def test_round_trip(self) -> None:
        log, hal = self._log()
        text = export_mirror_jsonl(log)
        lines = [json.loads(line) for line in text.splitlines()]
        self.assertEqual(lines[0]["type"], "header")
        self.assertEqual(lines[0]["size"], log.size)
        self.assertEqual(lines[0]["root_hex"], log.root_hex)
        self.assertEqual(sum(1 for line in lines if line["type"] == "entry"), log.size)
        self.assertEqual(sum(1 for line in lines if line["type"] == "checkpoint"), len(log.checkpoints))

        imported = import_mirror_jsonl(text, log_pub_hex=hal.nostr_pub_hex)
        self.assertEqual(imported["size"], log.size)
        self.assertEqual(imported["root_hex"], log.root_hex)
        self.assertEqual(imported["entries"], log.entries)
        self.assertEqual(imported["checkpoints"], log.checkpoints)
        self.assertEqual(imported["log"].root(), log.root())
        self.assertEqual(imported["log"].lookup("worker2@lab.mimp")["pgp_fingerprint"], "AB02")
        # Without checkpoints the header still pins the root.
        self.assertEqual(import_mirror_jsonl(export_mirror_jsonl(log, include_checkpoints=False))["size"], log.size)

    def test_tampered_entry_detected(self) -> None:
        log, _ = self._log()
        text = export_mirror_jsonl(log)
        self.assertIn('"worker2@lab.mimp"', text)
        tampered = text.replace('"worker2@lab.mimp"', '"evil@lab.mimp"')
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl(tampered)
        # Extra fields are dropped by log normalisation, so they are rejected explicitly.
        lines = text.splitlines()
        record = json.loads(lines[2])
        record["entry"]["smuggled"] = "payload"
        lines[2] = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self.assertRaises(MirrorIntegrityError) as ctx:
            import_mirror_jsonl("\n".join(lines))
        self.assertIn("not canonical", str(ctx.exception))

    def test_truncated_or_extended_detected(self) -> None:
        log, _ = self._log()
        lines = export_mirror_jsonl(log).splitlines()
        entry_indexes = [i for i, line in enumerate(lines) if '"type":"entry"' in line]
        truncated = "\n".join(lines[: entry_indexes[-1]]) + "\n"
        with self.assertRaises(MirrorIntegrityError) as ctx:
            import_mirror_jsonl(truncated)
        self.assertIn("size mismatch", str(ctx.exception))
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl(export_mirror_jsonl(log), expected_root_hex="00" * 32)

    def test_reordered_or_duplicated_entries_detected(self) -> None:
        log, _ = self._log()
        lines = export_mirror_jsonl(log).splitlines()
        entry_indexes = [i for i, line in enumerate(lines) if '"type":"entry"' in line]
        swapped = list(lines)
        a, b = entry_indexes[1], entry_indexes[2]
        swapped[a], swapped[b] = swapped[b], swapped[a]
        with self.assertRaises(MirrorIntegrityError) as ctx:
            import_mirror_jsonl("\n".join(swapped))
        self.assertIn("out of order", str(ctx.exception))
        duplicated = list(lines)
        duplicated.insert(entry_indexes[2], lines[entry_indexes[1]])
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl("\n".join(duplicated))

    def test_tampered_checkpoint_detected(self) -> None:
        log, hal = self._log()
        lines = export_mirror_jsonl(log).splitlines()
        ckpt_index = next(i for i, line in enumerate(lines) if '"type":"checkpoint"' in line)
        record = json.loads(lines[ckpt_index])
        record["checkpoint"]["root_hex"] = _flip(bytes.fromhex(record["checkpoint"]["root_hex"])).hex()
        lines[ckpt_index] = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl("\n".join(lines))

        # Tampered prev-hash breaks the chain even with a valid signature.
        lines = export_mirror_jsonl(log).splitlines()
        second_index = [i for i, line in enumerate(lines) if '"type":"checkpoint"' in line][1]
        record = json.loads(lines[second_index])
        record["checkpoint"]["prev_checkpoint_sha256"] = "00" * 32
        lines[second_index] = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl("\n".join(lines))
        # A bad signature is caught when the log public key is supplied.
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl("\n".join(lines), log_pub_hex=hal.nostr_pub_hex)

    def test_malformed_mirror_rejected(self) -> None:
        with self.assertRaises(TypeError):
            import_mirror_jsonl(b"not text")  # type: ignore[arg-type]
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl("")
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl('{"type":"entry","entry":{"seq":0}}\n')
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl('{"type":"header","format":"other","version":1}\n')
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl('not json\n')
        with self.assertRaises(MirrorIntegrityError):
            import_mirror_jsonl('{"type":"mystery"}\n')
        with self.assertRaises(TypeError):
            export_mirror_jsonl("not a log")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
