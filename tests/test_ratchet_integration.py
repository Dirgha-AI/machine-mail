"""Integration tests: Double Ratchet-keyed NIP-59 envelopes, persistence and forward secrecy."""
from __future__ import annotations

import base64
import json
import unittest
from typing import Any

from postboxd.crypto_hal import (
    HardwareEnclaveHAL,
    compute_event_id,
    curve_verify,
    nip44_conv_key,
    nip44_decrypt,
    nip44_encrypt,
    schnorr_derive_pubkey,
)
from postboxd.ratchet import (
    MAX_SKIP_STORE,
    STATE_SCHEMA_VERSION,
    DoubleRatchetSession,
)
from postboxd.storage import PostboxStorage

SHARED_SECRET = bytes(range(32))
BOB_RATCHET_PRIV = "1f" * 32


def _make_ratchet_pair() -> tuple[DoubleRatchetSession, DoubleRatchetSession]:
    bob_pub = schnorr_derive_pubkey(BOB_RATCHET_PRIV)
    alice = DoubleRatchetSession.init_as_alice(SHARED_SECRET, bob_pub)
    bob = DoubleRatchetSession.init_as_bob(SHARED_SECRET, BOB_RATCHET_PRIV)
    return alice, bob


class TestRatchetNip59Integration(unittest.TestCase):
    def setUp(self) -> None:
        self.alice_hal = HardwareEnclaveHAL(handle="alice")
        self.bob_hal = HardwareEnclaveHAL(handle="bob")
        self.alice, self.bob = _make_ratchet_pair()

    def _build(
        self,
        hal: HardwareEnclaveHAL,
        recipient_hal: HardwareEnclaveHAL,
        ratchet: DoubleRatchetSession | None = None,
        subject: str = "ratchet",
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        return hal.build_and_wrap_nip59(
            recipient_nostr_pub=recipient_hal.nostr_pub_hex,
            to_address="bob@local.mimp",
            subject=subject,
            intent="test.ratchet",
            human_markdown="body",
            typed_intent={"ok": True},
            thread_id="th-ratchet",
            ratchet=ratchet,
        )

    # -- envelope round trip ------------------------------------------------

    def test_ratcheted_envelope_roundtrip(self) -> None:
        rumor, wrap = self._build(self.alice_hal, self.bob_hal, self.alice)
        self.assertEqual(wrap["kind"], 1059)
        wrap_content = json.loads(wrap["content"])
        self.assertEqual(wrap_content["v"], "2")
        self.assertIn("ratchet", wrap_content)
        self.assertEqual(set(wrap_content["ratchet"]), {"dh", "pn", "n"})

        unwrapped = self.bob_hal.unwrap_nip59(wrap, ratchet=self.bob)
        self.assertEqual(unwrapped["id"], rumor["id"])
        self.assertEqual(unwrapped["kind"], 1401)
        self.assertEqual(json.loads(unwrapped["content"])["human_markdown"], "body")

    def test_ratcheted_nip17_kind14_roundtrip(self) -> None:
        # NIP-17 private DM shape: kind-14 rumor inside seal 13 / gift wrap 1059,
        # keyed by the Double Ratchet instead of the static NIP-44 conversation key.
        rumor, wrap = self.alice_hal.build_and_wrap_nip59(
            recipient_nostr_pub=self.bob_hal.nostr_pub_hex,
            to_address="bob@local.mimp",
            subject="dm",
            intent="chat.dm",
            human_markdown="nip-17 style",
            typed_intent={},
            thread_id="th-dm",
            kind=14,
            extra_tags=[["e", "ab" * 32]],
            ratchet=self.alice,
        )
        self.assertEqual(rumor["kind"], 14)
        self.assertEqual(wrap["kind"], 1059)
        self.assertEqual(wrap["tags"], [["p", self.bob_hal.nostr_pub_hex]])
        # The outer wrap is still a valid NIP-59 event: signature verifies.
        self.assertTrue(
            curve_verify(wrap["pubkey"], wrap["id"], wrap["sig"], "secp256k1")
        )

        unwrapped = self.bob_hal.unwrap_nip59(wrap, ratchet=self.bob)
        self.assertEqual(unwrapped["kind"], 14)
        self.assertEqual(unwrapped["id"], rumor["id"])
        self.assertIn(["e", "ab" * 32], unwrapped["tags"])

        # The NIP-59 event id binds the ratcheted content: a swapped header fails.
        forged = dict(wrap)
        content = json.loads(wrap["content"])
        content["ratchet"] = {**content["ratchet"], "n": content["ratchet"]["n"] + 1}
        forged["content"] = json.dumps(content)
        with self.assertRaises(ValueError):
            self.bob_hal.unwrap_nip59(forged, ratchet=self.bob)

    def test_ratchet_advances_after_reply(self) -> None:
        alice_dh_before = self.alice.dh_pub
        _, wrap1 = self._build(self.alice_hal, self.bob_hal, self.alice)
        header1 = json.loads(wrap1["content"])["ratchet"]
        self.bob_hal.unwrap_nip59(wrap1, ratchet=self.bob)

        _, reply = self._build(self.bob_hal, self.alice_hal, self.bob)
        reply_header = json.loads(reply["content"])["ratchet"]
        self.alice_hal.unwrap_nip59(reply, ratchet=self.alice)
        # Receiving the reply performed a DH ratchet step on Alice's side.
        self.assertNotEqual(self.alice.dh_pub, alice_dh_before)
        self.assertNotEqual(reply_header["dh"], header1["dh"])

        rumor2, wrap2 = self._build(self.alice_hal, self.bob_hal, self.alice)
        header2 = json.loads(wrap2["content"])["ratchet"]
        self.assertNotEqual(header2["dh"], header1["dh"])
        self.assertEqual(self.bob_hal.unwrap_nip59(wrap2, ratchet=self.bob)["id"], rumor2["id"])

    # -- forward secrecy ----------------------------------------------------

    def test_forward_secrecy_old_message_key_cannot_decrypt_later(self) -> None:
        # Establish live chains in both directions first.
        _, wrap = self._build(self.alice_hal, self.bob_hal, self.alice)
        self.bob_hal.unwrap_nip59(wrap, ratchet=self.bob)
        _, reply = self._build(self.bob_hal, self.alice_hal, self.bob)
        self.alice_hal.unwrap_nip59(reply, ratchet=self.alice)

        header, old_key = self.alice.next_sending_key()
        first = {"v": "2", "payload": nip44_encrypt(old_key, b"first"), "ratchet": header}
        self.assertEqual(self.bob.decrypt_content(first), b"first")

        later = self.alice.encrypt_content(b"later")
        with self.assertRaises(ValueError):
            nip44_decrypt(old_key, later["payload"])
        self.assertEqual(self.bob.decrypt_content(later), b"later")

    # -- persistence --------------------------------------------------------

    def test_persistence_save_load_continues_session(self) -> None:
        storage = PostboxStorage(":memory:")
        self.addCleanup(storage.close)
        _, wrap = self._build(self.alice_hal, self.bob_hal, self.alice)
        self.bob_hal.unwrap_nip59(wrap, ratchet=self.bob)

        storage.save_ratchet_session("alice-bob", self.bob.to_dict())
        self.assertIsNone(storage.get_kv("alice-bob"))  # stored under the namespace only
        stored = storage.load_ratchet_session("alice-bob")
        self.assertEqual(stored["v"], STATE_SCHEMA_VERSION)
        restored = DoubleRatchetSession.from_dict(stored)

        rumor2, wrap2 = self._build(self.alice_hal, self.bob_hal, self.alice)
        self.assertEqual(self.bob_hal.unwrap_nip59(wrap2, ratchet=restored)["id"], rumor2["id"])
        self.assertIsNone(storage.load_ratchet_session("missing"))

    def test_persistence_preserves_skipped_keys(self) -> None:
        storage = PostboxStorage(":memory:")
        self.addCleanup(storage.close)
        m1 = self.alice.encrypt_content(b"one")
        m2 = self.alice.encrypt_content(b"two")
        self.assertEqual(self.bob.decrypt_content(m2), b"two")
        self.assertEqual(len(self.bob.skipped_keys), 1)

        storage.save_ratchet_session("peer-1", self.bob.to_dict())
        restored = DoubleRatchetSession.from_dict(storage.load_ratchet_session("peer-1"))
        self.assertEqual(restored.decrypt_content(m1), b"one")

    def test_state_serialization_schema_and_bounds(self) -> None:
        state = self.alice.to_dict()
        self.assertEqual(state["v"], STATE_SCHEMA_VERSION)
        self.assertEqual(DoubleRatchetSession.from_dict(state).to_dict(), state)

        with self.assertRaises(ValueError):
            DoubleRatchetSession.from_dict({**state, "v": 999})
        with self.assertRaises(ValueError):
            DoubleRatchetSession.from_dict({**state, "root_key": "zz" * 32})
        with self.assertRaises(ValueError):
            DoubleRatchetSession.from_dict({**state, "ns": -1})

        one_skipped = {
            **state,
            "skipped_keys": [{"dh": state["dh_pub"], "n": 0, "key": "00" * 32}],
        }
        self.assertEqual(len(DoubleRatchetSession.from_dict(one_skipped).skipped_keys), 1)
        with self.assertRaises(ValueError):
            DoubleRatchetSession.from_dict(one_skipped, max_skipped=0)

        too_many = {
            **state,
            "skipped_keys": [
                {"dh": state["dh_pub"], "n": i, "key": "00" * 32}
                for i in range(MAX_SKIP_STORE + 1)
            ],
        }
        with self.assertRaises(ValueError):
            DoubleRatchetSession.from_dict(too_many)
        with self.assertRaises(ValueError):
            DoubleRatchetSession.from_dict(
                {**state, "skipped_keys": one_skipped["skipped_keys"] * 2}
            )

    # -- tampering ----------------------------------------------------------

    def test_tampered_header_rejected_and_state_restored(self) -> None:
        _, wrap = self._build(self.alice_hal, self.bob_hal, self.alice)
        self.bob_hal.unwrap_nip59(wrap, ratchet=self.bob)

        content = self.alice.encrypt_content(b"authentic")
        bad_dh = json.loads(json.dumps(content))
        bad_dh["ratchet"]["dh"] = "ab" * 32
        with self.assertRaises(ValueError):
            self.bob.decrypt_content(bad_dh)
        bad_n = json.loads(json.dumps(content))
        bad_n["ratchet"]["n"] += 1
        with self.assertRaises(ValueError):
            self.bob.decrypt_content(bad_n)
        # Transactional: failures left the session state intact.
        self.assertEqual(self.bob.decrypt_content(content), b"authentic")

        # The wrap event id/signature also binds the content, so a forged header
        # never reaches the ratchet through unwrap_nip59.
        _, wrap2 = self._build(self.alice_hal, self.bob_hal, self.alice)
        forged = dict(
            wrap2,
            content=json.dumps(
                {"v": "2", "payload": "AAAA", "ratchet": {"dh": "ab" * 32, "pn": 0, "n": 0}}
            ),
        )
        with self.assertRaises(ValueError):
            self.bob_hal.unwrap_nip59(forged, ratchet=self.bob)

    # -- default path unchanged --------------------------------------------

    def test_no_ratchet_path_uses_bare_nip44_content(self) -> None:
        rumor, wrap = self._build(self.alice_hal, self.bob_hal)
        self.assertIsInstance(wrap["content"], str)
        self.assertFalse(wrap["content"].lstrip().startswith("{"))
        self.assertEqual(base64.b64decode(wrap["content"])[0], 2)

        # Middle seal is still keyed by the static NIP-44 conversation key.
        conv = nip44_conv_key(self.bob_hal._nostr_priv, wrap["pubkey"])
        seal = json.loads(nip44_decrypt(conv, wrap["content"]))
        self.assertEqual(seal["id"], compute_event_id(seal))
        self.assertIsInstance(seal["content"], str)
        self.assertFalse(seal["content"].lstrip().startswith("{"))
        self.assertEqual(self.bob_hal.unwrap_nip59(wrap)["id"], rumor["id"])

        # Ratchet-keyed and static contents are not interchangeable.
        _, ratcheted_wrap = self._build(self.alice_hal, self.bob_hal, self.alice)
        with self.assertRaises(ValueError):
            self.bob_hal.unwrap_nip59(ratcheted_wrap)
        with self.assertRaises(ValueError):
            self.bob_hal.unwrap_nip59(wrap, ratchet=self.bob)


if __name__ == "__main__":
    unittest.main()
