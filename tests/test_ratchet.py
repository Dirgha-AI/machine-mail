"""Tests for the pairwise Double Ratchet (postboxd/ratchet.py)."""
from __future__ import annotations

import unittest

from postboxd.crypto_hal import schnorr_derive_pubkey
from postboxd.ratchet import (
    MAX_COUNTER,
    MAX_SKIP,
    MAX_SKIP_STORE,
    DoubleRatchetSession,
)

SHARED = bytes(range(32))
BOB_PRIV = "1f" * 32


def _make_pair(shared: bytes = SHARED) -> tuple[DoubleRatchetSession, DoubleRatchetSession]:
    bob_pub = schnorr_derive_pubkey(BOB_PRIV)
    alice = DoubleRatchetSession.init_as_alice(shared, bob_pub)
    bob = DoubleRatchetSession.init_as_bob(shared, BOB_PRIV)
    return alice, bob


class TestDoubleRatchet(unittest.TestCase):
    def test_conversation_roundtrip_both_directions(self) -> None:
        alice, bob = _make_pair()
        self.assertEqual(bob.decrypt(alice.encrypt(b"hello bob")), b"hello bob")
        self.assertEqual(alice.decrypt(bob.encrypt(b"hello alice")), b"hello alice")
        for i in range(4):
            outbound = f"a->b {i}".encode()
            self.assertEqual(bob.decrypt(alice.encrypt(outbound)), outbound)
            reply = f"b->a {i}".encode()
            self.assertEqual(alice.decrypt(bob.encrypt(reply)), reply)

    def test_bob_cannot_send_before_receiving(self) -> None:
        _, bob = _make_pair()
        with self.assertRaises(ValueError):
            bob.encrypt(b"too early")

    def test_dh_ratchet_advances_after_reply(self) -> None:
        alice, bob = _make_pair()
        first = alice.encrypt(b"one")
        bob_initial_pub = bob.dh_pub
        bob.decrypt(first)
        self.assertNotEqual(bob.dh_pub, bob_initial_pub)  # Bob ratcheted on receive
        alice.decrypt(bob.encrypt(b"reply"))
        second = alice.encrypt(b"two")
        self.assertNotEqual(second["dh"], first["dh"])  # Alice ratcheted on receive
        self.assertEqual(second["pn"], 1)  # previous sending chain length
        self.assertEqual(bob.decrypt(second), b"two")

    def test_out_of_order_delivery_two_before_one(self) -> None:
        alice, bob = _make_pair()
        m1 = alice.encrypt(b"m1")
        m2 = alice.encrypt(b"m2")
        m3 = alice.encrypt(b"m3")
        self.assertEqual(bob.decrypt(m2), b"m2")
        self.assertEqual(bob.decrypt(m1), b"m1")
        self.assertEqual(bob.decrypt(m3), b"m3")

    def test_skipped_key_decryption_across_dh_ratchet(self) -> None:
        alice, bob = _make_pair()
        m1 = alice.encrypt(b"delayed")
        m2 = alice.encrypt(b"prompt")
        self.assertEqual(bob.decrypt(m2), b"prompt")
        # A reply rotates both DH ratchets; the skipped key must still work.
        alice.decrypt(bob.encrypt(b"reply"))
        self.assertEqual(bob.decrypt(m1), b"delayed")

    def test_replay_rejection(self) -> None:
        alice, bob = _make_pair()
        m1 = alice.encrypt(b"once")
        self.assertEqual(bob.decrypt(m1), b"once")
        with self.assertRaises(ValueError):
            bob.decrypt(m1)
        # A skipped key is consumed on first use, so replay of it also fails.
        m2 = alice.encrypt(b"m2")
        m3 = alice.encrypt(b"m3")
        self.assertEqual(bob.decrypt(m3), b"m3")
        self.assertEqual(bob.decrypt(m2), b"m2")
        with self.assertRaises(ValueError):
            bob.decrypt(m2)

    def test_tamper_and_wrong_key_rejection(self) -> None:
        alice, bob = _make_pair()
        m1 = alice.encrypt(b"tamper me")

        bad_ct = dict(m1)
        raw = bytearray(bytes.fromhex(m1["ct"]))
        raw[0] ^= 0x01
        bad_ct["ct"] = raw.hex()
        with self.assertRaises(ValueError):
            bob.decrypt(bad_ct)

        bad_header = dict(m1, n=m1["n"] + 1)
        with self.assertRaises(ValueError):
            bob.decrypt(bad_header)

        bad_mac = dict(m1)
        mac = bytearray(bytes.fromhex(m1["mac"]))
        mac[-1] ^= 0x80
        bad_mac["mac"] = mac.hex()
        with self.assertRaises(ValueError):
            bob.decrypt(bad_mac)

        _, wrong_bob = _make_pair(shared=bytes(range(1, 33)))
        with self.assertRaises(ValueError):
            wrong_bob.decrypt(m1)

        # Failed decrypts are transactional: the genuine envelope still opens.
        self.assertEqual(bob.decrypt(m1), b"tamper me")

    def test_max_skip_bound(self) -> None:
        alice, bob = _make_pair()
        total = MAX_SKIP_STORE + 20
        envelopes = [alice.encrypt(f"m{i}".encode()) for i in range(total)]
        self.assertEqual(bob.decrypt(envelopes[-1]), f"m{total - 1}".encode())
        self.assertEqual(len(bob.skipped_keys), MAX_SKIP_STORE)
        # Oldest skipped keys were evicted...
        with self.assertRaises(ValueError):
            bob.decrypt(envelopes[total - 1 - MAX_SKIP_STORE - 1])
        # ...while the newest MAX_SKIP_STORE are still usable.
        self.assertEqual(bob.decrypt(envelopes[total - 1 - MAX_SKIP_STORE]), b"m19")
        self.assertEqual(bob.decrypt(envelopes[-2]), f"m{total - 2}".encode())

        # A gap larger than MAX_SKIP is rejected outright.
        alice2, bob2 = _make_pair()
        far = alice2.encrypt(b"far")
        far["n"] = MAX_SKIP + 1
        with self.assertRaises(ValueError):
            bob2.decrypt(far)

    def test_exhausted_counter_rejection(self) -> None:
        alice, bob = _make_pair()
        alice.ns = MAX_COUNTER
        with self.assertRaises(ValueError):
            alice.encrypt(b"nope")
        exhausted = {
            "dh": alice.dh_pub,
            "pn": 0,
            "n": MAX_COUNTER,
            "ct": "00",
            "mac": "00" * 32,
        }
        with self.assertRaises(ValueError):
            bob.decrypt(exhausted)


if __name__ == "__main__":
    unittest.main()
