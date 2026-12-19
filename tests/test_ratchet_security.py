"""State-compromise tests: forward secrecy and post-compromise recovery."""
from __future__ import annotations

import unittest

from postboxd.crypto_hal import schnorr_derive_pubkey
from postboxd.ratchet import DoubleRatchetSession

SHARED = bytes(range(32))
BOB_PRIV = "1f" * 32


def _make_pair() -> tuple[DoubleRatchetSession, DoubleRatchetSession]:
    alice = DoubleRatchetSession.init_as_alice(SHARED, schnorr_derive_pubkey(BOB_PRIV))
    bob = DoubleRatchetSession.init_as_bob(SHARED, BOB_PRIV)
    return alice, bob


class TestStateCompromise(unittest.TestCase):
    def test_compromise_at_t_cannot_read_past_messages(self) -> None:
        alice, bob = _make_pair()
        consumed = []
        for i in range(4):
            envelope = alice.encrypt(f"m{i}".encode())
            self.assertEqual(bob.decrypt(envelope), f"m{i}".encode())
            consumed.append(envelope)
        compromised = DoubleRatchetSession.from_dict(bob.to_dict())
        for envelope in consumed:
            with self.assertRaises(ValueError):
                compromised.decrypt(dict(envelope))

    def test_heals_after_next_dh_ratchet(self) -> None:
        alice, bob = _make_pair()
        self.assertEqual(bob.decrypt(alice.encrypt(b"hello")), b"hello")
        self.assertEqual(alice.decrypt(bob.encrypt(b"hi")), b"hi")

        compromised = DoubleRatchetSession.from_dict(bob.to_dict())

        # Window: the compromise knows Bob's current DH key, so it can follow
        # the very next receiving chain Alice sends on.
        first = alice.encrypt(b"post-compromise 1")
        self.assertEqual(bob.decrypt(first), b"post-compromise 1")
        self.assertEqual(compromised.decrypt(dict(first)), b"post-compromise 1")

        # Bob's reply uses the fresh DH key generated when he received `first`;
        # the compromise does not have it and cannot follow anymore.
        reply = bob.encrypt(b"reply")
        self.assertEqual(alice.decrypt(reply), b"reply")
        with self.assertRaises(ValueError):
            compromised.decrypt(dict(reply))

        healed = alice.encrypt(b"post-compromise 2")
        self.assertEqual(bob.decrypt(healed), b"post-compromise 2")
        with self.assertRaises(ValueError):
            compromised.decrypt(dict(healed))

    def test_compromise_includes_bounded_skipped_keys(self) -> None:
        # Honest caveat: skipped keys retained for out-of-order delivery are
        # part of the state, so a compromise can open those (bounded) messages.
        alice, bob = _make_pair()
        first = alice.encrypt(b"delayed")
        second = alice.encrypt(b"prompt")
        self.assertEqual(bob.decrypt(second), b"prompt")
        self.assertEqual(len(bob.skipped_keys), 1)

        compromised = DoubleRatchetSession.from_dict(bob.to_dict())
        self.assertEqual(compromised.decrypt(dict(first)), b"delayed")
        # The skipped key is single-use; the live session still has its copy.
        with self.assertRaises(ValueError):
            compromised.decrypt(dict(first))
        self.assertEqual(bob.decrypt(dict(first)), b"delayed")

    def test_restored_state_must_be_self_consistent(self) -> None:
        alice, _ = _make_pair()
        state = alice.to_dict()
        with self.assertRaises(ValueError):
            DoubleRatchetSession.from_dict({**state, "dh_pub": "ab" * 32})
        # Counters at the exclusive bound are accepted (exhausted, not invalid).
        restored = DoubleRatchetSession.from_dict({**state, "ns": 2**32})
        with self.assertRaises(ValueError):
            restored.encrypt(b"nope")


if __name__ == "__main__":
    unittest.main()
