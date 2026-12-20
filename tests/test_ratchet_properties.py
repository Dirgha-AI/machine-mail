"""Property tests for the pairwise Double Ratchet (no key reuse, FS, bounds)."""
from __future__ import annotations

import random
import unittest
from collections import Counter
from unittest import mock

import postboxd.ratchet as ratchet_module
from postboxd.crypto_hal import schnorr_derive_pubkey
from postboxd.ratchet import (
    MAX_SKIP,
    MAX_SKIP_STORE,
    DoubleRatchetSession,
)

SHARED = bytes(range(32))
BOB_PRIV = "1f" * 32


def _make_pair() -> tuple[DoubleRatchetSession, DoubleRatchetSession]:
    alice = DoubleRatchetSession.init_as_alice(SHARED, schnorr_derive_pubkey(BOB_PRIV))
    bob = DoubleRatchetSession.init_as_bob(SHARED, BOB_PRIV)
    return alice, bob


def _establish(alice: DoubleRatchetSession, bob: DoubleRatchetSession) -> None:
    """One message each way so both sending chains exist and both DH ratchets ran."""
    assert bob.decrypt(alice.encrypt(b"hello")) == b"hello"
    assert alice.decrypt(bob.encrypt(b"hi")) == b"hi"


class TestRatchetProperties(unittest.TestCase):
    def test_no_chain_key_or_message_key_reuse(self) -> None:
        records: list[tuple[bytes, bytes, bytes]] = []
        original = ratchet_module._kdf_ck

        def recording(chain_key: bytes) -> tuple[bytes, bytes]:
            next_ck, message_key = original(chain_key)
            records.append((chain_key, next_ck, message_key))
            return next_ck, message_key

        alice, bob = _make_pair()
        with mock.patch.object(ratchet_module, "_kdf_ck", side_effect=recording):
            _establish(alice, bob)
            for i in range(12):
                assert bob.decrypt(alice.encrypt(f"a{i}".encode())) == f"a{i}".encode()
                assert alice.decrypt(bob.encrypt(f"b{i}".encode())) == f"b{i}".encode()

        self.assertEqual(len(records), 52)  # 26 messages x (send chain + receive chain)
        # Each chain step is computed twice by construction: once by the sender
        # and once by the receiver, from the same chain key. Any count above 2
        # would be genuine key reuse.
        for label, values in (
            ("chain key input", [r[0] for r in records]),
            ("chain key output", [r[1] for r in records]),
            ("message key", [r[2] for r in records]),
        ):
            counts = Counter(values)
            self.assertEqual(len(counts), 26, label)
            self.assertTrue(all(count == 2 for count in counts.values()), label)

    def test_randomized_out_of_order_delivery(self) -> None:
        rng = random.Random(0xC0FFEE)
        alice, bob = _make_pair()
        _establish(alice, bob)
        for round_no in range(3):
            outbound = {
                f"a{round_no}-{i}".encode(): alice.encrypt(f"a{round_no}-{i}".encode())
                for i in range(8)
            }
            order = list(outbound)
            rng.shuffle(order)
            for plaintext in order:
                self.assertEqual(bob.decrypt(outbound[plaintext]), plaintext)
            replies = {
                f"b{round_no}-{i}".encode(): bob.encrypt(f"b{round_no}-{i}".encode())
                for i in range(8)
            }
            order = list(replies)
            rng.shuffle(order)
            for plaintext in order:
                self.assertEqual(alice.decrypt(replies[plaintext]), plaintext)

    def test_forward_secrecy_consumed_envelopes_never_reopen(self) -> None:
        alice, bob = _make_pair()
        _establish(alice, bob)
        consumed: list[dict] = []
        for i in range(6):
            envelope = alice.encrypt(f"m{i}".encode())
            self.assertEqual(bob.decrypt(envelope), f"m{i}".encode())
            consumed.append(envelope)
            for old in consumed:
                with self.assertRaises(ValueError):
                    bob.decrypt(dict(old))

    def test_serialization_roundtrip_at_random_points(self) -> None:
        rng = random.Random(7)
        alice, bob = _make_pair()
        _establish(alice, bob)
        for i in range(10):
            envelope = alice.encrypt(f"m{i}".encode())
            if rng.random() < 0.5:
                bob = DoubleRatchetSession.from_dict(bob.to_dict())
            self.assertEqual(bob.decrypt(envelope), f"m{i}".encode())
            if rng.random() < 0.5:
                alice = DoubleRatchetSession.from_dict(alice.to_dict())
            self.assertEqual(alice.decrypt(bob.encrypt(b"ack")), b"ack")

    def test_skip_bound_is_inclusive_at_max_skip(self) -> None:
        alice, bob = _make_pair()
        envelopes = [alice.encrypt(f"m{i}".encode()) for i in range(MAX_SKIP + 1)]
        # A gap of exactly MAX_SKIP is accepted...
        self.assertEqual(bob.decrypt(envelopes[MAX_SKIP]), f"m{MAX_SKIP}".encode())
        self.assertEqual(len(bob.skipped_keys), MAX_SKIP_STORE)
        # ...one more is rejected outright on a fresh session.
        _, fresh_bob = _make_pair()
        with self.assertRaises(ValueError):
            fresh_bob.decrypt(dict(envelopes[0], n=MAX_SKIP + 1))

    def test_skipped_key_store_keeps_newest_and_evicts_oldest(self) -> None:
        alice, bob = _make_pair()
        envelopes = [alice.encrypt(f"m{i}".encode()) for i in range(MAX_SKIP_STORE + 3)]
        self.assertEqual(bob.decrypt(envelopes[-1]), f"m{MAX_SKIP_STORE + 2}".encode())
        self.assertEqual(len(bob.skipped_keys), MAX_SKIP_STORE)
        with self.assertRaises(ValueError):
            bob.decrypt(envelopes[0])
        for i in range(MAX_SKIP_STORE + 1, 1, -1):
            self.assertEqual(bob.decrypt(envelopes[i]), f"m{i}".encode())


if __name__ == "__main__":
    unittest.main()
