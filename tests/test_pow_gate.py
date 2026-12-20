"""Hashcash gate tests (ported active_hashcash design) and relay policy hook."""
from __future__ import annotations

import time as _time
import unittest

from postboxd.crypto_hal import HardwareEnclaveHAL, curve_sign
from postboxd.nostr_relay import LocalNostrRelayServer, NostrRelayClient, compute_event_id
from postboxd.pow_gate import HashcashGate, leading_zero_bits, mint_stamp, verify_stamp


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, s: float) -> None:
        self.now += s


class TestHashcashPrimitives(unittest.TestCase):
    def test_leading_zero_bits(self) -> None:
        self.assertEqual(leading_zero_bits(b"\x00\x00\x80"), 16)
        self.assertEqual(leading_zero_bits(b"\x00\x00\x40"), 17)
        self.assertEqual(leading_zero_bits(b"\xff"), 0)
        self.assertEqual(leading_zero_bits(b"\x00"), 8)

    def test_mint_and_verify(self) -> None:
        stamp = mint_stamp("alice@dirgha.mail", 8)
        self.assertTrue(verify_stamp(stamp, resource="alice@dirgha.mail", min_bits=8))
        self.assertFalse(verify_stamp(stamp, resource="bob@dirgha.mail", min_bits=8))
        self.assertFalse(verify_stamp(stamp, resource="alice@dirgha.mail", min_bits=9))
        self.assertFalse(verify_stamp("garbage", resource="alice@dirgha.mail"))

    def test_stale_stamp_rejected(self) -> None:
        stamp = mint_stamp("r", 4, date=1000)
        self.assertFalse(verify_stamp(stamp, resource="r", min_bits=4, now=1000 + 7200))
        self.assertTrue(verify_stamp(stamp, resource="r", min_bits=4, now=1000 + 10))

    def test_invalid_bits(self) -> None:
        with self.assertRaises(ValueError):
            mint_stamp("r", 0)
        with self.assertRaises(ValueError):
            mint_stamp("r", 40)


class TestHashcashGate(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.gate = HashcashGate(base_bits=6, max_bits=12, window_seconds=60, ttl_seconds=300, clock=self.clock)

    def _solve(self, key: str, resource: str) -> str:
        ch = self.gate.issue(key, resource)
        prefix = str(ch["challenge"])
        bits = int(ch["bits"])
        for counter in range(1 << (bits + 4)):
            stamp = f"{prefix}{counter}"
            import hashlib

            if leading_zero_bits(hashlib.sha256(stamp.encode()).digest()) >= bits:
                return stamp
        raise AssertionError("could not solve")

    def test_issue_solve_verify_and_burn(self) -> None:
        stamp = self._solve("ip1", "bob@dirgha.mail")
        self.assertTrue(self.gate.verify_and_spend("ip1", stamp, "bob@dirgha.mail"))
        self.assertFalse(self.gate.verify_and_spend("ip1", stamp, "bob@dirgha.mail"))  # replay

    def test_wrong_resource_rejected(self) -> None:
        stamp = self._solve("ip1", "bob@dirgha.mail")
        self.assertFalse(self.gate.verify_and_spend("ip1", stamp, "carol@dirgha.mail"))

    def test_unissued_stamp_rejected(self) -> None:
        self.assertFalse(self.gate.verify_and_spend("ip1", mint_stamp("bob@dirgha.mail", 6), "bob@dirgha.mail"))

    def test_expired_challenge_rejected(self) -> None:
        stamp = self._solve("ip1", "bob@dirgha.mail")
        self.clock.advance(301)
        self.assertFalse(self.gate.verify_and_spend("ip1", stamp, "bob@dirgha.mail"))

    def test_difficulty_adapts_with_request_rate(self) -> None:
        bits = [self.gate.difficulty_for("ip1") for _ in range(9)]
        self.assertEqual(bits[0], 6)   # 1st request
        self.assertEqual(bits[1], 7)   # 2nd
        self.assertEqual(bits[4], 8)   # 4th-7th
        self.assertEqual(bits[8], 9)   # 8th+
        self.assertLessEqual(max(bits), 12)

    def test_difficulty_decays_after_window(self) -> None:
        for _ in range(8):
            self.gate.difficulty_for("ip1")
        self.clock.advance(61)
        self.assertEqual(self.gate.difficulty_for("ip1"), 6)

    def test_keys_are_independent(self) -> None:
        for _ in range(8):
            self.gate.difficulty_for("ip1")
        self.assertEqual(self.gate.difficulty_for("ip2"), 6)


class TestRelayPolicyHook(unittest.TestCase):
    def test_policy_can_reject_and_accept_events(self) -> None:
        seen: list[str] = []

        def policy(ev: dict) -> tuple[bool, str]:
            seen.append(ev["id"])
            return (True, "") if "allow" in ev["content"] else (False, "no postage")

        relay = LocalNostrRelayServer("127.0.0.1", 0, policy=policy)
        host, port = relay.start()
        try:
            client = NostrRelayClient(host, port)
            hal = HardwareEnclaveHAL(handle="pol", enclave_profile="TPM2.0", org_domain="dirgha.mail")
            ev = {"pubkey": hal.nostr_pub_hex, "created_at": 1_700_000_000, "kind": 1059, "tags": [], "content": "deny"}
            ev["id"] = compute_event_id(ev)
            ev["sig"] = curve_sign(hal._nostr_priv, ev["id"], "secp256k1")
            ok, reason = client.publish_event(ev)
            self.assertFalse(ok)
            self.assertIn("policy", reason)
            ev2 = dict(ev, content="allow")
            ev2["id"] = compute_event_id(ev2)
            ev2["sig"] = curve_sign(hal._nostr_priv, ev2["id"], "secp256k1")
            ok, reason = client.publish_event(ev2)
            self.assertTrue(ok, reason)
            self.assertEqual(len(seen), 2)
        finally:
            relay.stop()


if __name__ == "__main__":
    unittest.main()
