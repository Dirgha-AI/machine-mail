"""Relay validation tests: event ids must match content, signatures must verify,
inner MIMP rumours must not be published bare, and oversized frames are dropped."""
from __future__ import annotations

import json
import socket
import unittest

from postboxd.crypto_hal import HardwareEnclaveHAL, curve_sign
from postboxd.nostr_relay import LocalNostrRelayServer, NostrRelayClient, compute_event_id


class TestRelayValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = LocalNostrRelayServer("127.0.0.1", 0)
        self.host, self.port = self.relay.start()
        self.client = NostrRelayClient(self.host, self.port)
        self.hal = HardwareEnclaveHAL(handle="relay-test", enclave_profile="TPM2.0", org_domain="dirgha.mail")

    def tearDown(self) -> None:
        self.relay.stop()

    def _event(self, kind: int = 1059, content: str = "sealed") -> dict:
        tags: list[list[str]] = [["p", "ab" * 32]]
        created_at = 1_700_000_000
        ev = {
            "pubkey": self.hal.nostr_pub_hex,
            "created_at": created_at,
            "kind": kind,
            "tags": tags,
            "content": content,
        }
        ev["id"] = compute_event_id(ev)
        ev["sig"] = curve_sign(self.hal._nostr_priv, ev["id"], "secp256k1")
        return ev

    def test_valid_event_accepted_and_stored(self) -> None:
        ev = self._event()
        ok, reason = self.client.publish_event(ev)
        self.assertTrue(ok, reason)
        stored = self.client.query("s1", {"kinds": [1059]})
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["id"], ev["id"])

    def test_tampered_content_rejected_by_id_check(self) -> None:
        ev = self._event()
        ev["content"] = "tampered"
        ok, reason = self.client.publish_event(ev)
        self.assertFalse(ok)
        self.assertIn("id does not match", reason)

    def test_tampered_signature_rejected(self) -> None:
        ev = self._event()
        ev["sig"] = ("00" if ev["sig"][:2] != "00" else "01") + ev["sig"][2:]
        ok, reason = self.client.publish_event(ev)
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_inner_mimp_rumor_must_be_wrapped(self) -> None:
        ev = self._event(kind=1401)
        ok, reason = self.client.publish_event(ev)
        self.assertFalse(ok)
        self.assertIn("blocked", reason)

    def test_nip17_and_nip59_inner_events_must_be_wrapped(self) -> None:
        for kind in (13, 14, 15):
            with self.subTest(kind=kind):
                ev = self._event(kind=kind)
                ok, reason = self.client.publish_event(ev)
                self.assertFalse(ok)
                self.assertIn("blocked", reason)
                self.assertIn("1059", reason)

    def test_malformed_event_rejected(self) -> None:
        ok, reason = self.client.publish_event({"id": "x", "kind": 1059})
        self.assertFalse(ok)
        self.assertIn("invalid", reason)

    def test_non_hex_and_malformed_tags_rejected(self) -> None:
        bad_hex = self._event()
        bad_hex["id"] = "z" * 64
        bad_hex["sig"] = curve_sign(self.hal._nostr_priv, compute_event_id(bad_hex), "secp256k1")
        ok, reason = self.client.publish_event(bad_hex)
        self.assertFalse(ok)
        self.assertIn("invalid", reason)

        bad_tag = self._event()
        bad_tag["tags"] = [["p", 123]]
        bad_tag["id"] = compute_event_id(bad_tag)
        bad_tag["sig"] = curve_sign(self.hal._nostr_priv, bad_tag["id"], "secp256k1")
        ok, reason = self.client.publish_event(bad_tag)
        self.assertFalse(ok)
        self.assertIn("tag", reason)

        negative = self._event()
        negative["created_at"] = -1
        negative["id"] = compute_event_id(negative)
        negative["sig"] = curve_sign(self.hal._nostr_priv, negative["id"], "secp256k1")
        ok, reason = self.client.publish_event(negative)
        self.assertFalse(ok)
        self.assertIn("invalid", reason)

    def test_standard_nip59_gift_wrap_fixture_accepted(self) -> None:
        import json
        from pathlib import Path

        fixture = json.loads(
            (Path(__file__).resolve().parent / "fixtures" / "nip59_nip17_interop.json").read_text()
        )
        wrap = fixture["nip59_official_example"]["gift_wrap"]
        ok, reason = self.client.publish_event(wrap)
        self.assertTrue(ok, reason)
        stored = self.client.query("s-nip59", {"kinds": [1059]})
        self.assertEqual([e["id"] for e in stored], [wrap["id"]])

    def test_oversized_tcp_frame_is_dropped_without_crash(self) -> None:
        with socket.create_connection((self.host, self.port), timeout=5) as sock:
            sock.sendall(b"[" + b" " * (1_048_576 + 10))
        # relay still serves valid traffic afterwards
        ev = self._event()
        ok, reason = self.client.publish_event(ev)
        self.assertTrue(ok, reason)


if __name__ == "__main__":
    unittest.main()
