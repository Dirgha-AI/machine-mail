"""NIP-01 canonical event id tests.

NIP-01 requires the event id to be the sha256 of the UTF-8 JSON serialization of
``[0, pubkey, created_at, kind, tags, content]`` with compact separators
(``,`` and ``:``) and non-ASCII characters left verbatim (``ensure_ascii=False``).
The legacy form used ``json.dumps`` defaults (``", "`` / ``": "`` and ASCII
escapes); the relay still accepts it for pre-existing data but flags it.
"""
from __future__ import annotations

import hashlib
import json
import unittest

from postboxd import nostr_relay
from postboxd.crypto_hal import (
    HardwareEnclaveHAL,
    aead_decrypt_key,
    canonical_event_json,
    compute_event_id,
    curve_sign,
    nip44_conv_key,
    nip44_decrypt,
)
from postboxd.nostr_relay import LocalNostrRelayServer, NostrRelayClient, legacy_event_json
from postboxd.teams import PostboxNode, ServerlessOrgMesh

# ---------------------------------------------------------------------------
# Pinned regression vectors. The ids were computed independently of the code
# under test with hashlib.sha256 over
#   json.dumps([0, pubkey, created_at, kind, tags, content],
#              separators=(",", ":"), ensure_ascii=False)
# and the legacy ids over plain json.dumps(...) defaults.
# ---------------------------------------------------------------------------
_VECTOR_PUB = "f7234bd4c1394dda46d09f35bd384dd30cc552ad5541990f98844fb06676e9ca"
_VECTOR_EVENT = {
    "pubkey": _VECTOR_PUB,
    "created_at": 1700000000,
    "kind": 1,
    "tags": [
        ["e", "5c83da77af1dec6d7289834998ad7aafbd9e2191396d75ec3cc27f5a77226f36", "wss://nostr.example.com"],
        ["p", _VECTOR_PUB],
        ["alt", "reply"],
    ],
    "content": 'hello: world, "quoted" \\ slash\nline two\ttab',
}
_VECTOR_ID = "4f5e71ca7ff393f37a0a2bf9ab592f0db900f4e7ce07f747df0a11012a6d160b"
_VECTOR_LEGACY_ID = "6d4cdc2a684a8ce4e6da568152fc5e4c548f912904faefc05d67097bf2d9c21f"

_UNICODE_EVENT = {
    "pubkey": _VECTOR_PUB,
    "created_at": 1700000001,
    "kind": 1059,
    "tags": [["p", _VECTOR_PUB]],
    "content": "héllo ☃ 世界",
}
_UNICODE_ID = "02c8f8817a82a9f0bb88adc7f166abe06a72c8f0a080ac02024ca4a05a82ad67"
_UNICODE_LEGACY_ID = "82b65c7dce857fa03e3536e84a736f6631de38f4f76913a2f00cf10fb2992225"


def _legacy_id(ev: dict) -> str:
    return hashlib.sha256(legacy_event_json(ev).encode("utf-8")).hexdigest()


class TestCanonicalSerialization(unittest.TestCase):
    def test_pinned_vector_id(self) -> None:
        """Known vector: canonical JSON with escapes yields the pinned sha256."""
        self.assertEqual(compute_event_id(_VECTOR_EVENT), _VECTOR_ID)
        self.assertEqual(_legacy_id(_VECTOR_EVENT), _VECTOR_LEGACY_ID)

    def test_compact_separators_and_key_order(self) -> None:
        ev = {"pubkey": "ab" * 32, "created_at": 7, "kind": 1, "tags": [["p", "cd" * 32]], "content": "hi"}
        self.assertEqual(
            canonical_event_json(ev),
            '[0,"%s",7,1,[["p","%s"]],"hi"]' % ("ab" * 32, "cd" * 32),
        )

    def test_ensure_ascii_false_keeps_utf8(self) -> None:
        text = canonical_event_json(_UNICODE_EVENT)
        self.assertIn("héllo ☃ 世界", text)
        self.assertNotIn("\\u00e9", text)
        self.assertNotIn("\\u2603", text)
        self.assertEqual(compute_event_id(_UNICODE_EVENT), _UNICODE_ID)
        self.assertEqual(_legacy_id(_UNICODE_EVENT), _UNICODE_LEGACY_ID)

    def test_compact_and_legacy_forms_differ(self) -> None:
        for ev, expected_legacy in ((_VECTOR_EVENT, _VECTOR_LEGACY_ID), (_UNICODE_EVENT, _UNICODE_LEGACY_ID)):
            with self.subTest(kind=ev["kind"]):
                self.assertNotEqual(canonical_event_json(ev), legacy_event_json(ev))
                self.assertNotEqual(compute_event_id(ev), expected_legacy)
                self.assertEqual(_legacy_id(ev), expected_legacy)

    def test_relay_reexports_the_shared_helper(self) -> None:
        from postboxd.crypto_hal import compute_event_id as shared

        self.assertIs(nostr_relay.compute_event_id, shared)


class TestRelayIdIngest(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = LocalNostrRelayServer("127.0.0.1", 0)
        self.host, self.port = self.relay.start()
        self.client = NostrRelayClient(self.host, self.port)
        self.hal = HardwareEnclaveHAL(handle="nip01-test", enclave_profile="TPM2.0", org_domain="dirgha.mail")

    def tearDown(self) -> None:
        self.relay.stop()

    def _event(self, legacy: bool = False) -> dict:
        ev = {
            "pubkey": self.hal.nostr_pub_hex,
            "created_at": 1_700_000_000,
            "kind": 1059,
            "tags": [["p", "ab" * 32]],
            "content": "sealed",
        }
        ev["id"] = _legacy_id(ev) if legacy else compute_event_id(ev)
        ev["sig"] = curve_sign(self.hal._nostr_priv, ev["id"], "secp256k1")
        return ev

    def test_canonical_event_accepted_without_notice(self) -> None:
        ev = self._event()
        ok, reason = self.client.publish_event(ev)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "")
        stored = self.client.query("s1", {"kinds": [1059]})
        self.assertEqual([e["id"] for e in stored], [ev["id"]])

    def test_legacy_event_accepted_but_flagged(self) -> None:
        ev = self._event(legacy=True)
        ok, reason = self.client.publish_event(ev)
        self.assertTrue(ok, reason)
        self.assertIn("legacy", reason)
        stored = self.client.query("s2", {"kinds": [1059]})
        self.assertEqual([e["id"] for e in stored], [ev["id"]])

    def test_wrong_id_still_rejected(self) -> None:
        ev = self._event()
        ev["content"] = "tampered"
        ok, reason = self.client.publish_event(ev)
        self.assertFalse(ok)
        self.assertIn("id does not match", reason)

    def test_non_ascii_content_uses_canonical_id(self) -> None:
        ev = {
            "pubkey": self.hal.nostr_pub_hex,
            "created_at": 1_700_000_002,
            "kind": 1059,
            "tags": [["p", "ab" * 32]],
            "content": "héllo ☃",
        }
        ev["id"] = compute_event_id(ev)
        ev["sig"] = curve_sign(self.hal._nostr_priv, ev["id"], "secp256k1")
        ok, reason = self.client.publish_event(ev)
        self.assertTrue(ok, reason)


def _canonical_id_of_rumor(rumor: dict) -> str:
    """Rumor ids cover the tags before the enclave p256_sig tag is appended."""
    base_tags = [t for t in rumor["tags"] if t[0] != "p256_sig"]
    return compute_event_id({**rumor, "tags": base_tags})


class TestProducersEmitCanonicalIds(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = ServerlessOrgMesh(org_domain="dirgha.mail")
        self.alice = PostboxNode("alice", "dirgha.mail", "TPM2.0", role="admin")
        self.bob = PostboxNode("bob", "dirgha.mail", "TPM2.0", role="server")
        for node in (self.alice, self.bob):
            self.mesh.register_node(node)
        self.team = self.mesh.create_team(
            "eng@dirgha.mail", "BROADCAST", [self.alice.address, self.bob.address]
        )

    def test_crypto_hal_nip59_seal_and_gift_wrap(self) -> None:
        hal = self.alice.hal
        rumor, wrap = hal.build_and_wrap_nip59(
            recipient_nostr_pub=hal.nostr_pub_hex,
            to_address=self.alice.address,
            subject="canonical",
            intent="test.canonical",
            human_markdown="check ids",
            typed_intent={"ok": True},
            thread_id="th-nip01",
        )
        self.assertEqual(wrap["id"], compute_event_id(wrap))
        self.assertEqual(rumor["id"], _canonical_id_of_rumor(rumor))

        # Decrypt the middle seal (bare NIP-44 content) and check it too.
        self.assertIsInstance(wrap["content"], str)
        self.assertFalse(wrap["content"].lstrip().startswith("{"))
        conv = nip44_conv_key(hal._nostr_priv, wrap["pubkey"])
        seal = json.loads(nip44_decrypt(conv, wrap["content"]))
        self.assertEqual(seal["id"], compute_event_id(seal))

        # ...and the rumor survives the full unwrap.
        self.assertEqual(hal.unwrap_nip59(wrap)["id"], rumor["id"])

    def test_teams_inbox_policy_event(self) -> None:
        ev = self.alice.build_inbox_policy_event("ws://127.0.0.1:7777")
        self.assertEqual(ev["id"], compute_event_id(ev))

    def test_teams_mls_rumor(self) -> None:
        self.mesh.dispatch_email(
            sender_addr=self.alice.address,
            to_addr=self.team.address,
            subject="team canonical",
            intent="team.test",
            human_markdown="hi team",
            typed_intent={"ok": True},
            thread_id="th-team-nip01",
        )
        packet = self.mesh.relay_packets[-1]
        rumor = json.loads(aead_decrypt_key(self.team.epoch_key, packet["ciphertext"]))
        self.assertEqual(rumor["id"], _canonical_id_of_rumor(rumor))


if __name__ == "__main__":
    unittest.main()
