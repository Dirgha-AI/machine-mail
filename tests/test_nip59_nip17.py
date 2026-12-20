"""NIP-59 wire conformance + NIP-17 private direct-message tests.

Covers bare NIP-44 Seal/Gift-Wrap content, legacy JSON-envelope read
compatibility, canonical NIP-01 ids/signatures, NIP-17 kind-14 chat and
kind-15 file rumors, per-recipient wrapping, thread grouping, inbox/relay
integration, and the offline NIP-44/NIP-59/NIP-17 interop fixture/script.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import unittest
from pathlib import Path

from inbox.demo import UNVERIFIED_LEGACY
from inbox.nostr_sync import NostrInboxBridge
from inbox.store import InboxStore
from postboxd import nip17
from postboxd.crypto_hal import (
    HardwareEnclaveHAL,
    build_nip59_gift_wrap,
    build_nip59_seal,
    compute_event_id,
    curve_verify,
    nip44_conv_key,
    nip44_decrypt,
    nip44_encrypt,
    unwrap_nip59_layers,
)
from postboxd.nostr_relay import LocalNostrRelayServer
from postboxd.nostr_ws_client import PublicNostrWSClient

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "nip59_nip17_interop.json"


def _tags(rumor: dict) -> dict[str, str]:
    return {t[0]: t[1] for t in rumor.get("tags", []) if len(t) >= 2}


def _sign_event(ev: dict, priv_hex: str) -> dict:
    from postboxd.crypto_hal import schnorr_sign

    ev["id"] = compute_event_id(ev)
    ev["sig"] = schnorr_sign(priv_hex, ev["id"])
    return ev


class TestNip59WireConformance(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = HardwareEnclaveHAL(handle="alice", enclave_profile="TPM2.0", org_domain="dirgha.mail")
        self.bob = HardwareEnclaveHAL(handle="bob", enclave_profile="TPM2.0", org_domain="dirgha.mail")

    def _mimp_wrap(self, **kwargs) -> tuple[dict, dict]:
        defaults = dict(
            recipient_nostr_pub=self.bob.nostr_pub_hex,
            to_address=self.bob.address,
            subject="wire test",
            intent="mail.compose.v1",
            human_markdown="body",
            typed_intent={"ok": True},
            thread_id="th-wire",
            created_at=1_700_000_000,
            seal_created_at=1_699_999_000,
            wrap_created_at=1_699_998_000,
            ephemeral_priv="ab" * 32,
        )
        defaults.update(kwargs)
        return self.alice.build_and_wrap_nip59(**defaults)

    def test_seal_and_wrap_content_are_bare_nip44_strings(self) -> None:
        rumor, wrap = self._mimp_wrap()
        self.assertIsInstance(wrap["content"], str)
        self.assertIsInstance(wrap["content"], str)
        self.assertFalse(wrap["content"].lstrip().startswith("{"))
        self.assertEqual(base64.b64decode(wrap["content"])[0], 2)
        self.assertEqual(wrap["kind"], 1059)
        self.assertEqual(wrap["tags"], [["p", self.bob.nostr_pub_hex]])
        self.assertEqual(wrap["created_at"], 1_699_998_000)
        self.assertEqual(wrap["id"], compute_event_id(wrap))
        self.assertTrue(curve_verify(wrap["pubkey"], wrap["id"], wrap["sig"], "secp256k1"))

        # A standard NIP-44 implementation decrypts the wrap content directly.
        seal = json.loads(
            nip44_decrypt(nip44_conv_key(self.bob._nostr_priv, wrap["pubkey"]), wrap["content"])
        )
        self.assertEqual(seal["kind"], 13)
        self.assertEqual(seal["tags"], [])
        self.assertEqual(seal["created_at"], 1_699_999_000)
        self.assertEqual(seal["pubkey"], self.alice.nostr_pub_hex)
        self.assertEqual(seal["id"], compute_event_id(seal))
        self.assertTrue(curve_verify(seal["pubkey"], seal["id"], seal["sig"], "secp256k1"))
        self.assertIsInstance(seal["content"], str)
        self.assertFalse(seal["content"].lstrip().startswith("{"))
        self.assertEqual(base64.b64decode(seal["content"])[0], 2)

        decrypted_rumor = json.loads(
            nip44_decrypt(nip44_conv_key(self.bob._nostr_priv, seal["pubkey"]), seal["content"])
        )
        self.assertEqual(decrypted_rumor["id"], rumor["id"])
        self.assertEqual(decrypted_rumor["kind"], 1401)
        self.assertEqual(_tags(decrypted_rumor)["subject"], "wire test")
        base_tags = [t for t in decrypted_rumor["tags"] if t[0] != "p256_sig"]
        self.assertEqual(decrypted_rumor["id"], compute_event_id({**decrypted_rumor, "tags": base_tags}))
        p256 = [t for t in decrypted_rumor["tags"] if t[0] == "p256_sig"][0]
        self.assertTrue(HardwareEnclaveHAL.verify_enclave_tag(decrypted_rumor["id"], p256))

        self.assertEqual(self.bob.unwrap_nip59(wrap)["id"], rumor["id"])

    def test_legacy_json_envelope_is_still_decryptable(self) -> None:
        rumor, _wrap = self._mimp_wrap()
        # Build both layers using the legacy JSON-envelope content form.
        conv_seal = nip44_conv_key(self.alice._nostr_priv, self.bob.nostr_pub_hex)
        legacy_seal_content = json.dumps(
            {"v": "2", "payload": nip44_encrypt(conv_seal, json.dumps(rumor))}
        )
        seal = _sign_event(
            {
                "pubkey": self.alice.nostr_pub_hex,
                "created_at": 1_699_999_000,
                "kind": 13,
                "tags": [],
                "content": legacy_seal_content,
            },
            self.alice._nostr_priv,
        )
        eph_priv = "cd" * 32
        conv_wrap = nip44_conv_key(eph_priv, self.bob.nostr_pub_hex)
        legacy_wrap_content = json.dumps(
            {"v": "2", "payload": nip44_encrypt(conv_wrap, json.dumps(seal))}
        )
        from postboxd.crypto_hal import schnorr_derive_pubkey

        wrap = _sign_event(
            {
                "pubkey": schnorr_derive_pubkey(eph_priv),
                "created_at": 1_699_998_000,
                "kind": 1059,
                "tags": [["p", self.bob.nostr_pub_hex]],
                "content": legacy_wrap_content,
            },
            eph_priv,
        )
        self.assertEqual(self.bob.unwrap_nip59(wrap)["id"], rumor["id"])

        # Mixed legacy Seal + bare Wrap also unwraps.
        bare_wrap = build_nip59_gift_wrap(
            seal,
            self.bob.nostr_pub_hex,
            wrap_priv_hex=eph_priv,
            now=1_700_000_000,
            created_at=1_699_998_000,
            nonce=bytes.fromhex("11" * 32),
        )
        self.assertEqual(self.bob.unwrap_nip59(bare_wrap)["id"], rumor["id"])

    def test_official_nip59_example_fixture_unwraps(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text())
        spec = fixture["nip59_official_example"]
        hal = HardwareEnclaveHAL(handle="spec-recipient", _nostr_priv=spec["recipient_priv"])
        rumor = hal.unwrap_nip59(spec["gift_wrap"])
        self.assertEqual(rumor, spec["expected_rumor"])
        rumor2, seal = unwrap_nip59_layers(
            spec["gift_wrap"], spec["recipient_priv"], require_p256_kinds=()
        )
        self.assertEqual(rumor2, spec["expected_rumor"])
        self.assertEqual(seal["kind"], 13)

    def test_impersonation_wrong_recipient_and_tampering_rejected(self) -> None:
        _rumor, wrap = self._mimp_wrap()
        carol = HardwareEnclaveHAL(handle="carol")
        with self.assertRaises(ValueError):
            carol.unwrap_nip59(wrap)

        # A Seal signed by Alice claiming a rumor pubkey belonging to Mallory is rejected.
        mallory = HardwareEnclaveHAL(handle="mallory")
        fake_rumor = {
            "id": "00" * 32,
            "pubkey": mallory.nostr_pub_hex,
            "created_at": 1_700_000_000,
            "kind": 14,
            "tags": [["p", self.bob.nostr_pub_hex]],
            "content": "impersonated",
        }
        fake_rumor["id"] = compute_event_id(fake_rumor)
        seal = build_nip59_seal(
            fake_rumor,
            self.alice._nostr_priv,
            self.bob.nostr_pub_hex,
            now=1_700_000_000,
            created_at=1_699_999_000,
            nonce=bytes.fromhex("22" * 32),
        )
        impersonated_wrap = build_nip59_gift_wrap(
            seal,
            self.bob.nostr_pub_hex,
            wrap_priv_hex="ee" * 32,
            now=1_700_000_000,
            created_at=1_699_998_000,
            nonce=bytes.fromhex("33" * 32),
        )
        with self.assertRaises(ValueError):
            self.bob.unwrap_nip59(impersonated_wrap, require_p256_kinds=())

        # Tampered content invalidates the canonical outer id.
        tampered = dict(wrap)
        tampered["content"] = wrap["content"][:-4] + "AAAA"
        with self.assertRaises(ValueError):
            self.bob.unwrap_nip59(tampered)

        # Non-empty Seal tags violate NIP-59.
        conv = nip44_conv_key(self.bob._nostr_priv, wrap["pubkey"])
        seal_obj = json.loads(nip44_decrypt(conv, wrap["content"]))
        seal_obj["tags"] = [["p", self.bob.nostr_pub_hex]]
        seal_obj = _sign_event(
            {k: seal_obj[k] for k in ("pubkey", "created_at", "kind", "tags", "content")},
            self.alice._nostr_priv,
        )
        bad_wrap = build_nip59_gift_wrap(
            seal_obj,
            self.bob.nostr_pub_hex,
            wrap_priv_hex="ef" * 32,
            now=1_700_000_000,
            created_at=1_699_998_000,
            nonce=bytes.fromhex("44" * 32),
        )
        with self.assertRaises(ValueError):
            self.bob.unwrap_nip59(bad_wrap, require_p256_kinds=())


class TestNip17Messages(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = HardwareEnclaveHAL(handle="alice")
        self.bob = HardwareEnclaveHAL(handle="bob")

    def test_chat_and_file_rumors_canonical_tags_and_ids(self) -> None:
        chat = nip17.build_chat_rumor(
            self.alice.nostr_pub_hex,
            [self.bob.nostr_pub_hex],
            "hello plain text",
            created_at=1_700_000_000,
            reply_to="ab" * 32,
            subject="Greeting",
        )
        self.assertEqual(chat["kind"], 14)
        self.assertEqual(chat["content"], "hello plain text")
        self.assertEqual(chat["id"], compute_event_id(chat))
        self.assertEqual(chat["tags"][0], ["p", self.bob.nostr_pub_hex])
        self.assertIn(["e", "ab" * 32], chat["tags"])
        self.assertIn(["subject", "Greeting"], chat["tags"])
        self.assertNotIn("sig", chat)
        self.assertEqual(nip17.validate_rumor(chat)["id"], chat["id"])

        file_rumor = nip17.build_file_rumor(
            self.alice.nostr_pub_hex,
            [self.bob.nostr_pub_hex],
            "https://blossom.example/blob.enc",
            file_type="application/pdf",
            decryption_key="11" * 32,
            decryption_nonce="22" * 12,
            sha256="33" * 32,
            original_sha256="44" * 32,
            size=4096,
            created_at=1_700_000_010,
            reply_to=chat["id"],
            subject="Attachment",
        )
        self.assertEqual(file_rumor["kind"], 15)
        self.assertEqual(file_rumor["content"], "https://blossom.example/blob.enc")
        self.assertEqual(file_rumor["id"], compute_event_id(file_rumor))
        ftags = _tags(file_rumor)
        self.assertEqual(ftags["file-type"], "application/pdf")
        self.assertEqual(ftags["encryption-algorithm"], "aes-gcm")
        self.assertEqual(ftags["decryption-key"], "11" * 32)
        self.assertEqual(ftags["decryption-nonce"], "22" * 12)
        self.assertEqual(ftags["x"], "33" * 32)
        self.assertEqual(ftags["ox"], "44" * 32)
        self.assertEqual(ftags["size"], "4096")

    def test_wrap_to_recipients_has_no_outer_metadata_leak(self) -> None:
        chat = nip17.build_chat_rumor(
            self.alice.nostr_pub_hex,
            [self.bob.nostr_pub_hex],
            "secret chat body",
            created_at=1_700_000_000,
            subject="Secret subject",
        )
        wraps = nip17.wrap_rumor_to_recipients(
            chat,
            self.alice._nostr_priv,
            [self.bob.nostr_pub_hex],
            include_sender_copy=True,
            wrap_priv_hex=None,
            now=1_700_000_000,
        )
        self.assertEqual(len(wraps), 2)
        targets = sorted(w["tags"][0][1] for w in wraps)
        self.assertEqual(targets, sorted([self.bob.nostr_pub_hex, self.alice.nostr_pub_hex]))
        for wrap in wraps:
            self.assertEqual(wrap["kind"], 1059)
            self.assertEqual(len(wrap["tags"]), 1)
            self.assertEqual(wrap["tags"][0][0], "p")
            self.assertNotIn(wrap["pubkey"], (self.alice.nostr_pub_hex, self.bob.nostr_pub_hex))
            self.assertLessEqual(wrap["created_at"], chat["created_at"])
            self.assertGreaterEqual(wrap["created_at"], chat["created_at"] - 2 * 86_400)
            self.assertIsInstance(wrap["content"], str)
            self.assertFalse(wrap["content"].lstrip().startswith("{"))
            self.assertNotIn("secret chat body", json.dumps(wrap))
            self.assertNotIn("Secret subject", json.dumps(wrap))
            self.assertNotIn('"kind":14', json.dumps(wrap))
            self.assertEqual(wrap["id"], compute_event_id(wrap))
            self.assertTrue(curve_verify(wrap["pubkey"], wrap["id"], wrap["sig"], "secp256k1"))

        for wrap in wraps:
            target_pub = wrap["tags"][0][1]
            target_priv = (
                self.bob._nostr_priv if target_pub == self.bob.nostr_pub_hex else self.alice._nostr_priv
            )
            rumor = nip17.unwrap_rumor(target_priv, wrap)
            self.assertEqual(rumor, chat)
            if target_pub == self.alice.nostr_pub_hex:
                self.assertEqual(self.alice.unwrap_nip17(wrap), rumor)

        with self.assertRaises(ValueError):
            nip17.unwrap_rumor("55" * 32, wraps[0])

    def test_file_message_wrap_roundtrip_and_hal_helpers(self) -> None:
        rumor, wrap = self.alice.build_nip17_file_wrap(
            self.bob.nostr_pub_hex,
            "https://blossom.example/file.enc",
            file_type="image/png",
            decryption_key="aa" * 32,
            decryption_nonce="bb" * 12,
            sha256="cc" * 32,
            created_at=1_700_000_100,
            subject="Photo",
            seal_created_at=1_699_999_900,
            wrap_created_at=1_699_999_800,
            wrap_priv_hex="dd" * 32,
        )
        self.assertEqual(rumor["kind"], 15)
        unwrapped = self.bob.unwrap_nip17(wrap)
        self.assertEqual(unwrapped, rumor)

    def test_thread_grouping_and_reply_handling(self) -> None:
        root = nip17.build_chat_rumor(
            self.alice.nostr_pub_hex,
            [self.bob.nostr_pub_hex],
            "first",
            created_at=1_700_000_000,
            subject="Topic A",
        )
        reply = nip17.build_chat_rumor(
            self.bob.nostr_pub_hex,
            [self.alice.nostr_pub_hex],
            "reply",
            created_at=1_700_000_100,
            reply_to=root["id"],
            subject="Topic B",
        )
        threads = nip17.group_rumors_into_threads([reply, root])
        self.assertEqual(len(threads), 1)
        thread = threads[0]
        self.assertEqual(thread["root_id"], root["id"])
        self.assertEqual(thread["subject"], "Topic B")
        self.assertEqual([m["id"] for m in thread["messages"]], [root["id"], reply["id"]])
        self.assertEqual(thread["messages"][1]["reply_to"], root["id"])
        self.assertEqual(thread["participants"], sorted([self.alice.nostr_pub_hex, self.bob.nostr_pub_hex]))
        self.assertEqual(thread["updated_at"], 1_700_000_100)

    def test_standard_nip17_rumor_rejects_signature_member(self) -> None:
        chat = nip17.build_chat_rumor(
            self.alice.nostr_pub_hex, [self.bob.nostr_pub_hex], "hi", created_at=1_700_000_000
        )
        bad = dict(chat, sig="00" * 64)
        with self.assertRaises(ValueError):
            nip17.validate_rumor(bad)


class TestNip17InboxBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = LocalNostrRelayServer("127.0.0.1", 0)
        self.host, self.port = self.relay.start()
        self.ws_url = f"ws://{self.host}:{self.port}"
        self.sender = HardwareEnclaveHAL(handle="sender", org_domain="dirgha.mail")
        self.receiver = HardwareEnclaveHAL(handle="receiver", org_domain="dirgha.mail")
        self.store = InboxStore(threads=[])

    def tearDown(self) -> None:
        self.store.close()
        self.relay.stop()

    def _publish(self, event: dict) -> None:
        res = PublicNostrWSClient(self.ws_url, timeout=5).publish_event(event)
        self.assertTrue(res.get("accepted"), res)

    def test_pull_imports_nip17_chat_reply_and_file(self) -> None:
        root, root_wrap = self.sender.build_nip17_chat_wrap(
            self.receiver.nostr_pub_hex,
            "Hello receiver",
            subject="NIP-17 thread",
            created_at=1_700_000_000,
        )
        self._publish(root_wrap)
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        first = bridge.pull_once()
        self.assertEqual(first["imported"], 1)
        self.assertEqual(first["errors"], 0)
        self.assertEqual(len(self.store.threads), 1)
        thread = self.store.threads[0]
        self.assertEqual(thread["subject"], "NIP-17 thread")
        self.assertEqual(thread["trust"], UNVERIFIED_LEGACY)
        msg = thread["messages"][0]
        self.assertEqual(msg["id"], root["id"])
        self.assertEqual(msg["human_markdown"], "Hello receiver")
        self.assertEqual(msg["intent"], "nip17.chat.v1")
        self.assertEqual(msg["created_at"], 1_700_000_000)

        # Reply references the root rumor id via e tag -> appends to same thread.
        reply, reply_wrap = self.sender.build_nip17_chat_wrap(
            self.receiver.nostr_pub_hex,
            "Reply body",
            subject="NIP-17 thread",
            reply_to=root["id"],
            created_at=1_700_000_100,
        )
        self._publish(reply_wrap)
        second = bridge.pull_once()
        self.assertEqual(second["imported"], 1)
        self.assertEqual(second["errors"], 0)
        self.assertEqual(len(self.store.threads), 1)
        self.assertEqual([m["id"] for m in self.store.threads[0]["messages"]], [root["id"], reply["id"]])

        # Kind-15 file message imports as a separate thread with file metadata.
        file_rumor, file_wrap = self.sender.build_nip17_file_wrap(
            self.receiver.nostr_pub_hex,
            "https://blossom.example/photo.enc",
            file_type="image/jpeg",
            decryption_key="11" * 32,
            decryption_nonce="22" * 12,
            sha256="33" * 32,
            size=2048,
            created_at=1_700_000_200,
            subject="Photo",
        )
        self._publish(file_wrap)
        third = bridge.pull_once()
        self.assertEqual(third["imported"], 1)
        self.assertEqual(len(self.store.threads), 2)
        file_thread = next(t for t in self.store.threads if t["subject"] == "Photo")
        fmsg = file_thread["messages"][0]
        self.assertEqual(fmsg["id"], file_rumor["id"])
        self.assertEqual(fmsg["intent"], "nip17.file.v1")
        self.assertEqual(fmsg["typed_intent"]["args"]["url"], "https://blossom.example/photo.enc")
        self.assertEqual(fmsg["typed_intent"]["args"]["file_type"], "image/jpeg")
        self.assertEqual(fmsg["typed_intent"]["args"]["x"], "33" * 32)

    def test_publish_nip17_message_publishes_recipient_and_sender_copies(self) -> None:
        bridge = NostrInboxBridge(self.store, self.sender, [self.ws_url])
        res = bridge.publish_nip17_message(
            self.receiver.nostr_pub_hex,
            "Outbound NIP-17",
            subject="Outbound",
            created_at=1_700_000_300,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["status"], "PUBLISHED")
        self.assertEqual(res["kind"], 14)
        self.assertEqual(res["published"], 2)
        self.assertEqual(res["failed"], 0)
        self.assertEqual(len(res["wrap_ids"]), 2)
        # Recipient query returns only the wrap p-tagged to them.
        recipient_events = PublicNostrWSClient(self.ws_url, timeout=5).query(
            "sub-recipient", {"kinds": [1059], "#p": [self.receiver.nostr_pub_hex]}
        )
        self.assertEqual(len(recipient_events), 1)
        rumor = self.receiver.unwrap_nip17(recipient_events[0])
        self.assertEqual(rumor["id"], res["rumor_id"])
        self.assertEqual(rumor["content"], "Outbound NIP-17")
        sender_events = PublicNostrWSClient(self.ws_url, timeout=5).query(
            "sub-sender", {"kinds": [1059], "#p": [self.sender.nostr_pub_hex]}
        )
        self.assertEqual(len(sender_events), 1)
        self.assertEqual(self.sender.unwrap_nip17(sender_events[0])["id"], res["rumor_id"])


class TestInteropFixtureAndScript(unittest.TestCase):
    def test_fixture_kind14_and_kind15_unwrap(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text())
        for key in ("nip17_kind14", "nip17_kind15"):
            case = fixture[key]
            rumor = nip17.unwrap_rumor(case["recipient_priv"], case["gift_wrap"])
            self.assertEqual(rumor, case["rumor"], key)
            rumor2, seal = unwrap_nip59_layers(
                case["gift_wrap"], case["recipient_priv"], require_p256_kinds=()
            )
            self.assertEqual(rumor2, case["rumor"], key)
            self.assertEqual(seal, case["seal"], key)
            self.assertEqual(case["gift_wrap"]["id"], compute_event_id(case["gift_wrap"]))
            self.assertEqual(case["seal"]["id"], compute_event_id(case["seal"]))
            self.assertEqual(case["rumor"]["id"], compute_event_id(case["rumor"]))
            self.assertIsInstance(case["gift_wrap"]["content"], str)
            self.assertFalse(case["gift_wrap"]["content"].startswith("{"))
            self.assertIsInstance(case["seal"]["content"], str)
            self.assertFalse(case["seal"]["content"].startswith("{"))

    def test_interop_script_passes(self) -> None:
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "nip44_interop_check.py")],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["ok"])
        self.assertGreaterEqual(payload["count"], 8)


if __name__ == "__main__":
    unittest.main()
