"""Tests for the live Nostr relay bridge (inbox/nostr_sync.py), offline against a local relay."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from inbox.demo import UNVERIFIED_LEGACY, VERIFIED_MACHINE
from inbox.nostr_sync import NostrInboxBridge
from inbox.store import InboxStore
from postboxd.crypto_hal import HardwareEnclaveHAL, schnorr_derive_pubkey
from postboxd.nostr_relay import LocalNostrRelayServer
from postboxd.nostr_ws_client import PublicNostrWSClient

REPO_ROOT = Path(__file__).resolve().parents[1]


def _dead_ws_url() -> str:
    """A loopback ws:// URL whose port is closed (relay started then stopped)."""
    relay = LocalNostrRelayServer("127.0.0.1", 0)
    host, port = relay.start()
    relay.stop()
    return f"ws://{host}:{port}"


def _tags(rumor: dict) -> dict[str, str]:
    return {t[0]: t[1] for t in rumor.get("tags", []) if len(t) >= 2}


class TestNostrInboxBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = LocalNostrRelayServer("127.0.0.1", 0)
        self.host, self.port = self.relay.start()
        self.ws_url = f"ws://{self.host}:{self.port}"
        self.sender = HardwareEnclaveHAL(handle="sender-bot", enclave_profile="TPM2.0", org_domain="dirgha.mail")
        self.receiver = HardwareEnclaveHAL(handle="receiver-bot", enclave_profile="TPM2.0", org_domain="dirgha.mail")
        self.store = InboxStore(threads=[])

    def tearDown(self) -> None:
        self.store.close()
        self.relay.stop()

    # ---- helpers ----------------------------------------------------------
    def _build_wrap(
        self,
        subject: str = "Actuator telemetry Q4",
        body: str = "All axes nominal.",
        intent: str = "mail.compose.v1",
        anonymous: bool = False,
        thread_id: str = "th-nostr-001",
    ) -> tuple[dict, dict]:
        return self.sender.build_and_wrap_nip59(
            recipient_nostr_pub=self.receiver.nostr_pub_hex,
            to_address=self.receiver.address,
            subject=subject,
            intent=intent,
            human_markdown=body,
            typed_intent={"command": intent, "args": {"to": self.receiver.address}},
            thread_id=thread_id,
            anonymous_silicon_proof=anonymous,
        )

    def _publish(self, event: dict) -> dict:
        res = PublicNostrWSClient(self.ws_url, timeout=5).publish_event(event)
        self.assertTrue(res.get("accepted"), res)
        return res

    # ---- pull -------------------------------------------------------------
    def test_pull_once_imports_verified_thread(self) -> None:
        rumor, wrap = self._build_wrap()
        self._publish(wrap)
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        summary = bridge.pull_once()
        self.assertEqual(summary["imported"], 1)
        self.assertEqual(summary["skipped"], 0)
        self.assertEqual(summary["errors"], 0)
        self.assertEqual(summary["pubkey"], self.receiver.nostr_pub_hex)
        relay_res = summary["relays"][0]
        self.assertEqual(relay_res["relay"], self.ws_url)
        self.assertTrue(relay_res["ok"])
        self.assertEqual(relay_res["queried"], 1)
        self.assertEqual(relay_res["imported"], 1)
        self.assertEqual(relay_res["errors"], 0)
        self.assertEqual(len(self.store.threads), 1)
        thread = self.store.threads[0]
        self.assertEqual(thread["trust"], VERIFIED_MACHINE)
        self.assertEqual(thread["trust_score"], 850)
        msg = thread["messages"][0]
        self.assertEqual(msg["id"], rumor["id"])
        self.assertEqual(msg["from"], self.sender.address)
        self.assertEqual(msg["human_markdown"], "All axes nominal.")
        self.assertEqual(msg["typed_intent"]["command"], "mail.compose.v1")
        # The mail subject rides in the rumor's subject tag; import_mimp_rumor
        # titles the imported thread from the intent tag (pre-existing store behavior).
        self.assertEqual(_tags(rumor)["subject"], "Actuator telemetry Q4")
        self.assertEqual(thread["subject"], "mail.compose.v1")

    def test_second_pull_is_noop_and_dedupes_across_instances(self) -> None:
        _rumor, wrap = self._build_wrap()
        self._publish(wrap)
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        first = bridge.pull_once()
        self.assertEqual(first["imported"], 1)
        second = bridge.pull_once()
        self.assertEqual(second["imported"], 0)
        self.assertEqual(second["skipped"], 1)
        self.assertEqual(second["errors"], 0)
        self.assertEqual(second["relays"][0]["skipped"], 1)
        # A fresh bridge (empty in-memory dedupe set) still skips via the store's message ids.
        fresh = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        third = fresh.pull_once()
        self.assertEqual(third["imported"], 0)
        self.assertEqual(third["skipped"], 1)
        self.assertEqual(third["errors"], 0)
        self.assertEqual(len(self.store.threads), 1)

    def test_anonymous_silicon_proof_imports_verified(self) -> None:
        _rumor, wrap = self._build_wrap(subject="Anonymous proof", body="Blinded tag.", anonymous=True)
        self._publish(wrap)
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url], trust_score=900)
        summary = bridge.pull_once()
        self.assertEqual(summary["imported"], 1)
        self.assertEqual(summary["errors"], 0)
        thread = self.store.threads[0]
        self.assertEqual(thread["trust"], VERIFIED_MACHINE)
        self.assertEqual(thread["trust_score"], 900)

    # ---- publish ----------------------------------------------------------
    def test_publish_thread_roundtrip(self) -> None:
        code, composed = self.store.compose(
            "laptop@dirgha.mail", self.sender.address, "Battery health report", "Cell 3 at 92%."
        )
        self.assertEqual(code, 200)
        thread_id = composed["thread"]["id"]
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        summary = bridge.publish_thread(thread_id, self.sender.nostr_pub_hex, self.sender.address)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["status"], "PUBLISHED")
        self.assertEqual(summary["published"], 1)
        self.assertEqual(summary["failed"], 0)
        self.assertTrue(summary["relays"][0]["ok"])
        # The gift wrap landed on the relay...
        wrap_event = self.relay.events[summary["wrap_id"]]
        self.assertEqual(wrap_event["kind"], 1059)
        self.assertIn(["p", self.sender.nostr_pub_hex], wrap_event["tags"])
        # ...and the recipient can unwrap it back to the exact rumor.
        rumor = self.sender.unwrap_nip59(wrap_event)
        self.assertEqual(rumor["id"], summary["rumor_id"])
        tags = _tags(rumor)
        self.assertEqual(tags["subject"], "Battery health report")
        self.assertEqual(tags["intent"], "mail.compose.v1")
        self.assertEqual(tags["thread"], thread_id)
        self.assertEqual(tags["to"], self.sender.address)
        content = json.loads(rumor["content"])
        self.assertEqual(content["human_markdown"], "Cell 3 at 92%.")
        self.assertEqual(content["typed_intent"]["command"], "mail.compose.v1")

    def test_publish_thread_custom_intent(self) -> None:
        code, composed = self.store.compose(
            "laptop@dirgha.mail", self.sender.address, "Re: Battery", "Confirmed, replacing cell."
        )
        self.assertEqual(code, 200)
        thread_id = composed["thread"]["id"]
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        summary = bridge.publish_thread(
            thread_id, self.sender.nostr_pub_hex, self.sender.address, intent="mail.reply.v1"
        )
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["intent"], "mail.reply.v1")
        rumor = self.sender.unwrap_nip59(self.relay.events[summary["wrap_id"]])
        self.assertEqual(_tags(rumor)["intent"], "mail.reply.v1")

    def test_publish_thread_unknown_thread_returns_error(self) -> None:
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        summary = bridge.publish_thread("th-missing", self.sender.nostr_pub_hex, self.sender.address)
        self.assertFalse(summary["ok"])
        self.assertEqual(summary["status"], "THREAD_NOT_FOUND")
        self.assertEqual(summary["published"], 0)

    # ---- failure handling -------------------------------------------------
    def test_relay_unreachable_records_errors_without_raising(self) -> None:
        dead_url = _dead_ws_url()
        bridge = NostrInboxBridge(self.store, self.receiver, [dead_url], timeout=1.0)
        summary = bridge.pull_once()
        self.assertEqual(summary["imported"], 0)
        self.assertEqual(summary["skipped"], 0)
        self.assertEqual(summary["errors"], 1)
        relay_res = summary["relays"][0]
        self.assertFalse(relay_res["ok"])
        self.assertTrue(relay_res["error"])
        self.assertEqual(relay_res["errors"], 1)
        # Publishing to the same dead relay is also recorded, not raised.
        code, composed = self.store.compose("laptop@dirgha.mail", self.sender.address, "Dead relay", "hello")
        self.assertEqual(code, 200)
        pub = bridge.publish_thread(composed["thread"]["id"], self.sender.nostr_pub_hex, self.sender.address)
        self.assertFalse(pub["ok"])
        self.assertEqual(pub["status"], "PUBLISH_FAILED")
        self.assertEqual(pub["published"], 0)
        self.assertEqual(pub["failed"], 1)
        self.assertFalse(pub["relays"][0]["ok"])

    def test_one_dead_relay_does_not_block_good_relay(self) -> None:
        _rumor, wrap = self._build_wrap()
        self._publish(wrap)
        dead_url = _dead_ws_url()
        bridge = NostrInboxBridge(self.store, self.receiver, [dead_url, self.ws_url], timeout=1.0)
        summary = bridge.pull_once()
        self.assertEqual(len(summary["relays"]), 2)
        self.assertEqual(summary["imported"], 1)
        self.assertEqual(summary["errors"], 1)
        self.assertFalse(summary["relays"][0]["ok"])
        self.assertTrue(summary["relays"][1]["ok"])
        self.assertEqual(summary["relays"][1]["imported"], 1)

    # ---- verify_and_import_rumor -----------------------------------------
    def test_verify_and_import_rumor_trust_levels(self) -> None:
        rumor, _wrap = self._build_wrap(subject="Trust check", body="Verified path.")
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])

        verified = bridge.verify_and_import_rumor(rumor)
        self.assertEqual(verified["status"], "imported")
        self.assertEqual(verified["trust"], VERIFIED_MACHINE)
        self.assertEqual(verified["trust_score"], 850)
        self.assertTrue(verified["verified"])

        duplicate = bridge.verify_and_import_rumor(rumor)
        self.assertEqual(duplicate["status"], "skipped")

        # Missing p256_sig tag -> legacy trust.
        legacy = dict(rumor)
        legacy["id"] = "ab" * 32
        legacy["tags"] = [t for t in rumor["tags"] if t[0] != "p256_sig"]
        res_legacy = bridge.verify_and_import_rumor(legacy)
        self.assertEqual(res_legacy["status"], "imported")
        self.assertEqual(res_legacy["trust"], UNVERIFIED_LEGACY)
        self.assertEqual(res_legacy["trust_score"], 350)
        self.assertFalse(res_legacy["verified"])

        # Tampered enclave signature (or mismatched id) -> legacy trust, never verified.
        tampered = dict(rumor)
        tampered["id"] = "cd" * 32
        tampered_tags = [list(t) for t in rumor["tags"]]
        for t in tampered_tags:
            if t[0] == "p256_sig":
                t[1] = ("00" if t[1][:2] != "00" else "01") + t[1][2:]
        tampered["tags"] = tampered_tags
        res_tampered = bridge.verify_and_import_rumor(tampered)
        self.assertEqual(res_tampered["status"], "imported")
        self.assertEqual(res_tampered["trust"], UNVERIFIED_LEGACY)
        self.assertEqual(res_tampered["trust_score"], 350)
        self.assertFalse(res_tampered["verified"])

        trusts = sorted(t["trust"] for t in self.store.threads)
        self.assertEqual(trusts, sorted([VERIFIED_MACHINE, UNVERIFIED_LEGACY, UNVERIFIED_LEGACY]))

    def test_malformed_rumor_is_reported_not_raised(self) -> None:
        bridge = NostrInboxBridge(self.store, self.receiver, [self.ws_url])
        res = bridge.verify_and_import_rumor({})
        self.assertEqual(res["status"], "error")
        self.assertEqual(len(self.store.threads), 0)


class TestNostrSyncCLI(unittest.TestCase):
    def _run(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env.pop("INBOX_NOSTR_PRIV_HEX", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, "-m", "inbox", "nostr-sync", *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_missing_key_exits_with_clear_message(self) -> None:
        res = self._run("--once")
        self.assertEqual(res.returncode, 2)
        self.assertIn("missing Nostr private key", res.stderr)
        self.assertIn("INBOX_NOSTR_PRIV_HEX", res.stderr)

    def test_invalid_priv_hex_rejected_without_echo(self) -> None:
        bad = "not-a-valid-key-xyz"
        res = self._run("--relays", _dead_ws_url(), "--priv-hex", bad, "--once")
        self.assertEqual(res.returncode, 2)
        self.assertIn("invalid key", res.stderr)
        self.assertNotIn(bad, res.stderr)
        self.assertNotIn(bad, res.stdout)

    def test_once_with_priv_hex_prints_json_and_never_prints_key(self) -> None:
        priv = "11" * 32
        dead_url = _dead_ws_url()
        res = self._run("--relays", dead_url, "--priv-hex", priv, "--once")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn(priv, res.stdout)
        self.assertNotIn(priv, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["pubkey"], schnorr_derive_pubkey(priv))
        self.assertEqual(data["imported"], 0)
        self.assertEqual(data["errors"], 1)
        self.assertEqual(data["relays"][0]["relay"], dead_url)
        self.assertFalse(data["relays"][0]["ok"])

    def test_env_var_priv_hex_accepted(self) -> None:
        priv = "22" * 32
        res = self._run("--relays", _dead_ws_url(), "--once", env_extra={"INBOX_NOSTR_PRIV_HEX": priv})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn(priv, res.stdout)
        self.assertNotIn(priv, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["pubkey"], schnorr_derive_pubkey(priv))


if __name__ == "__main__":
    unittest.main()
