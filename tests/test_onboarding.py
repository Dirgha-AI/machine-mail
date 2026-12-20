"""QR onboarding payload, QR SVG, CLI status/onboard tests (offline)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from postboxd.address_book import AddressBook
from postboxd.cli import build_onboarding_info, build_status, format_status_text
from postboxd.crypto_hal import HardwareEnclaveHAL
from postboxd.nip19 import encode_npub
from postboxd.onboarding import (
    OnboardingPayload,
    OnboardingPayloadError,
    encode_onboarding_uri,
    parse_onboarding_uri,
    payload_from_node,
    render_onboarding_qr,
)
from postboxd.qr_onboarding import generate_qr_svg
from postboxd.teams import PostboxNode, ServerlessOrgMesh

ROOT_DIR = Path(__file__).resolve().parent.parent


class TestOnboardingPayload(unittest.TestCase):
    def setUp(self) -> None:
        self.hal = HardwareEnclaveHAL(handle="onboard-node", enclave_profile="TPM2.0", org_domain="dirgha.mail")
        self.npub = encode_npub(self.hal.nostr_pub_hex)

    def test_roundtrip_full_payload(self) -> None:
        payload = OnboardingPayload(
            did=self.hal.did_key,
            npub=self.npub,
            relays=["wss://relay.example", "ws://127.0.0.1:7777"],
            nip05="onboard@example.com",
            address="onboard-node@dirgha.mail",
            invite="inv_abc123",
            label="edge box",
        )
        uri = encode_onboarding_uri(payload)
        self.assertTrue(uri.startswith("mimp://onboard?v=1&did="))
        self.assertIn("relay=wss%3A%2F%2Frelay.example", uri)
        parsed = parse_onboarding_uri(uri)
        self.assertEqual(parsed, payload)
        self.assertEqual(parsed.to_dict()["relays"], ["wss://relay.example", "ws://127.0.0.1:7777"])

    def test_roundtrip_minimal_and_did_web(self) -> None:
        payload = OnboardingPayload(did="did:web:example.com:user:alice", relays=())
        parsed = parse_onboarding_uri(encode_onboarding_uri(payload))
        self.assertEqual(parsed.did, "did:web:example.com:user:alice")
        self.assertEqual(parsed.relays, ())
        root = OnboardingPayload(npub=self.npub, nip05="_@example.com")
        self.assertEqual(parse_onboarding_uri(encode_onboarding_uri(root)), root)
        invite_only = OnboardingPayload(invite="inv_only")
        self.assertEqual(parse_onboarding_uri(encode_onboarding_uri(invite_only)), invite_only)

    def test_payload_rejections(self) -> None:
        cases = [
            (dict(did="not-a-did"), "INVALID_DID"),
            (dict(did="did:key:notz"), "INVALID_DID"),
            (dict(did="did:web:example.com:..:x"), "INVALID_DID"),
            (dict(npub="npub1bad"), "INVALID_NPUB"),
            (dict(npub=self.npub, relays=["https://relay.example"]), "INVALID_RELAY"),
            (dict(npub=self.npub, nip05="bad-identifier"), "INVALID_NIP05"),
            (dict(npub=self.npub, address="bad address"), "INVALID_ADDRESS"),
            (dict(npub=self.npub, label="x" * 65), "INVALID_PAYLOAD"),
            (dict(), "EMPTY_PAYLOAD"),
            (dict(npub=self.npub, version=2), "UNSUPPORTED_VERSION"),
        ]
        for kwargs, code in cases:
            with self.assertRaises(OnboardingPayloadError) as ctx:
                OnboardingPayload(**kwargs)
            self.assertEqual(ctx.exception.code, code, kwargs)

    def test_uri_rejections(self) -> None:
        base = encode_onboarding_uri(OnboardingPayload(npub=self.npub))
        cases = [
            ("https://onboard?v=1&npub=" + self.npub, "INVALID_URI"),
            ("mimp://other?v=1&npub=" + self.npub, "INVALID_URI"),
            ("mimp://onboard?npub=" + self.npub, "MISSING_VERSION"),
            ("mimp://onboard?v=2&npub=" + self.npub, "UNSUPPORTED_VERSION"),
            ("mimp://onboard?v=abc&npub=" + self.npub, "INVALID_VERSION"),
            (base + "&npub=" + self.npub, "DUPLICATE_PARAMETER"),
            (base + "&v=1", "DUPLICATE_PARAMETER"),
            (base + "&mystery=1", "UNKNOWN_PARAMETER"),
            (base + "#frag", "INVALID_URI"),
            ("mimp://onboard?v=1&npub=", "INVALID_PAYLOAD"),
            ("mimp://onboard?v=1&relay=", "INVALID_PAYLOAD"),
            ("mimp://onboard?v=1&did=not-a-did", "INVALID_DID"),
            ("mimp://onboard?v=1", "EMPTY_PAYLOAD"),
            ("mimp://onboard", "INVALID_URI"),
        ]
        for uri, code in cases:
            with self.assertRaises(OnboardingPayloadError) as ctx:
                parse_onboarding_uri(uri)
            self.assertEqual(ctx.exception.code, code, uri)

    def test_qr_e2e_payload_roundtrip(self) -> None:
        payload = OnboardingPayload(
            did=self.hal.did_key,
            npub=self.npub,
            relays=["wss://relay.example", "ws://127.0.0.1:7777"],
            address="onboard-node@dirgha.mail",
            label="onboard-node",
        )
        uri = encode_onboarding_uri(payload)
        self.assertGreater(len(uri), 134)  # exercises QR version > 6
        svg = render_onboarding_qr(payload)
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn("<rect", svg)
        # Re-parsing the URI encoded inside the QR payload yields the same payload.
        self.assertEqual(parse_onboarding_uri(uri), payload)
        with self.assertRaises(ValueError):
            generate_qr_svg("x" * 368)

    def test_payload_from_node(self) -> None:
        node = PostboxNode("onboard-node", "dirgha.mail", "TPM2.0", role="admin")
        payload = payload_from_node(node, relays=["wss://relay.example"])
        self.assertEqual(payload.did, node.hal.did_key)
        self.assertEqual(payload.npub, encode_npub(node.hal.nostr_pub_hex))
        self.assertEqual(payload.address, "onboard-node@dirgha.mail")


class TestCliStatusAndOnboard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        mesh = ServerlessOrgMesh(org_domain="dirgha.mail", db_dir=self.tmp)
        node = PostboxNode("status-node", "dirgha.mail", "TPM2.0", role="admin")
        mesh.register_node(node)
        mesh.save_to_disk()
        mesh.close()
        self.did = node.hal.did_key
        self.npub = encode_npub(node.hal.nostr_pub_hex)
        self.pubkey = node.hal.nostr_pub_hex

        ab = AddressBook(self.tmp / "address_book.sqlite3")
        ab.set_self_relays(["wss://self.example"])
        ab.upsert_contact(
            pubkey="cc" * 32,
            did="did:key:zContact",
            relays=["wss://peer.example"],
            labels=["fleet"],
            name="peer-1",
        )
        ab.close()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_build_status_shows_identity_relays_contacts(self) -> None:
        status = build_status(db_dir=self.tmp, org="dirgha.mail")
        self.assertEqual(status["status"], "OK")
        self.assertTrue(status["state_loaded"])
        self.assertEqual(status["identity"]["did_key"], self.did)
        self.assertEqual(status["identity"]["npub"], self.npub)
        self.assertEqual(status["relays"]["source"], "address-book")
        self.assertEqual(status["relays"]["configured"], ["wss://self.example"])
        self.assertEqual(status["contacts"]["count"], 1)
        self.assertEqual(status["contacts"]["items"][0]["did"], "did:key:zContact")
        self.assertEqual(status["contacts"]["items"][0]["labels"], ["fleet"])
        self.assertIsNone(status["nip05"]["configured"])
        self.assertIsNone(status["did_web"]["configured"])
        text = format_status_text(status)
        self.assertIn(self.did, text)
        self.assertIn(self.npub, text)
        self.assertIn("wss://self.example", text)
        self.assertIn("did:key:zContact", text)
        self.assertIn("Honest limits", text)

    def test_build_status_relay_override_and_no_state(self) -> None:
        status = build_status(
            db_dir=self.tmp, org="dirgha.mail", relays="wss://cli.example,ws://127.0.0.1:7777"
        )
        self.assertEqual(status["relays"]["source"], "cli-override")
        self.assertEqual(
            status["relays"]["configured"], ["wss://cli.example", "ws://127.0.0.1:7777"]
        )
        missing = self.tmp / "does-not-exist"
        status2 = build_status(db_dir=missing, org="dirgha.mail")
        self.assertEqual(status2["status"], "NO_STATE")
        self.assertFalse(status2["state_loaded"])
        self.assertIsNone(status2["identity"])
        self.assertFalse(missing.exists())
        with self.assertRaises(ValueError):
            build_status(db_dir=self.tmp, relays="https://not-a-relay")

    def test_build_onboarding_info(self) -> None:
        info = build_onboarding_info(
            db_dir=self.tmp,
            org="dirgha.mail",
            relays="wss://self.example",
            nip05="_@example.com",
        )
        self.assertEqual(info["status"], "OK")
        self.assertEqual(info["address"], "status-node@dirgha.mail")
        self.assertIn("<svg", info["qr_svg"])
        parsed = parse_onboarding_uri(info["uri"])
        self.assertEqual(parsed.did, self.did)
        self.assertEqual(parsed.npub, self.npub)
        self.assertEqual(parsed.relays, ("wss://self.example",))
        self.assertEqual(parsed.nip05, "_@example.com")
        self.assertEqual(info["payload"]["address"], "status-node@dirgha.mail")
        with self.assertRaises(ValueError):
            build_onboarding_info(db_dir=self.tmp / "missing", org="dirgha.mail")

    def test_cli_status_and_onboard_subprocess(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "postboxd.cli",
                "status",
                "--db-dir",
                str(self.tmp),
                "--json",
            ],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "OK")
        self.assertEqual(data["identity"]["did_key"], self.did)
        self.assertEqual(data["relays"]["configured"], ["wss://self.example"])
        self.assertEqual(data["contacts"]["count"], 1)

        proc2 = subprocess.run(
            [
                sys.executable,
                "-m",
                "postboxd.cli",
                "status",
                "--db-dir",
                str(self.tmp),
            ],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        self.assertIn(self.did, proc2.stdout)
        self.assertIn("Contacts", proc2.stdout)

        proc3 = subprocess.run(
            [
                sys.executable,
                "-m",
                "postboxd.cli",
                "onboard",
                "--db-dir",
                str(self.tmp),
                "--relays",
                "wss://self.example",
            ],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc3.returncode, 0, proc3.stderr)
        onboard = json.loads(proc3.stdout)
        self.assertEqual(onboard["status"], "OK")
        self.assertIn("<svg", onboard["qr_svg"])
        self.assertEqual(parse_onboarding_uri(onboard["uri"]).did, self.did)


if __name__ == "__main__":
    unittest.main()
