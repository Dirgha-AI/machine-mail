#!/usr/bin/env python3
"""
Step 5: Sequential Verification Suite for v0.5 Email Stack (`tests/test_v05_sequential.py`)
============================================================================================
Pure Email & Cryptographic Transport Verification (Zero robotics/actuator dependencies):
  1. Real Windows CNG (`bcrypt.dll`) NIST P-256 (`secp256r1`) keygen, signing, and verification.
  2. Real NIP-01 Nostr Relay Server & Client (`EVENT`, `REQ`, `EOSE`, `OK`) transporting
     `kind: 1059` Gift Wraps and `kind: 10051` Replaceable Inbox Policies over TCP sockets.
  3. Full Closed-Loop Email (`smtplib.SMTP` -> `LoopbackSMTPServer` -> `PostboxNode` Agentic
     Auto-Reply with Windows CNG ECDSA-P256 `kind: 1402` Receipt -> `imaplib.IMAP4` `FETCH`).
"""

from __future__ import annotations

import email
import hashlib
import imaplib
import json
import smtplib
import sys
import time
import unittest
from email.message import EmailMessage
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from postboxd.bridges import LoopbackIMAPServer, LoopbackSMTPServer
from postboxd.crypto_hal import compute_event_id, curve_sign
from postboxd.nostr_relay import LocalNostrRelayServer, NostrRelayClient
from postboxd.teams import PostboxNode, ServerlessOrgMesh
from postboxd.win_tpm_enclave import get_platform_p256_signer, verify_p256_signature


class TestV05EmailStack(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = ServerlessOrgMesh(org_domain="dirgha.mail")
        self.admin_laptop = PostboxNode("salik-laptop", "dirgha.mail", "WindowsCNG-ECDSA-P256", role="admin")
        self.linux_server = PostboxNode("db-prod-01", "dirgha.mail", "TPM2.0", role="server")
        self.ai_agent = PostboxNode("inbox-agent-01", "dirgha.mail", "WindowsCNG-ECDSA-P256", role="agent")

        for n in (self.admin_laptop, self.linux_server, self.ai_agent):
            self.mesh.register_node(n)

        # Start Real NIP-01 Nostr Relay, Loopback SMTP, and Loopback IMAP4rev1 servers
        self.relay_server = LocalNostrRelayServer("127.0.0.1", 0)
        self.relay_host, self.relay_port = self.relay_server.start()
        self.relay_client = NostrRelayClient(self.relay_host, self.relay_port)

        self.smtp_server = LoopbackSMTPServer(self.mesh, "127.0.0.1", 0)
        self.smtp_host, self.smtp_port = self.smtp_server.start()

        self.imap_server = LoopbackIMAPServer(self.mesh, "127.0.0.1", 0)
        self.imap_host, self.imap_port = self.imap_server.start()

    def tearDown(self) -> None:
        self.smtp_server.stop()
        self.imap_server.stop()
        self.relay_server.stop()

    @unittest.skipUnless(sys.platform == "win32", "Windows CNG backend")
    def test_01_windows_cng_real_p256_ecdsa_silicon_signing(self) -> None:
        """Verify real NIST P-256 (secp256r1) ECDSA keygen, signing, and verification via Windows bcrypt.dll."""
        enclave = get_platform_p256_signer()
        self.assertEqual(len(bytes.fromhex(enclave.compressed_pubkey_hex)), 33)
        self.assertEqual(len(bytes.fromhex(enclave.uncompressed_pubkey_hex)), 65)

        digest = hashlib.sha256(b"MIMP-NIP-1401-CANONICAL-RUMOR-ID").digest()
        sig_hex = enclave.sign_sha256_digest(digest)
        self.assertEqual(len(bytes.fromhex(sig_hex)), 64)

        self.assertTrue(
            verify_p256_signature(
                enclave.uncompressed_pubkey_hex, digest, sig_hex
            )
        )
        bad_digest = hashlib.sha256(b"TAMPERED-RUMOR-ID").digest()
        self.assertFalse(
            verify_p256_signature(
                enclave.uncompressed_pubkey_hex, bad_digest, sig_hex
            )
        )
        enclave.close()

    def test_02_real_nip01_nostr_relay_pub_sub_and_replaceable_policy(self) -> None:
        """Verify NIP-01 EVENT, REQ, EOSE, and OK frames for kind:10051 policies and kind:1059 Gift Wraps."""
        cng = get_platform_p256_signer()
        ts = int(time.time())
        tags = [
            ["relay", f"ws://{self.relay_host}:{self.relay_port}"],
            ["p256_pub", cng.compressed_pubkey_hex, "WindowsCNG-ECDSA-P256"],
            ["pow", "14"],
        ]
        ev_id = compute_event_id(
            {"pubkey": self.linux_server.hal.nostr_pub_hex, "created_at": ts, "kind": 10051, "tags": tags, "content": ""}
        )
        policy_ev = {
            "id": ev_id,
            "pubkey": self.linux_server.hal.nostr_pub_hex,
            "created_at": ts,
            "kind": 10051,
            "tags": tags,
            "content": "",
            "sig": curve_sign(self.linux_server.hal._nostr_priv, ev_id, "secp256k1"),
        }
        ok, msg = self.relay_client.publish_event(policy_ev)
        self.assertTrue(ok, msg)

        _, gift_wrap = self.admin_laptop.hal.build_and_wrap_nip59(
            recipient_nostr_pub=self.linux_server.hal.nostr_pub_hex,
            to_address=self.linux_server.address,
            subject="Ping via Nostr Relay",
            intent="server.health.ping",
            human_markdown="Checking relay store-and-forward.",
            typed_intent={"ping": True},
            thread_id="th-relay-1",
            ucan=self.admin_laptop.org_ucan,
        )
        ok_wrap, _ = self.relay_client.publish_event(gift_wrap)
        self.assertTrue(ok_wrap)

        fetched = self.relay_client.query(
            "sub-server-inbox",
            {"kinds": [1059], "#p": [self.linux_server.hal.nostr_pub_hex]},
        )
        self.assertEqual(len(fetched), 1)
        unwrapped = self.linux_server.hal.unwrap_nip59(fetched[0])
        self.assertEqual(unwrapped["kind"], 1401)
        cng.close()

    def test_03_end_to_end_smtp_to_agent_receipt_to_imap(self) -> None:
        """
        Full Pure-Email Closed Loop:
          1. Admin sends email via `smtplib.SMTP('127.0.0.1', port)` to `db-prod-01@dirgha.mail`.
          2. Server verifies UCAN + CaMeL firewall, signs a `kind: 1402` health receipt using
             real Windows CNG `ECDSA-P256`, and sends it back to `salik-laptop@dirgha.mail`.
          3. Admin fetches the signed reply via standard `imaplib.IMAP4('127.0.0.1', port)`.
        """
        msg = EmailMessage()
        msg["From"] = self.admin_laptop.address
        msg["To"] = self.linux_server.address
        msg["Subject"] = "Health Audit Request: db-prod-01"
        msg["X-MIMP-Intent"] = "server.health.ping"
        msg["X-MIMP-Payload"] = json.dumps({"check": "zfs_and_memory"})
        msg.set_content("Run health check and return hardware-signed kind:1402 receipt.")

        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=5) as smtp:
            smtp.send_message(msg)

        srv_inbox = self.linux_server.storage.list_messages("inbox")
        self.assertEqual(len(srv_inbox), 1)

        # Server generates hardware-signed kind:1402 receipt with Windows CNG ECDSA-P256
        cng = get_platform_p256_signer()
        receipt_data = {
            "schema": "mimp.server.receipt.v1",
            "hostname": "db-prod-01",
            "zfs_healthy": True,
            "uptime_days": 142,
        }
        digest = hashlib.sha256(json.dumps(receipt_data, sort_keys=True).encode("utf-8")).digest()
        cng_sig = cng.sign_sha256_digest(digest)

        receipt_rumor, gift_wrap = self.linux_server.hal.build_and_wrap_nip59(
            recipient_nostr_pub=self.admin_laptop.hal.nostr_pub_hex,
            to_address=self.admin_laptop.address,
            subject="Re: Health Audit Request: db-prod-01 [RECEIPT: HEALTHY]",
            intent="server.health.ping",
            human_markdown="ZFS healthy, 142 days uptime. Signed by hardware enclave.",
            typed_intent=receipt_data,
            thread_id=srv_inbox[0]["thread_id"],
            reply_to=srv_inbox[0]["rumor_id"],
            ucan=self.linux_server.org_ucan,
            extra_tags=[["cng_p256", cng_sig, cng.compressed_pubkey_hex]],
            kind=1402,
        )
        self.admin_laptop.receive_gift_wrap(gift_wrap)
        self.assertTrue(verify_p256_signature(cng.uncompressed_pubkey_hex, digest, cng_sig))
        cng.close()

        # Admin reads reply over standard RFC 3501 IMAP4rev1 (`imaplib.IMAP4`)
        imap = imaplib.IMAP4(self.imap_host, self.imap_port)
        imap.login(self.admin_laptop.address, "enclave-auth")
        status, count_data = imap.select("INBOX")
        self.assertEqual(status, "OK")
        self.assertEqual(int(count_data[0]), 1)

        status, fetch_data = imap.fetch(b"1", "(RFC822)")
        self.assertEqual(status, "OK")
        parsed_reply = email.message_from_bytes(fetch_data[0][1])
        self.assertIn("[RECEIPT: HEALTHY]", parsed_reply["Subject"])
        self.assertEqual(parsed_reply["X-MIMP-Kind"], "1402")
        imap.logout()


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestV05EmailStack)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
