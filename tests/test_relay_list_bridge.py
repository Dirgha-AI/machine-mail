"""kind:10051 <-> NIP-65 kind:10002 relay-list bridge and outbox selection tests."""
from __future__ import annotations

import json
import unittest

from postboxd.crypto_hal import HardwareEnclaveHAL, curve_verify
from postboxd.relay_list import (
    Relay,
    RelayListError,
    build_nip65_event,
    coerce_relays,
    merge_relays,
    parse_nip65_event,
    parse_policy_event,
    policy_event_from_relay_list,
    policy_to_relay_list,
    publish_nip65_event,
    publish_policy_event,
    relay_list_to_tags,
    select_mention_relays,
    select_outbox_relays,
    select_read_relays,
    select_source_relays,
    select_write_relays,
)


class FakeRelayClient:
    def __init__(self, ok: bool = True, reason: str = "") -> None:
        self.ok = ok
        self.reason = reason
        self.published: list[dict] = []

    def publish_event(self, event: dict) -> tuple[bool, str]:
        self.published.append(event)
        return self.ok, self.reason


class TestRelayListBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.hal = HardwareEnclaveHAL(handle="relay-list-node", enclave_profile="TPM2.0", org_domain="dirgha.mail")

    def test_build_and_parse_nip65_roundtrip(self) -> None:
        relays = [
            Relay("wss://both.example"),
            Relay("wss://write.example", read=False, write=True),
            Relay("wss://read.example", read=True, write=False),
        ]
        ev = build_nip65_event(
            self.hal._nostr_priv,
            self.hal.nostr_pub_hex,
            relays,
            created_at=1_700_000_000,
        )
        self.assertEqual(ev["kind"], 10002)
        self.assertEqual(ev["content"], "")
        self.assertEqual(
            ev["tags"],
            [
                ["r", "wss://both.example"],
                ["r", "wss://write.example", "write"],
                ["r", "wss://read.example", "read"],
            ],
        )
        self.assertTrue(curve_verify(ev["pubkey"], ev["id"], ev["sig"], "secp256k1"))
        parsed = parse_nip65_event(ev, verify=True)
        self.assertEqual(parsed, relays)
        self.assertEqual(select_write_relays(parsed), ["wss://both.example", "wss://write.example"])
        self.assertEqual(select_read_relays(parsed), ["wss://both.example", "wss://read.example"])

    def test_nip65_parse_merges_duplicates_and_ignores_other_tags(self) -> None:
        ev = {
            "kind": 10002,
            "tags": [
                ["client", "postboxd"],
                ["r", "wss://relay.example", "read"],
                ["r", "wss://relay.example", "write"],
                ["r", "wss://relay.example"],
            ],
        }
        self.assertEqual(parse_nip65_event(ev), [Relay("wss://relay.example", True, True)])

    def test_nip65_rejections(self) -> None:
        with self.assertRaises(RelayListError) as ctx:
            parse_nip65_event({"kind": 10051, "tags": []})
        self.assertEqual(ctx.exception.code, "INVALID_KIND")
        for tags, code in [
            ([["r"]], "INVALID_TAG"),
            ([["r", "https://relay.example"]], "INVALID_RELAY"),
            ([["r", "wss://relay.example", "admin"]], "INVALID_MARKER"),
            ([["r", "wss://relay.example", 1]], "INVALID_MARKER"),
            ("not-a-list", "INVALID_EVENT"),
        ]:
            with self.assertRaises(RelayListError) as ctx:
                parse_nip65_event({"kind": 10002, "tags": tags})
            self.assertEqual(ctx.exception.code, code, tags)
        with self.assertRaises(RelayListError) as ctx:
            Relay("wss://relay.example", read=False, write=False)
        self.assertEqual(ctx.exception.code, "INVALID_MARKER")

    def test_nip65_signature_verification(self) -> None:
        ev = build_nip65_event(
            self.hal._nostr_priv,
            self.hal.nostr_pub_hex,
            ["wss://relay.example"],
            created_at=1_700_000_000,
        )
        tampered = dict(ev, sig=("00" if ev["sig"][:2] != "00" else "01") + ev["sig"][2:])
        with self.assertRaises(RelayListError) as ctx:
            parse_nip65_event(tampered, verify=True)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")
        tampered_id = dict(ev, id="00" * 32)
        with self.assertRaises(RelayListError) as ctx:
            parse_nip65_event(tampered_id, verify=True)
        self.assertEqual(ctx.exception.code, "INVALID_ID")

    def test_policy_event_from_relay_list_roundtrip(self) -> None:
        relays = [
            Relay("wss://read.example", read=True, write=False),
            Relay("wss://write.example", read=False, write=True),
        ]
        policy = policy_event_from_relay_list(
            self.hal._nostr_priv,
            self.hal.nostr_pub_hex,
            "relay-list-node@dirgha.mail",
            relays,
            did=self.hal.did_key,
            p256_pub=self.hal.p256_pub_hex,
            enclave_profile=self.hal.enclave_profile,
            x509_cert=self.hal.x509_silicon_cert,
            created_at=1_700_000_000,
        )
        self.assertEqual(policy["kind"], 10051)
        self.assertTrue(curve_verify(policy["pubkey"], policy["id"], policy["sig"], "secp256k1"))
        parsed = parse_policy_event(policy, verify=True)
        self.assertEqual(parsed.address, "relay-list-node@dirgha.mail")
        self.assertEqual(parsed.did, self.hal.did_key)
        self.assertEqual(parsed.p256_pub, self.hal.p256_pub_hex)
        self.assertEqual(parsed.enclave_profile, "TPM2.0")
        self.assertEqual(parsed.x509_cert, self.hal.x509_silicon_cert)
        self.assertEqual(list(parsed.relays), relays)
        self.assertEqual(policy_to_relay_list(policy), relays)

    def test_legacy_policy_relay_tag_and_tcp_normalisation(self) -> None:
        legacy = {
            "id": "aa" * 32,
            "pubkey": "bb" * 32,
            "created_at": 1_700_000_000,
            "kind": 10051,
            "tags": [
                ["d", "legacy@dirgha.mail"],
                ["did", self.hal.did_key],
                ["relay", "tcp://127.0.0.1:7777"],
                ["relay", "wss://relay.example"],
            ],
            "content": "",
        }
        parsed = parse_policy_event(legacy)
        self.assertEqual(
            parsed.relays,
            (
                Relay("ws://127.0.0.1:7777", True, True),
                Relay("wss://relay.example", True, True),
            ),
        )

    def test_policy_rejections(self) -> None:
        with self.assertRaises(RelayListError) as ctx:
            parse_policy_event({"kind": 10002, "tags": []})
        self.assertEqual(ctx.exception.code, "INVALID_KIND")
        with self.assertRaises(RelayListError) as ctx:
            parse_policy_event({"kind": 10051, "tags": [["x509_cert", "not json"]]})
        self.assertEqual(ctx.exception.code, "INVALID_POLICY")
        with self.assertRaises(RelayListError) as ctx:
            parse_policy_event({"kind": 10051, "tags": [["relay", "https://bad.example"]]})
        self.assertEqual(ctx.exception.code, "INVALID_RELAY")
        with self.assertRaises(RelayListError) as ctx:
            policy_event_from_relay_list(
                self.hal._nostr_priv, self.hal.nostr_pub_hex, "", []
            )
        self.assertEqual(ctx.exception.code, "INVALID_ADDRESS")
        with self.assertRaises(RelayListError) as ctx:
            policy_event_from_relay_list(
                self.hal._nostr_priv, "ab" * 32, "node@dirgha.mail", []
            )
        self.assertEqual(ctx.exception.code, "PUBKEY_MISMATCH")

    def test_publish_wrappers(self) -> None:
        client = FakeRelayClient()
        ev = build_nip65_event(self.hal._nostr_priv, self.hal.nostr_pub_hex, ["wss://relay.example"])
        ok, reason = publish_nip65_event(client, ev)
        self.assertTrue(ok)
        self.assertEqual(client.published, [ev])
        policy = policy_event_from_relay_list(
            self.hal._nostr_priv, self.hal.nostr_pub_hex, "node@dirgha.mail", ["wss://relay.example"]
        )
        ok, reason = publish_policy_event(client, policy)
        self.assertTrue(ok)
        self.assertEqual(client.published[-1], policy)
        with self.assertRaises(RelayListError) as ctx:
            publish_nip65_event(client, policy)
        self.assertEqual(ctx.exception.code, "INVALID_KIND")
        with self.assertRaises(RelayListError) as ctx:
            publish_policy_event(client, ev)
        self.assertEqual(ctx.exception.code, "INVALID_KIND")

    def test_relay_coercion_and_tags(self) -> None:
        coerced = coerce_relays([
            "wss://a.example",
            ("wss://b.example", "read"),
            {"url": "wss://c.example", "read": False, "write": True},
            Relay("wss://a.example", True, False),
        ])
        self.assertEqual(
            coerced,
            [
                Relay("wss://a.example", True, True),
                Relay("wss://b.example", True, False),
                Relay("wss://c.example", False, True),
            ],
        )
        self.assertEqual(
            relay_list_to_tags(coerced),
            [
                ["r", "wss://a.example"],
                ["r", "wss://b.example", "read"],
                ["r", "wss://c.example", "write"],
            ],
        )
        with self.assertRaises(RelayListError) as ctx:
            coerce_relays([("wss://a.example", "admin")])
        self.assertEqual(ctx.exception.code, "INVALID_MARKER")
        with self.assertRaises(RelayListError) as ctx:
            coerce_relays([123])
        self.assertEqual(ctx.exception.code, "INVALID_RELAY")

    def test_outbox_selection(self) -> None:
        author = [
            Relay("wss://author-write.example", read=False, write=True),
            Relay("wss://author-read.example", read=True, write=False),
            Relay("wss://author-both.example"),
        ]
        tagged_a = [Relay("wss://tag-a-read.example", read=True, write=False)]
        tagged_b = [
            Relay("wss://tag-b-read.example", read=True, write=False),
            Relay("wss://author-write.example", read=True, write=False),
        ]
        selected = select_outbox_relays(
            author,
            [tagged_a, tagged_b],
            extra_relays=["wss://extra.example"],
        )
        self.assertEqual(
            selected,
            [
                "wss://author-write.example",
                "wss://author-both.example",
                "wss://tag-a-read.example",
                "wss://tag-b-read.example",
                "wss://extra.example",
            ],
        )
        self.assertEqual(
            select_outbox_relays(author, [tagged_a], max_relays=2),
            ["wss://author-write.example", "wss://author-both.example"],
        )
        self.assertEqual(select_source_relays(author), ["wss://author-write.example", "wss://author-both.example"])
        self.assertEqual(select_mention_relays(author), ["wss://author-read.example", "wss://author-both.example"])
        with self.assertRaises(RelayListError) as ctx:
            select_outbox_relays(author, extra_relays=["https://bad.example"])
        self.assertEqual(ctx.exception.code, "INVALID_RELAY")
        with self.assertRaises(RelayListError) as ctx:
            select_outbox_relays(author, max_relays=-1)
        self.assertEqual(ctx.exception.code, "INVALID_LIMIT")


if __name__ == "__main__":
    unittest.main()
