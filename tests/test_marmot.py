"""Tests for the Marmot transport-envelope compatibility module.

Pinned vectors come from the Marmot spec itself, independent of this code:

* the complete unsigned kind 1210 ``group_disbanded`` app event and its id
  ``126e4707...`` from ``foundation/application-messages.md``;
* ``derive_suite_slot`` for ``d_primary = 0x11 * 32`` and ciphersuite
  ``0x0020`` = ``065cc2a7...`` from ``foundation/key-packages.md``.

Everything else is roundtrip/property testing over the envelope rules in
``transports/nostr.md``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import unittest

from postboxd import marmot
from postboxd.crypto_hal import (
    compute_event_id,
    nip44_conv_key,
    schnorr_derive_pubkey,
    schnorr_sign,
    schnorr_verify,
)
from postboxd.marmot import (
    BLE_GATT_MTU_BYTES,
    KIND_GROUP_MESSAGE,
    KIND_KEYPACKAGE,
    KIND_WELCOME_LEGACY,
    KIND_WELCOME_PQ,
    LORA_MAX_MTU_BYTES,
    LORA_MIN_MTU_BYTES,
    MAX_GROUP_EVENT_CONTENT_BYTES,
    MAX_KEYPACKAGE_BYTES,
    MarmotEnvelope,
    MarmotValidationError,
    build_app_event,
    build_keypackage_event,
    build_legacy_welcome_rumor,
    build_pq_welcome_rumor,
    derive_suite_slot,
    group_message_event,
    mls_message_id,
    open_app_event,
    parse_app_event,
    parse_group_message_event,
    parse_keypackage_event,
    parse_welcome_rumor,
    payload_budget,
    seal_app_event,
    slot_deletion_event,
    unwrap_welcome_gift,
    wrap_welcome_gift,
)

# Private key 1 has the even-Y generator as its BIP-340 public key, which is
# the pubkey used by the Marmot spec's kind 1210 example vector.
_ACCOUNT_PRIV = "00" * 31 + "01"
_ACCOUNT_PUB = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

_CIPHERSUITE = 0x0001
_APP_EXTENSIONS = [0x0006]  # app_data_dictionary
_PROPOSALS = [0x0008]  # app_data_update
_APP_COMPONENTS = [0x8009]  # account-identity-proof.v2

_SPEC_1210_ID = "126e47076e4d0a75ed260b279c33ed433acd764fc80e2de2e0315a64116d1f52"
_SPEC_1210_CONTENT = (
    '{"v":1,"system_type":"group_disbanded","text":"Group disbanded",'
    '"data":{"actor":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}}'
)
_SPEC_SUITE_SLOT_ID = "065cc2a7849248d2be4b28e06b083a9806350804eab30a9f928b463851e014a2"

_RUMOR_KINDS = (KIND_WELCOME_LEGACY, KIND_WELCOME_PQ)


def _resign(event: dict, priv_hex: str) -> dict:
    """Recompute id (and sig for signed kinds) after mutating a transport event."""
    event = {key: value for key, value in event.items() if key != "sig"}
    event["id"] = compute_event_id(event)
    if event["kind"] not in _RUMOR_KINDS:
        event["sig"] = schnorr_sign(priv_hex, event["id"])
    return event


def _reid(event: dict) -> dict:
    """Recompute the id of an unsigned Welcome rumor after mutating it."""
    event = dict(event)
    event.pop("sig", None)
    event["id"] = compute_event_id(event)
    return event


def _keypackage_event(**overrides) -> dict:
    kwargs = dict(
        slot_id=bytes([0x11]) * 32,
        keypackage_ref="ab" * 32,
        ciphersuite=_CIPHERSUITE,
        extensions=_APP_EXTENSIONS,
        proposals=_PROPOSALS,
        app_components=_APP_COMPONENTS,
        mls_message_bytes=b"\x00\x01" + b"opaque keypackage",
        created_at=1_700_000_000,
    )
    kwargs.update(overrides)
    return build_keypackage_event(_ACCOUNT_PUB, _ACCOUNT_PRIV, **kwargs)


def _pq_welcome_bytes() -> bytes:
    """Synthetic MarmotPqWelcomeV1 shape: version, kem_id, enc, HPKE ciphertext."""
    return (
        bytes([marmot.PQ_WELCOME_VERSION])
        + marmot.PQ_WELCOME_KEM_ID.to_bytes(2, "big")
        + b"\x01" * marmot.PQ_WELCOME_ENC_BYTES
        + b"\x02" * 52
    )


class TestMarmotEnvelope(unittest.TestCase):
    def test_keypackage_roundtrip_and_stable_id(self) -> None:
        event = _keypackage_event()
        envelope = MarmotEnvelope.from_nostr_event(event)
        self.assertEqual(envelope.kind, KIND_KEYPACKAGE)
        self.assertEqual(envelope.mls_message_bytes, b"\x00\x01opaque keypackage")
        self.assertEqual(envelope.content, event["content"])

        again = envelope.to_nostr_event(
            _ACCOUNT_PUB, _ACCOUNT_PRIV, created_at=event["created_at"]
        )
        self.assertEqual(again["id"], event["id"])
        self.assertEqual(again["sig"], event["sig"])

        # Independent NIP-01 id computation, not using postboxd.marmot.
        expected = hashlib.sha256(
            json.dumps(
                [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        self.assertEqual(event["id"], expected)

    def test_keypackage_parse_fields(self) -> None:
        publication = parse_keypackage_event(_keypackage_event(client="machine-mail"))
        self.assertEqual(publication.slot_id, "11" * 32)
        self.assertEqual(publication.keypackage_ref, "ab" * 32)
        self.assertEqual(publication.ciphersuite, _CIPHERSUITE)
        self.assertEqual(publication.extensions, (0x0006,))
        self.assertEqual(publication.proposals, (0x0008,))
        self.assertEqual(publication.app_components, (0x8009,))
        self.assertEqual(publication.client, "machine-mail")
        self.assertEqual(publication.mls_message_bytes, b"\x00\x01opaque keypackage")
        self.assertEqual(publication.pubkey, _ACCOUNT_PUB)

    def test_missing_and_duplicate_keypackage_tags_rejected(self) -> None:
        event = _keypackage_event()
        mutations = [
            [tag for tag in event["tags"] if tag[0] != "d"],  # missing d
            event["tags"] + [["d", "22" * 32]],  # duplicate d
            event["tags"] + [["app_components", "0x8009"]],  # duplicate id-list tag
            [
                ["app_components", "0x8001"] if tag[0] == "app_components" else tag
                for tag in event["tags"]
            ],  # app_components without mandatory 0x8009
            [
                ["mls_protocol_version", "0.9"] if tag[0] == "mls_protocol_version" else tag
                for tag in event["tags"]
            ],
        ]
        for tags in mutations:
            with self.subTest(tags=tags):
                with self.assertRaises(MarmotValidationError):
                    MarmotEnvelope.from_nostr_event(_resign({**event, "tags": tags}, _ACCOUNT_PRIV))

    def test_oversize_keypackage_rejected(self) -> None:
        event = _keypackage_event()
        content = base64.b64encode(b"\x00" * (MAX_KEYPACKAGE_BYTES + 1)).decode("ascii")
        envelope = MarmotEnvelope(KIND_KEYPACKAGE, event["tags"], content)
        with self.assertRaises(MarmotValidationError):
            envelope.validate()

    def test_tampered_content_and_signature_rejected(self) -> None:
        event = _keypackage_event()
        tampered = dict(event)
        tampered["content"] = base64.b64encode(b"tampered").decode("ascii")
        with self.assertRaises(MarmotValidationError):
            MarmotEnvelope.from_nostr_event(tampered)

        bad_sig = dict(event)
        bad_sig["sig"] = "00" * 64
        with self.assertRaises(MarmotValidationError):
            MarmotEnvelope.from_nostr_event(bad_sig)

    def test_unsigned_rumor_kinds_cannot_be_signed_events(self) -> None:
        rumor = build_legacy_welcome_rumor(
            _ACCOUNT_PUB,
            b"\x00\x01welcome",
            relays=["wss://relay.example"],
            keypackage_event_id="ab" * 32,
            created_at=1_700_000_000,
        )
        signed_rumor = _resign(rumor, _ACCOUNT_PRIV)
        signed_rumor["sig"] = schnorr_sign(_ACCOUNT_PRIV, signed_rumor["id"])
        with self.assertRaises(MarmotValidationError):
            MarmotEnvelope.from_nostr_event(signed_rumor)


class TestGroupMessages(unittest.TestCase):
    def test_group_message_roundtrip(self) -> None:
        ephemeral_priv = "22" * 32
        group_id = "33" * 32
        ciphertext = b"\x00" * 12 + b"\x01" * 16 + b"mls application bytes"
        event = group_message_event(
            ephemeral_priv,
            group_id,
            ciphertext,
            expiration=1_800_000_000,
            created_at=1_700_000_000,
        )
        self.assertEqual(event["tags"], [["h", group_id], ["expiration", "1800000000"]])
        parsed = parse_group_message_event(event)
        self.assertEqual(parsed.nostr_group_id, group_id)
        self.assertEqual(parsed.ciphertext, ciphertext)
        self.assertEqual(parsed.expiration, 1_800_000_000)
        self.assertEqual(parsed.event_id, event["id"])
        self.assertEqual(event["pubkey"], schnorr_derive_pubkey(ephemeral_priv))

    def test_group_message_tag_rules(self) -> None:
        ephemeral_priv = "22" * 32
        group_id = "33" * 32
        event = group_message_event(ephemeral_priv, group_id, b"\x00" * 28, created_at=1_700_000_000)
        mutations = [
            [tag for tag in event["tags"] if tag[0] != "h"],  # missing h
            event["tags"] + [["h", group_id]],  # duplicate h
            event["tags"] + [["x", "y"]],  # forbidden extra tag
            [["h", group_id, "extra"]],  # h with two values
            [["h", "aa" * 31]],  # short group id
        ]
        for tags in mutations:
            with self.subTest(tags=tags):
                with self.assertRaises(MarmotValidationError):
                    MarmotEnvelope.from_nostr_event(_resign({**event, "tags": tags}, ephemeral_priv))

    def test_group_message_size_limits(self) -> None:
        group_id = "33" * 32
        short = MarmotEnvelope(
            KIND_GROUP_MESSAGE,
            [["h", group_id]],
            base64.b64encode(b"\x00" * 27).decode("ascii"),
        )
        with self.assertRaises(MarmotValidationError):
            short.validate()

        oversize = MarmotEnvelope(
            KIND_GROUP_MESSAGE,
            [["h", group_id]],
            base64.b64encode(b"\x00" * (MAX_GROUP_EVENT_CONTENT_BYTES + 1)).decode("ascii"),
        )
        with self.assertRaises(MarmotValidationError):
            oversize.validate()


class TestWelcomeRumors(unittest.TestCase):
    def test_legacy_welcome_rumor_tags(self) -> None:
        rumor = build_legacy_welcome_rumor(
            _ACCOUNT_PUB,
            b"\x00\x01welcome",
            relays=["wss://relay.example", "ws://relay2.example"],
            keypackage_event_id="ab" * 32,
            ratchet_tree=["ratchet_tree", "1", "cd" * 32, "128", "0", "blossom-v1 abc"],
            created_at=1_700_000_000,
        )
        parsed = parse_welcome_rumor(rumor)
        self.assertEqual(parsed.kind, KIND_WELCOME_LEGACY)
        self.assertEqual(parsed.mls_welcome_bytes, b"\x00\x01welcome")
        self.assertEqual(parsed.keypackage_event_id, "ab" * 32)
        self.assertIsNone(parsed.reinit_keypackage_ref)
        self.assertEqual(parsed.relays, ("wss://relay.example", "ws://relay2.example"))
        self.assertEqual(parsed.ratchet_tree, ("1", "cd" * 32, "128", "0", "blossom-v1 abc"))
        self.assertNotIn("sig", rumor)
        self.assertEqual(rumor["id"], compute_event_id(rumor))

    def test_legacy_welcome_tag_rules(self) -> None:
        rumor = build_legacy_welcome_rumor(
            _ACCOUNT_PUB,
            b"\x00\x01welcome",
            relays=["wss://relay.example"],
            keypackage_event_id="ab" * 32,
            created_at=1_700_000_000,
        )
        mutations = [
            [["e", "ab" * 32], ["i", "cd" * 32], ["relays", "wss://relay.example"]],  # both
            [["relays", "wss://relay.example"]],  # neither
            [["e", "ab" * 32]],  # missing relays
            [["e", "ab" * 32], ["relays", "wss://a", "wss://a"]],  # duplicate relay
            [["e", "ab" * 32], ["relays", "http://a"]],  # bad scheme
        ]
        for tags in mutations:
            with self.subTest(tags=tags):
                with self.assertRaises(MarmotValidationError):
                    parse_welcome_rumor(_reid({**rumor, "tags": tags}))

    def test_pq_welcome_rumor_shape(self) -> None:
        pq_bytes = _pq_welcome_bytes()
        rumor = build_pq_welcome_rumor(_ACCOUNT_PUB, pq_bytes, created_at=1_700_000_000)
        self.assertEqual(rumor["tags"], [])
        parsed = parse_welcome_rumor(rumor)
        self.assertEqual(parsed.kind, KIND_WELCOME_PQ)
        self.assertEqual(parsed.pq_welcome_bytes, pq_bytes)
        self.assertEqual(parsed.mls_welcome_bytes, b"")

        with self.assertRaises(MarmotValidationError):  # tags MUST be empty
            parse_welcome_rumor(_reid({**rumor, "tags": [["x", "y"]]}))
        with self.assertRaises(MarmotValidationError):  # below 1,175-byte minimum
            MarmotEnvelope(
                KIND_WELCOME_PQ,
                [],
                base64.b64encode(pq_bytes[:-1]).decode("ascii"),
            ).validate()

    def test_welcome_gift_wrap_roundtrip(self) -> None:
        sender_priv = "33" * 32
        sender_pub = schnorr_derive_pubkey(sender_priv)
        recipient_priv = "44" * 32
        recipient_pub = schnorr_derive_pubkey(recipient_priv)
        welcome = b"\x00\x01" + b"opaque MLS welcome"
        rumor = build_legacy_welcome_rumor(
            sender_pub,
            welcome,
            relays=["wss://relay.example"],
            keypackage_event_id="ab" * 32,
            created_at=1_700_000_100,
        )
        gift = wrap_welcome_gift(rumor, recipient_pub, sender_priv, created_at=1_700_000_100)
        self.assertEqual(gift["kind"], marmot.KIND_GIFT_WRAP)
        self.assertEqual(gift["tags"], [["p", recipient_pub]])

        unwrapped, seal = unwrap_welcome_gift(gift, recipient_priv)
        self.assertEqual(unwrapped, rumor)
        self.assertEqual(seal["kind"], marmot.KIND_SEAL)
        self.assertEqual(seal["tags"], [])
        self.assertEqual(parse_welcome_rumor(unwrapped).mls_welcome_bytes, welcome)

        with self.assertRaises(MarmotValidationError):  # not addressed to this device
            unwrap_welcome_gift(gift, "55" * 32)

    def test_pq_welcome_gift_wrap_roundtrip(self) -> None:
        e2_priv = "55" * 32
        e2_pub = schnorr_derive_pubkey(e2_priv)
        recipient_priv = "44" * 32
        recipient_pub = schnorr_derive_pubkey(recipient_priv)
        pq_bytes = _pq_welcome_bytes()
        rumor = build_pq_welcome_rumor(e2_pub, pq_bytes, created_at=1_700_000_100)
        gift = wrap_welcome_gift(rumor, recipient_pub, e2_priv, created_at=1_700_000_100)
        unwrapped, seal = unwrap_welcome_gift(gift, recipient_priv)
        self.assertEqual(unwrapped, rumor)
        self.assertEqual(seal["pubkey"], e2_pub)
        self.assertEqual(parse_welcome_rumor(unwrapped).pq_welcome_bytes, pq_bytes)


class TestApplicationMessages(unittest.TestCase):
    def test_spec_kind_1210_id_vector(self) -> None:
        event = build_app_event(
            _ACCOUNT_PUB,
            _SPEC_1210_CONTENT,
            kind=1210,
            tags=[["system", "group_disbanded"]],
            created_at=1_700_000_000,
        )
        self.assertEqual(event["id"], _SPEC_1210_ID)
        self.assertEqual(event["pubkey"], _ACCOUNT_PUB)
        self.assertEqual(event["content"], _SPEC_1210_CONTENT)

    def test_app_event_validation(self) -> None:
        event = build_app_event(_ACCOUNT_PUB, "hello", created_at=1_700_000_000)
        signed = dict(event, sig="00" * 64)
        with self.assertRaises(MarmotValidationError):
            parse_app_event(signed)
        with self.assertRaises(MarmotValidationError):
            parse_app_event(dict(event, extra="x"))
        with self.assertRaises(MarmotValidationError):
            parse_app_event(dict(event, content="tampered"))
        with self.assertRaises(MarmotValidationError):
            parse_app_event('{"id":"aa","id":"bb"}')  # duplicate JSON member

    def test_nip44_encrypted_app_message_roundtrip(self) -> None:
        alice_priv, bob_priv = "11" * 32, "22" * 32
        alice_pub = schnorr_derive_pubkey(alice_priv)
        bob_pub = schnorr_derive_pubkey(bob_priv)
        event = build_app_event(
            alice_pub,
            "hello marmot",
            tags=[["p", bob_pub]],
            created_at=1_700_000_000,
        )
        sealed = seal_app_event(event, nip44_conv_key(alice_priv, bob_pub))
        self.assertEqual(base64.b64decode(sealed)[0], 2)  # NIP-44 v2

        opened = open_app_event(sealed, nip44_conv_key(bob_priv, alice_pub))
        self.assertEqual(opened, event)

        tampered = sealed[:-4] + ("AAAA" if sealed[-4:] != "AAAA" else "BBBB")
        with self.assertRaises(ValueError):
            open_app_event(tampered, nip44_conv_key(bob_priv, alice_pub))


class TestSpecVectorsAndBudget(unittest.TestCase):
    def test_derive_suite_slot_spec_vector(self) -> None:
        self.assertEqual(derive_suite_slot(bytes([0x11]) * 32, 0x0020), _SPEC_SUITE_SLOT_ID)
        self.assertEqual(derive_suite_slot("11" * 32, 0x20), _SPEC_SUITE_SLOT_ID)

    def test_payload_budget_ble(self) -> None:
        budget = payload_budget(BLE_GATT_MTU_BYTES, 94)
        self.assertEqual(budget.usable_payload_bytes, 406)
        self.assertTrue(budget.fits(406))
        self.assertFalse(budget.fits(407))
        self.assertEqual(budget.fragment_sizes(1000), (406, 406, 188))
        plan = budget.plan(1000)
        self.assertFalse(plan["fits_one_frame"])
        self.assertEqual(plan["fragment_count"], 3)
        self.assertEqual(plan["fragment_sizes"], [406, 406, 188])

    def test_payload_budget_lora(self) -> None:
        self.assertEqual(payload_budget(255, 16).usable_payload_bytes, 239)
        self.assertEqual(payload_budget(LORA_MIN_MTU_BYTES, 16).usable_payload_bytes, 82)
        self.assertEqual(payload_budget(LORA_MAX_MTU_BYTES, 16).usable_payload_bytes, 496)
        self.assertTrue(payload_budget(255, 16).fits(239))
        self.assertEqual(payload_budget(98, 16).fragment_sizes(200), (82, 82, 36))

    def test_payload_budget_rejects_impossible_frames(self) -> None:
        with self.assertRaises(MarmotValidationError):
            payload_budget(0, 0)
        with self.assertRaises(MarmotValidationError):
            payload_budget(500, -1)
        with self.assertRaises(MarmotValidationError):
            payload_budget(500, 500).fragment_sizes(1)

    def test_mls_message_id(self) -> None:
        self.assertEqual(mls_message_id(b"abc"), hashlib.sha256(b"abc").digest())
        self.assertEqual(len(mls_message_id(b"")), 32)

    def test_slot_deletion_event(self) -> None:
        event = slot_deletion_event(_ACCOUNT_PUB, _ACCOUNT_PRIV, "11" * 32, created_at=1_700_000_000)
        self.assertEqual(event["kind"], marmot.KIND_DELETION)
        self.assertIn(["a", f"30443:{_ACCOUNT_PUB}:{'11' * 32}"], event["tags"])
        self.assertIn(["k", "30443"], event["tags"])
        self.assertEqual(event["id"], compute_event_id(event))
        self.assertTrue(schnorr_verify(_ACCOUNT_PUB, event["id"], event["sig"]))


if __name__ == "__main__":
    unittest.main()
