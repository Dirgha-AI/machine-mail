"""Ed25519 + settlement receipt tests (RFC 8032 vectors, tamper detection)."""

from __future__ import annotations

import unittest

from postboxd.payments.ed25519 import (
    generate_seed,
    public_key,
    sign,
    verify,
)
from postboxd.payments.settlement import (
    RECEIPT_SCHEMA,
    SettlementReceipt,
    SignedSettlementReceipt,
    canonical_json,
    sign_receipt,
    verify_receipt,
)

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")

# RFC 8032 section 7.1 test vectors.
RFC8032_VECTORS = (
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
)


def make_receipt(**overrides) -> SettlementReceipt:
    fields = dict(
        order_id="ord_123",
        amount=21,
        unit="sat",
        mint="https://mint.example/Bitcoin",
        method="cashu",
        network="testnet",
        settled_at=1_700_000_000,
        payment_hash="ab" * 32,
        preimage_hash="cd" * 32,
    )
    fields.update(overrides)
    return SettlementReceipt(**fields)


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_vectors(self) -> None:
        for seed_hex, pub_hex, msg_hex, sig_hex in RFC8032_VECTORS:
            seed = bytes.fromhex(seed_hex)
            message = bytes.fromhex(msg_hex)
            self.assertEqual(public_key(seed).hex(), pub_hex)
            self.assertEqual(sign(seed, message).hex(), sig_hex)
            self.assertTrue(verify(bytes.fromhex(pub_hex), message, bytes.fromhex(sig_hex)))

    def test_wrong_message_signature_key_and_lengths_fail(self) -> None:
        seed = generate_seed()
        pub = public_key(seed)
        signature = sign(seed, b"hello")
        self.assertTrue(verify(pub, b"hello", signature))
        self.assertFalse(verify(pub, b"hello!", signature))
        self.assertFalse(verify(public_key(generate_seed()), b"hello", signature))
        self.assertFalse(verify(pub, b"hello", signature[:-1]))
        self.assertFalse(verify(pub[:-1], b"hello", signature))
        self.assertFalse(verify(pub, b"hello", b"\x00" * 64))

    def test_non_canonical_s_is_rejected(self) -> None:
        seed = generate_seed()
        signature = bytearray(sign(seed, b"x"))
        signature[32:] = (2**255).to_bytes(32, "little")
        self.assertFalse(verify(public_key(seed), b"x", bytes(signature)))

    def test_seed_must_be_32_bytes(self) -> None:
        with self.assertRaises(ValueError):
            public_key(b"short")
        with self.assertRaises(ValueError):
            sign(b"short", b"msg")


class SettlementReceiptTest(unittest.TestCase):
    def test_canonical_json_is_order_independent(self) -> None:
        self.assertEqual(
            canonical_json({"b": 2, "a": 1}),
            canonical_json({"a": 1, "b": 2}),
        )
        self.assertEqual(canonical_json({"a": 1, "b": 2}), b'{"a":1,"b":2}')
        with self.assertRaises(ValueError):
            canonical_json({"nan": float("nan")})

    def test_receipt_payload_shape(self) -> None:
        receipt = make_receipt()
        payload = receipt.payload()
        self.assertEqual(payload["schema"], RECEIPT_SCHEMA)
        self.assertEqual(payload["order_id"], "ord_123")
        self.assertEqual(payload["amount"], 21)
        self.assertEqual(payload["unit"], "sat")
        self.assertEqual(payload["mint"], "https://mint.example/Bitcoin")
        self.assertEqual(payload["network"], "testnet")
        self.assertFalse(payload["dry_run"])
        self.assertEqual(len(receipt.digest), 64)

    def test_receipt_validation(self) -> None:
        bad = (
            {"order_id": ""},
            {"amount": 0},
            {"amount": True},
            {"unit": " "},
            {"mint": ""},
            {"method": ""},
            {"network": ""},
            {"settled_at": -1},
            {"settled_at": "now"},
            {"dry_run": "yes"},
        )
        for overrides in bad:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                make_receipt(**overrides)

    def test_sign_verify_roundtrip(self) -> None:
        signed = sign_receipt(make_receipt(), SEED)
        self.assertEqual(signed.alg, "Ed25519")
        self.assertTrue(verify_receipt(signed))
        self.assertTrue(verify_receipt(signed, signed.public_key))
        self.assertEqual(
            SignedSettlementReceipt.from_dict(signed.to_dict()).to_json(), signed.to_json()
        )
        self.assertTrue(verify_receipt(SignedSettlementReceipt.from_dict(signed.to_dict())))

    def test_tampering_any_field_fails(self) -> None:
        signed = sign_receipt(make_receipt(), SEED)
        for field_name, value in (
            ("amount", 22),
            ("order_id", "ord_other"),
            ("mint", "https://evil.example"),
            ("unit", "msat"),
            ("network", "mainnet"),
            ("settled_at", 1_700_000_001),
            ("payment_hash", "00" * 32),
            ("dry_run", True),
        ):
            tampered = dict(signed.receipt)
            tampered[field_name] = value
            forged = SignedSettlementReceipt(
                receipt=tampered,
                public_key=signed.public_key,
                signature=signed.signature,
            )
            with self.subTest(field=field_name):
                self.assertFalse(verify_receipt(forged))

    def test_trusted_key_must_match(self) -> None:
        signed = sign_receipt(make_receipt(), SEED)
        other = public_key(generate_seed()).hex()
        self.assertFalse(verify_receipt(signed, other))

    def test_verification_rejects_non_receipts(self) -> None:
        self.assertFalse(verify_receipt("nope"))  # type: ignore[arg-type]
        signed = sign_receipt(make_receipt(), SEED)
        with self.assertRaises(ValueError):
            SignedSettlementReceipt.from_dict(
                {**signed.to_dict(), "receipt": {**signed.receipt, "schema": "something.else"}}
            )

    def test_signed_receipt_validates_envelope(self) -> None:
        signed = sign_receipt(make_receipt(), SEED)
        with self.assertRaises(ValueError):
            SignedSettlementReceipt(receipt={"schema": RECEIPT_SCHEMA}, public_key="zz", signature="zz")
        with self.assertRaises(ValueError):
            SignedSettlementReceipt(
                receipt={"order_id": "x"}, public_key=signed.public_key, signature=signed.signature
            )

    def test_no_preimage_is_ever_in_the_receipt(self) -> None:
        preimage = "11" * 32
        import hashlib

        signed = sign_receipt(
            make_receipt(preimage_hash=hashlib.sha256(bytes.fromhex(preimage)).hexdigest()), SEED
        )
        self.assertNotIn(preimage, signed.to_json())
        self.assertIn(hashlib.sha256(bytes.fromhex(preimage)).hexdigest(), signed.to_json())


if __name__ == "__main__":
    unittest.main()
