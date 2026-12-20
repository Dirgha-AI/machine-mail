"""did:key conformance tests against the w3c-ccg did:key specification.

Vector: secp256k1 private key 1 -> compressed generator point
0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
must encode as did:key:zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9
(multicodec secp256k1-pub 0xe7 -> varint e701, base58btc, multibase 'z').
"""
from __future__ import annotations

import unittest

from postboxd.crypto_hal import (
    HardwareEnclaveHAL,
    _b58decode,
    _b58encode,
    _uleb128,
    p256_did_key,
    secp256k1_did_key,
)


class TestDidKeyEncoding(unittest.TestCase):
    def test_secp256k1_generator_vector(self) -> None:
        did = secp256k1_did_key("00" * 31 + "01")
        self.assertEqual(
            did,
            "did:key:zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9",
        )

    def test_roundtrip_recovers_multicodec_and_key(self) -> None:
        did = secp256k1_did_key("00" * 31 + "01")
        raw = _b58decode(did.removeprefix("did:key:z"))
        self.assertEqual(raw[:2].hex(), "e701")  # varint(0xe7)
        self.assertEqual(
            raw[2:].hex(),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )

    def test_p256_prefix_and_varint(self) -> None:
        did = p256_did_key("02" + "11" * 32)
        self.assertTrue(did.startswith("did:key:zDn"), did)
        raw = _b58decode(did.removeprefix("did:key:z"))
        self.assertEqual(raw[:2].hex(), "8024")  # varint(0x1200)

    def test_varint_vectors(self) -> None:
        self.assertEqual(_uleb128(0xE7).hex(), "e701")
        self.assertEqual(_uleb128(0x1200).hex(), "8024")

    def test_base58_leading_zeroes(self) -> None:
        self.assertEqual(_b58decode(_b58encode(b"\x00\x00abc")), b"\x00\x00abc")

    def test_hal_didkeys_are_spec_shaped(self) -> None:
        hal = HardwareEnclaveHAL(handle="did-test", enclave_profile="TPM2.0", org_domain="dirgha.mail")
        self.assertTrue(hal.did_key.startswith("did:key:zQ3sh"), hal.did_key)
        self.assertTrue(hal.p256_did_key.startswith("did:key:zDn"), hal.p256_did_key)

    def test_rejects_uncompressed_key(self) -> None:
        with self.assertRaises(ValueError):
            p256_did_key("04" + "11" * 64)


if __name__ == "__main__":
    unittest.main()
