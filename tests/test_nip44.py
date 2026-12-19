"""NIP-44 v2 conformance tests against the official test vectors.

Vectors come from the NIP-44 specification (nostr-protocol/nips, 44.md):
  sec1=...01, sec2=...02, conversation_key=c41c7753..., nonce=...01
  plaintext "a" -> payload "AgAAAA...".
The extended-length checksums exercise the u16/extended u32 padding boundary.
"""
from __future__ import annotations

import base64
import hashlib
import unittest

from postboxd.crypto_hal import (
    aead_decrypt_key,
    aead_encrypt_key,
    chacha20_xor,
    nip44_calc_padded_len,
    nip44_decrypt,
    nip44_encrypt_with_nonce,
    nip44_unpad,
    nip44_pad,
    secp256k1_ecdh,
    hkdf_extract,
)

SEC1 = "00" * 31 + "01"
SEC2 = "00" * 31 + "02"
CONV_KEY = bytes.fromhex("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d")
NONCE = bytes.fromhex("00" * 31 + "01")
PAYLOAD_A = (
    "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlC"
    "WZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"
)


class TestNip44Vectors(unittest.TestCase):
    def test_conversation_key_vector(self) -> None:
        # secp256k1 ECDH x-coordinate of sec1 * pub(sec2), then HKDF-Extract salt 'nip44-v2'
        pub2_x = _pub_x(SEC2)
        shared = secp256k1_ecdh(SEC1, pub2_x)
        conv = hkdf_extract(salt=b"nip44-v2", ikm=shared)
        self.assertEqual(conv, CONV_KEY)

    def test_encrypt_matches_official_payload(self) -> None:
        self.assertEqual(nip44_encrypt_with_nonce(CONV_KEY, "a", NONCE), PAYLOAD_A)

    def test_decrypt_official_payload(self) -> None:
        self.assertEqual(nip44_decrypt(CONV_KEY, PAYLOAD_A), b"a")

    def test_padding_lengths(self) -> None:
        cases = {1: 32, 32: 32, 33: 64, 100: 128, 256: 256, 257: 320, 65535: 65536, 65536: 65536, 65537: 81920}
        for n, expected in cases.items():
            self.assertEqual(nip44_calc_padded_len(n), expected, n)

    def test_extended_prefix_boundary_checksums(self) -> None:
        # (plaintext_len, payload_sha256) from the NIP-44 extended-length vector table.
        table = {
            65535: "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84",
            65536: "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616",
            65537: "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435",
        }
        for n, expected in table.items():
            payload = nip44_encrypt_with_nonce(CONV_KEY, b"a" * n, NONCE)
            self.assertEqual(hashlib.sha256(payload.encode("ascii")).hexdigest(), expected, n)
            self.assertEqual(nip44_decrypt(CONV_KEY, payload), b"a" * n)

    def test_pad_roundtrip(self) -> None:
        for raw in (b"x", b"y" * 32, b"z" * 33, b"w" * 300):
            self.assertEqual(nip44_unpad(nip44_pad(raw)), raw)

    def test_tamper_and_wrong_key_rejected(self) -> None:
        payload = nip44_encrypt_with_nonce(CONV_KEY, "hello world", NONCE)
        data = bytearray(base64.b64decode(payload))
        data[40] ^= 0x01
        with self.assertRaises(ValueError):
            nip44_decrypt(CONV_KEY, base64.b64encode(bytes(data)).decode())
        with self.assertRaises(ValueError):
            nip44_decrypt(b"\x42" * 32, PAYLOAD_A)

    def test_envelope_api_roundtrip(self) -> None:
        env = aead_encrypt_key(CONV_KEY, "Secret Message #1")
        self.assertEqual(env["v"], "2")
        self.assertIn("payload", env)
        self.assertEqual(aead_decrypt_key(CONV_KEY, env), b"Secret Message #1")
        with self.assertRaises(ValueError):
            aead_decrypt_key(b"\x07" * 32, env)

    def test_chacha20_stream_is_xor_of_keystream(self) -> None:
        key = bytes(range(32))
        nonce = bytes(12)
        data = bytes(range(200))
        ct = chacha20_xor(key, nonce, data)
        self.assertEqual(chacha20_xor(key, nonce, ct), data)
        self.assertEqual(len(ct), len(data))
        self.assertNotEqual(ct[:64], data[:64])


def _pub_x(sec_hex: str) -> str:
    from postboxd.crypto_hal import schnorr_derive_pubkey

    return schnorr_derive_pubkey(sec_hex)


if __name__ == "__main__":
    unittest.main()
