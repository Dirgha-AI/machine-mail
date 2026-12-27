"""Ed25519 (RFC 8032) primitive tests: known-answer vector, roundtrip, tamper."""
from __future__ import annotations

import unittest

from postboxd.ed25519 import (
    ed25519_keypair,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)

# RFC 8032 section 7.1, TEST 1 (empty message).
RFC8032_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
RFC8032_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC8032_SIGNATURE = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc6"
    "1e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


class TestEd25519(unittest.TestCase):
    def test_rfc8032_test_1(self) -> None:
        self.assertEqual(ed25519_public_key(RFC8032_SEED), RFC8032_PUBLIC)
        self.assertEqual(ed25519_sign(RFC8032_SEED, b""), RFC8032_SIGNATURE)
        self.assertTrue(ed25519_verify(RFC8032_PUBLIC, b"", RFC8032_SIGNATURE))

    def test_roundtrip_and_tamper(self) -> None:
        seed, public = ed25519_keypair()
        message = b"tool receipt body"
        signature = ed25519_sign(seed, message)
        self.assertTrue(ed25519_verify(public, message, signature))
        self.assertFalse(ed25519_verify(public, message + b"x", signature))
        self.assertFalse(ed25519_verify(public, message, signature[:-2] + format(int(signature[-2:], 16) ^ 1, "02x")))
        other_seed, other_public = ed25519_keypair()
        self.assertFalse(ed25519_verify(other_public, message, signature))
        # Signing is deterministic per RFC 8032.
        self.assertEqual(ed25519_sign(seed, message), signature)

    def test_malformed_input_never_raises(self) -> None:
        seed, public = ed25519_keypair()
        signature = ed25519_sign(seed, b"m")
        for bad_public in (None, "", "zz", "00" * 32, public[:-2]):
            self.assertFalse(ed25519_verify(bad_public, b"m", signature))
        for bad_signature in (None, "", "zz", "00" * 64, signature[:-2]):
            self.assertFalse(ed25519_verify(public, b"m", bad_signature))
        self.assertFalse(ed25519_verify(public, "not bytes", signature))
        with self.assertRaises(ValueError):
            ed25519_sign("not-hex", b"m")
        with self.assertRaises(ValueError):
            ed25519_sign("00" * 31, b"m")


if __name__ == "__main__":
    unittest.main()
