"""Tests for the PQ hybrid KEM spike (postboxd/pq_kem.py)."""
from __future__ import annotations

import hashlib
import unittest

from postboxd import pq_kem
from postboxd.pq_kem import (
    ML_KEM_768,
    UNAVAILABLE_REASON,
    X_WING,
    KemSpec,
    KemUnavailable,
    available,
    check_vector,
    decapsulate,
    encapsulate,
    get_kem,
    register_kem,
    xwing_combine,
)


class _ToyKem:
    """Deterministic interface-only provider; NOT cryptography."""

    spec = X_WING

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        ciphertext = hashlib.sha256(public_key).digest() * 35  # 1120 bytes
        return ciphertext, hashlib.sha256(ciphertext).digest()

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.spec.ciphertext_bytes:
            raise ValueError("bad ciphertext length")
        return hashlib.sha256(ciphertext).digest()


class TestPqKemSpike(unittest.TestCase):
    def test_specs_are_pinned_to_standard_sizes(self) -> None:
        self.assertEqual(
            (ML_KEM_768.public_key_bytes, ML_KEM_768.secret_key_bytes,
             ML_KEM_768.ciphertext_bytes, ML_KEM_768.shared_secret_bytes),
            (1184, 2400, 1088, 32),
        )
        self.assertEqual(
            (X_WING.public_key_bytes, X_WING.secret_key_bytes,
             X_WING.ciphertext_bytes, X_WING.shared_secret_bytes),
            (1216, 32, 1120, 32),
        )
        self.assertEqual(X_WING.public_key_bytes, 32 + ML_KEM_768.public_key_bytes)
        self.assertEqual(X_WING.ciphertext_bytes, 32 + ML_KEM_768.ciphertext_bytes)

    def test_kems_are_honestly_unavailable(self) -> None:
        for name in ("ML-KEM-768", "X-Wing"):
            self.assertFalse(available(name))
        with self.assertRaises(KemUnavailable) as ctx:
            encapsulate("X-Wing", b"\x00" * X_WING.public_key_bytes)
        self.assertIn(UNAVAILABLE_REASON, str(ctx.exception))
        with self.assertRaises(KemUnavailable):
            decapsulate("ML-KEM-768", b"\x00" * ML_KEM_768.secret_key_bytes, b"\x00" * ML_KEM_768.ciphertext_bytes)
        with self.assertRaises(ValueError):
            get_kem("not-a-kem")

    def test_xwing_combiner_matches_spec_formula(self) -> None:
        ss_m = bytes(range(32))
        ss_x = bytes(range(1, 33))
        ct_x = bytes(range(2, 34))
        pk_x = bytes(range(3, 35))
        expected = hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x).digest()
        self.assertEqual(xwing_combine(ss_m, ss_x, ct_x, pk_x), expected)
        self.assertEqual(len(expected), 32)

    def test_xwing_combiner_domain_separation(self) -> None:
        inputs = [bytes(32), bytes(32), bytes(32), bytes(32)]
        baseline = xwing_combine(*inputs)
        for index in range(4):
            changed = list(inputs)
            changed[index] = b"\x01" * 32
            self.assertNotEqual(xwing_combine(*changed), baseline, index)

    def test_xwing_combiner_rejects_wrong_lengths(self) -> None:
        with self.assertRaises(ValueError):
            xwing_combine(bytes(31), bytes(32), bytes(32), bytes(32))
        with self.assertRaises(ValueError):
            xwing_combine(bytes(32), "not-bytes", bytes(32), bytes(32))  # type: ignore[arg-type]

    def test_vector_check_fails_closed_without_provider(self) -> None:
        vector = {"pk": "00" * X_WING.public_key_bytes, "sk": "00" * 32,
                  "ct": "00" * X_WING.ciphertext_bytes, "ss": "00" * 32}
        with self.assertRaises(KemUnavailable):
            check_vector("X-Wing", vector)
        with self.assertRaises(ValueError):
            check_vector("X-Wing", {"pk": "00"})

    def test_provider_interface_roundtrip(self) -> None:
        toy = _ToyKem()
        register_kem(toy)
        self.addCleanup(pq_kem._PROVIDERS.pop, "X-Wing", None)
        self.assertTrue(available("X-Wing"))
        self.assertIs(get_kem("X-Wing"), toy)
        ciphertext, shared = encapsulate("X-Wing", b"\x42" * X_WING.public_key_bytes)
        self.assertEqual(decapsulate("X-Wing", b"\x00" * 32, ciphertext), shared)
        vector = {
            "pk": ("00" * X_WING.public_key_bytes),
            "sk": ("00" * 32),
            "ct": ciphertext.hex(),
            "ss": shared.hex(),
        }
        self.assertTrue(check_vector("X-Wing", vector))
        self.assertFalse(check_vector("X-Wing", {**vector, "ss": "00" * 32}))
        with self.assertRaises(ValueError):
            encapsulate("X-Wing", b"\x00" * 5)
        with self.assertRaises(ValueError):
            register_kem(type("Bad", (), {"spec": KemSpec("nope", 1, 1, 1)})())


if __name__ == "__main__":
    unittest.main()
