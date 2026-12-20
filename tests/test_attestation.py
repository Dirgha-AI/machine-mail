"""Negative and positive tests for the factory CA, silicon certs and attestation VCs."""

from __future__ import annotations

import os
import time
import unittest
from unittest import mock

from postboxd.attestation import (
    AttestationError,
    issue_attestation_vc,
    verify_attestation_vc,
)
from postboxd.ca import (
    CA_SECRET_ENV,
    DEV_DEMO_CA_ENV,
    DemoCAError,
    FactoryCA,
    SILICON_CERT_SCHEMA,
)
from postboxd.crypto_hal import p256_derive_pubkey

SUBJECT_PRIV = "22" * 32
SUBJECT_PUB = p256_derive_pubkey(SUBJECT_PRIV)
OTHER_SUBJECT_PUB = p256_derive_pubkey("44" * 32)
OTHER_CA_SECRET = "33" * 32


class TestFactoryCAFailClosed(unittest.TestCase):
    def test_demo_ca_refused_without_opt_in(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(DemoCAError) as ctx:
                FactoryCA.from_environment()
        message = str(ctx.exception)
        self.assertIn("--dev", message)
        self.assertIn(DEV_DEMO_CA_ENV, message)
        self.assertIn("prove nothing", message)

    def test_dev_flag_allows_demo_ca(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            ca = FactoryCA.from_environment(dev=True)
        self.assertTrue(ca.is_demo)
        self.assertEqual(ca.trust, "demo")

    def test_env_opt_in_allows_demo_ca(self) -> None:
        with mock.patch.dict(os.environ, {DEV_DEMO_CA_ENV: "1"}, clear=True):
            ca = FactoryCA.from_environment()
        self.assertTrue(ca.is_demo)

    def test_production_secret_needs_no_dev_flag(self) -> None:
        with mock.patch.dict(os.environ, {CA_SECRET_ENV: OTHER_CA_SECRET}, clear=True):
            ca = FactoryCA.from_environment()
        self.assertFalse(ca.is_demo)
        self.assertEqual(ca.root_secret_hex, OTHER_CA_SECRET)

    def test_malformed_secret_has_clear_error(self) -> None:
        with mock.patch.dict(os.environ, {CA_SECRET_ENV: "not-hex"}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                FactoryCA.from_environment()
        self.assertIn("64 hex characters", str(ctx.exception))

    def test_demo_ca_constructor_is_explicit(self) -> None:
        ca = FactoryCA.demo()
        self.assertTrue(ca.is_demo)
        self.assertTrue(ca.dev)


class TestSiliconCert(unittest.TestCase):
    def setUp(self) -> None:
        self.ca = FactoryCA.demo()
        self.now = int(time.time())

    def test_issue_and_verify(self) -> None:
        cert = self.ca.issue_silicon_cert(SUBJECT_PUB, "TPM2.0", "SN-TEST")
        self.assertEqual(cert["schema"], SILICON_CERT_SCHEMA)
        check = self.ca.verify_silicon_cert(
            cert, expected_subject_pub=SUBJECT_PUB, now=self.now
        )
        self.assertTrue(check.ok, check.reason)
        self.assertEqual(check.trust, "demo")

    def test_wrong_ca_rejected(self) -> None:
        cert = self.ca.issue_silicon_cert(SUBJECT_PUB)
        other = FactoryCA(OTHER_CA_SECRET)
        check = other.verify_silicon_cert(cert, now=self.now)
        self.assertFalse(check.ok)
        self.assertIn("untrusted CA", check.reason)

    def test_expired_cert_rejected(self) -> None:
        cert = self.ca.issue_silicon_cert(
            SUBJECT_PUB, not_before=self.now - 7200, not_after=self.now - 3600
        )
        check = self.ca.verify_silicon_cert(cert, now=self.now)
        self.assertFalse(check.ok)
        self.assertTrue(check.expired)
        self.assertIn("expired", check.reason)

    def test_not_yet_valid_rejected(self) -> None:
        cert = self.ca.issue_silicon_cert(
            SUBJECT_PUB, not_before=self.now + 3600, not_after=self.now + 7200
        )
        check = self.ca.verify_silicon_cert(cert, now=self.now)
        self.assertFalse(check.ok)
        self.assertIn("not valid before", check.reason)

    def test_key_mismatch_rejected(self) -> None:
        cert = self.ca.issue_silicon_cert(SUBJECT_PUB)
        check = self.ca.verify_silicon_cert(
            cert, expected_subject_pub=OTHER_SUBJECT_PUB, now=self.now
        )
        self.assertFalse(check.ok)
        self.assertIn("key mismatch", check.reason)

    def test_tampered_cert_rejected(self) -> None:
        cert = self.ca.issue_silicon_cert(SUBJECT_PUB)
        cert["serial_no"] = "SN-TAMPERED"
        check = self.ca.verify_silicon_cert(cert, now=self.now)
        self.assertFalse(check.ok)
        self.assertIn("invalid certificate signature", check.reason)

    def test_malformed_cert_rejected_with_field_name(self) -> None:
        cert = self.ca.issue_silicon_cert(SUBJECT_PUB)
        del cert["not_after"]
        check = self.ca.verify_silicon_cert(cert, now=self.now)
        self.assertFalse(check.ok)
        self.assertIn("not_after", check.reason)

    def test_unsupported_schema_rejected(self) -> None:
        cert = self.ca.issue_silicon_cert(SUBJECT_PUB)
        cert["schema"] = "mimp.silicon-cert.v1"
        check = self.ca.verify_silicon_cert(cert, now=self.now)
        self.assertFalse(check.ok)
        self.assertIn("unsupported certificate schema", check.reason)

    def test_invalid_subject_key_refused(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            self.ca.issue_silicon_cert("zz" * 33)
        self.assertIn("invalid subject P-256 public key", str(ctx.exception))

    def test_invalid_validity_window_refused(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            self.ca.issue_silicon_cert(SUBJECT_PUB, not_before=100, not_after=100)
        self.assertIn("validity window", str(ctx.exception))


class TestAttestationVC(unittest.TestCase):
    def setUp(self) -> None:
        self.ca = FactoryCA.demo()
        self.now = 1_800_000_000
        self.claims = {"platform": "linux", "backend": "TPM2.0", "hardwareBacked": True}
        self.evidence = {"type": "tpm2-quote", "pcr_digest": "ab" * 32, "quote_verified": True}

    def _issue(self, **kwargs):
        params = dict(
            platform_claims=self.claims,
            evidence=self.evidence,
            ttl_seconds=3600,
            now=self.now,
        )
        params.update(kwargs)
        return issue_attestation_vc(self.ca, SUBJECT_PUB, **params)

    def test_issue_and_verify(self) -> None:
        vc = self._issue()
        self.assertEqual(vc["issuer"], self.ca.did_key)
        self.assertTrue(vc["credentialSubject"]["id"].startswith("did:key:"))
        check = verify_attestation_vc(
            vc, self.ca.pub_hex, expected_subject_pub=SUBJECT_PUB, now=self.now + 10
        )
        self.assertTrue(check.valid, check.reason)
        self.assertEqual(check.subject["platformClaims"], self.claims)
        self.assertEqual(check.subject["evidence"], self.evidence)

    def test_tampered_evidence_rejected(self) -> None:
        vc = self._issue()
        vc["credentialSubject"]["evidence"]["pcr_digest"] = "00" * 32
        check = verify_attestation_vc(vc, self.ca.pub_hex, now=self.now + 10)
        self.assertFalse(check.valid)
        self.assertIn("invalid attestation signature", check.reason)

    def test_tampered_claims_rejected(self) -> None:
        vc = self._issue()
        vc["credentialSubject"]["platformClaims"]["hardwareBacked"] = False
        check = verify_attestation_vc(vc, self.ca.pub_hex, now=self.now + 10)
        self.assertFalse(check.valid)
        self.assertIn("tampered", check.reason)

    def test_expired_rejected(self) -> None:
        vc = self._issue()
        check = verify_attestation_vc(vc, self.ca.pub_hex, now=self.now + 3601)
        self.assertFalse(check.valid)
        self.assertIn("expired", check.reason)

    def test_not_yet_valid_rejected(self) -> None:
        vc = self._issue()
        check = verify_attestation_vc(vc, self.ca.pub_hex, now=self.now - 10)
        self.assertFalse(check.valid)
        self.assertIn("not valid before", check.reason)

    def test_subject_key_mismatch_rejected(self) -> None:
        vc = self._issue()
        check = verify_attestation_vc(
            vc, self.ca.pub_hex, expected_subject_pub=OTHER_SUBJECT_PUB, now=self.now + 10
        )
        self.assertFalse(check.valid)
        self.assertIn("key mismatch", check.reason)

    def test_wrong_issuer_rejected(self) -> None:
        vc = self._issue()
        other = FactoryCA(OTHER_CA_SECRET)
        check = verify_attestation_vc(vc, other.pub_hex, now=self.now + 10)
        self.assertFalse(check.valid)
        self.assertIn("untrusted issuer", check.reason)

    def test_evidence_verifier_accepts(self) -> None:
        vc = self._issue()

        def verifier(evidence):
            return (evidence.get("quote_verified") is True, "quote PCR digest mismatch")

        check = verify_attestation_vc(
            vc, self.ca.pub_hex, now=self.now + 10, evidence_verifier=verifier
        )
        self.assertTrue(check.valid, check.reason)

    def test_evidence_verifier_rejects_with_reason(self) -> None:
        vc = self._issue(evidence={"type": "tpm2-quote", "quote_verified": False})

        def verifier(evidence):
            return (evidence.get("quote_verified") is True, "quote PCR digest mismatch")

        check = verify_attestation_vc(
            vc, self.ca.pub_hex, now=self.now + 10, evidence_verifier=verifier
        )
        self.assertFalse(check.valid)
        self.assertIn("evidence rejected", check.reason)
        self.assertIn("PCR digest mismatch", check.reason)

    def test_missing_proof_rejected(self) -> None:
        vc = self._issue()
        del vc["proof"]["proofValue"]
        check = verify_attestation_vc(vc, self.ca.pub_hex, now=self.now + 10)
        self.assertFalse(check.valid)
        self.assertIn("proofValue", check.reason)

    def test_issue_rejects_non_positive_ttl(self) -> None:
        with self.assertRaises(AttestationError) as ctx:
            self._issue(ttl_seconds=0)
        self.assertIn("ttl_seconds", str(ctx.exception))

    def test_invalid_trust_anchor_rejected(self) -> None:
        vc = self._issue()
        check = verify_attestation_vc(vc, "zz", now=self.now + 10)
        self.assertFalse(check.valid)
        self.assertIn("invalid trust anchor", check.reason)

    def test_issue_rejects_invalid_subject_key(self) -> None:
        with self.assertRaises(AttestationError) as ctx:
            issue_attestation_vc(self.ca, "zz", now=self.now)
        self.assertIn("invalid subject P-256 public key", str(ctx.exception))


class TestHalCertificateIntegration(unittest.TestCase):
    def test_hal_cert_is_time_bounded_and_key_bound(self) -> None:
        from postboxd.crypto_hal import HardwareEnclaveHAL

        hal = HardwareEnclaveHAL(handle="hal-cert-test")
        cert = hal.x509_silicon_cert
        self.assertEqual(cert["schema"], SILICON_CERT_SCHEMA)
        self.assertGreater(cert["not_after"], cert["not_before"])
        self.assertTrue(
            HardwareEnclaveHAL.verify_x509_silicon_cert(
                cert, expected_subject_pub=hal.p256_pub_hex
            )
        )
        self.assertFalse(
            HardwareEnclaveHAL.verify_x509_silicon_cert(cert, now=cert["not_after"] + 1)
        )
        self.assertFalse(
            HardwareEnclaveHAL.verify_x509_silicon_cert(
                cert, expected_subject_pub=OTHER_SUBJECT_PUB
            )
        )


if __name__ == "__main__":
    unittest.main()
