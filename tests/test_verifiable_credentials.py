"""Tests for the minimal Verifiable Credentials checks (postboxd.verifiable_credentials)."""
from __future__ import annotations

import time
import unittest

from postboxd.crypto_hal import HardwareEnclaveHAL
from postboxd.verifiable_credentials import (
    CRYPTOSUITE,
    credential_display,
    credential_signing_hash,
    did_key_to_xonly_pubkey,
    issue_credential,
    verify_credential,
    verify_credential_chain,
)


def _hal(handle: str) -> HardwareEnclaveHAL:
    return HardwareEnclaveHAL(handle=handle, enclave_profile="TPM2.0", org_domain="lab.mimp")


class TestIssueAndVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = _hal("vc-root")
        cls.machine = _hal("vc-machine")

    def _vc(self, **kwargs):
        defaults = dict(
            types=["EnrolmentAttestation"],
            issuance_date=1_700_000_000,
        )
        defaults.update(kwargs)
        return issue_credential(
            self.root.did_key,
            self.root._nostr_priv,
            self.machine.did_key,
            {"enclave": "TPM2.0", "role": "operator"},
            **defaults,
        )

    def test_issue_then_verify(self) -> None:
        vc = self._vc()
        self.assertEqual(vc["issuer"], self.root.did_key)
        self.assertEqual(vc["credentialSubject"]["id"], self.machine.did_key)
        self.assertEqual(vc["proof"]["cryptosuite"], CRYPTOSUITE)
        self.assertEqual(vc["proof"]["proofPurpose"], "assertionMethod")
        self.assertEqual(len(vc["proof"]["proofValue"]), 128)

        result = verify_credential(vc, trusted_issuers={self.root.did_key})
        self.assertTrue(result["valid"])
        self.assertEqual(result["state"], "verified")
        self.assertTrue(result["signature_valid"])
        self.assertEqual(result["issuer"], self.root.did_key)
        self.assertEqual(result["subject"], self.machine.did_key)
        self.assertEqual(result["badge"]["state"], "verified")
        self.assertIn(result["badge"]["word"], ("Verified",))
        self.assertIn("✓", result["badge"]["label"])
        # Without a trust list a correctly signed credential still verifies.
        self.assertEqual(verify_credential(vc)["state"], "verified")

    def test_untrusted_issuer_is_unverified_not_failed(self) -> None:
        vc = self._vc()
        result = verify_credential(vc, trusted_issuers={self.machine.did_key})
        self.assertEqual(result["state"], "unverified")
        self.assertFalse(result["issuer_trusted"])
        self.assertTrue(result["signature_valid"])
        self.assertIn("not in the trusted", " ".join(result["errors"]))

    def test_tampering_fails(self) -> None:
        vc = self._vc()
        cases = []
        tampered = dict(vc)
        tampered["credentialSubject"] = {**vc["credentialSubject"], "role": "admin"}
        cases.append(tampered)
        tampered = dict(vc)
        tampered["issuer"] = self.machine.did_key  # signature no longer matches
        cases.append(tampered)
        tampered = dict(vc)
        tampered["proof"] = {**vc["proof"], "proofValue": "0" * 128}
        cases.append(tampered)
        tampered = dict(vc)
        tampered["proof"] = {**vc["proof"], "cryptosuite": "other"}
        cases.append(tampered)
        for i, bad in enumerate(cases):
            result = verify_credential(bad)
            self.assertEqual(result["state"], "failed", f"case {i}")
            self.assertFalse(result["valid"], f"case {i}")
        # The signing hash itself changes with the subject.
        self.assertNotEqual(credential_signing_hash(vc), credential_signing_hash(cases[0]))

    def test_malformed_inputs_never_raise(self) -> None:
        for bad in (None, "not-a-vc", {}, {"issuer": "did:web:example.com"}, {"issuer": self.root.did_key}):
            result = verify_credential(bad)  # type: ignore[arg-type]
            self.assertEqual(result["state"], "failed")
            self.assertFalse(result["valid"])
            self.assertIn(result["badge"]["state"], ("failed", "unverified"))

    def test_expired_credential_is_stale(self) -> None:
        now = int(time.time())
        vc = self._vc(issuance_date=now - 100, expiration_date=now - 1)
        result = verify_credential(vc, trusted_issuers={self.root.did_key})
        self.assertEqual(result["state"], "stale")
        self.assertTrue(result["expired"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["badge"]["word"], "Stale")

    def test_issue_rejects_bad_issuer_key(self) -> None:
        with self.assertRaises(ValueError):
            issue_credential(self.root.did_key, self.machine._nostr_priv, self.machine.did_key, {"x": 1})
        with self.assertRaises(ValueError):
            issue_credential("did:web:example.com", self.root._nostr_priv, self.machine.did_key, {"x": 1})
        with self.assertRaises(ValueError):
            issue_credential(self.root.did_key, self.root._nostr_priv, self.machine.did_key, {})

    def test_did_key_decoding(self) -> None:
        self.assertEqual(did_key_to_xonly_pubkey(self.root.did_key), self.root.nostr_pub_hex)
        for bad in (None, "", "did:key:z", "did:web:example.com", "did:key:zNotBase58!!!"):
            self.assertIsNone(did_key_to_xonly_pubkey(bad))

    def test_display_reuses_the_verdict(self) -> None:
        vc = self._vc()
        result = verify_credential(vc, trusted_issuers={self.root.did_key})
        display = credential_display(vc, result)
        self.assertEqual(display["badge"], result["badge"])
        self.assertEqual(display["state"], "verified")
        self.assertEqual(display["issuer"], self.root.did_key)
        self.assertEqual(display["subject"], self.machine.did_key)
        self.assertIn("EnrolmentAttestation", display["types"])
        self.assertIn({"label": "role", "value": "operator"}, display["fields"])
        self.assertNotIn("id", [field["label"] for field in display["fields"]])
        # It also works without a precomputed verdict.
        self.assertEqual(credential_display(vc)["state"], "verified")


class TestChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = _hal("chain-root")
        cls.intermediate = _hal("chain-intermediate")
        cls.leaf = _hal("chain-leaf")

    def _chain(self):
        leaf = issue_credential(
            self.intermediate.did_key,
            self.intermediate._nostr_priv,
            self.leaf.did_key,
            {"role": "operator"},
            types=["EnrolmentAttestation"],
            issuance_date=1_700_000_000,
        )
        delegation = issue_credential(
            self.root.did_key,
            self.root._nostr_priv,
            self.intermediate.did_key,
            {"can": "issue-enrolment"},
            types=["Authority"],
            issuance_date=1_700_000_000,
        )
        return leaf, delegation

    def test_valid_chain(self) -> None:
        leaf, delegation = self._chain()
        result = verify_credential_chain(
            [leaf, delegation], trusted_issuers={self.root.did_key}, subject_did=self.leaf.did_key
        )
        self.assertEqual(result["state"], "verified")
        self.assertTrue(result["valid"])
        self.assertEqual(result["root_issuer"], self.root.did_key)
        self.assertEqual(result["leaf_subject"], self.leaf.did_key)
        self.assertEqual(len(result["credentials"]), 2)

    def test_broken_link_fails(self) -> None:
        leaf, _ = self._chain()
        wrong_delegation = issue_credential(
            self.root.did_key, self.root._nostr_priv, self.leaf.did_key, {"can": "issue"}, issuance_date=1_700_000_000
        )
        result = verify_credential_chain([leaf, wrong_delegation], trusted_issuers={self.root.did_key})
        self.assertEqual(result["state"], "failed")
        self.assertIn("does not match", " ".join(result["errors"]))

    def test_untrusted_root_is_unverified(self) -> None:
        leaf, delegation = self._chain()
        result = verify_credential_chain([leaf, delegation], trusted_issuers={self.intermediate.did_key})
        self.assertEqual(result["state"], "unverified")
        self.assertFalse(result["valid"])
        self.assertEqual(result["badge"]["word"], "Unverified")

    def test_wrong_subject_and_empty_chain(self) -> None:
        leaf, delegation = self._chain()
        result = verify_credential_chain(
            [leaf, delegation], trusted_issuers={self.root.did_key}, subject_did=self.intermediate.did_key
        )
        self.assertEqual(result["state"], "failed")
        empty = verify_credential_chain([], trusted_issuers={self.root.did_key})
        self.assertEqual(empty["state"], "failed")
        self.assertEqual(empty["badge"]["word"], "Failed")


if __name__ == "__main__":
    unittest.main()
