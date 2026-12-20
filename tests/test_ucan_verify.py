"""UCAN capability verification tests: real BIP-340 signatures over did:key issuers.

Proves that: a valid token verifies end-to-end; tampered capabilities, a wrong
issuer, an expired token, a scope-widening attenuation and the old
"DID string as signing key" forgery are all rejected.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import time
import unittest
import warnings

from postboxd.crypto_hal import (
    p256_derive_pubkey,
    p256_did_key,
    schnorr_derive_pubkey,
    schnorr_sign,
    secp256k1_did_key,
)
from postboxd.firewall import UCANEngine, _did_key_xonly_pubkey


def _keypair() -> tuple[str, str]:
    seckey = secrets.token_hex(32)
    return seckey, secp256k1_did_key(seckey)


class TestUCANVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.admin_sk, cls.admin_did = _keypair()
        cls.laptop_sk, cls.laptop_did = _keypair()
        cls.device_sk, cls.device_did = _keypair()
        cls.stranger_sk, cls.stranger_did = _keypair()

    def _issue(
        self,
        ttl_seconds: int = 3600,
        resource: str = "cnc-01@dirgha.mail",
        intents: tuple[str, ...] = ("telemetry.read",),
    ) -> dict:
        return UCANEngine.issue(
            issuer_did=self.admin_did,
            audience_did=self.laptop_did,
            resource_did=resource,
            allowed_intents=list(intents),
            ttl_seconds=ttl_seconds,
            issuer_seckey_hex=self.admin_sk,
        )

    def test_01_valid_token_verifies_end_to_end(self) -> None:
        token = self._issue()
        self.assertEqual(token["sig_mode"], "bip340-schnorr")
        self.assertEqual(len(token["sig"]), 128)
        self.assertTrue(UCANEngine.verify_signature(token, {self.admin_did}))
        self.assertTrue(UCANEngine.verify_signature(token))
        self.assertTrue(
            UCANEngine.verify(
                token, {self.admin_did}, self.laptop_did, "cnc-01@dirgha.mail", "telemetry.read"
            )
        )
        # The capability stays bounded: other intent, resource or audience fail.
        self.assertFalse(
            UCANEngine.verify(
                token, {self.admin_did}, self.laptop_did, "cnc-01@dirgha.mail", "actuator.derate"
            )
        )
        self.assertFalse(
            UCANEngine.verify(token, {self.admin_did}, self.laptop_did, "other", "telemetry.read")
        )
        self.assertFalse(
            UCANEngine.verify(
                token, {self.admin_did}, self.device_did, "cnc-01@dirgha.mail", "telemetry.read"
            )
        )

    def test_02_tampered_capability_rejected(self) -> None:
        token = self._issue()
        widened_can = copy.deepcopy(token)
        widened_can["payload"]["att"][0]["can"].append("actuator.derate")
        self.assertFalse(UCANEngine.verify_signature(widened_can, {self.admin_did}))
        widened_with = copy.deepcopy(token)
        widened_with["payload"]["att"][0]["with"] = "*"
        self.assertFalse(UCANEngine.verify_signature(widened_with, {self.admin_did}))
        extended_exp = copy.deepcopy(token)
        extended_exp["payload"]["exp"] += 3600
        self.assertFalse(UCANEngine.verify_signature(extended_exp, {self.admin_did}))

    def test_03_wrong_issuer_rejected(self) -> None:
        token = self._issue()
        self.assertFalse(UCANEngine.verify_signature(token, {self.stranger_did}))
        self.assertFalse(
            UCANEngine.verify(
                token, {self.stranger_did}, self.laptop_did, "cnc-01@dirgha.mail", "telemetry.read"
            )
        )
        # issue() refuses a key that does not match the claimed issuer did:key.
        with self.assertRaises(ValueError):
            UCANEngine.issue(
                self.admin_did,
                self.laptop_did,
                "cnc-01@dirgha.mail",
                ["telemetry.read"],
                issuer_seckey_hex=self.stranger_sk,
            )
        # A token claiming the admin as issuer but signed by the stranger fails.
        payload = {
            "iss": self.admin_did,
            "aud": self.laptop_did,
            "att": [{"with": "cnc-01@dirgha.mail", "can": ["telemetry.read"]}],
            "exp": int(time.time()) + 600,
            "nnc": secrets.token_hex(8),
        }
        from postboxd.firewall import _canonical_payload_hash

        forged = {
            "payload": payload,
            "sig": schnorr_sign(self.stranger_sk, _canonical_payload_hash(payload)),
            "sig_mode": "bip340-schnorr",
        }
        self.assertFalse(UCANEngine.verify_signature(forged, {self.admin_did}))

    def test_04_expired_rejected(self) -> None:
        expired = self._issue(ttl_seconds=-5)
        self.assertFalse(UCANEngine.verify_signature(expired, {self.admin_did}))
        self.assertFalse(
            UCANEngine.verify(
                expired, {self.admin_did}, self.laptop_did, "cnc-01@dirgha.mail", "telemetry.read"
            )
        )
        with self.assertRaises(ValueError):
            UCANEngine.attenuate(
                expired, self.laptop_sk, self.device_did, "cnc-01@dirgha.mail", ["telemetry.read"]
            )

    def test_05_attenuation_cannot_widen_scope(self) -> None:
        parent = self._issue(
            resource="cnc-01@dirgha.mail",
            intents=("telemetry.read", "actuator.derate"),
            ttl_seconds=600,
        )
        child = UCANEngine.attenuate(
            parent, self.laptop_sk, self.device_did, "cnc-01@dirgha.mail", ["telemetry.read"]
        )
        self.assertTrue(UCANEngine.verify_signature(child, {self.admin_did}))
        self.assertTrue(
            UCANEngine.verify(
                child, {self.admin_did}, self.device_did, "cnc-01@dirgha.mail", "telemetry.read"
            )
        )
        self.assertFalse(
            UCANEngine.verify(
                child, {self.admin_did}, self.device_did, "cnc-01@dirgha.mail", "actuator.derate"
            )
        )
        # Wider intent, wildcard resource or wildcard intent are all refused.
        with self.assertRaises(ValueError):
            UCANEngine.attenuate(
                parent,
                self.laptop_sk,
                self.device_did,
                "cnc-01@dirgha.mail",
                ["telemetry.read", "fleet.shutdown"],
            )
        with self.assertRaises(ValueError):
            UCANEngine.attenuate(parent, self.laptop_sk, self.device_did, "*", ["telemetry.read"])
        with self.assertRaises(ValueError):
            UCANEngine.attenuate(parent, self.laptop_sk, self.device_did, "cnc-01@dirgha.mail", ["*"])
        # Only the parent's audience (the delegatee) may attenuate.
        with self.assertRaises(ValueError):
            UCANEngine.attenuate(
                parent, self.admin_sk, self.device_did, "cnc-01@dirgha.mail", ["telemetry.read"]
            )
        # Expiry can never exceed the parent's.
        long_child = UCANEngine.attenuate(
            parent,
            self.laptop_sk,
            self.device_did,
            "cnc-01@dirgha.mail",
            ["telemetry.read"],
            ttl_seconds=10**6,
        )
        self.assertLessEqual(long_child["payload"]["exp"], parent["payload"]["exp"])
        # A child widened after signing, or stripped of its proof, is rejected.
        widened_child = copy.deepcopy(child)
        widened_child["payload"]["att"][0]["can"].append("fleet.shutdown")
        self.assertFalse(UCANEngine.verify_signature(widened_child, {self.admin_did}))
        orphan = copy.deepcopy(child)
        orphan.pop("proofs")
        self.assertFalse(UCANEngine.verify_signature(orphan, {self.admin_did}))

    def test_06_forged_did_as_key_token_rejected(self) -> None:
        payload = {
            "iss": self.admin_did,
            "aud": self.laptop_did,
            "att": [{"with": "*", "can": ["*"]}],
            "exp": int(time.time()) + 3600,
            "nnc": "deadbeefdeadbeef",
        }
        canonical = json.dumps(payload, sort_keys=True)
        hmac_sig = hmac.new(
            self.admin_did.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        # The historical forgery: HMAC keyed by the public issuer DID string.
        legacy = {"payload": payload, "sig": hmac_sig}
        self.assertFalse(UCANEngine.verify_signature(legacy, {self.admin_did}))
        self.assertFalse(UCANEngine.verify(legacy, {self.admin_did}, self.laptop_did, "*", "*"))
        # The DID string itself is neither a key nor a signature.
        self.assertFalse(
            UCANEngine.verify_signature({"payload": payload, "sig": self.admin_did}, {self.admin_did})
        )
        # Mislabelling the HMAC as a BIP-340 signature does not pass either.
        mislabelled = {"payload": payload, "sig": hmac_sig, "sig_mode": "bip340-schnorr"}
        self.assertFalse(UCANEngine.verify_signature(mislabelled, {self.admin_did}))
        # Legacy tokens are now explicitly opted into, never accepted by default.
        self.assertTrue(UCANEngine.verify_signature(legacy, {self.admin_did}, allow_legacy=True))

    def test_07_did_key_parser_rejects_non_secp256k1(self) -> None:
        p256_did = p256_did_key(p256_derive_pubkey(secrets.token_hex(32)))
        self.assertIsNone(_did_key_xonly_pubkey(p256_did))
        self.assertIsNone(_did_key_xonly_pubkey("did:key:z0OIl"))
        self.assertIsNone(_did_key_xonly_pubkey(self.admin_did.replace("did:key:", "did:web:")))
        self.assertIsNone(_did_key_xonly_pubkey(None))  # type: ignore[arg-type]
        self.assertEqual(_did_key_xonly_pubkey(self.admin_did), schnorr_derive_pubkey(self.admin_sk))

    def test_08_unsigned_issue_refused_by_default(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            token = UCANEngine.issue(self.admin_did, self.laptop_did, "cnc-01@dirgha.mail", ["telemetry.read"])
        self.assertEqual(token["sig_mode"], "unsigned")
        self.assertFalse(UCANEngine.verify_signature(token, {self.admin_did}))
        self.assertFalse(
            UCANEngine.verify(
                token, {self.admin_did}, self.laptop_did, "cnc-01@dirgha.mail", "telemetry.read"
            )
        )
        with self.assertRaises(ValueError):
            UCANEngine.attenuate(
                token, self.laptop_sk, self.device_did, "cnc-01@dirgha.mail", ["telemetry.read"]
            )


if __name__ == "__main__":
    unittest.main()
