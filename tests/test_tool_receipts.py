"""Signed tool receipts: canonical JSON + Ed25519 verify, tamper detection."""
from __future__ import annotations

import copy
import json
import unittest

from postboxd.tool_receipts import (
    ReceiptIssuer,
    canonical_json_bytes,
    receipt_digest,
    receipt_signing_payload,
    verify_receipt,
    verify_receipt_for_call,
)

ARGS = {"thread_id": "th-002", "action": "approve", "nested": {"b": 2, "a": [1, None, True]}}
RESULT = {"content": [{"type": "text", "text": "{\"status\": \"APPROVED\"}"}], "isError": False}


class TestToolReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.issuer = ReceiptIssuer()
        cls.receipt = cls.issuer.issue(
            "inbox_act", ARGS, RESULT, caller_did="did:key:z6Mk-agent", issued_at=1766000000, nonce="aabbccdd"
        )

    def test_valid_receipt_verifies(self) -> None:
        self.assertTrue(verify_receipt(self.receipt))
        self.assertTrue(verify_receipt(self.receipt, self.issuer.public_key_hex))
        self.assertTrue(verify_receipt_for_call(self.receipt, ARGS, RESULT))
        self.assertEqual(self.receipt["tool"], "inbox_act")
        self.assertEqual(self.receipt["caller"], "did:key:z6Mk-agent")
        self.assertEqual(len(self.receipt["signature"]), 128)

    def test_every_field_is_signed(self) -> None:
        for field in ("tool", "caller", "arguments_hash", "result_hash", "issued_at", "nonce", "issuer"):
            tampered = copy.deepcopy(self.receipt)
            if field == "issued_at":
                tampered[field] += 1
            elif field == "issuer":
                tampered[field] = ReceiptIssuer().public_key_hex
            else:
                tampered[field] = tampered[field] + "x"
            self.assertFalse(verify_receipt(tampered), field)
        tampered = copy.deepcopy(self.receipt)
        tampered["extra"] = "unsigned field"
        self.assertFalse(verify_receipt(tampered))
        flipped = copy.deepcopy(self.receipt)
        flipped["signature"] = ("0" if flipped["signature"][0] != "0" else "1") + flipped["signature"][1:]
        self.assertFalse(verify_receipt(flipped))

    def test_wrong_public_key_and_call_mismatch(self) -> None:
        other = ReceiptIssuer()
        self.assertFalse(verify_receipt(self.receipt, other.public_key_hex))
        self.assertFalse(verify_receipt_for_call(self.receipt, {"other": 1}, RESULT))
        self.assertFalse(verify_receipt_for_call(self.receipt, ARGS, {"other": 1}))

    def test_canonical_json_is_key_order_independent(self) -> None:
        left = {"b": 2, "a": 1}
        right = {"a": 1, "b": 2}
        self.assertEqual(canonical_json_bytes(left), canonical_json_bytes(right))
        self.assertEqual(canonical_json_bytes(left), b'{"a":1,"b":2}')
        # A receipt survives a JSON roundtrip with different key order.
        reparsed = json.loads(json.dumps(self.receipt, sort_keys=False))
        self.assertTrue(verify_receipt(reparsed))
        self.assertEqual(receipt_digest(self.receipt), receipt_digest(reparsed))

    def test_malformed_receipts_never_raise(self) -> None:
        for bad in (
            None,
            {},
            [],
            "receipt",
            {"type": "mcp.tool.receipt"},
            {**self.receipt, "signature": None},
            {**self.receipt, "signature": "zz" * 64},
            {**self.receipt, "issuer": "zz"},
            {**self.receipt, "issued_at": "yesterday"},
            {**self.receipt, "issued_at": True},
            {**self.receipt, "version": 2},
            {k: v for k, v in self.receipt.items() if k != "signature"},
        ):
            self.assertFalse(verify_receipt(bad))

    def test_signing_payload_excludes_only_signature(self) -> None:
        payload = json.loads(receipt_signing_payload(self.receipt))
        self.assertNotIn("signature", payload)
        self.assertEqual(set(payload), set(self.receipt) - {"signature"})


if __name__ == "__main__":
    unittest.main()
