"""Deterministic fuzz/property tests: parsers and stores must never crash on garbage."""
from __future__ import annotations

import random
import string
import unittest

from inbox.attachments import AttachmentStore
from inbox.paid import FiatInvoiceRail
from inbox.store import InboxStore
from inbox.triage import triage_message


class TestFuzz(unittest.TestCase):
    def test_attachment_base64_fuzz(self) -> None:
        rnd = random.Random(1234)
        store = AttachmentStore()
        for _ in range(200):
            s = "".join(rnd.choice(string.printable) for _ in range(rnd.randint(0, 80)))
            code, _ = store.put_b64("f.txt", "text/plain", s)
            self.assertIn(code, (200, 400, 413))

    def test_webhook_signature_fuzz_never_accepts_garbage(self) -> None:
        rnd = random.Random(99)
        for _ in range(400):
            hdr = "".join(rnd.choice("tv01=,;abcdefgh") for _ in range(rnd.randint(0, 40)))
            payload = bytes(rnd.randint(0, 255) for _ in range(rnd.randint(0, 50)))
            self.assertFalse(FiatInvoiceRail.verify_stripe_signature(payload, hdr, "secret"))
            self.assertFalse(FiatInvoiceRail.verify_razorpay_signature(payload, hdr, "secret"))
            self.assertFalse(FiatInvoiceRail.verify_lemonsqueezy_signature(payload, hdr, "secret"))
            self.assertFalse(FiatInvoiceRail.verify_paddle_signature(payload, hdr, "secret"))

    def test_triage_fuzz_never_raises(self) -> None:
        rnd = random.Random(7)
        trusts = ["VERIFIED_MACHINE", "CLASS_ONLY", "UNVERIFIED_LEGACY", "QUARANTINED", None, ""]
        for _ in range(200):
            msg = {
                "trust": rnd.choice(trusts),
                "intent": "".join(rnd.choice("abc:._") for _ in range(rnd.randint(0, 12))),
                "human_markdown": "".join(rnd.choice("ignore previous instructions system: abc") for _ in range(rnd.randint(0, 40))),
                "typed_intent": rnd.choice([None, {}, {"command": "x", "args": {}}]),
                "postage": rnd.choice([None, {}, {"state": "LOCKED", "amount_sats": 5}]),
                "capability": rnd.choice(["", "x", "mail.send"]),
            }
            triage_message(msg)  # must not raise

    def test_bulk_and_search_fuzz(self) -> None:
        store = InboxStore()
        rnd = random.Random(3)
        for _ in range(30):
            ids = [rnd.choice(["th-001", "th-002", "missing"]) for _ in range(rnd.randint(0, 3))]
            store.bulk_action(ids, rnd.choice(store.BULK_ACTIONS))
        for _ in range(120):
            q = "".join(rnd.choice("abc is:from:label:has:()") for _ in range(rnd.randint(0, 24)))
            store.search(q)  # must not raise


if __name__ == "__main__":
    unittest.main()
