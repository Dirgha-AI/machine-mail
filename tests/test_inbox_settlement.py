"""Settlement correctness: idempotent webhook replay and fixed-price auto-capture."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import unittest

from inbox.paid import FiatInvoiceRail, PaidInboxEngine, PRIORITY, ESCROWED, X402Rail
from inbox.store import InboxStore

RECIPIENT = "laptop@dirgha.mail"
SECRET = "whsec_replay"


def _stripe_sig(payload: bytes, secret: str = SECRET) -> str:
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


class TestReplayIdempotency(unittest.TestCase):
    def test_fiat_mark_paid_is_idempotent_after_capture(self) -> None:
        rail = FiatInvoiceRail("stripe")
        rec = rail.hold("bid-1", "s@x", RECIPIENT, 200)
        self.assertEqual(rail.mark_paid(rec["invoice_id"])["state"], ESCROWED)
        rail.capture("bid-1")
        self.assertEqual(rail._local.balances.get(RECIPIENT), 200)
        again = rail.mark_paid(rec["invoice_id"])
        self.assertTrue(again.get("idempotent"))
        # state was not reset: a second capture must be refused, balance unchanged
        with self.assertRaises(ValueError):
            rail.capture("bid-1")
        self.assertEqual(rail._local.balances.get(RECIPIENT), 200)

    def test_x402_mark_settled_is_idempotent(self) -> None:
        rail = X402Rail()
        rec = rail.hold("bid-2", "s@x", RECIPIENT, 300)
        rail.mark_settled(rec["invoice_id"], "0x1")
        rail.capture("bid-2")
        again = rail.mark_settled(rec["invoice_id"], "0x1")
        self.assertTrue(again.get("idempotent"))
        with self.assertRaises(ValueError):
            rail.capture("bid-2")
        self.assertEqual(rail._local.balances.get(RECIPIENT), 300)


class TestAutoCaptureOnSettlement(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.store.set_price_policy(RECIPIENT, base_price_sats=50, auction=False)

    def _webhook(self, invoice_id: str) -> tuple[int, dict]:
        payload = json.dumps({"data": {"object": {"client_reference_id": invoice_id}}}).encode()
        return self.store.handle_fiat_webhook(payload, _stripe_sig(payload), SECRET, "stripe")

    def test_fixed_price_fiat_bid_captured_after_webhook(self) -> None:
        code, bid = self.store.place_bid("th-001", "ops@dirgha.mail", RECIPIENT, 80, rail="fiat")
        self.assertEqual(code, 200)
        self.assertEqual(bid["state"], ESCROWED)
        inv = bid["receipt"]["invoice_id"]
        code, res = self._webhook(inv)
        self.assertEqual(code, 200)
        self.assertEqual(res["bid"]["state"], PRIORITY)
        self.assertTrue(self.store.thread("th-001")["priority"])
        self.assertEqual(self.store.paid.rails["ledger"].balances.get(RECIPIENT), 80)
        # replayed webhook is a no-op
        code, res2 = self._webhook(inv)
        self.assertEqual(code, 200)
        self.assertTrue(res2.get("idempotent"))
        self.assertEqual(self.store.paid.rails["ledger"].balances.get(RECIPIENT), 80)

    def test_auction_fiat_bid_waits_for_close(self) -> None:
        self.store.set_price_policy(RECIPIENT, base_price_sats=50, auction=True, slots=1)
        code, bid = self.store.place_bid("th-002", "cnc-01@dirgha.mail", RECIPIENT, 90, rail="fiat")
        self.assertEqual(code, 200)
        inv = bid["receipt"]["invoice_id"]
        code, res = self._webhook(inv)
        self.assertEqual(code, 200)
        self.assertEqual(res["bid"]["state"], ESCROWED)  # paid but auction not closed
        code, closed = self.store.close_auction(RECIPIENT)
        self.assertEqual(code, 200)
        self.assertEqual(len(closed["winners"]), 1)
        self.assertTrue(self.store.thread("th-002")["priority"])

    def test_x402_settle_through_store(self) -> None:
        self.store.set_price_policy(RECIPIENT, base_price_sats=50, auction=False)
        code, bid = self.store.place_bid("th-005", "drone-04@dirgha.mail", RECIPIENT, 70, rail="x402")
        self.assertEqual(code, 200)
        inv = bid["receipt"]["invoice_id"]
        code, res = self.store.handle_x402_settled(inv, "0xdead")
        self.assertEqual(code, 200)
        self.assertEqual(res["bid"]["state"], PRIORITY)
        self.assertTrue(self.store.thread("th-005")["priority"])
        self.assertEqual(self.store.handle_x402_settled("missing")[0], 404)


if __name__ == "__main__":
    unittest.main()
