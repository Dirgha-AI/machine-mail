"""Wave C extras: x402 rail, Lemon Squeezy/Paddle webhooks, earnings/withdraw, avatar budgets."""
from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import time
import unittest
from pathlib import Path

from inbox.mcp import InboxMCPServer
from inbox.paid import (
    ESCROWED,
    FiatInvoiceRail,
    PaidInboxEngine,
    PRIORITY,
    X402Rail,
    default_rails,
)
from inbox.store import InboxStore

RECIPIENT = "laptop@dirgha.mail"


class TestX402Rail(unittest.TestCase):
    def test_challenge_then_settle_then_capture(self) -> None:
        rail = X402Rail()
        eng = PaidInboxEngine({"x402": rail})
        eng.set_policy(RECIPIENT, base_price_sats=100, auction=False)
        bid = eng.place_bid("th-1", "agent@a.mimp", RECIPIENT, 200, rail="x402")
        self.assertEqual(bid["state"], ESCROWED)
        self.assertEqual(bid["receipt"]["state"], "INVOICE_OPEN")
        ch = bid["receipt"]["challenge"]
        self.assertEqual(ch["x402Version"], 1)
        self.assertEqual(ch["accepts"][0]["network"], "base")
        self.assertEqual(ch["accepts"][0]["asset"], "USDC")
        inv = bid["receipt"]["invoice_id"]
        with self.assertRaises(ValueError):
            rail.capture(bid["bid_id"])
        out = rail.mark_settled(inv, tx_hash="0xabc")
        self.assertTrue(out["ok"])
        rail.capture(bid["bid_id"])
        self.assertEqual(rail._local.balances.get(RECIPIENT), 200)


class TestMoreFiatProviders(unittest.TestCase):
    SECRET = "whsec_extra"

    def test_lemonsqueezy(self) -> None:
        rail = FiatInvoiceRail("lemonsqueezy")
        rec = rail.hold("bid-ls", "s@x", RECIPIENT, 300)
        payload = json.dumps({"meta": {"event_name": "order_created", "custom_data": {"invoice_id": rec["invoice_id"]}}}).encode()
        sig = hmac.new(self.SECRET.encode(), payload, hashlib.sha256).hexdigest()
        out = rail.handle_webhook(payload, sig, self.SECRET, provider="lemonsqueezy")
        self.assertEqual(out["bid_id"], "bid-ls")
        with self.assertRaises(PermissionError):
            rail.handle_webhook(payload, "00" * 32, self.SECRET, provider="lemonsqueezy")

    def test_paddle(self) -> None:
        rail = FiatInvoiceRail("paddle")
        rec = rail.hold("bid-pd", "s@x", RECIPIENT, 400)
        payload = json.dumps({"data": {"custom_data": {"invoice_id": rec["invoice_id"]}}}).encode()
        ts = str(int(time.time()))
        sig = hmac.new(self.SECRET.encode(), ts.encode() + b":" + payload, hashlib.sha256).hexdigest()
        out = rail.handle_webhook(payload, f"ts={ts};h1={sig}", self.SECRET, provider="paddle")
        self.assertEqual(out["bid_id"], "bid-pd")
        with self.assertRaises(PermissionError):
            rail.handle_webhook(payload, f"ts={ts};h1=deadbeef", self.SECRET, provider="paddle")

    def test_default_rails_include_x402(self) -> None:
        self.assertIn("x402", default_rails())


class TestEarningsAndWithdraw(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.store.set_price_policy(RECIPIENT, base_price_sats=50, auction=False)

    def test_earnings_and_withdraw(self) -> None:
        self.store.place_bid("th-001", "a@x", RECIPIENT, 100)
        self.store.place_bid("th-002", "b@x", RECIPIENT, 150)
        e = self.store.earnings(RECIPIENT)
        self.assertEqual(e["captured_sats"], 250)
        self.assertEqual(e["escrowed_sats"], 0)
        code, r1 = self.store.withdraw(RECIPIENT, 100)
        self.assertEqual(code, 200)
        self.assertEqual(r1["amount_sats"], 100)
        code, r2 = self.store.withdraw(RECIPIENT)
        self.assertEqual(r2["amount_sats"], 150)
        self.assertEqual(len(self.store.receipts(RECIPIENT)), 2)
        code, err = self.store.withdraw(RECIPIENT, 10)
        self.assertEqual(code, 400)
        self.assertIn("insufficient", err["error"])

    def test_withdraw_persists_receipts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="inbox_wd_") as tmp:
            db = str(Path(tmp) / "inbox.db")
            s = InboxStore(db_path=db)
            s.set_price_policy(RECIPIENT, base_price_sats=50, auction=False)
            s.place_bid("th-001", "a@x", RECIPIENT, 100)
            s.withdraw(RECIPIENT, 40)
            s.close()
            s2 = InboxStore(db_path=db)
            self.assertEqual(len(s2.receipts(RECIPIENT)), 1)
            self.assertEqual(s2.paid.rails["ledger"].balances.get(RECIPIENT), 60)
            s2.close()


class TestAvatarBudgets(unittest.TestCase):
    def test_budget_and_spend(self) -> None:
        store = InboxStore()
        code, res = store.set_avatar_budget("triage", 100)
        self.assertEqual(code, 200)
        self.assertEqual(res["avatar"]["budget_sats"], 100)
        code, res = store.avatar_spend("triage", 60)
        self.assertEqual(code, 200)
        self.assertEqual(res["remaining_sats"], 40)
        code, res = store.avatar_spend("triage", 50)
        self.assertEqual(code, 409)
        self.assertEqual(res["remaining_sats"], 40)
        self.assertEqual(store.set_avatar_budget("ghost", 10)[0], 404)
        self.assertEqual(store.set_avatar_budget("triage", -1)[0], 400)

    def test_unlimited_budget_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="inbox_av_") as tmp:
            db = str(Path(tmp) / "inbox.db")
            s = InboxStore(db_path=db)
            self.assertEqual(s.avatar_spend("ops", 500)[0], 200)  # budget 0 = unlimited
            s.set_avatar_budget("ledger", 200)
            s.avatar_spend("ledger", 70)
            s.close()
            s2 = InboxStore(db_path=db)
            av = {a["id"]: a for a in s2.list_avatars()}
            self.assertEqual(av["ledger"]["budget_sats"], 200)
            self.assertEqual(av["ledger"]["spent_sats"], 70)
            s2.close()


class TestMCPExtras(unittest.TestCase):
    def test_mcp_earnings_budget_tools(self) -> None:
        mcp = InboxMCPServer(InboxStore())

        def call(name: str, args: dict | None = None) -> dict:
            r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})
            return {"isError": r["result"]["isError"], "payload": json.loads(r["result"]["content"][0]["text"])}

        self.assertFalse(call("inbox_set_avatar_budget", {"avatar_id": "ops", "budget_sats": 50})["isError"])
        self.assertFalse(call("inbox_avatar_spend", {"avatar_id": "ops", "sats": 30})["isError"])
        self.assertTrue(call("inbox_avatar_spend", {"avatar_id": "ops", "sats": 30})["isError"])  # 409
        self.assertIn("captured_sats", call("inbox_earnings")["payload"])
        self.assertTrue(call("inbox_withdraw")["isError"])  # nothing to withdraw yet


if __name__ == "__main__":
    unittest.main()
