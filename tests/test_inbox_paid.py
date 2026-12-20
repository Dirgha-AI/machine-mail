"""Paid Inbox tests: policies, fixed price, auction, rails, store, MCP, HTTP."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from inbox.mcp import InboxMCPServer
from inbox.paid import (
    AbundanceRail,
    CashuBondRail,
    FiatInvoiceRail,
    LocalLedgerRail,
    PaidInboxEngine,
    PRIORITY,
    REFUNDED,
    ESCROWED,
    SLASHED,
)
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore

RECIPIENT = "laptop@dirgha.mail"


class TestEngineFixedPrice(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = LocalLedgerRail()
        self.eng = PaidInboxEngine({"ledger": self.ledger})
        self.eng.set_policy(RECIPIENT, base_price_sats=100, auction=False, refund_on_reply=True)

    def test_below_reserve_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.eng.place_bid("th-1", "spam@x", RECIPIENT, 99)

    def test_fixed_price_captures_immediately(self) -> None:
        bid = self.eng.place_bid("th-1", "agent@a.mimp", RECIPIENT, 150)
        self.assertEqual(bid["state"], PRIORITY)
        self.assertEqual(self.ledger.balances.get(RECIPIENT), 150)

    def test_free_sender_pays_nothing(self) -> None:
        self.eng.set_policy(RECIPIENT, base_price_sats=100, free_senders=["ops@dirgha.mail"])
        bid = self.eng.place_bid("th-1", "ops@dirgha.mail", RECIPIENT, 100)
        self.assertEqual(bid["state"], PRIORITY)
        self.assertEqual(bid["amount_sats"], 0)
        self.assertEqual(self.ledger.balances.get(RECIPIENT), None)

    def test_refund_on_reply_releases_escrow(self) -> None:
        self.eng.set_policy(RECIPIENT, base_price_sats=100, auction=True, slots=1)
        bid = self.eng.place_bid("th-1", "agent@a.mimp", RECIPIENT, 100)
        self.assertEqual(bid["state"], ESCROWED)
        out = self.eng.refund_on_reply(bid["bid_id"])
        self.assertEqual(out["state"], REFUNDED)
        self.assertEqual(self.ledger.balances.get("agent@a.mimp"), 100)

    def test_acknowledge_captures(self) -> None:
        self.eng.set_policy(RECIPIENT, base_price_sats=100, auction=True, slots=1)
        bid = self.eng.place_bid("th-1", "agent@a.mimp", RECIPIENT, 120)
        out = self.eng.acknowledge(bid["bid_id"])
        self.assertEqual(out["state"], PRIORITY)
        self.assertEqual(self.ledger.balances.get(RECIPIENT), 120)

    def test_slash_goes_to_treasury(self) -> None:
        self.eng.set_policy(RECIPIENT, base_price_sats=100, auction=True, slots=1)
        bid = self.eng.place_bid("th-1", "bad@x", RECIPIENT, 500)
        out = self.eng.slash(bid["bid_id"], "injection")
        self.assertEqual(out["state"], SLASHED)
        self.assertEqual(self.ledger.balances.get("treasury"), 500)

    def test_double_settle_rejected(self) -> None:
        self.eng.set_policy(RECIPIENT, base_price_sats=100, auction=True, slots=1)
        bid = self.eng.place_bid("th-1", "a@a", RECIPIENT, 100)
        self.eng.acknowledge(bid["bid_id"])
        with self.assertRaises(ValueError):
            self.ledger.release(bid["bid_id"])


class TestAuction(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = LocalLedgerRail()
        self.eng = PaidInboxEngine({"ledger": self.ledger})
        self.eng.set_policy(RECIPIENT, base_price_sats=100, auction=True, slots=2, window_seconds=3600)

    def test_highest_bids_win_losers_refunded(self) -> None:
        bids = [self.eng.place_bid(f"t{i}", f"s{i}@x", RECIPIENT, amt) for i, amt in enumerate([120, 500, 300, 150])]
        self.assertEqual(len(bids), 4)
        res = self.eng.close_auction(RECIPIENT)
        self.assertEqual([w["amount_sats"] for w in res["winners"]], [500, 300])
        self.assertEqual({l["amount_sats"] for l in res["losers"]}, {120, 150})
        self.assertEqual(self.ledger.balances.get(RECIPIENT), 800)
        self.assertEqual(self.ledger.balances.get("s0@x"), 120)
        self.assertEqual(self.ledger.balances.get("s3@x"), 150)
        self.assertEqual([b["state"] for b in self.eng.list_bids(RECIPIENT)][:2], [PRIORITY, PRIORITY])

    def test_unknown_recipient_errors(self) -> None:
        with self.assertRaises(ValueError):
            self.eng.place_bid("t", "s@x", "nobody@x", 100)
        with self.assertRaises(ValueError):
            self.eng.close_auction("nobody@x")


class TestRails(unittest.TestCase):
    def test_cashu_bond_rail_roundtrip(self) -> None:
        rail = CashuBondRail()
        rec = rail.hold("b1", "sender", "recipient", 50)
        self.assertEqual(rec["rail"], "cashu")
        rail.capture("b1")
        self.assertEqual(rail.engine.get("b1").state, "ACCEPTED_REFUNDED")

    def test_fiat_invoice_rail_requires_payment(self) -> None:
        rail = FiatInvoiceRail("stripe")
        rec = rail.hold("b1", "sender", "recipient", 200)
        self.assertEqual(rec["state"], "INVOICE_OPEN")
        with self.assertRaises(ValueError):
            rail.capture("b1")
        rail.mark_paid(rec["invoice_id"])
        rail.capture("b1")
        self.assertEqual(rail._local.balances.get("recipient"), 200)
        with self.assertRaises(ValueError):
            FiatInvoiceRail("unknown-provider")

    def test_abundance_rail_records_pending_settlement(self) -> None:
        rail = AbundanceRail()
        rec = rail.hold("b1", "sender", "recipient", 75)
        self.assertEqual(rec["rail"], "abundance")
        rail.capture("b1")
        self.assertEqual(rail.pending_settlement, [{"bid_id": "b1", "op": "capture"}])


class TestStoreAndMCP(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_store_bid_marks_priority_and_stats(self) -> None:
        code, bid = self.store.place_bid("th-002", "cnc-01@dirgha.mail", RECIPIENT, 250)
        self.assertEqual(code, 200)
        self.assertEqual(bid["state"], ESCROWED)  # auction policy default
        self.assertFalse(self.store.thread("th-002").get("priority", False))
        code, res = self.store.close_auction(RECIPIENT)
        self.assertEqual(code, 200)
        self.assertEqual(len(res["winners"]), 1)
        self.assertTrue(self.store.thread("th-002")["priority"])
        stats = self.store.state()["stats"]
        self.assertEqual(stats["priority"], 1)
        self.assertEqual(stats["paid_sats"], 250)

    def test_mcp_paid_tools(self) -> None:
        mcp = InboxMCPServer(InboxStore())

        def call(name: str, args: dict | None = None) -> dict:
            r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})
            return {"isError": r["result"]["isError"], "payload": json.loads(r["result"]["content"][0]["text"])}

        pol = call("inbox_get_price_policy", {"recipient": RECIPIENT})
        self.assertEqual(pol["payload"]["base_price_sats"], 100)
        self.assertFalse(call("inbox_set_price_policy", {"base_price_sats": 50, "auction": False})["isError"])
        bid = call("inbox_place_bid", {"thread_id": "th-001", "sender": "x@y", "amount_sats": 60})
        self.assertFalse(bid["isError"])
        self.assertEqual(bid["payload"]["state"], PRIORITY)
        self.assertGreaterEqual(len(call("inbox_list_bids")["payload"]["bids"]), 1)
        bad = call("inbox_place_bid", {"thread_id": "th-001", "sender": "x@y", "amount_sats": 1})
        self.assertTrue(bad["isError"])


class TestHTTPPaid(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = InboxHTTPServer(("127.0.0.1", 0), InboxStore())
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _post(self, path: str, body: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())

    def test_price_bid_auction_endpoints(self) -> None:
        code, pol = self._post("/api/price", {"recipient": RECIPIENT, "base_price_sats": 100, "auction": True, "slots": 1})
        self.assertEqual(code, 200)
        self.assertTrue(pol["auction"])
        code, bid = self._post("/api/bid", {"thread_id": "th-005", "sender": "drone-04@dirgha.mail", "amount_sats": 100})
        self.assertEqual(code, 200)
        code, res = self._post("/api/auction/close", {"recipient": RECIPIENT})
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(res["winners"]), 1)


if __name__ == "__main__":
    unittest.main()
