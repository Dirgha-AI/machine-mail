"""SQLite persistence tests: restart round-trip of every mutation class."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from inbox.store import InboxStore


class TestPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="inbox_persist_")
        self.db = str(Path(self._tmp.name) / "inbox.db")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_new_store_seeds_and_persists(self) -> None:
        s = InboxStore(db_path=self.db)
        self.assertEqual(len(s.state()["threads"]), 6)
        self.assertTrue(Path(self.db).exists())
        s.close()

    def test_restart_does_not_reseed_and_keeps_threads(self) -> None:
        s = InboxStore(db_path=self.db)
        s.close()
        s2 = InboxStore(db_path=self.db)
        self.assertEqual(len(s2.state()["threads"]), 6)
        s2.close()

    def test_all_mutations_survive_restart(self) -> None:
        s = InboxStore(db_path=self.db)
        # compose + reply
        code, composed = s.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Persisted", "hello")
        self.assertEqual(code, 200)
        tid = composed["thread"]["id"]
        s.compose("laptop@dirgha.mail", "cnc-01@dirgha.mail", "Re: CNC", "ok", reply_to_thread="th-002")
        # star, label, archive, assign, action
        s.set_star("th-001", True)
        s.set_label("th-002", "ops")
        s.set_archived("th-005", True)
        s.assign_avatar("th-006", "ledger")
        s.apply_action("th-002", "approve")
        # paid inbox: policy + bid + auction close
        s.set_price_policy("laptop@dirgha.mail", base_price_sats=75, auction=True, slots=1)
        s.place_bid("th-003", "billing@vendor.example", "laptop@dirgha.mail", 80)
        s.place_bid("th-004", "sensor-gw-07@edge.mimp", "laptop@dirgha.mail", 120)
        s.close_auction("laptop@dirgha.mail")
        s.close()

        s2 = InboxStore(db_path=self.db)
        self.assertEqual(len(s2.state()["threads"]), 7)
        self.assertIsNotNone(s2.thread(tid))
        self.assertTrue(s2.thread("th-001")["starred"])
        self.assertEqual(s2.thread("th-002")["labels"], ["ops"])
        self.assertEqual(s2.thread("th-002")["status"], "APPROVED")
        self.assertEqual(len(s2.thread("th-002")["messages"]), 2)
        self.assertTrue(s2.thread("th-005")["archived"])
        self.assertEqual(s2.thread("th-006")["assignee"], "ledger")
        pol = s2.get_price_policy("laptop@dirgha.mail")
        self.assertEqual(pol["base_price_sats"], 75)
        self.assertEqual(pol["slots"], 1)
        # auction winner persisted, and its ledger balance survived the restart
        bids = {b["sender"]: b for b in s2.list_bids("laptop@dirgha.mail")}
        self.assertEqual(bids["sensor-gw-07@edge.mimp"]["state"], "PRIORITY")
        self.assertEqual(bids["billing@vendor.example"]["state"], "REFUNDED")
        lr = s2.paid.rails["ledger"]
        self.assertEqual(lr.balances.get("laptop@dirgha.mail"), 120)
        self.assertEqual(lr.balances.get("billing@vendor.example"), 80)
        # events persisted
        self.assertGreater(s2.state()["stats"]["events"], 0)
        s2.close()

    def test_reset_persists(self) -> None:
        s = InboxStore(db_path=self.db)
        s.compose("laptop@dirgha.mail", "x@y", "Temp", "x")
        s.reset()
        s.close()
        s2 = InboxStore(db_path=self.db)
        self.assertEqual(len(s2.state()["threads"]), 6)
        s2.close()

    def test_snapshot_is_valid_json_and_wal_mode(self) -> None:
        s = InboxStore(db_path=self.db)
        snap = s.persistence.load_snapshot()
        self.assertIsNotNone(snap)
        self.assertIn("threads", snap)
        json.dumps(snap)
        mode = s.persistence._conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        s.close()


if __name__ == "__main__":
    unittest.main()
