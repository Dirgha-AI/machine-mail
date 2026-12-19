"""Avatars and swarm triage tests for Inbox."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from inbox.avatars import AvatarRegistry, DEFAULT_AVATARS
from inbox.demo import build_demo_threads
from inbox.mcp import InboxMCPServer
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.swarm import run_swarm


class TestAvatars(unittest.TestCase):
    def test_default_avatars(self) -> None:
        reg = AvatarRegistry()
        self.assertEqual([a.id for a in reg.all()], ["triage", "sentinel", "ledger", "ops"])
        self.assertTrue(all(a.colour.startswith("#") for a in DEFAULT_AVATARS))
        self.assertTrue(reg.add_memory("triage", "note"))
        self.assertEqual(reg.get("triage").memory, ["note"])
        self.assertFalse(reg.add_memory("missing", "x"))

    def test_assign_and_unknown(self) -> None:
        store = InboxStore()
        code, payload = store.assign_avatar("th-002", "ops")
        self.assertEqual(code, 200)
        self.assertEqual(payload["assignee"], "ops")
        self.assertEqual(store.assign_avatar("th-002", "ghost")[0], 404)
        self.assertEqual(store.assign_avatar("nope", "ops")[0], 404)
        avatars = {a["id"]: a for a in store.list_avatars()}
        self.assertEqual(avatars["ops"]["threads_assigned"], 1)
        # unassign
        self.assertEqual(store.assign_avatar("th-002", "")[0], 200)
        self.assertIsNone(store.thread("th-002").get("assignee"))


class TestSwarm(unittest.TestCase):
    def setUp(self) -> None:
        self.threads = {t["id"]: t for t in build_demo_threads()}
        self.avatars = DEFAULT_AVATARS

    def test_quarantined_never_gets_approve_and_best_is_promoted(self) -> None:
        res = run_swarm(self.threads["th-004"]["messages"][0], self.avatars)
        self.assertTrue(all(leg["action"] != "approve" for leg in res["legs"]))
        self.assertTrue(res["best"]["promoted"])
        self.assertGreaterEqual(res["best"]["score"], 70.0)
        self.assertEqual(res["status"], "target_hit")

    def test_verified_actuator_policy_agree(self) -> None:
        res = run_swarm(self.threads["th-002"]["messages"][0], self.avatars)
        self.assertEqual(res["policy_action"], "approve")
        self.assertTrue(res["best"]["promoted"])
        self.assertIn(res["best"]["action"], ("approve", "review"))

    def test_legs_bounded(self) -> None:
        res = run_swarm(self.threads["th-001"]["messages"][0], self.avatars, max_legs=2)
        self.assertEqual(len(res["legs"]), 2)
        self.assertEqual([leg["leg"] for leg in res["legs"]], [1, 2])
        self.assertEqual(len([leg for leg in res["legs"] if leg["promoted"]]), 1)

    def test_store_run_swarm_records_result(self) -> None:
        store = InboxStore()
        code, res = store.run_swarm("th-003")
        self.assertEqual(code, 200)
        self.assertIn("legs", res)
        t = store.thread("th-003")
        self.assertIn("swarm", t)
        self.assertEqual(t["swarm"]["best"]["avatar_id"], res["best"]["avatar_id"])
        self.assertEqual(store.run_swarm("missing")[0], 404)


class TestMCPAndHTTP(unittest.TestCase):
    def test_mcp_avatar_tools(self) -> None:
        mcp = InboxMCPServer(InboxStore())

        def call(name: str, args: dict | None = None) -> dict:
            r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})
            return {"isError": r["result"]["isError"], "payload": json.loads(r["result"]["content"][0]["text"])}

        av = call("inbox_list_avatars")
        self.assertFalse(av["isError"])
        self.assertEqual(len(av["payload"]["avatars"]), 4)
        assigned = call("inbox_assign_avatar", {"thread_id": "th-005", "avatar_id": "ops"})
        self.assertFalse(assigned["isError"])
        sw = call("inbox_run_swarm", {"thread_id": "th-004"})
        self.assertFalse(sw["isError"])
        self.assertEqual(sw["payload"]["status"], "target_hit")
        bad = call("inbox_run_swarm", {"thread_id": "missing"})
        self.assertTrue(bad["isError"])

    def test_http_avatar_endpoints(self) -> None:
        httpd = InboxHTTPServer(("127.0.0.1", 0), InboxStore())
        port = httpd.server_port
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/avatars", timeout=5) as r:
                av = json.loads(r.read().decode())
            self.assertEqual(len(av["avatars"]), 4)
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/swarm", data=json.dumps({"thread_id": "th-002"}).encode(),
                headers={"Content-Type": "application/json"}, method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                sw = json.loads(r.read().decode())
            self.assertIn("legs", sw)
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/assign", data=json.dumps({"thread_id": "th-002", "avatar_id": "ops"}).encode(),
                headers={"Content-Type": "application/json"}, method="POST",
            )
            with urllib.request.urlopen(req2, timeout=5) as r:
                self.assertTrue(json.loads(r.read().decode())["ok"])
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
