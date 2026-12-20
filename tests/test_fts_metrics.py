"""Tests for SQLite FTS5 full-text search and the Prometheus /metrics endpoint.

Offline, stdlib unittest. In-memory stores exercise the scan fallback; stores
with a temp SQLite database exercise the derived FTS5 table and its rebuild.
"""
from __future__ import annotations

import json
import platform
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode

from inbox.auth import AuthPolicy
from inbox.demo import build_demo_threads
from inbox.fts import (
    build_match_query,
    clamp_limit,
    fts5_available,
    parse_query,
    scan_search,
    thread_document,
)
from inbox.server import PUBLIC_GET_PATHS, InboxHTTPServer, render_metrics
from inbox.store import InboxStore


class TestFts5Availability(unittest.TestCase):
    def test_flag_is_bool_and_matches_probe(self) -> None:
        self.assertIsInstance(fts5_available(), bool)
        try:
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
            conn.close()
            expected = True
        except sqlite3.Error:
            expected = False
        self.assertEqual(fts5_available(), expected)

    @unittest.skipUnless(fts5_available(), "SQLite built without FTS5")
    def test_fts5_present(self) -> None:
        self.assertTrue(fts5_available())


class TestQueryParsing(unittest.TestCase):
    def test_plain_words(self) -> None:
        self.assertEqual(parse_query("spindle"), [("spindle", False)])
        self.assertEqual(parse_query("spindle warm-up"), [("spindle", False), ("warm-up", False)])

    def test_quoted_phrase(self) -> None:
        self.assertEqual(parse_query('"spindle warm-up"'), [("spindle warm-up", False)])
        self.assertEqual(
            parse_query('foo "bar baz" qux'),
            [("foo", False), ("bar baz", False), ("qux", False)],
        )

    def test_prefix(self) -> None:
        self.assertEqual(parse_query("spin*"), [("spin", True)])
        self.assertEqual(parse_query('"spin"*'), [("spin", True)])

    def test_empty_and_punctuation(self) -> None:
        for q in ("", "   ", "!!!", "()", "() :*", '""', "*"):
            self.assertEqual(parse_query(q), [], q)
            self.assertEqual(build_match_query(q), "", q)

    def test_match_expression_is_safely_quoted(self) -> None:
        self.assertEqual(build_match_query("spindle"), '"spindle"')
        self.assertEqual(build_match_query('spindle AND "warm up"'), '"spindle" "AND" "warm up"')
        self.assertEqual(build_match_query("spin*"), '"spin"*')
        # quotes are stripped and collapsed by the parser, so FTS syntax cannot
        # be injected: the whole payload stays inside one quoted phrase
        expr = build_match_query('spindle" OR subject:secret "')
        self.assertEqual(expr, '"spindle OR subject:secret"')
        # unbalanced quote is treated as a phrase, not a syntax error
        self.assertEqual(parse_query('"spindle warm'), [("spindle warm", False)])

    def test_clamp_limit(self) -> None:
        self.assertEqual(clamp_limit(0), 1)
        self.assertEqual(clamp_limit(500), 200)
        self.assertEqual(clamp_limit("nope"), 50)
        self.assertEqual(clamp_limit(7), 7)

    def test_thread_document_includes_messages(self) -> None:
        t = build_demo_threads()[1]
        doc = thread_document(t)
        self.assertEqual(doc["thread_id"], "th-002")
        self.assertIn("spindle", doc["subject"])
        self.assertIn("cnc-01@dirgha.mail", doc["from_addr"])
        self.assertIn("Morning shift start", doc["body"])
        self.assertIn("actuator.command.v1", doc["body"])
        synthetic = {
            "id": "x", "subject": "S", "from": "a@b", "to": "laptop@dirgha.mail", "from_did": "did:key:z1",
            "messages": [
                {"from": "a@b", "to": "laptop@dirgha.mail", "human_markdown": "first", "intent": "i.one"},
                {"from": "c@d", "to": "ops@dirgha.mail", "human_markdown": "second"},
            ],
        }
        d2 = thread_document(synthetic)
        self.assertIn("laptop@dirgha.mail", d2["to_addr"])
        self.assertIn("ops@dirgha.mail", d2["to_addr"])
        self.assertIn("c@d", d2["from_addr"])
        self.assertIn("did:key:z1", d2["from_addr"])
        self.assertIn("first", d2["body"])
        self.assertIn("second", d2["body"])
        self.assertIn("i.one", d2["body"])


class TestInMemorySearch(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()  # no db_path: scan fallback
        self.assertIsNone(self.store._fts)

    def _ids(self, query: str, **kw) -> list[str]:
        return [r["id"] for r in self.store.search_fts(query, **kw)]

    def test_subject_word(self) -> None:
        hits = self.store.search_fts("spindle")
        self.assertEqual(hits[0]["id"], "th-002")
        for h in hits:
            self.assertTrue({"id", "subject", "from", "snippet", "score"} <= set(h))
            self.assertGreater(h["score"], 0)
        self.assertEqual(hits[0]["subject"], "[AGENT] CNC-01 spindle warm-up request")
        self.assertEqual(hits[0]["from"], "cnc-01@dirgha.mail")
        self.assertIn("spindle", hits[0]["snippet"].lower())

    def test_body_word(self) -> None:
        self.assertEqual(self._ids("scrub"), ["th-001"])
        self.assertEqual(self._ids("battery"), ["th-005"])

    def test_sender_address(self) -> None:
        self.assertEqual(self._ids("sensor-gw-07@edge.mimp"), ["th-004"])
        self.assertEqual(self._ids("ops-alerts@dirgha.mail"), ["th-001"])
        self.assertEqual(self._ids("inverter-09"), ["th-006"])

    def test_quoted_phrase(self) -> None:
        self.assertEqual(self._ids('"spindle warm-up"'), ["th-002"])
        self.assertEqual(self._ids('"ZFS healthy"'), ["th-001"])
        self.assertEqual(self._ids('"healthy spindle"'), [])

    def test_case_insensitive(self) -> None:
        self.assertEqual(self._ids("SPINDLE"), ["th-002"])
        self.assertEqual(self._ids("SpInDlE"), ["th-002"])
        self.assertEqual(self._ids('"REQUESTING SPINDLE"'), ["th-002"])

    def test_empty_query_returns_empty_list(self) -> None:
        self.assertEqual(self.store.search_fts(""), [])
        self.assertEqual(self.store.search_fts("   "), [])
        self.assertEqual(self.store.search_fts("!!!"), [])

    def test_prefix(self) -> None:
        self.assertEqual(self._ids("spind*"), ["th-002"])
        self.assertEqual(self._ids("spin"), [])  # no prefix without *
        self.assertEqual(self._ids("invert*"), ["th-006"])

    def test_ranking_and_limit(self) -> None:
        code, a = self.store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Quasar report", "plain body")
        self.assertEqual(code, 200)
        code, b = self.store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Status update", "mentions quasar once")
        self.assertEqual(code, 200)
        subject_id = a["thread"]["id"]
        body_id = b["thread"]["id"]
        hits = self.store.search_fts("quasar")
        ids = [h["id"] for h in hits]
        self.assertEqual(ids[:2], [subject_id, body_id])
        self.assertGreater(hits[0]["score"], hits[1]["score"])
        self.assertEqual([h["score"] for h in hits], sorted((h["score"] for h in hits), reverse=True))
        self.assertEqual(len(self.store.search_fts("quasar", limit=1)), 1)
        self.assertEqual(len(self.store.search_fts("quasar", limit=2)), 2)
        self.assertEqual(self.store.search_fts("quasar", limit=0)[0]["id"], subject_id)  # clamped to 1

    def test_compose_reply_and_trash_update_results(self) -> None:
        code, res = self.store.compose(
            "laptop@dirgha.mail", "ops@dirgha.mail", "Fresh topic", "contains zyxwvut token"
        )
        self.assertEqual(code, 200)
        tid = res["thread"]["id"]
        self.assertEqual(self._ids("zyxwvut"), [tid])

        code, reply = self.store.compose(
            "laptop@dirgha.mail", "ops@dirgha.mail", "Re: Fresh topic", "reply adds plugh here",
            reply_to_thread=tid,
        )
        self.assertEqual(code, 200)
        self.assertTrue(reply["replied"])
        self.assertEqual(self._ids("plugh"), [tid])
        self.assertEqual(self._ids("zyxwvut"), [tid])

        self.assertEqual(self.store.set_deleted(tid, True)[0], 200)
        self.assertNotIn(tid, self._ids("zyxwvut"))
        self.assertNotIn(tid, self._ids("plugh"))

        self.assertEqual(self.store.set_deleted(tid, False)[0], 200)
        self.assertEqual(self._ids("zyxwvut"), [tid])

    def test_garbage_queries_never_raise(self) -> None:
        for q in ('"', '""', "AND OR NOT NEAR", "subject:spindle", "(((", "spindle*", "*spindle", "\x00"):
            self.assertIsInstance(self.store.search_fts(q), list)

    def test_legacy_search_shape_preserved(self) -> None:
        self.assertEqual([t["id"] for t in self.store.search("spindle")], ["th-002"])
        self.assertEqual(len(self.store.search("")), 6)
        self.assertEqual(self.store.search("zzz-no-match"), [])
        self.store.set_label("th-002", "ops")
        self.assertEqual([t["id"] for t in self.store.search("label:ops")], ["th-002"])
        self.assertEqual(len(self.store.search("", limit=2)), 2)

    def test_scan_fallback_direct(self) -> None:
        threads = [
            {"id": "a", "subject": "Alpha", "from": "x@y", "messages": [{"human_markdown": "beta gamma"}]},
            {"id": "b", "subject": "Beta", "from": "x@y", "messages": [{"human_markdown": "delta"}], "deleted": True},
        ]
        hits = scan_search(threads, "beta")
        self.assertEqual([h["id"] for h in hits], ["a"])
        self.assertEqual(scan_search(threads, "bet*")[0]["id"], "a")
        self.assertEqual(scan_search(threads, "delta"), [])  # deleted threads are hidden
        self.assertEqual(scan_search(threads, ""), [])


class _TempDBMixin:
    def setUp(self) -> None:  # type: ignore[override]
        self._tmp = tempfile.TemporaryDirectory(prefix="inbox_fts_")
        self.db = str(Path(self._tmp.name) / "inbox.db")
        self._stores: list[InboxStore] = []

    def tearDown(self) -> None:  # type: ignore[override]
        # Windows needs every SQLite handle closed before the temp dir goes.
        for s in self._stores:
            try:
                s.close()
            except Exception:
                pass
        self._stores.clear()
        self._tmp.cleanup()

    def _track(self, s: InboxStore) -> InboxStore:
        self._stores.append(s)
        return s


@unittest.skipUnless(fts5_available(), "SQLite built without FTS5")
class TestPersistentFts(_TempDBMixin, unittest.TestCase):
    def _fresh(self) -> InboxStore:
        return self._track(InboxStore(db_path=self.db))

    def _fts_count(self, s: InboxStore) -> int:
        return s.persistence._conn.execute("SELECT count(*) FROM threads_fts").fetchone()[0]

    def test_index_built_in_same_db(self) -> None:
        s = self._fresh()
        self.assertIsNotNone(s._fts)
        names = {
            r[0]
            for r in s.persistence._conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
            ).fetchall()
        }
        self.assertIn("threads_fts", names)
        self.assertIn("fts_meta", names)
        self.assertEqual(self._fts_count(s), 6)
        # snapshot payload is untouched by the derived index
        snap = s.persistence.load_snapshot()
        self.assertIn("threads", snap)
        self.assertEqual(len(snap["threads"]), 6)

    def test_search_paths_on_fts(self) -> None:
        s = self._fresh()
        self.assertEqual(s.search_fts("spindle")[0]["id"], "th-002")
        self.assertEqual(s.search_fts("scrub")[0]["id"], "th-001")
        self.assertEqual(s.search_fts("sensor-gw-07@edge.mimp")[0]["id"], "th-004")
        self.assertEqual(s.search_fts('"spindle warm-up"')[0]["id"], "th-002")
        self.assertEqual(s.search_fts('"ZFS healthy"')[0]["id"], "th-001")
        self.assertEqual(s.search_fts('"healthy spindle"'), [])
        self.assertEqual(s.search_fts("SPINDLE")[0]["id"], "th-002")
        self.assertEqual(s.search_fts("spind*")[0]["id"], "th-002")
        self.assertEqual(s.search_fts(""), [])
        hits = s.search_fts("spindle")
        for h in hits:
            self.assertEqual(set(h), {"id", "subject", "from", "snippet", "score"})
            self.assertGreater(h["score"], 0)
            self.assertEqual(h["subject"], "[AGENT] CNC-01 spindle warm-up request")
            self.assertEqual(h["from"], "cnc-01@dirgha.mail")
            self.assertTrue(h["snippet"])
        self.assertLessEqual(len(s.search_fts("the", limit=2)), 2)

    def test_mutations_keep_fts_in_step(self) -> None:
        s = self._fresh()
        code, res = s.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Persisted FTS", "body has zyxwvut")
        self.assertEqual(code, 200)
        tid = res["thread"]["id"]
        self.assertEqual(self._fts_count(s), 7)
        self.assertEqual([h["id"] for h in s.search_fts("zyxwvut")], [tid])

        code, _ = s.compose(
            "laptop@dirgha.mail", "ops@dirgha.mail", "Re: Persisted FTS", "reply has plugh",
            reply_to_thread=tid,
        )
        self.assertEqual(code, 200)
        self.assertEqual([h["id"] for h in s.search_fts("plugh")], [tid])
        self.assertEqual(self._fts_count(s), 7)

        self.assertEqual(s.set_deleted(tid, True)[0], 200)
        self.assertEqual(self._fts_count(s), 6)
        self.assertEqual(s.search_fts("zyxwvut"), [])
        self.assertEqual(s.search_fts("plugh"), [])

        self.assertEqual(s.set_deleted(tid, False)[0], 200)
        self.assertEqual(self._fts_count(s), 7)
        self.assertEqual([h["id"] for h in s.search_fts("zyxwvut")], [tid])

    def test_reopen_restores_search_from_snapshot(self) -> None:
        s = self._track(InboxStore(db_path=self.db))
        s.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Durable", "durable quokka token")
        s.close()
        s2 = self._track(InboxStore(db_path=self.db))
        self.assertIsNotNone(s2._fts)
        hits = s2.search_fts("quokka")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["subject"], "Durable")
        self.assertEqual(s2.search_fts("spindle")[0]["id"], "th-002")
        self.assertEqual(len(s2.search_fts("")), 0)
        s2.close()

    def test_missing_or_stale_index_rebuilt_from_snapshot(self) -> None:
        s = self._track(InboxStore(db_path=self.db))
        s.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Rebuild me", "rebuilt wumpus token")
        s.close()

        # Simulate a database from an older version: no FTS table, no meta.
        conn = sqlite3.connect(self.db)
        conn.execute("DROP TABLE threads_fts")
        conn.execute("DELETE FROM fts_meta")
        conn.commit()
        conn.close()

        s2 = self._track(InboxStore(db_path=self.db))
        self.assertIsNotNone(s2._fts)
        self.assertEqual(s2.search_fts("wumpus")[0]["subject"], "Rebuild me")
        self.assertEqual(s2.search_fts("spindle")[0]["id"], "th-002")
        self.assertEqual(self._fts_count(s2), 7)
        s2.close()

        # Simulate an emptied index table with the meta fingerprint left behind.
        conn = sqlite3.connect(self.db)
        conn.execute("DELETE FROM threads_fts")
        conn.commit()
        conn.close()

        s3 = self._track(InboxStore(db_path=self.db))
        self.assertEqual(self._fts_count(s3), 7)
        self.assertEqual(s3.search_fts("wumpus")[0]["subject"], "Rebuild me")
        s3.close()

    def test_sync_is_noop_when_corpus_unchanged(self) -> None:
        s = self._fresh()
        self.assertFalse(s._fts.sync(self.store_threads(s)))
        self.assertEqual(self._fts_count(s), 6)

    @staticmethod
    def store_threads(s: InboxStore) -> list[dict]:
        return s.threads


@unittest.skipUnless(fts5_available(), "SQLite built without FTS5")
class TestHTTPFtsAndMetrics(_TempDBMixin, unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = InboxStore(db_path=self.db)
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self._stores.append(self.store)

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        super().tearDown()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def _get(self, path: str) -> tuple[int, str, str]:
        try:
            with urllib.request.urlopen(self._url(path), timeout=5) as r:
                return r.status, r.read().decode("utf-8"), r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8"), e.headers.get("Content-Type", "")

    def test_api_search_fts_and_legacy(self) -> None:
        code, raw, ctype = self._get("/api/search?q=spindle")
        self.assertEqual(code, 200)
        self.assertIn("application/json", ctype)
        body = json.loads(raw)
        self.assertEqual(body["query"], "spindle")
        self.assertEqual(body["results"][0]["id"], "th-002")
        for h in body["results"]:
            self.assertTrue({"id", "subject", "from", "snippet", "score"} <= set(h))
        self.assertEqual([t["id"] for t in body["threads"]], ["th-002"])

    def test_api_search_encoding_phrase_and_empty(self) -> None:
        q = urlencode({"q": '"spindle warm-up"'})
        code, raw, _ = self._get(f"/api/search?{q}")
        self.assertEqual(code, 200)
        self.assertEqual([h["id"] for h in json.loads(raw)["results"]], ["th-002"])
        # legacy plain legacy search on the same request shape
        code, raw, _ = self._get("/api/search?" + urlencode({"q": "from:cnc"}))
        body = json.loads(raw)
        self.assertEqual([t["id"] for t in body["threads"]], ["th-002"])
        self.assertEqual(body["results"], [])
        code, raw, _ = self._get("/api/search?q=")
        self.assertEqual(code, 200)
        body = json.loads(raw)
        self.assertEqual(body["query"], "")
        self.assertEqual(body["results"], [])
        self.assertEqual(len(body["threads"]), 6)

    def test_api_search_limit_clamped(self) -> None:
        for i in range(3):
            self.store.compose(
                "laptop@dirgha.mail", "ops@dirgha.mail", f"Quasar {i}", f"quasar body {i}"
            )
        code, raw, _ = self._get("/api/search?q=quasar&limit=2")
        self.assertEqual(code, 200)
        self.assertEqual(len(json.loads(raw)["results"]), 2)
        code, raw, _ = self._get("/api/search?q=quasar&limit=0")
        self.assertEqual(code, 200)
        self.assertEqual(len(json.loads(raw)["results"]), 1)
        code, raw, _ = self._get("/api/search?q=quasar&limit=999")
        self.assertEqual(code, 200)
        self.assertEqual(len(json.loads(raw)["results"]), 3)
        code, raw, _ = self._get("/api/search?q=quasar&limit=notanumber")
        self.assertEqual(code, 200)
        self.assertEqual(len(json.loads(raw)["results"]), 3)

    def test_metrics_prometheus_text(self) -> None:
        code, raw, ctype = self._get("/metrics")
        self.assertEqual(code, 200)
        self.assertTrue(ctype.startswith("text/plain"))
        self.assertIn("text/plain", ctype)
        lines = raw.splitlines()
        self.assertIn("machine_mail_up 1", lines)
        stats = self.store.state()["stats"]
        counts = self.store.metrics()
        self.assertIn(f"machine_mail_threads_total {stats['threads']}", lines)
        self.assertIn(f"machine_mail_messages_total {counts['messages']}", lines)
        self.assertIn(f"machine_mail_verified_total {stats['verified']}", lines)
        self.assertIn(f"machine_mail_quarantined_total {stats['quarantined']}", lines)
        self.assertIn("machine_mail_mcp_tools_total 24", lines)
        ver = platform.python_version()
        self.assertIn(f'machine_mail_python_info{{version="{ver}"}} 1', lines)
        uptime = [ln for ln in lines if ln.startswith("machine_mail_uptime_seconds ")]
        self.assertEqual(len(uptime), 1)
        self.assertGreaterEqual(int(uptime[0].split()[1]), 0)
        self.assertTrue(raw.endswith("\n"))
        # content matches live store after a mutation
        self.store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Counted", "one more")
        code, raw2, _ = self._get("/metrics")
        self.assertEqual(code, 200)
        self.assertIn(f"machine_mail_threads_total {stats['threads'] + 1}", raw2.splitlines())
        self.assertIn(f"machine_mail_messages_total {counts['messages'] + 1}", raw2.splitlines())

    def test_existing_api_metrics_json_unchanged(self) -> None:
        code, raw, ctype = self._get("/api/metrics")
        self.assertEqual(code, 200)
        self.assertIn("application/json", ctype)
        body = json.loads(raw)
        self.assertIn("uptime_s", body)
        self.assertIn("bids", body)
        self.assertEqual(body["threads"], 6)

    def test_render_metrics_direct(self) -> None:
        text = render_metrics(self.store, uptime_s=42)
        self.assertIn("machine_mail_uptime_seconds 42", text.splitlines())
        self.assertIn("machine_mail_up 1", text.splitlines())

    def test_metrics_public_but_search_requires_auth_when_enabled(self) -> None:
        self.assertIn("/metrics", PUBLIC_GET_PATHS)
        authed = InboxHTTPServer(
            ("127.0.0.1", 0), self.store, auth=AuthPolicy({"a" * 64: "viewer"})
        )
        port = authed.server_port
        t = threading.Thread(target=authed.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}"
            with urllib.request.urlopen(url + "/metrics", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertIn("machine_mail_up 1", r.read().decode("utf-8"))
            for path in ("/api/state", "/api/search?q=spindle", "/api/metrics"):
                try:
                    urllib.request.urlopen(url + path, timeout=5)
                    self.fail(f"{path} should require auth")
                except urllib.error.HTTPError as e:
                    self.assertEqual(e.code, 401, path)
        finally:
            authed.shutdown()
            authed.server_close()


if __name__ == "__main__":
    unittest.main()
