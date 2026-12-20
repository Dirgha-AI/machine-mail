"""Attachment tests: store, sanitisation, size caps, HTTP, MCP, persistence."""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from inbox.attachments import MAX_ATTACHMENT_BYTES, AttachmentStore, sanitise_filename, sanitise_mime
from inbox.mcp import InboxMCPServer
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.ui import WEB_UI


class TestAttachmentStore(unittest.TestCase):
    def setUp(self) -> None:
        self.store = AttachmentStore()

    def test_sanitise_filename_and_mime(self) -> None:
        self.assertEqual(sanitise_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitise_filename("C:\\temp\\evil.exe"), "evil.exe")
        self.assertEqual(sanitise_filename("report final (1).pdf"), "report_final_1_.pdf")
        self.assertEqual(sanitise_filename(""), "attachment.bin")
        self.assertEqual(sanitise_filename("...."), "attachment.bin")
        self.assertEqual(sanitise_mime("text/plain"), "text/plain")
        self.assertEqual(sanitise_mime("nonsense"), "application/octet-stream")
        self.assertEqual(sanitise_mime("text/html; charset=utf-8"), "application/octet-stream")

    def test_put_and_get_roundtrip(self) -> None:
        data = b"hello attachment"
        code, meta = self.store.put("note.txt", "text/plain", data)
        self.assertEqual(code, 200)
        self.assertEqual(meta["hash"], hashlib.sha256(data).hexdigest())
        self.assertEqual(meta["size"], len(data))
        rec = self.store.get(meta["hash"])
        self.assertEqual(rec["data"], data)
        self.assertEqual(rec["mime"], "text/plain")

    def test_empty_rejected_and_oversize_rejected(self) -> None:
        self.assertEqual(self.store.put("a.txt", "text/plain", b"")[0], 400)
        big = b"x" * (MAX_ATTACHMENT_BYTES + 1)
        self.assertEqual(self.store.put("big.bin", "application/octet-stream", big)[0], 413)

    def test_invalid_base64_and_empty_b64(self) -> None:
        self.assertEqual(self.store.put_b64("a.txt", "text/plain", "")[0], 400)
        self.assertEqual(self.store.put_b64("a.txt", "text/plain", "not base64!!!")[0], 400)
        ok, meta = self.store.put_b64("a.txt", "text/plain", base64.b64encode(b"abc").decode())
        self.assertEqual(ok, 200)
        self.assertEqual(meta["size"], 3)

    def test_get_rejects_bad_hash(self) -> None:
        self.assertIsNone(self.store.get("../../etc/passwd"))
        self.assertIsNone(self.store.get("0" * 64))
        self.assertIsNone(self.store.get("short"))


class TestStoreComposeAttachments(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_compose_with_attachment(self) -> None:
        b64 = base64.b64encode(b"report bytes").decode()
        code, meta = self.store.attach("report.txt", "text/plain", b64)
        self.assertEqual(code, 200)
        code, res = self.store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "With file", "see attached", attachments=[meta["hash"]])
        self.assertEqual(code, 200)
        tid = res["thread"]["id"]
        t = self.store.thread(tid)
        self.assertEqual(t["messages"][0]["attachments"][0]["filename"], "report.txt")
        self.assertEqual(res["thread"]["attachments"], 1)

    def test_unknown_attachment_hash_rejected(self) -> None:
        code, payload = self.store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Bad", "x", attachments=["0" * 64])
        self.assertEqual(code, 400)
        self.assertIn("unknown attachment", payload["error"])


class TestAttachmentsPersistence(unittest.TestCase):
    def test_blob_survives_restart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="inbox_att_") as tmp:
            db = str(Path(tmp) / "inbox.db")
            s = InboxStore(db_path=db)
            code, meta = s.attach("persist.bin", "application/octet-stream", base64.b64encode(b"persisted").decode())
            self.assertEqual(code, 200)
            s.close()
            s2 = InboxStore(db_path=db)
            rec = s2.attachments.get(meta["hash"])
            self.assertIsNotNone(rec)
            self.assertEqual(rec["data"], b"persisted")
            self.assertEqual(rec["filename"], "persist.bin")
            s2.close()


class TestAttachmentsHTTPAndMCP(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store = InboxStore()
        cls.httpd = InboxHTTPServer(("127.0.0.1", 0), cls.store)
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

    def test_upload_download_and_404(self) -> None:
        code, meta = self._post("/api/attach", {"filename": "x.txt", "mime": "text/plain", "data_b64": base64.b64encode(b"http-bytes").decode()})
        self.assertEqual(code, 200)
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/attach/{meta['hash']}", timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertEqual(r.read(), b"http-bytes")
            self.assertEqual(r.headers.get("Content-Type"), "text/plain")
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/attach/{'0'*64}", timeout=5)
        self.assertEqual(ctx.exception.code, 404)

    def test_mcp_attach_roundtrip(self) -> None:
        mcp = InboxMCPServer(InboxStore())

        def call(name: str, args: dict | None = None) -> dict:
            r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})
            return {"isError": r["result"]["isError"], "payload": json.loads(r["result"]["content"][0]["text"])}

        up = call("inbox_attach", {"filename": "mcp.txt", "mime": "text/plain", "data_b64": base64.b64encode(b"via mcp").decode()})
        self.assertFalse(up["isError"])
        h = up["payload"]["hash"]
        down = call("inbox_get_attachment", {"hash": h})
        self.assertFalse(down["isError"])
        self.assertEqual(base64.b64decode(down["payload"]["data_b64"]), b"via mcp")
        self.assertTrue(call("inbox_get_attachment", {"hash": "0" * 64})["isError"])

    def test_ui_markers(self) -> None:
        for marker in ("c-files", "/api/attach/", "PENDING_ATTS", "Attach files"):
            self.assertIn(marker, WEB_UI, marker)


if __name__ == "__main__":
    unittest.main()
