"""HTTP server for Inbox: JSON API + single-page UI (stdlib only)."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

from .store import InboxStore
from .taxonomy import taxonomy
from .ui import WEB_UI

MAX_BODY = 64 * 1024


class InboxHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], store: InboxStore) -> None:
        self.store = store
        super().__init__(addr, _Handler)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # keep output clean
        pass

    def _json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, code: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        path = urlparse(self.path).path
        if path == "/":
            self._html(200, WEB_UI)
            return
        if path == "/api/state":
            self._json(200, store.state())
            return
        if path == "/api/taxonomy":
            self._json(200, taxonomy())
            return
        if path == "/api/avatars":
            self._json(200, {"avatars": store.list_avatars()})
            return
        if path == "/api/price":
            from urllib.parse import parse_qs

            recipient = (parse_qs(urlparse(self.path).query).get("recipient") or ["operator@acme.mimp"])[0]
            self._json(200, store.get_price_policy(recipient))
            return
        if path == "/api/bids":
            from urllib.parse import parse_qs

            recipient = (parse_qs(urlparse(self.path).query).get("recipient") or [""])[0] or None
            self._json(200, {"bids": store.list_bids(recipient)})
            return
        if path == "/api/search":
            from urllib.parse import parse_qs

            q = (parse_qs(urlparse(self.path).query).get("q") or [""])[0]
            self._json(200, {"threads": store.search(q)})
            return
        if path.startswith("/api/thread/"):
            tid = unquote(path[len("/api/thread/"):])
            t = store.thread(tid)
            if t is None:
                self._json(404, {"error": "thread not found"})
            else:
                self._json(200, t)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > MAX_BODY:
            self._json(413, {"error": "body too large"})
            return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._json(400, {"error": "invalid JSON body"})
            return

        if path == "/api/action":
            code, payload = store.apply_action(str(body.get("thread_id", "")), str(body.get("action", "")))
            self._json(code, payload)
            return
        if path == "/api/assign":
            code, payload = store.assign_avatar(str(body.get("thread_id", "")), str(body.get("avatar_id", "")))
            self._json(code, payload)
            return
        if path == "/api/swarm":
            code, payload = store.run_swarm(str(body.get("thread_id", "")), int(body.get("max_legs", 3)))
            self._json(code, payload)
            return
        if path == "/api/compose":
            code, payload = store.compose(
                str(body.get("from", "")), str(body.get("to", "")), str(body.get("subject", "")), str(body.get("body", "")),
                reply_to_thread=body.get("reply_to_thread") or None,
            )
            self._json(code, payload)
            return
        if path == "/api/star":
            code, payload = store.set_star(str(body.get("thread_id", "")), bool(body.get("starred", True)))
            self._json(code, payload)
            return
        if path == "/api/trash":
            code, payload = store.set_deleted(str(body.get("thread_id", "")), bool(body.get("deleted", True)))
            self._json(code, payload)
            return
        if path == "/api/archive":
            code, payload = store.set_archived(str(body.get("thread_id", "")), bool(body.get("archived", True)))
            self._json(code, payload)
            return
        if path == "/api/label":
            code, payload = store.set_label(str(body.get("thread_id", "")), str(body.get("label", "")))
            self._json(code, payload)
            return
        if path == "/api/price":
            code, payload = store.set_price_policy(
                str(body.get("recipient", "operator@acme.mimp")),
                base_price_sats=int(body.get("base_price_sats", 100)),
                auction=bool(body.get("auction", True)),
                slots=int(body.get("slots", 3)),
                window_seconds=int(body.get("window_seconds", 3600)),
                refund_on_reply=bool(body.get("refund_on_reply", True)),
            )
            self._json(code, payload)
            return
        if path == "/api/bid":
            code, payload = store.place_bid(
                str(body.get("thread_id", "")), str(body.get("sender", "")),
                str(body.get("recipient", "operator@acme.mimp")), int(body.get("amount_sats", 0)),
                str(body.get("rail", "ledger")),
            )
            self._json(code, payload)
            return
        if path == "/api/auction/close":
            code, payload = store.close_auction(str(body.get("recipient", "operator@acme.mimp")))
            self._json(code, payload)
            return
        if path == "/api/reset":
            store.reset()
            self._json(200, {"ok": True, "stats": store.state()["stats"]})
            return
        self._json(404, {"error": "not found"})


def serve(host: str = "127.0.0.1", port: int = 8090) -> None:
    store = InboxStore()
    httpd = InboxHTTPServer((host, port), store)
    print(f"Inbox running at http://{host}:{httpd.server_port}/  (org @{store.org})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
