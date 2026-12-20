"""MCP (Model Context Protocol) stdio server for Inbox.

Agents and humans share one inbox: this exposes the same store the web console
uses, over JSON-RPC 2.0 on stdin/stdout. Tool taxonomy is modelled on the
open-source agent-mail landscape (OpenAgentEmail's mail/task/approval split).

Run:  python -m inbox mcp
      python -m inbox mcp --api http://127.0.0.1:8090   (bridge to a live server)
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from postboxd.tool_receipts import ReceiptIssuer
from postboxd.tool_scopes import ToolScopeEngine

from .store import InboxStore
from .taxonomy import taxonomy
from .triage import triage_thread

SERVER_INFO = {"name": "inbox", "version": "0.1.0"}
PROTOCOL_VERSION = "2025-06-18"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "inbox_list_threads",
        "description": "List inbox threads. filter: all | needs_review | quarantined | verified.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {"type": "string", "enum": ["all", "needs_review", "quarantined", "verified"], "default": "all"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
        },
    },
    {
        "name": "inbox_get_thread",
        "description": "Read one thread: messages, trust verdict, triage and fenced untrusted text.",
        "inputSchema": {
            "type": "object",
            "properties": {"thread_id": {"type": "string"}},
            "required": ["thread_id"],
        },
    },
    {
        "name": "inbox_triage_thread",
        "description": "Classify a thread deterministically (PROGRAMMATIC_DETERMINISTIC | AGENTIC_LOCAL_LLM | QUARANTINED) with flags and rationale.",
        "inputSchema": {
            "type": "object",
            "properties": {"thread_id": {"type": "string"}},
            "required": ["thread_id"],
        },
    },
    {
        "name": "inbox_act",
        "description": "Apply an action to a thread: approve | reject | slash | refund. Approve is gated (403 unless verified, not quarantined, capability matches).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "thread_id": {"type": "string"},
                "action": {"type": "string", "enum": ["approve", "reject", "slash", "refund"]},
            },
            "required": ["thread_id", "action"],
        },
    },
    {
        "name": "inbox_search",
        "description": "Search threads by subject, sender, intent or display text.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "inbox_stats",
        "description": "Inbox counters: threads, verified, quarantined, sats refunded/slashed, average trust.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "inbox_taxonomy",
        "description": "The shared vocabulary: trust levels, classifications, flags, actions, task states.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "inbox_list_avatars",
        "description": "List the Avatar teammates (id, name, role, status, threads assigned).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "inbox_assign_avatar",
        "description": "Assign a thread to an Avatar (or pass an empty avatar_id to unassign).",
        "inputSchema": {
            "type": "object",
            "properties": {"thread_id": {"type": "string"}, "avatar_id": {"type": "string"}},
            "required": ["thread_id"],
        },
    },
    {
        "name": "inbox_run_swarm",
        "description": "Run a bounded Avatar swarm triage over a thread: independent legs propose a verdict, a host-side evaluator scores them, best is promoted. Proposes only; never executes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "thread_id": {"type": "string"},
                "max_legs": {"type": "integer", "minimum": 1, "maximum": 4, "default": 3},
            },
            "required": ["thread_id"],
        },
    },
    {
        "name": "inbox_get_price_policy",
        "description": "Read a recipient's Paid Inbox policy (base price in sats, auction on/off, slots, refund_on_reply).",
        "inputSchema": {"type": "object", "properties": {"recipient": {"type": "string", "default": "laptop@dirgha.mail"}}},
    },
    {
        "name": "inbox_set_price_policy",
        "description": "Set a recipient's Paid Inbox policy: base_price_sats (reserve), auction, slots, window_seconds, refund_on_reply.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient": {"type": "string", "default": "laptop@dirgha.mail"},
                "base_price_sats": {"type": "integer", "minimum": 0},
                "auction": {"type": "boolean"},
                "slots": {"type": "integer", "minimum": 1},
                "window_seconds": {"type": "integer", "minimum": 1},
                "refund_on_reply": {"type": "boolean"},
            },
            "required": ["base_price_sats"],
        },
    },
    {
        "name": "inbox_place_bid",
        "description": "Pay to reach a recipient's Priority inbox: escrow a bid in sats (rail: ledger | cashu | abundance | fiat). Fixed price captures immediately; auction waits for close.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "thread_id": {"type": "string"},
                "sender": {"type": "string"},
                "recipient": {"type": "string", "default": "laptop@dirgha.mail"},
                "amount_sats": {"type": "integer", "minimum": 1},
                "rail": {"type": "string", "enum": ["ledger", "cashu", "abundance", "fiat"], "default": "ledger"},
            },
            "required": ["thread_id", "sender", "amount_sats"],
        },
    },
    {
        "name": "inbox_close_auction",
        "description": "Close the current priority-slot auction for a recipient: highest bids win the slots and are captured; losers are refunded.",
        "inputSchema": {"type": "object", "properties": {"recipient": {"type": "string", "default": "laptop@dirgha.mail"}}},
    },
    {
        "name": "inbox_list_bids",
        "description": "List Paid Inbox bids (optionally for one recipient), highest first.",
        "inputSchema": {"type": "object", "properties": {"recipient": {"type": "string"}}},
    },
    {
        "name": "inbox_attach",
        "description": "Store a content-addressed attachment (base64) and return its sha256 hash for use in compose/reply.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string"},
                "mime": {"type": "string", "default": "application/octet-stream"},
                "data_b64": {"type": "string"},
            },
            "required": ["filename", "data_b64"],
        },
    },
    {
        "name": "inbox_get_attachment",
        "description": "Fetch an attachment by sha256 hash (returns metadata and base64 data).",
        "inputSchema": {"type": "object", "properties": {"hash": {"type": "string"}}, "required": ["hash"]},
    },
    {
        "name": "inbox_bulk_action",
        "description": "Apply one action to many threads: approve | reject | slash | refund | archive | unarchive | trash | restore | star | unstar. Returns per-thread results.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "thread_ids": {"type": "array", "items": {"type": "string"}},
                "action": {"type": "string", "enum": ["approve", "reject", "slash", "refund", "archive", "unarchive", "trash", "restore", "star", "unstar"]},
            },
            "required": ["thread_ids", "action"],
        },
    },
    {
        "name": "inbox_earnings",
        "description": "Paid Inbox earnings for a recipient: captured, escrowed, refunded, slashed sats and withdrawal receipts.",
        "inputSchema": {"type": "object", "properties": {"recipient": {"type": "string", "default": "laptop@dirgha.mail"}}},
    },
    {
        "name": "inbox_withdraw",
        "description": "Withdraw captured sats from a recipient's ledger balance (amount_sats omitted = full balance). Returns a receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {"recipient": {"type": "string", "default": "laptop@dirgha.mail"}, "amount_sats": {"type": "integer", "minimum": 1}},
        },
    },
    {
        "name": "inbox_set_avatar_budget",
        "description": "Set an Avatar's spend budget in sats (0 = unlimited).",
        "inputSchema": {
            "type": "object",
            "properties": {"avatar_id": {"type": "string"}, "budget_sats": {"type": "integer", "minimum": 0}},
            "required": ["avatar_id", "budget_sats"],
        },
    },
    {
        "name": "inbox_avatar_spend",
        "description": "Record spend against an Avatar's budget; refuses (409) when the budget would be exceeded.",
        "inputSchema": {
            "type": "object",
            "properties": {"avatar_id": {"type": "string"}, "sats": {"type": "integer", "minimum": 0}},
            "required": ["avatar_id", "sats"],
        },
    },
    {
        "name": "inbox_import_rumor",
        "description": "Import a MIMP-shaped rumor (postboxd build_and_wrap_nip59 output) as a new Inbox thread.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rumor": {"type": "object"},
                "trust": {"type": "string", "default": "UNVERIFIED_LEGACY"},
                "trust_score": {"type": "integer", "default": 350},
            },
            "required": ["rumor"],
        },
    },
    {
        "name": "inbox_compose",
        "description": "Compose a new mail or reply in the inbox; local @dirgha.mail recipients are delivered to INBOX (external recipients go to Sent). Pass reply_to_thread to append a reply to an existing thread (subject defaults to 'Re: <thread subject>' when omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "from": {"type": "string", "default": "laptop@dirgha.mail"},
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "reply_to_thread": {"type": "string"},
                "attachments": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["to", "body"],
        },
    },
]


class _RemoteAttachments:
    """Attachment lookup backed by GET /api/attach/<hash>."""

    def __init__(self, store: "RemoteInboxStore") -> None:
        self._store = store

    def get(self, content_hash: str) -> dict[str, Any] | None:
        code, raw, headers = self._store._request(
            "GET", "/api/attach/" + urllib.parse.quote(str(content_hash), safe="")
        )
        if code == 404:
            return None
        if code != 200:
            raise RuntimeError(f"GET /api/attach failed ({code})")
        filename = headers.get_filename() if headers is not None else None
        mime = headers.get_content_type() if headers is not None else "application/octet-stream"
        return {
            "hash": str(content_hash),
            "filename": filename or "attachment.bin",
            "mime": mime,
            "size": len(raw),
            "data": raw,
        }


class RemoteInboxStore:
    """HTTP adapter: backs MCP tools with a live `inbox serve` process.

    Every method mirrors the subset of InboxStore that the MCP handlers use,
    implemented over the server's existing /api/* JSON endpoints so that an
    agent reading or replying through MCP changes the same inbox the console
    and phone show.
    """

    def __init__(self, api_url: str, timeout: float = 10.0) -> None:
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self.attachments = _RemoteAttachments(self)

    # ---- transport -------------------------------------------------------
    def _request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> tuple[int, bytes, Any]:
        url = self.api_url + path
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers
        except (urllib.error.URLError, OSError) as exc:
            raise RuntimeError(
                f"inbox API bridge unreachable at {self.api_url} ({method} {path}): {exc}"
            ) from exc

    def _json(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        code, raw, _ = self._request(method, path, payload)
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = {"error": raw.decode("utf-8", "replace")[:200]}
        if not isinstance(parsed, dict):
            parsed = {"value": parsed}
        return code, parsed

    def _get_ok(self, path: str) -> dict[str, Any]:
        code, payload = self._json("GET", path)
        if code != 200:
            raise RuntimeError(f"GET {path.split('?', 1)[0]} failed ({code}): {payload.get('error', payload)}")
        return payload

    def _post(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return self._json("POST", path, payload)

    # ---- reads -----------------------------------------------------------
    def state(self) -> dict[str, Any]:
        return self._get_ok("/api/state")

    def thread(self, thread_id: str) -> dict[str, Any] | None:
        code, payload = self._json(
            "GET", "/api/thread/" + urllib.parse.quote(str(thread_id), safe="")
        )
        if code == 404:
            return None
        if code != 200:
            raise RuntimeError(f"GET /api/thread failed ({code}): {payload.get('error', payload)}")
        return payload

    def search(self, query: str) -> list[dict[str, Any]]:
        payload = self._get_ok("/api/search?" + urllib.parse.urlencode({"q": query or ""}))
        return payload.get("threads", [])

    def list_avatars(self) -> list[dict[str, Any]]:
        return self._get_ok("/api/avatars").get("avatars", [])

    def get_price_policy(self, recipient: str) -> dict[str, Any]:
        return self._get_ok("/api/price?" + urllib.parse.urlencode({"recipient": recipient}))

    def list_bids(self, recipient: str | None = None) -> list[dict[str, Any]]:
        payload = self._get_ok("/api/bids?" + urllib.parse.urlencode({"recipient": recipient or ""}))
        return payload.get("bids", [])

    def earnings(self, recipient: str) -> dict[str, Any]:
        return self._get_ok("/api/earnings?" + urllib.parse.urlencode({"recipient": recipient}))

    def receipts(self, recipient: str | None = None) -> list[dict[str, Any]]:
        payload = self._get_ok(
            "/api/earnings?" + urllib.parse.urlencode({"recipient": recipient or "laptop@dirgha.mail"})
        )
        return payload.get("receipts", [])

    # ---- writes ----------------------------------------------------------
    def apply_action(self, thread_id: str, action: str) -> tuple[int, dict[str, Any]]:
        return self._post("/api/action", {"thread_id": thread_id, "action": action})

    def assign_avatar(self, thread_id: str, avatar_id: str) -> tuple[int, dict[str, Any]]:
        return self._post("/api/assign", {"thread_id": thread_id, "avatar_id": avatar_id})

    def run_swarm(self, thread_id: str, max_legs: int = 3) -> tuple[int, dict[str, Any]]:
        return self._post("/api/swarm", {"thread_id": thread_id, "max_legs": max_legs})

    def set_price_policy(self, recipient: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
        # Merge over the current policy so omitted fields keep their values
        # (the HTTP endpoint fills defaults for absent keys).
        try:
            current = self.get_price_policy(recipient)
        except RuntimeError as exc:
            return 503, {"error": str(exc)}
        body: dict[str, Any] = {
            "recipient": recipient,
            "base_price_sats": current.get("base_price_sats", 100),
            "auction": current.get("auction", True),
            "slots": current.get("slots", 3),
            "window_seconds": current.get("window_seconds", 3600),
            "refund_on_reply": current.get("refund_on_reply", True),
        }
        for key in ("base_price_sats", "auction", "slots", "window_seconds", "refund_on_reply"):
            if key in kwargs and kwargs[key] is not None:
                body[key] = kwargs[key]
        return self._post("/api/price", body)

    def place_bid(
        self, thread_id: str, sender: str, recipient: str, amount_sats: int, rail: str = "ledger"
    ) -> tuple[int, dict[str, Any]]:
        return self._post(
            "/api/bid",
            {
                "thread_id": thread_id,
                "sender": sender,
                "recipient": recipient,
                "amount_sats": amount_sats,
                "rail": rail,
            },
        )

    def close_auction(self, recipient: str) -> tuple[int, dict[str, Any]]:
        return self._post("/api/auction/close", {"recipient": recipient})

    def attach(self, filename: str, mime: str, data_b64: str) -> tuple[int, dict[str, Any]]:
        return self._post("/api/attach", {"filename": filename, "mime": mime, "data_b64": data_b64})

    def bulk_action(self, thread_ids: list[str], action: str) -> tuple[int, dict[str, Any]]:
        return self._post("/api/bulk", {"thread_ids": thread_ids, "action": action})

    def withdraw(self, recipient: str, amount_sats: int | None = None) -> tuple[int, dict[str, Any]]:
        body: dict[str, Any] = {"recipient": recipient}
        if amount_sats is not None:
            body["amount_sats"] = amount_sats
        return self._post("/api/withdraw", body)

    def set_avatar_budget(self, avatar_id: str, budget_sats: int) -> tuple[int, dict[str, Any]]:
        return self._post("/api/avatar/budget", {"avatar_id": avatar_id, "budget_sats": budget_sats})

    def avatar_spend(self, avatar_id: str, sats: int) -> tuple[int, dict[str, Any]]:
        return self._post("/api/avatar/spend", {"avatar_id": avatar_id, "sats": sats})

    def import_mimp_rumor(
        self, rumor: dict[str, Any], trust: str = "UNVERIFIED_LEGACY", trust_score: int = 350
    ) -> tuple[int, dict[str, Any]]:
        return self._post("/api/import", {"rumor": rumor, "trust": trust, "trust_score": trust_score})

    def compose(
        self,
        from_addr: str,
        to_addr: str,
        subject: str,
        body: str,
        reply_to_thread: str | None = None,
        attachments: list[str] | None = None,
        folder: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        payload: dict[str, Any] = {
            "from": from_addr,
            "to": to_addr,
            "subject": subject,
            "body": body,
        }
        if reply_to_thread:
            payload["reply_to_thread"] = reply_to_thread
        if attachments is not None:
            payload["attachments"] = attachments
        return self._post("/api/compose", payload)


class InboxMCPServer:
    """Stateless JSON-RPC dispatcher over an InboxStore.

    With a `tool_scope` engine configured, every `tools/call` must present a
    valid UCAN-style tool scope (in `params._meta.ucan`) authorizing that exact
    tool, and `tools/list` only advertises authorized tools: deny by default.
    With a `receipt_issuer`, each executed call gets an Ed25519-signed receipt
    attached at `result._meta.receipt`.
    """

    def __init__(
        self,
        store: InboxStore | RemoteInboxStore | None = None,
        tool_scope: ToolScopeEngine | None = None,
        receipt_issuer: ReceiptIssuer | None = None,
    ) -> None:
        self.store = store or InboxStore()
        self.tool_scope = tool_scope
        self.receipt_issuer = receipt_issuer

    # ---- helpers ---------------------------------------------------------
    @staticmethod
    def _text_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
            "isError": is_error,
        }

    def _filter_threads(self, flt: str, limit: int) -> list[dict[str, Any]]:
        threads = self.store.state()["threads"]
        if flt == "quarantined":
            threads = [t for t in threads if t["quarantined"] or t["trust"] == "QUARANTINED"]
        elif flt == "verified":
            threads = [t for t in threads if t["trust"] == "VERIFIED_MACHINE"]
        elif flt == "needs_review":
            threads = [t for t in threads if t["task_state"] in ("input-required", "submitted")]
        return threads[: max(1, min(int(limit), 200))]

    @staticmethod
    def _meta(params: dict[str, Any]) -> dict[str, Any]:
        meta = params.get("_meta")
        return meta if isinstance(meta, dict) else {}

    def _scope_token(self, params: dict[str, Any]) -> Any:
        return self._meta(params).get("ucan")

    def _caller_did(self, params: dict[str, Any]) -> str | None:
        caller = self._meta(params).get("caller_did")
        return caller if isinstance(caller, str) and caller else None

    def _effective_caller(self, params: dict[str, Any]) -> str:
        caller = self._caller_did(params)
        if caller:
            return caller
        token = self._scope_token(params)
        if isinstance(token, dict):
            payload = token.get("payload")
            if isinstance(payload, dict) and isinstance(payload.get("aud"), str) and payload["aud"]:
                return payload["aud"]
        return "did:key:anonymous"

    def _authorized_tools(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        if self.tool_scope is None:
            return TOOLS
        allowed = set(
            self.tool_scope.allowed_tools(self._scope_token(params), self._caller_did(params))
        )
        return [tool for tool in TOOLS if tool["name"] in allowed]

    def _denied(self, req_id: Any, name: str, params: dict[str, Any]) -> dict[str, Any]:
        reason = "missing-token" if self._scope_token(params) is None else "invalid-or-insufficient-scope"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": self._text_result(
                {"error": "tool call denied by capability scope", "tool": name, "reason": reason},
                is_error=True,
            ),
        }

    # ---- JSON-RPC --------------------------------------------------------
    def handle(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Handle one JSON-RPC request; returns a response dict (or None for notifications)."""
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params") or {}

        def ok(result: Any) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        def err(code: int, message: str) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return ok({
                "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": SERVER_INFO,
            })
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": self._authorized_tools(params)})
        if method == "resources/list":
            return ok({"resources": [{"uri": "inbox://taxonomy", "name": "Inbox taxonomy", "mimeType": "application/json"}]})
        if method == "resources/read":
            if params.get("uri") != "inbox://taxonomy":
                return err(-32602, f"unknown resource: {params.get('uri')}")
            return ok({"contents": [{"uri": "inbox://taxonomy", "mimeType": "application/json", "text": json.dumps(taxonomy(), indent=2)}]})
        if method == "tools/call":
            name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return err(-32602, "arguments must be an object")
            if self.tool_scope is not None and not self.tool_scope.authorize(
                self._scope_token(params), name, self._caller_did(params)
            ):
                return self._denied(req_id, name, params)
            try:
                response = self._call_tool(req_id, name, arguments)
            except Exception as exc:  # hostile arguments must not kill the server
                detail = f"{type(exc).__name__}: {exc}"[:200]
                response = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": self._text_result({"error": "tool execution failed", "detail": detail}, is_error=True),
                }
            if self.receipt_issuer is not None and isinstance(response.get("result"), dict):
                receipt = self.receipt_issuer.issue(
                    name,
                    arguments,
                    response["result"],
                    caller_did=self._effective_caller(params),
                )
                response["result"].setdefault("_meta", {})["receipt"] = receipt
            return response
        return err(-32601, f"method not found: {method}")

    def _call_tool(self, req_id: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
        def ok(payload: Any) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "result": self._text_result(payload)}

        def fail(payload: Any) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": req_id, "result": self._text_result(payload, is_error=True)}

        if name == "inbox_list_threads":
            return ok({"threads": self._filter_threads(str(args.get("filter", "all")), int(args.get("limit", 50)))})
        if name == "inbox_stats":
            return ok(self.store.state()["stats"])
        if name == "inbox_taxonomy":
            return ok(taxonomy())
        if name == "inbox_search":
            return ok({"threads": self.store.search(str(args.get("query", "")))})
        if name in ("inbox_get_thread", "inbox_triage_thread"):
            t = self.store.thread(str(args.get("thread_id", "")))
            if t is None:
                return fail({"error": "thread not found"})
            if name == "inbox_triage_thread":
                return ok(t["triage"])
            return ok(t)
        if name == "inbox_act":
            code, payload = self.store.apply_action(str(args.get("thread_id", "")), str(args.get("action", "")))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_list_avatars":
            return ok({"avatars": self.store.list_avatars()})
        if name == "inbox_assign_avatar":
            code, payload = self.store.assign_avatar(str(args.get("thread_id", "")), str(args.get("avatar_id", "")))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_run_swarm":
            code, payload = self.store.run_swarm(str(args.get("thread_id", "")), int(args.get("max_legs", 3)))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_get_price_policy":
            return ok(self.store.get_price_policy(str(args.get("recipient", "laptop@dirgha.mail"))))
        if name == "inbox_set_price_policy":
            kwargs = {k: args[k] for k in ("auction", "slots", "window_seconds", "refund_on_reply") if k in args}
            code, payload = self.store.set_price_policy(
                str(args.get("recipient", "laptop@dirgha.mail")), base_price_sats=int(args.get("base_price_sats", 100)), **kwargs
            )
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_place_bid":
            code, payload = self.store.place_bid(
                str(args.get("thread_id", "")), str(args.get("sender", "")),
                str(args.get("recipient", "laptop@dirgha.mail")), int(args.get("amount_sats", 0)), str(args.get("rail", "ledger")),
            )
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_close_auction":
            code, payload = self.store.close_auction(str(args.get("recipient", "laptop@dirgha.mail")))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_list_bids":
            return ok({"bids": self.store.list_bids(args.get("recipient") or None)})
        if name == "inbox_attach":
            code, payload = self.store.attach(str(args.get("filename", "attachment.bin")), str(args.get("mime", "application/octet-stream")), str(args.get("data_b64", "")))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_get_attachment":
            rec = self.store.attachments.get(str(args.get("hash", "")))
            if rec is None:
                return fail({"error": "attachment not found"})
            import base64 as _b64

            return ok({"hash": rec["hash"], "filename": rec["filename"], "mime": rec["mime"], "size": rec["size"],
                       "data_b64": _b64.b64encode(rec["data"]).decode("ascii")})
        if name == "inbox_bulk_action":
            code, payload = self.store.bulk_action(args.get("thread_ids") or [], str(args.get("action", "")))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_earnings":
            recipient = str(args.get("recipient", "laptop@dirgha.mail"))
            return ok({**self.store.earnings(recipient), "receipts": self.store.receipts(recipient)})
        if name == "inbox_withdraw":
            code, payload = self.store.withdraw(
                str(args.get("recipient", "laptop@dirgha.mail")),
                None if args.get("amount_sats") is None else int(args["amount_sats"]),
            )
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_set_avatar_budget":
            code, payload = self.store.set_avatar_budget(str(args.get("avatar_id", "")), int(args.get("budget_sats", 0)))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_avatar_spend":
            code, payload = self.store.avatar_spend(str(args.get("avatar_id", "")), int(args.get("sats", 0)))
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_import_rumor":
            code, payload = self.store.import_mimp_rumor(
                args.get("rumor") if isinstance(args.get("rumor"), dict) else {},
                str(args.get("trust", "UNVERIFIED_LEGACY")), int(args.get("trust_score", 350)),
            )
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        if name == "inbox_compose":
            if args.get("body") is None:
                return fail({"status": 400, "error": "body is required"})
            from_addr = str(args.get("from") or "laptop@dirgha.mail")
            to_addr = str(args.get("to") or "")
            subject = str(args.get("subject") or "")
            body = str(args.get("body") or "")
            reply_raw = args.get("reply_to_thread")
            reply_to = str(reply_raw) if reply_raw else None
            if reply_to and not subject.strip():
                target = self.store.thread(reply_to)
                if target is not None:
                    subject = f"Re: {target.get('subject', '')}"
            attachments = args.get("attachments") if isinstance(args.get("attachments"), list) else None
            code, payload = self.store.compose(
                from_addr, to_addr, subject, body,
                reply_to_thread=reply_to, attachments=attachments,
            )
            if code != 200:
                return fail({"status": code, **payload})
            return ok(payload)
        return fail({"error": f"unknown tool: {name}"})


def serve_stdio(
    store: InboxStore | RemoteInboxStore | None = None,
    api_url: str | None = None,
    db_path: str | None = None,
) -> None:
    if store is None:
        if api_url:
            store = RemoteInboxStore(api_url)
        elif db_path:
            store = InboxStore(db_path=db_path)
        else:
            store = InboxStore()
    server = InboxMCPServer(store)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        response = server.handle(request)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
