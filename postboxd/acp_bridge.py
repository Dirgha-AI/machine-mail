"""ACP (Agent Client Protocol) bridge for the Inbox agent.

Implements the agent side of the ACP v1 session handshake over an injectable
transport (JSON-RPC 2.0, one JSON object per message):

    initialize      -> negotiate protocol version + capabilities
    session/new     -> create a conversation session
    session/prompt  -> run one prompt turn, emit session/update notifications
    session/cancel  -> notification cancelling the in-flight prompt turn

Everything is bounded: messages larger than `max_message_bytes` are rejected
before parsing, sessions are capped, prompt content blocks are validated
against the advertised capabilities, and every request is measured against
`request_timeout` (an injected clock makes the timeout deterministic in
tests).

The transport is any object with `receive() -> bytes | None` and
`send(bytes) -> None`; `MemoryTransport` is provided for tests and demos.
This bridge is the protocol plumbing only -- it does not call an LLM.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

ACP_PROTOCOL_VERSION = 1
DEFAULT_MAX_MESSAGE_BYTES = 1_048_576  # 1 MiB
DEFAULT_REQUEST_TIMEOUT = 30.0
DEFAULT_MAX_SESSIONS = 64
MAX_PROMPT_BLOCKS = 64
_SUPPORTED_PROMPT_TYPES = ("text", "resource_link")
_STOP_REASONS = {"end_turn", "max_tokens", "max_turn_requests", "refusal", "cancelled"}


class ACPError(Exception):
    """A JSON-RPC error raised while dispatching an ACP method."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ACPTransport(Protocol):
    def receive(self) -> bytes | None: ...

    def send(self, payload: bytes) -> None: ...


class MemoryTransport:
    """In-memory transport: feed `incoming` messages, inspect `sent`."""

    def __init__(self, incoming: list[bytes | str] | None = None) -> None:
        self.incoming: list[bytes] = [
            item.encode("utf-8") if isinstance(item, str) else bytes(item)
            for item in (incoming or [])
        ]
        self.sent: list[bytes] = []

    def receive(self) -> bytes | None:
        return self.incoming.pop(0) if self.incoming else None

    def send(self, payload: bytes) -> None:
        self.sent.append(bytes(payload))

    def sent_messages(self) -> list[dict[str, Any]]:
        return [json.loads(item.decode("utf-8")) for item in self.sent]


@dataclass
class ACPSession:
    session_id: str
    cwd: str
    created_at: float
    cancelled: bool = False
    prompt_count: int = 0
    history: list[list[dict[str, Any]]] = field(default_factory=list)


class ACPBridge:
    """Agent-side ACP v1 dispatcher with bounded input and request timeouts."""

    def __init__(
        self,
        transport: ACPTransport | None = None,
        *,
        agent_name: str = "machine-mail-inbox",
        agent_version: str = "0.5.0",
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        clock: Callable[[], float] = time.monotonic,
        prompt_handler: Callable[[ACPSession, list[dict[str, Any]]], str | None] | None = None,
    ) -> None:
        if max_message_bytes <= 0 or request_timeout <= 0 or max_sessions <= 0:
            raise ValueError("ACP bounds must be positive")
        self.transport = transport
        self.agent_name = agent_name
        self.agent_version = agent_version
        self.max_message_bytes = int(max_message_bytes)
        self.request_timeout = float(request_timeout)
        self.max_sessions = int(max_sessions)
        self.clock = clock
        self.prompt_handler = prompt_handler
        self.initialized = False
        self.sessions: dict[str, ACPSession] = {}
        self.protocol_version: int | None = None
        self.client_info: dict[str, Any] = {}

    # -- framing -----------------------------------------------------------
    def run_once(self) -> dict[str, Any] | None:
        """Read one message from the transport, handle it and send any reply."""
        if self.transport is None:
            return None
        raw = self.transport.receive()
        if raw is None:
            return None
        response = self.handle_raw(raw)
        if response is not None:
            self.transport.send(self._encode(response))
        return response

    def serve(self, max_messages: int | None = None) -> int:
        """Drain the transport (bounded when `max_messages` is given)."""
        handled = 0
        while (max_messages is None or handled < max_messages) and self.transport is not None:
            raw = self.transport.receive()
            if raw is None:
                break
            response = self.handle_raw(raw)
            if response is not None:
                self.transport.send(self._encode(response))
            handled += 1
        return handled

    @staticmethod
    def _encode(message: dict[str, Any]) -> bytes:
        return json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def handle_raw(self, raw: Any) -> dict[str, Any] | None:
        """Handle one raw framed message; never raises on hostile input."""
        if isinstance(raw, dict):
            return self.handle(raw)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if not isinstance(raw, (bytes, bytearray)):
            return self._error(None, -32600, "invalid request: expected a JSON object")
        raw = bytes(raw)
        if len(raw) > self.max_message_bytes:
            return self._error(
                None,
                -32600,
                f"message too large: {len(raw)} bytes exceeds the {self.max_message_bytes} byte limit",
            )
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._error(None, -32700, "parse error")
        return self.handle(message)

    # -- JSON-RPC ----------------------------------------------------------
    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def handle(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._error(None, -32600, "invalid request")
        method = message.get("method")
        if not isinstance(method, str) or not method:
            return self._error(message.get("id"), -32600, "invalid request: missing method")
        is_notification = "id" not in message
        req_id = message.get("id")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return None if is_notification else self._error(req_id, -32602, "invalid params")
        started = self.clock()
        try:
            result = self._dispatch(method, params)
        except ACPError as exc:
            return None if is_notification else self._error(req_id, exc.code, exc.message)
        except Exception:
            return None if is_notification else self._error(req_id, -32603, "internal error")
        elapsed = self.clock() - started
        if elapsed > self.request_timeout:
            return None if is_notification else self._error(
                req_id,
                -32000,
                f"request timed out after {elapsed:.3f}s (limit {self.request_timeout:.3f}s)",
            )
        if is_notification or result is None:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            return self._initialize(params)
        if method == "authenticate":
            return {}
        if method == "session/new":
            return self._session_new(params)
        if method == "session/prompt":
            return self._session_prompt(params)
        if method == "session/cancel":
            self._session_cancel(params)
            return {}
        raise ACPError(-32601, f"method not found: {method}")

    # -- methods -----------------------------------------------------------
    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        if not isinstance(requested, int) or isinstance(requested, bool):
            raise ACPError(-32602, "initialize requires an integer protocolVersion")
        # Version negotiation: we only speak v1; a client asking for another
        # major version is told the latest version we support (ACP spec).
        self.protocol_version = ACP_PROTOCOL_VERSION
        self.initialized = True
        client_info = params.get("clientInfo")
        self.client_info = client_info if isinstance(client_info, dict) else {}
        return {
            "protocolVersion": ACP_PROTOCOL_VERSION,
            "agentCapabilities": {
                "loadSession": False,
                "promptCapabilities": {"image": False, "audio": False, "embeddedContext": False},
                "mcpCapabilities": {"http": False, "sse": False},
            },
            "agentInfo": {
                "name": self.agent_name,
                "title": "Machine Mail Inbox",
                "version": self.agent_version,
            },
            "authMethods": [],
        }

    def _require_initialized(self) -> None:
        if not self.initialized:
            raise ACPError(-32000, "connection is not initialized")

    def _session_new(self, params: dict[str, Any]) -> dict[str, Any]:
        self._require_initialized()
        cwd = params.get("cwd")
        if not isinstance(cwd, str) or not cwd.startswith("/"):
            raise ACPError(-32602, "session/new requires an absolute cwd")
        mcp_servers = params.get("mcpServers", [])
        if not isinstance(mcp_servers, list):
            raise ACPError(-32602, "mcpServers must be an array")
        if len(self.sessions) >= self.max_sessions:
            raise ACPError(-32000, f"session limit reached ({self.max_sessions})")
        session_id = "sess_" + uuid.uuid4().hex[:16]
        self.sessions[session_id] = ACPSession(session_id=session_id, cwd=cwd, created_at=self.clock())
        return {"sessionId": session_id}

    def _get_session(self, params: dict[str, Any]) -> ACPSession:
        session_id = params.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            raise ACPError(-32602, "sessionId is required")
        session = self.sessions.get(session_id)
        if session is None:
            raise ACPError(-32000, f"unknown session: {session_id}")
        return session

    @staticmethod
    def _validate_prompt(prompt: Any) -> list[dict[str, Any]]:
        if not isinstance(prompt, list) or not prompt:
            raise ACPError(-32602, "prompt must be a non-empty array of content blocks")
        if len(prompt) > MAX_PROMPT_BLOCKS:
            raise ACPError(-32602, f"prompt exceeds {MAX_PROMPT_BLOCKS} content blocks")
        for block in prompt:
            if not isinstance(block, dict):
                raise ACPError(-32602, "each prompt block must be an object")
            block_type = block.get("type")
            if block_type not in _SUPPORTED_PROMPT_TYPES:
                raise ACPError(-32602, f"unsupported prompt content type: {block_type!r}")
            if block_type == "text" and not isinstance(block.get("text"), str):
                raise ACPError(-32602, "text content blocks require a text string")
            if block_type == "resource_link" and not isinstance(block.get("uri"), str):
                raise ACPError(-32602, "resource_link content blocks require a uri string")
        return prompt

    def _session_prompt(self, params: dict[str, Any]) -> dict[str, Any]:
        self._require_initialized()
        session = self._get_session(params)
        prompt = self._validate_prompt(params.get("prompt"))
        session.prompt_count += 1
        if session.cancelled:
            session.cancelled = False
            return {"stopReason": "cancelled"}
        stop_reason: str | None = None
        if self.prompt_handler is not None:
            stop_reason = self.prompt_handler(session, prompt)
        if stop_reason is not None and stop_reason not in _STOP_REASONS:
            raise ACPError(-32603, f"prompt handler returned an invalid stop reason: {stop_reason!r}")
        if session.cancelled:
            stop_reason = "cancelled"
            session.cancelled = False
        session.history.append(prompt)
        session.history = session.history[-64:]
        reason = stop_reason or "end_turn"
        self._notify(
            "session/update",
            {
                "sessionId": session.session_id,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {
                        "type": "text",
                        "text": f"Handled {len(prompt)} content block(s); stop reason: {reason}.",
                    },
                },
            },
        )
        return {"stopReason": reason}

    def _session_cancel(self, params: dict[str, Any]) -> None:
        self._require_initialized()
        session = self._get_session(params)
        session.cancelled = True

    # -- notifications -----------------------------------------------------
    def _notify(self, method: str, params: dict[str, Any]) -> None:
        if self.transport is None:
            return
        self.transport.send(self._encode({"jsonrpc": "2.0", "method": method, "params": params}))
