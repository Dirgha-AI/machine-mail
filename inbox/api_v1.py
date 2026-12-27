"""Versioned JSON API for Inbox resources, messages and threads.

Routes live under ``/api/v1/``. Authentication is a bearer API key
(``Authorization: Bearer mm_<prefix>_<secret>``) or, for the local console,
the existing session / signed-request / proxy identity (treated as an
organization administrator). Every route checks a permission from
:mod:`inbox.inboxes`; an inbox-scoped key is limited to its own inbox.

The router is deliberately transport-agnostic: :meth:`ApiV1.handle` takes the
method, path, query, parsed JSON body and an :class:`AuthContext`, and returns
``(status, payload, headers)``. The HTTP handler in :mod:`inbox.server` does
the socket work, so every route is testable without a server.
"""
from __future__ import annotations

import base64
import binascii
import json
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from .attachments import MAX_ATTACHMENT_BYTES
from .errors import ApiError
from .htmlsanitize import html_to_text
from .drafts import (
    DRAFT_FIELDS,
    MAX_SCHEDULE_HORIZON,
    request_fingerprint,
    start_scheduler,
)
from .spam import scan_attachments
from .inboxes import (
    PERMISSION_GROUPS,
    PERMISSION_SPECS,
    ApiKeyRecord,
    InboxRecord,
    parse_timestamp,
    validate_address,
    validate_client_id,
)
from .store import address_keys, message_labels, thread_labels, thread_recipients, thread_senders
from .webhooks import (
    EVENT_TYPES,
    event_permissions,
    pattern_permissions,
    validate_event_types,
    validate_inbox_ids,
)

DEFAULT_LIMIT = 50
MAX_LIMIT = 100
MAX_LABELS = 50
MAX_LABEL_LEN = 64
MAX_HEADERS = 50

#: System labels and the permission that reveals them.
LABEL_PERMISSIONS: dict[str, str] = {
    "spam": "label_spam_read",
    "blocked": "label_blocked_read",
    "unauthenticated": "label_unauthenticated_read",
    "trash": "label_trash_read",
    "held": "security_read",
}


@dataclass
class AuthContext:
    """Who is calling: an API key, or an administrator (console/signed/local)."""

    kind: str  # "api_key" | "admin"
    key: ApiKeyRecord | None = None
    actor: str = "local"

    @property
    def is_admin(self) -> bool:
        return self.kind == "admin"


@dataclass
class RawResponse:
    """A non-JSON response (attachment bytes, raw RFC 822 message)."""

    body: bytes
    content_type: str
    headers: dict[str, str] | None = None


def _iso(ts: Any) -> str | None:
    if ts is None:
        return None
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts)))
    except (TypeError, ValueError, OverflowError):
        return None


def _first(query: dict[str, list[str]], name: str, default: str = "") -> str:
    values = query.get(name) or []
    return values[0] if values else default


def _flag(query: dict[str, list[str]], name: str) -> bool:
    raw = _first(query, name, "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _limit(query: dict[str, list[str]], name: str = "limit", default: int = DEFAULT_LIMIT) -> int:
    raw = _first(query, name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ApiError("invalid_parameter", f"{name} must be an integer.") from exc
    return max(1, min(value, MAX_LIMIT))


def _page_token(query: dict[str, list[str]], name: str = "page_token") -> int:
    raw = _first(query, name, "").strip()
    if not raw:
        return 0
    try:
        padded = raw + "=" * (-len(raw) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("page_token must decode to an object")
        offset = data.get("o", 0)
        if isinstance(offset, bool) or not isinstance(offset, int):
            raise ValueError("page_token offset must be an integer")
    except (ValueError, TypeError, AttributeError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApiError("invalid_parameter", "page_token is not valid.") from exc
    if offset < 0:
        raise ApiError("invalid_parameter", "page_token is not valid.")
    return offset


def _make_page_token(offset: int) -> str:
    raw = json.dumps({"o": int(offset)}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _split_addresses(value: Any) -> list[str]:
    return address_keys(value)


def _recipients(value: Any, field: str, *, required: bool = False) -> list[str]:
    if value is None or value == "" or value == []:
        if required:
            raise ApiError("missing_parameter", f"{field} is required.")
        return []
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ApiError("invalid_parameter", f"{field} must be an address or a list of addresses.")
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            address = validate_address(part, field_name=field)
            if address not in out:
                out.append(address)
    if required and not out:
        raise ApiError("missing_parameter", f"{field} is required.")
    return out


def _labels(value: Any, field: str = "labels") -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ApiError("invalid_parameter", f"{field} must be a list of strings.")
    if len(value) > MAX_LABELS:
        raise ApiError("invalid_parameter", f"{field} holds at most {MAX_LABELS} labels.")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ApiError("invalid_parameter", f"{field} must be a list of strings.")
        label = item.strip().lower()
        if not label or len(label) > MAX_LABEL_LEN or not label.replace("-", "").replace("_", "").isalnum():
            raise ApiError("invalid_parameter", f"Invalid label: {item!r}.")
        if label not in out:
            out.append(label)
    return out


def _apply_signature(inbox: InboxRecord, text: str, html: str | None) -> tuple[str, str | None]:
    """Append the inbox signature above any quoted text, without duplicating it."""
    sig = inbox.signature
    if not sig or not sig.get("text"):
        return text, html
    sig_text = sig["text"]
    if sig_text not in text:
        text = f"{text}\n\n{sig_text}" if text else sig_text
    if html is not None:
        sig_html = sig.get("html") or sig_text.replace("\n", "<br />")
        if sig_html not in html:
            html = f"{html}<br /><br />{sig_html}" if html else sig_html
    return text, html


def _attachment_views(message: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for meta in message.get("attachments") or []:
        if not isinstance(meta, dict):
            continue
        out.append(
            {
                "attachment_id": meta.get("hash") or meta.get("attachment_id") or "",
                "filename": meta.get("filename") or "attachment.bin",
                "content_type": meta.get("mime") or meta.get("content_type") or "application/octet-stream",
                "size": int(meta.get("size") or 0),
            }
        )
    return out


def _rfc822(thread: dict[str, Any], message: dict[str, Any]) -> bytes:
    """Minimal RFC 822 rendering of one stored message."""
    from email.utils import formatdate

    from_addr = message.get("from") or thread.get("from") or ""
    from_name = message.get("from_name")
    if from_name and from_addr:
        from_addr = f"{from_name} <{from_addr}>"
    to_addr = message.get("to") or thread.get("to") or ""
    lines = [
        f"From: {from_addr}",
        f"To: {to_addr}",
    ]
    if message.get("cc"):
        lines.append(f"Cc: {message['cc']}")
    lines += [
        f"Subject: {thread.get('subject') or ''}",
        f"Date: {formatdate(int(message.get('created_at') or thread.get('created_at') or 0), usegmt=True)}",
        f"Message-ID: <{message.get('id') or 'message'}@{'dirgha.mail'}>",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: 8bit",
    ]
    if message.get("in_reply_to"):
        lines.append(f"In-Reply-To: <{message['in_reply_to']}>")
    if message.get("references"):
        lines.append("References: " + " ".join(f"<{r}>" for r in message["references"]))
    for key, value in (message.get("headers") or {}).items():
        if key.lower() in ("from", "to", "cc", "bcc", "subject", "date", "message-id", "mime-version", "content-type", "content-transfer-encoding"):
            continue
        lines.append(f"{key}: {value}")
    body = str(message.get("human_markdown") or message.get("text") or "")
    return ("\r\n".join(lines) + "\r\n\r\n" + body.replace("\r\n", "\n").replace("\n", "\r\n")).encode("utf-8")


class ApiV1:
    """Router for ``/api/v1/``; one instance per request (stateless)."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self.auth: AuthContext | None = None
        self.headers: dict[str, str] = {}

    # ---- auth / permission helpers ---------------------------------------
    def _require(self, auth: AuthContext, permission: str, inbox: InboxRecord | None = None) -> None:
        if auth.is_admin:
            return
        key = auth.key
        if key is None:
            raise ApiError("unauthorized")
        if inbox is not None and not self.store.inboxes.can_access_inbox(key, inbox):
            raise ApiError(
                "forbidden",
                "This API key is scoped to a different inbox.",
                fix="Use a key scoped to this inbox or an organization key.",
            )
        if not self.store.inboxes.has_permission(key, permission):
            raise ApiError(
                "missing_permission",
                f"This API key lacks the {permission} permission.",
                fix="Create a key with this permission, or use an organization key.",
            )

    def _inbox(self, auth: AuthContext, ref: str, permission: str) -> InboxRecord:
        inbox = self.store.inboxes.get(ref)
        self._require(auth, permission, inbox)
        return inbox

    def _check_event_permissions(self, auth: AuthContext, patterns: list[str]) -> None:
        """Refuse a subscription whose event types expose data the key cannot read."""
        if auth.is_admin:
            return
        key = auth.key
        if key is None:
            raise ApiError("unauthorized")
        effective = self.store.inboxes.effective_permissions(key)
        for pattern in patterns:
            missing = pattern_permissions(pattern) - effective
            if missing:
                raise ApiError(
                    "missing_permission",
                    f"Subscribing to {pattern!r} requires: {', '.join(sorted(missing))}.",
                    fix="Grant the matching read permissions or subscribe to narrower event types.",
                )

    def _visible_labels(self, auth: AuthContext) -> set[str]:
        """System labels this caller may see (admins see all)."""
        if auth.is_admin:
            return set(LABEL_PERMISSIONS)
        key = auth.key
        if key is None:
            return set()
        return {label for label, perm in LABEL_PERMISSIONS.items() if self.store.inboxes.has_permission(key, perm)}

    def _can_see_labels(self, auth: AuthContext, labels: list[str]) -> bool:
        visible = self._visible_labels(auth)
        for label in labels:
            if label in LABEL_PERMISSIONS and label not in visible:
                return False
        return True

    def _check_label_permissions(self, auth: AuthContext, labels: list[str]) -> None:
        """Refuse to mutate a restricted system label the caller cannot see."""
        visible = self._visible_labels(auth)
        for label in labels:
            if label == "held":
                raise ApiError(
                    "forbidden",
                    "The held label is managed by the security release endpoint.",
                    fix="Use POST /api/v1/inboxes/{inbox_id}/messages/{message_id}/security/release to release a held message.",
                )
            if label in LABEL_PERMISSIONS and label not in visible:
                raise ApiError(
                    "missing_permission",
                    f"This API key lacks the {LABEL_PERMISSIONS[label]} permission needed to change the {label!r} label.",
                    fix="Use a key with the matching label permission.",
                )

    def _include_flags(self, query: dict[str, list[str]]) -> dict[str, bool]:
        return {
            "spam": _flag(query, "include_spam"),
            "blocked": _flag(query, "include_blocked"),
            "unauthenticated": _flag(query, "include_unauthenticated"),
            "trash": _flag(query, "include_trash"),
            "held": _flag(query, "include_held"),
        }

    def _message_hidden(self, auth: AuthContext, labels: list[str], include: dict[str, bool]) -> bool:
        visible = self._visible_labels(auth)
        for label in labels:
            if label in LABEL_PERMISSIONS:
                if label not in visible or not include.get(label, False):
                    return True
        return False

    # ---- views ------------------------------------------------------------
    def _inbox_view(self, inbox: InboxRecord) -> dict[str, Any]:
        out = inbox.to_dict()
        out.pop("request_fingerprint", None)
        return out

    def _has_security_read(self, auth: AuthContext) -> bool:
        if auth.is_admin:
            return True
        key = auth.key
        return key is not None and self.store.inboxes.has_permission(key, "security_read")

    def _security_view(self, message: dict[str, Any]) -> dict[str, Any] | None:
        auth = getattr(self, "auth", None)
        if auth is not None and not self._has_security_read(auth):
            return None
        rec = self.store.security.get(str(message.get("id") or ""))
        if rec is not None:
            return rec.to_dict()
        legacy = message.get("security")
        return dict(legacy) if isinstance(legacy, dict) else None

    def _message_view(self, inbox: InboxRecord, thread: dict[str, Any], message: dict[str, Any]) -> dict[str, Any]:
        labels = message_labels(thread, message)
        text = str(message.get("human_markdown") or message.get("text") or "")
        html = message.get("html_safe") or message.get("html")
        return {
            "message_id": message.get("id"),
            "thread_id": thread.get("id"),
            "inbox_id": inbox.inbox_id,
            "from": message.get("from") or thread.get("from") or "",
            "from_name": message.get("from_name"),
            "to": _split_addresses(message.get("to") or thread.get("to")),
            "cc": _split_addresses(message.get("cc") or thread.get("cc")),
            "bcc": _split_addresses(message.get("bcc")),
            "subject": message.get("subject") or thread.get("subject") or "",
            "text": text,
            "html": html,
            "extracted_text": message.get("extracted_text"),
            "extracted_html": message.get("extracted_html"),
            "labels": labels,
            "timestamp": _iso(message.get("created_at") or thread.get("created_at")),
            "created_at": int(message.get("created_at") or thread.get("created_at") or 0),
            "attachments": _attachment_views(message),
            "security": self._security_view(message),
            "in_reply_to": message.get("in_reply_to"),
            "references": list(message.get("references") or []),
            "headers": dict(message.get("headers") or {}),
            "size": len(text.encode("utf-8")),
            "folder": thread.get("folder") or "inbox",
            "trust": message.get("trust") or thread.get("trust"),
            "trust_score": message.get("trust_score") or thread.get("trust_score"),
            "from_did": message.get("from_did") or thread.get("from_did") or "",
            "intent": message.get("intent"),
            "typed_intent": message.get("typed_intent"),
            "postage": message.get("postage"),
            "capability": message.get("capability"),
            "uid": message.get("uid"),
            "flags": dict(message.get("flags") or {}),
            "opened_at": message.get("opened_at"),
            "expires_at": message.get("expires_at"),
        }

    @staticmethod
    def _labels_for_messages(thread: dict[str, Any], messages: list[dict[str, Any]]) -> list[str]:
        labels: list[str] = []
        for message in messages:
            for label in message_labels(thread, message):
                if label not in labels:
                    labels.append(label)
        if thread.get("deleted") and "trash" not in labels:
            labels.append("trash")
        return labels

    def _thread_view(
        self,
        inbox: InboxRecord,
        thread: dict[str, Any],
        messages: list[dict[str, Any]] | None = None,
        *,
        include_messages: bool = False,
    ) -> dict[str, Any]:
        """Thread summary built only from the messages the caller may see.

        ``messages`` must already be filtered for inbox membership and label
        visibility: the snippet, labels, message count and recipients are all
        derived from it so excluded messages cannot leak through a summary.
        """
        if messages is None:
            messages = list(thread.get("messages") or [])
        last = messages[-1] if messages else {}
        text = str(last.get("human_markdown") or last.get("text") or "")
        out: dict[str, Any] = {
            "thread_id": thread.get("id"),
            "inbox_id": inbox.inbox_id,
            "subject": thread.get("subject") or "",
            "from": last.get("from") or thread.get("from") or "",
            "to": _split_addresses(last.get("to") or thread.get("to")),
            "cc": _split_addresses(last.get("cc") or thread.get("cc")),
            "labels": self._labels_for_messages(thread, messages),
            "message_count": len(messages),
            "timestamp": _iso(thread.get("created_at")),
            "created_at": int(thread.get("created_at") or 0),
            "folder": thread.get("folder") or "inbox",
            "starred": bool(thread.get("starred")),
            "archived": bool(thread.get("archived")),
            "deleted": bool(thread.get("deleted")),
            "priority": bool(thread.get("priority")),
            "quarantined": bool(thread.get("quarantined")),
            "replied": bool(thread.get("replied")),
            "snippet": text[:200],
        }
        if include_messages:
            out["messages"] = [self._message_view(inbox, thread, m) for m in messages]
        return out

    def _visible_thread_messages(
        self, auth: AuthContext, inbox: InboxRecord, thread: dict[str, Any], include: dict[str, bool]
    ) -> list[dict[str, Any]]:
        """Messages of ``thread`` this caller may read through ``inbox``."""
        out: list[dict[str, Any]] = []
        for message in thread.get("messages") or []:
            if not self._message_in_inbox(thread, message, inbox):
                continue
            if self._message_hidden(auth, message_labels(thread, message), include):
                continue
            out.append(message)
        return out

    def _message_in_inbox(self, thread: dict[str, Any], message: dict[str, Any], inbox: InboxRecord) -> bool:
        """True when this message itself addresses the inbox (not just its thread).

        A shared thread can carry a later message between two other parties; a
        thread-level match must never expose that message to an inbox that only
        appeared in an earlier message. Legacy messages with no recipients fall
        back to the thread's own from/to.
        """
        addresses = {a.lower() for a in inbox.addresses()}
        keys = (
            address_keys(message.get("from"))
            + address_keys(message.get("to"))
            + address_keys(message.get("cc"))
            + address_keys(message.get("bcc"))
        )
        if not keys:
            keys = address_keys(thread.get("from")) + address_keys(thread.get("to"))
        return any(addr in addresses for addr in keys)

    def _thread_in_inbox(self, thread: dict[str, Any], inbox: InboxRecord) -> bool:
        messages = thread.get("messages") or []
        if messages:
            return any(self._message_in_inbox(thread, m, inbox) for m in messages)
        addresses = {a.lower() for a in inbox.addresses()}
        return any(addr in addresses for addr in thread_recipients(thread) + thread_senders(thread))

    def _iter_inbox_messages(
        self, inbox: InboxRecord, *, labels_filter: list[str] | None = None, before: int | None = None,
        after: int | None = None, text: str | None = None,
    ) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        out: list[tuple[dict[str, Any], dict[str, Any]]] = []
        needle = (text or "").strip().lower()
        with self.store._lock:
            threads = list(self.store.threads)
        for thread in threads:
            for message in thread.get("messages") or []:
                if not self._message_in_inbox(thread, message, inbox):
                    continue
                ts = int(message.get("created_at") or thread.get("created_at") or 0)
                if before is not None and ts >= before:
                    continue
                if after is not None and ts <= after:
                    continue
                if labels_filter:
                    have = set(message_labels(thread, message))
                    if not set(labels_filter).issubset(have):
                        continue
                if needle:
                    hay = " ".join(
                        [
                            str(thread.get("subject") or ""),
                            str(message.get("from") or ""),
                            str(message.get("to") or ""),
                            str(message.get("human_markdown") or ""),
                        ]
                    ).lower()
                    if needle not in hay:
                        continue
                out.append((thread, message))
        out.sort(key=lambda pair: (int(pair[1].get("created_at") or pair[0].get("created_at") or 0), str(pair[1].get("id") or "")), reverse=True)
        return out

    def _iter_inbox_threads(self, inbox: InboxRecord) -> list[dict[str, Any]]:
        with self.store._lock:
            threads = [t for t in self.store.threads if self._thread_in_inbox(t, inbox)]
        threads.sort(key=lambda t: (int(t.get("created_at") or 0), str(t.get("id") or "")), reverse=True)
        return threads

    def _org_visible_thread_messages(
        self, auth: AuthContext, thread: dict[str, Any], include: dict[str, bool]
    ) -> list[dict[str, Any]]:
        """Messages of a thread visible through an organization-wide route.

        An organization key or administrator is authorized for every inbox in
        the organization, so every message of the thread is a candidate (still
        filtered per message by restricted-label visibility). An inbox-scoped
        key sees only the messages that address its own inbox.
        """
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                inbox = self.store.inboxes.get(str(key.scope.get("inbox_id") or ""))
                return self._visible_thread_messages(auth, inbox, thread, include)
        out: list[dict[str, Any]] = []
        for message in thread.get("messages") or []:
            if self._message_hidden(auth, message_labels(thread, message), include):
                continue
            out.append(message)
        return out

    def _find_message(self, inbox: InboxRecord, message_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        found = self.store.find_message(message_id)
        if found is None:
            raise ApiError("not_found", f"Message {message_id!r} was not found.")
        thread, message = found
        if not self._message_in_inbox(thread, message, inbox):
            raise ApiError("not_found", f"Message {message_id!r} was not found.")
        return thread, message

    def _find_visible_message(
        self, auth: AuthContext, inbox: InboxRecord, message_id: str, include: dict[str, bool] | None = None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Find a message the caller may see: inbox membership, label permission and include flags."""
        thread, message = self._find_message(inbox, message_id)
        if self._message_hidden(auth, message_labels(thread, message), include or {}):
            raise ApiError("not_found", f"Message {message_id!r} was not found.")
        return thread, message

    def _require_org_scope(self, auth: AuthContext, permission: str) -> None:
        """Organization-wide lists need an administrator or an organization-scoped key."""
        self._require(auth, permission)
        if auth.is_admin:
            return
        key = auth.key
        if key is None or key.scope.get("kind") != "org":
            raise ApiError(
                "forbidden",
                "Organization-wide lists require an organization-scoped key.",
                fix="Use an organization key or the inbox-scoped /inboxes/{inbox_id}/lists routes.",
            )

    def _compose_error(self, payload: dict[str, Any], fallback: str, status: int | None = None) -> ApiError:
        """Turn a store compose failure into the matching v1 error (code, status and extras)."""
        code = str(payload.get("code") or "")
        extra: dict[str, Any] = {}
        for name in ("reason", "decision"):
            if payload.get(name) is not None:
                extra[name] = payload[name]
        if code:
            return ApiError(code, str(payload.get("error") or fallback), status=status, extra=extra or None)
        return ApiError("invalid_request", str(payload.get("error") or fallback), status=status)

    def _find_thread(self, inbox: InboxRecord, thread_id: str) -> dict[str, Any]:
        thread = self.store.thread(thread_id)
        if thread is None or not self._thread_in_inbox(thread, inbox):
            raise ApiError("not_found", f"Thread {thread_id!r} was not found.")
        return thread

    # ---- dispatch ---------------------------------------------------------
    def handle(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body: Any,
        auth: AuthContext,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, dict[str, str]]:
        method = method.upper()
        self.auth = auth
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        segments = [unquote(s) for s in path.strip("/").split("/") if s]
        if segments[:2] != ["api", "v1"]:
            raise ApiError("not_found", "Unknown route.")
        rest = segments[2:]
        if not isinstance(body, dict):
            body = {}
        allowed: list[str] = []
        route_handler: str | None = None
        route_params: dict[str, str] = {}
        for route_method, pattern, handler in ROUTES:
            params = _match(pattern, rest)
            if params is None:
                continue
            if route_method != method:
                if route_method not in allowed:
                    allowed.append(route_method)
                continue
            route_handler = handler
            route_params = params
            break
        if route_handler is None:
            if allowed:
                raise ApiError(
                    "method_not_allowed",
                    f"{method} is not allowed on this route.",
                    extra={"allow": allowed},
                )
            raise ApiError("not_found", "Unknown route.", fix="Check the path against docs/42-INBOX-API.md.")
        idem_key: str | None = None
        idem_actor = ""
        idem_fp = ""
        idem_reserved = False
        if method in ("POST", "PATCH", "DELETE") and "idempotency-key" in self.headers:
            idem_key = self.headers["idempotency-key"].strip()
            if not idem_key:
                raise ApiError("idempotency_key_empty")
            idem_actor = auth.actor or auth.kind
            idem_fp = request_fingerprint(method, path, body)
            # Authorize before replaying a stored response: a revoked key must
            # not keep reading cached results for the rest of the TTL.
            self._authorize_route(route_handler, route_params, auth)
            hit = self._reserve_idempotency(idem_actor, idem_key, idem_fp)
            if hit is not None:
                return hit[0], hit[1], {}
            idem_reserved = True
        try:
            raw = getattr(self, route_handler)(auth, query, body, **route_params)
            if isinstance(raw, tuple) and len(raw) == 3:
                result = raw
            elif isinstance(raw, tuple) and len(raw) == 2:
                result = (raw[0], raw[1], {})
            else:
                result = (200, raw, {})
        except BaseException:
            if idem_reserved:
                self.store.idempotency.release(idem_actor, idem_key, idem_fp)
            raise
        if idem_reserved:
            if 200 <= int(result[0]) < 300:
                self.store.idempotency.publish(idem_actor, idem_key, idem_fp, int(result[0]), result[1])
                self.store._persist()
            else:
                self.store.idempotency.release(idem_actor, idem_key, idem_fp)
        return result

    def _authorize_route(self, handler: str, params: dict[str, str], auth: AuthContext) -> None:
        """Run a route's authorization checks without executing it (before a cached replay)."""
        spec = ROUTE_PERMISSIONS.get(handler)
        if spec is None:
            return
        permission, scope = spec
        if scope == "org":
            self._require_org_scope(auth, permission)
        elif scope == "inbox":
            self._inbox(auth, params.get("inbox_id", ""), permission)
        elif scope == "webhook":
            self._webhook(auth, params.get("webhook_id", ""), permission)
        elif scope == "hold":
            self._require(auth, permission)
            self._guard_hold(auth, params.get("hold_id", ""))
        elif scope == "thread":
            self._require(auth, permission)
            thread_id = params.get("thread_id", "")
            thread = self.store.thread(thread_id)
            if thread is None:
                raise ApiError("not_found", f"Thread {thread_id!r} was not found.")
            if not auth.is_admin:
                key = auth.key
                assert key is not None
                if key.scope.get("kind") == "inbox":
                    inbox = self.store.inboxes.get(str(key.scope.get("inbox_id") or ""))
                    if not self._thread_in_inbox(thread, inbox):
                        raise ApiError("not_found", f"Thread {thread_id!r} was not found.")
        else:
            self._require(auth, permission)

    # ---- organization -----------------------------------------------------
    def get_organization(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "org_read")
        reg = self.store.inboxes
        stats = self.store.state()["stats"]
        return 200, {
            "organization_id": self.store.org,
            "name": self.store.org,
            "inbox_count": len(reg.inboxes),
            "inbox_limit": None,
            "usage": {
                "threads": stats.get("threads", 0),
                "messages": stats.get("messages", 0),
                "inboxes": len(reg.inboxes),
                "api_keys": len(reg.api_keys),
            },
            "permissions": [{"name": n, "group": g, "description": d, "opt_in": o} for n, g, d, o in PERMISSION_SPECS],
            "permission_groups": PERMISSION_GROUPS,
        }

    # ---- inboxes ----------------------------------------------------------
    def list_inboxes(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "inbox_read")
        limit = _limit(query)
        offset = _page_token(query)
        search = _first(query, "search") or None
        if auth.is_admin:
            items, more = self.store.inboxes.list(limit=limit, offset=offset, search=search)
        else:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                inbox = self.store.inboxes.get(str(key.scope.get("inbox_id") or ""))
                items, more = [inbox], False
            else:
                items, more = self.store.inboxes.list(limit=limit, offset=offset, search=search)
        payload: dict[str, Any] = {"count": len(items), "inboxes": [self._inbox_view(i) for i in items]}
        if more:
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def search_inboxes(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "inbox_read")
        q = _first(query, "q").strip()
        limit = _limit(query)
        offset = _page_token(query)
        items, more = self.store.inboxes.list(limit=limit, offset=offset, search=q or None)
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                items = [i for i in items if i.inbox_id == key.scope.get("inbox_id")]
                more = False
        payload: dict[str, Any] = {"count": len(items), "inboxes": [self._inbox_view(i) for i in items]}
        if more:
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def create_inbox(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "inbox_create")
        rec, created = self.store.inboxes.create_inbox(
            email=body.get("email"),
            username=body.get("username"),
            domain=body.get("domain"),
            display_name=str(body.get("display_name") or ""),
            signature=body.get("signature"),
            metadata=body.get("metadata"),
            client_id=body.get("client_id"),
        )
        if created:
            self.store.emit_event("inbox.created", {"inbox_id": rec.inbox_id, "email": rec.email}, inbox_id=rec.inbox_id)
            self.store._persist()
        return (201 if created else 200), self._inbox_view(rec)

    def get_inbox(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "inbox_read")
        return 200, self._inbox_view(inbox)

    def update_inbox(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "inbox_update")
        changes = {k: v for k, v in body.items() if k in ("email", "display_name", "signature", "metadata", "deactivate_at", "deactivated")}
        unknown = set(body) - {"email", "display_name", "signature", "metadata", "deactivate_at", "deactivated"}
        if unknown:
            raise ApiError("invalid_parameter", f"Unknown field(s): {', '.join(sorted(unknown))}.")
        rec = self.store.inboxes.update_inbox(inbox.inbox_id, changes)
        self.store.emit_event("inbox.updated", {"inbox_id": rec.inbox_id, "fields": sorted(changes)}, inbox_id=rec.inbox_id)
        self.store._persist()
        return 200, self._inbox_view(rec)

    def delete_inbox(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "inbox_delete")
        self.store.inboxes.delete_inbox(inbox.inbox_id)
        self.store.emit_event("inbox.deleted", {"inbox_id": inbox.inbox_id}, inbox_id=inbox.inbox_id)
        self.store._persist()
        return 200, {"ok": True, "deleted": inbox.inbox_id}

    def add_alias(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "inbox_update")
        if "address" not in body:
            raise ApiError("missing_parameter", "address is required.")
        rec = self.store.inboxes.add_alias(inbox.inbox_id, body.get("address"))
        self.store._persist()
        return 200, self._inbox_view(rec)

    def remove_alias(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, address: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "inbox_update")
        rec = self.store.inboxes.remove_alias(inbox.inbox_id, address)
        self.store._persist()
        return 200, self._inbox_view(rec)

    # ---- API keys ---------------------------------------------------------
    def _key_view(self, key: ApiKeyRecord, *, token: str | None = None) -> dict[str, Any]:
        out = key.to_dict(include_secret=token)
        out["effective_permissions"] = sorted(self.store.inboxes.effective_permissions(key))
        return out

    def list_api_keys(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "api_key_read")
        limit = _limit(query)
        offset = _page_token(query)
        scope_inbox = _first(query, "inbox_id") or None
        items, more = self.store.inboxes.list_api_keys(scope_inbox=scope_inbox, limit=limit, offset=offset)
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                items = [k for k in items if k.scope.get("kind") == "inbox" and k.scope.get("inbox_id") == key.scope.get("inbox_id")]
                more = False
        payload: dict[str, Any] = {"count": len(items), "api_keys": [self._key_view(k) for k in items]}
        if more:
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def create_api_key(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "api_key_create")
        scope = body.get("scope")
        if scope is None and body.get("inbox_id"):
            scope = {"kind": "inbox", "inbox_id": body.get("inbox_id")}
        rec, token = self.store.inboxes.create_api_key(
            name=str(body.get("name") or ""),
            scope=scope,
            permissions=body.get("permissions"),
            expires_at=body.get("expires_at"),
            client_id=body.get("client_id"),
            creator=None if auth.is_admin else auth.key,
        )
        if token is not None:
            self.store.emit_event(
                "api_key.created",
                {"api_key_id": rec.api_key_id, "scope": dict(rec.scope)},
                inbox_id=str(rec.scope.get("inbox_id") or "") or None,
            )
            self.store._persist()
        return (201 if token is not None else 200), self._key_view(rec, token=token)

    def get_api_key(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], key_id: str) -> tuple[int, Any]:
        self._require(auth, "api_key_read")
        rec = self.store.inboxes.get_api_key(key_id)
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox" and rec.scope != key.scope:
                raise ApiError("forbidden", "This API key is scoped to a different inbox.")
        return 200, self._key_view(rec)

    def update_api_key(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], key_id: str) -> tuple[int, Any]:
        self._require(auth, "api_key_update")
        rec = self.store.inboxes.get_api_key(key_id)
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox" and rec.scope != key.scope:
                raise ApiError("forbidden", "This API key is scoped to a different inbox.")
        changes = {k: v for k, v in body.items() if k in ("name", "permissions")}
        unknown = set(body) - {"name", "permissions"}
        if unknown:
            raise ApiError("invalid_parameter", f"Unknown field(s): {', '.join(sorted(unknown))}.")
        rec = self.store.inboxes.update_api_key(key_id, changes, creator=None if auth.is_admin else auth.key)
        self.store._persist()
        return 200, self._key_view(rec)

    def revoke_api_key(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], key_id: str) -> tuple[int, Any]:
        self._require(auth, "api_key_delete")
        rec = self.store.inboxes.get_api_key(key_id)
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox" and rec.scope != key.scope:
                raise ApiError("forbidden", "This API key is scoped to a different inbox.")
        rec = self.store.inboxes.revoke_api_key(key_id)
        self.store.emit_event(
            "api_key.revoked",
            {"api_key_id": rec.api_key_id, "scope": dict(rec.scope)},
            inbox_id=str(rec.scope.get("inbox_id") or "") or None,
        )
        self.store._persist()
        return 200, self._key_view(rec)

    # ---- allow / block lists ---------------------------------------------
    def _list_entries(self, direction: str, type: str, *, scope: str, inbox_id: str | None = None) -> tuple[int, Any]:
        entries = self.store.lists.list(direction, type, scope=scope, inbox_id=inbox_id)
        return 200, {"count": len(entries), "entries": [e.to_dict() for e in entries]}

    def _add_list_entry(self, direction: str, type: str, body: dict[str, Any], *, scope: str, inbox_id: str | None = None) -> tuple[int, Any]:
        if "entry" not in body:
            raise ApiError("missing_parameter", "entry is required.")
        reason = body.get("reason")
        if reason is None:
            reason = ""
        rec = self.store.lists.add(direction, type, body.get("entry"), reason=reason, scope=scope, inbox_id=inbox_id)
        self.store._persist()
        return 201, rec.to_dict()

    def list_org_entries(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], direction: str, type: str) -> tuple[int, Any]:
        self._require_org_scope(auth, "list_read")
        return self._list_entries(direction, type, scope="org")

    def add_org_entry(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], direction: str, type: str) -> tuple[int, Any]:
        self._require_org_scope(auth, "list_create")
        return self._add_list_entry(direction, type, body, scope="org")

    def get_org_entry(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], direction: str, type: str, entry: str) -> tuple[int, Any]:
        self._require_org_scope(auth, "list_read")
        return 200, self.store.lists.get(direction, type, entry, scope="org").to_dict()

    def remove_org_entry(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], direction: str, type: str, entry: str) -> tuple[int, Any]:
        self._require_org_scope(auth, "list_delete")
        rec = self.store.lists.remove(direction, type, entry, scope="org")
        self.store._persist()
        return 200, {"ok": True, "removed": rec.to_dict()}

    def list_inbox_entries(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, direction: str, type: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "list_read")
        return self._list_entries(direction, type, scope="inbox", inbox_id=inbox.inbox_id)

    def add_inbox_entry(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, direction: str, type: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "list_create")
        return self._add_list_entry(direction, type, body, scope="inbox", inbox_id=inbox.inbox_id)

    def get_inbox_entry(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, direction: str, type: str, entry: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "list_read")
        return 200, self.store.lists.get(direction, type, entry, scope="inbox", inbox_id=inbox.inbox_id).to_dict()

    def remove_inbox_entry(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, direction: str, type: str, entry: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "list_delete")
        rec = self.store.lists.remove(direction, type, entry, scope="inbox", inbox_id=inbox.inbox_id)
        self.store._persist()
        return 200, {"ok": True, "removed": rec.to_dict()}

    # ---- webhooks and events ----------------------------------------------
    def _webhook_visible(self, auth: AuthContext, rec: Any) -> bool:
        if auth.is_admin:
            return True
        key = auth.key
        if key is None:
            return False
        if key.scope.get("kind") == "org":
            return True
        return rec.inbox_ids == [str(key.scope.get("inbox_id") or "").lower()]

    def _webhook(self, auth: AuthContext, webhook_id: str, permission: str) -> Any:
        self._require(auth, permission)
        rec = self.store.webhooks.get(webhook_id)
        if not self._webhook_visible(auth, rec):
            raise ApiError("not_found", f"Webhook {webhook_id!r} was not found.")
        return rec

    def list_webhooks(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "webhook_read")
        items = [w for w in self.store.webhooks.list() if self._webhook_visible(auth, w)]
        return 200, {"count": len(items), "webhooks": [w.to_dict() for w in items]}

    def create_webhook(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "webhook_create")
        inbox_ids = validate_inbox_ids(body.get("inbox_ids"))
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                own = str(key.scope.get("inbox_id") or "").lower()
                if inbox_ids and inbox_ids != [own]:
                    raise ApiError("forbidden", "An inbox-scoped key can only create webhooks for its own inbox.")
                inbox_ids = [own]
        for ref in inbox_ids:
            self.store.inboxes.get(ref)
        patterns = validate_event_types(body.get("event_types"))
        self._check_event_permissions(auth, patterns)
        rec, secret = self.store.webhooks.create(
            url=body.get("url"),
            event_types=patterns,
            inbox_ids=inbox_ids,
            description=body.get("description") or "",
            headers=body.get("headers"),
            enabled=body.get("enabled", True),
            client_id=body.get("client_id"),
        )
        if secret is not None:
            self.store._persist()
        return (201 if secret is not None else 200), rec.to_dict(include_secret=secret is not None)

    def get_webhook(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], webhook_id: str) -> tuple[int, Any]:
        rec = self._webhook(auth, webhook_id, "webhook_read")
        return 200, rec.to_dict()

    def update_webhook(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], webhook_id: str) -> tuple[int, Any]:
        rec = self._webhook(auth, webhook_id, "webhook_update")
        changes = dict(body)
        if "inbox_ids" in changes:
            inbox_ids = validate_inbox_ids(changes["inbox_ids"])
            if not auth.is_admin:
                key = auth.key
                assert key is not None
                if key.scope.get("kind") == "inbox":
                    own = str(key.scope.get("inbox_id") or "").lower()
                    if inbox_ids != [own]:
                        raise ApiError("forbidden", "An inbox-scoped key can only scope webhooks to its own inbox.")
            for ref in inbox_ids:
                self.store.inboxes.get(ref)
            changes["inbox_ids"] = inbox_ids
        if "event_types" in changes:
            patterns = validate_event_types(changes["event_types"])
            self._check_event_permissions(auth, patterns)
            changes["event_types"] = patterns
        rec = self.store.webhooks.update(webhook_id, changes)
        self.store._persist()
        return 200, rec.to_dict()

    def delete_webhook(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], webhook_id: str) -> tuple[int, Any]:
        rec = self._webhook(auth, webhook_id, "webhook_delete")
        self.store.webhooks.delete(rec.webhook_id)
        self.store._persist()
        return 200, {"ok": True, "deleted": rec.webhook_id}

    def list_webhook_deliveries(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], webhook_id: str) -> tuple[int, Any]:
        rec = self._webhook(auth, webhook_id, "webhook_read")
        limit = _limit(query)
        items = list(reversed(rec.deliveries))[:limit]
        return 200, {"count": len(items), "deliveries": items}

    def test_webhook(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], webhook_id: str) -> tuple[int, Any]:
        rec = self._webhook(auth, webhook_id, "webhook_update")
        delivery = self.store.webhooks.send_test(rec.webhook_id)
        self.store._persist()
        return 200, {"ok": delivery["status"] == "success", "delivery": delivery}

    def list_events(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "webhook_read")
        limit = _limit(query)
        before = parse_timestamp(_first(query, "before") or None, "before")
        after = parse_timestamp(_first(query, "after") or None, "after")
        inbox_id = _first(query, "inbox_id") or None
        allowed_types: set[str] | None = None
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                inbox_id = str(key.scope.get("inbox_id") or "")
            effective = self.store.inboxes.effective_permissions(key)
            allowed_types = {t for t in EVENT_TYPES if event_permissions(t) <= effective}
        events = self.store.webhooks.list_events(
            type=_first(query, "type") or None,
            inbox_id=inbox_id,
            limit=limit,
            before=before,
            after=after,
            allowed_types=allowed_types,
        )
        return 200, {"count": len(events), "events": events}

    # ---- security verdicts ------------------------------------------------
    def get_security_verdict(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "security_read")
        self._find_message(inbox, message_id)
        rec = self.store.security.get(message_id)
        if rec is None:
            raise ApiError("not_found", f"No security verdict for message {message_id!r}.")
        return 200, rec.to_dict()

    def release_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "security_release")
        thread, _message = self._find_message(inbox, message_id)
        reason = body.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ApiError("missing_parameter", "reason is required to release a held message.")
        reason = reason.strip()
        if len(reason) > 1000:
            raise ApiError("invalid_parameter", "reason is limited to 1000 characters.")
        rec = self.store.security.release(message_id, reason=reason, actor=auth.actor)
        self.store.update_message_labels(thread["id"], message_id, remove=["held"])
        self.store._event(thread["id"], "security_release", f"released {message_id}: {reason}")
        self.store.emit_event("security.released", rec.to_dict(), inbox_id=rec.inbox_id)
        self.store._persist()
        return 200, {"ok": True, "verdict": rec.to_dict()}

    def submit_security_feedback(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "security_feedback")
        self._find_message(inbox, message_id)
        note = body.get("note")
        if note is None:
            note = ""
        if not isinstance(note, str) or len(note) > 1000:
            raise ApiError("invalid_parameter", "note must be a string of at most 1000 characters.")
        rec = self.store.security.add_feedback(
            message_id, type=str(body.get("type") or ""), note=note, actor=auth.actor
        )
        self.store.emit_event("security.feedback", rec.to_dict(), inbox_id=rec.inbox_id)
        self.store._persist()
        return 200, {"ok": True, "verdict": rec.to_dict()}

    def _security_events_payload(self, query: dict[str, list[str]], *, inbox_id: str | None) -> tuple[int, Any]:
        limit = _limit(query)
        before = parse_timestamp(_first(query, "before") or None, "before")
        etype = _first(query, "type") or None
        events = self.store.security.list_events(inbox_id=inbox_id, type=etype, limit=limit, before=before)
        return 200, {"count": len(events), "events": events}

    def list_security_events(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "security_read")
        inbox_id = None
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                inbox_id = str(key.scope.get("inbox_id") or "")
        return self._security_events_payload(query, inbox_id=inbox_id)

    def list_inbox_security_events(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "security_read")
        return self._security_events_payload(query, inbox_id=inbox.inbox_id)

    # ---- messages ---------------------------------------------------------
    def list_messages(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        limit = _limit(query)
        offset = _page_token(query)
        include = self._include_flags(query)
        labels_filter = _labels(query.get("labels") or [], "labels") if query.get("labels") else None
        before = parse_timestamp(_first(query, "before") or None, "before")
        after = parse_timestamp(_first(query, "after") or None, "after")
        pairs = self._iter_inbox_messages(inbox, labels_filter=labels_filter, before=before, after=after, text=_first(query, "q") or None)
        visible = [
            (t, m) for t, m in pairs
            if not self._message_hidden(auth, message_labels(t, m), include)
        ]
        page = visible[offset : offset + limit]
        payload: dict[str, Any] = {
            "count": len(page),
            "messages": [self._message_view(inbox, t, m) for t, m in page],
        }
        if offset + limit < len(visible):
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def search_messages(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        q = _first(query, "q").strip()
        limit = _limit(query)
        offset = _page_token(query)
        include = self._include_flags(query)
        pairs = self._iter_inbox_messages(inbox, text=q or None)
        visible = [(t, m) for t, m in pairs if not self._message_hidden(auth, message_labels(t, m), include)]
        page = visible[offset : offset + limit]
        payload: dict[str, Any] = {"query": q, "count": len(page), "messages": [self._message_view(inbox, t, m) for t, m in page]}
        if offset + limit < len(visible):
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def get_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        thread, message = self._find_visible_message(auth, inbox, message_id, self._include_flags(query))
        return 200, self._message_view(inbox, thread, message)

    def update_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_update")
        include = self._include_flags(query)
        thread, message = self._find_visible_message(auth, inbox, message_id, include)
        if "add_labels" not in body and "remove_labels" not in body:
            raise ApiError("missing_parameter", "add_labels or remove_labels is required.")
        add = _labels(body.get("add_labels"), "add_labels")
        remove = _labels(body.get("remove_labels"), "remove_labels")
        self._check_label_permissions(auth, add + remove)
        code, payload = self.store.update_message_labels(thread["id"], message_id, add=add, remove=remove)
        if code != 200:
            raise ApiError("not_found", payload.get("error", "message not found"))
        after = {**include, **{label: True for label in add if label in LABEL_PERMISSIONS}}
        thread, message = self._find_visible_message(auth, inbox, message_id, after)
        return 200, self._message_view(inbox, thread, message)

    def delete_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_delete")
        thread, message = self._find_visible_message(auth, inbox, message_id, self._include_flags(query))
        code, payload = self.store.update_message_labels(thread["id"], message_id, add=["trash"])
        if code != 200:
            raise ApiError("not_found", payload.get("error", "message not found"))
        return 200, {"ok": True, "message_id": message_id, "labels": ["trash"]}

    def get_raw_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        thread, message = self._find_visible_message(auth, inbox, message_id, self._include_flags(query))
        return 200, RawResponse(_rfc822(thread, message), "message/rfc822")

    def get_attachment(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str, attachment_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        thread, message = self._find_visible_message(auth, inbox, message_id, self._include_flags(query))
        hashes = {str(m.get("hash") or "") for m in (message.get("attachments") or []) if isinstance(m, dict)}
        if attachment_id not in hashes:
            raise ApiError("not_found", f"Attachment {attachment_id!r} was not found.")
        rec = self.store.attachments.get(attachment_id)
        if rec is None:
            raise ApiError("not_found", f"Attachment {attachment_id!r} was not found.")
        filename = str(rec.get("filename") or "attachment.bin").replace('"', "")
        return 200, RawResponse(
            bytes(rec["data"]),
            str(rec.get("mime") or "application/octet-stream"),
            {"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def _store_attachments(self, raw: Any) -> list[str]:
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise ApiError("invalid_parameter", "attachments must be a list.")
        decoded: list[tuple[str, str, bytes]] = []
        for item in raw:
            if not isinstance(item, dict):
                raise ApiError("invalid_parameter", "Each attachment must be an object.")
            filename = str(item.get("filename") or "attachment.bin")
            content_type = str(item.get("content_type") or item.get("mime") or "application/octet-stream")
            if item.get("url"):
                raise ApiError(
                    "invalid_parameter",
                    "URL attachments are not fetched by this server.",
                    fix="Send the file as base64 content instead.",
                )
            content = item.get("content")
            if not isinstance(content, str) or not content:
                raise ApiError("missing_parameter", "Each attachment needs base64 content.")
            try:
                data = base64.b64decode(content, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ApiError("invalid_parameter", f"Attachment {filename!r} is not valid base64.") from exc
            if len(data) > MAX_ATTACHMENT_BYTES:
                raise ApiError("payload_too_large", f"Attachment {filename!r} exceeds {MAX_ATTACHMENT_BYTES} bytes.")
            is_virus, reason = scan_attachments([{"filename": filename, "mime": content_type}])
            if is_virus:
                raise ApiError(
                    "message_rejected",
                    f"message rejected: {reason}",
                    status=400,
                    extra={"reason": "virus_detected"},
                )
            decoded.append((filename, content_type, data))
        # Store only after the whole batch passed validation and malware screening,
        # so a rejected request never leaves a partial attachment behind.
        hashes: list[str] = []
        for filename, content_type, data in decoded:
            code, meta = self.store.attachments.put(filename, content_type, data)
            if code != 200:
                raise ApiError("invalid_request", meta.get("error", "attachment rejected"))
            hashes.append(meta["hash"])
        return hashes

    def _client_id_key(self, body: dict[str, Any]) -> str | None:
        cid = validate_client_id(body.get("client_id"))
        return f"client_id:{cid}" if cid is not None else None

    def _reserve_idempotency(self, actor: str, key: str, fingerprint: str) -> tuple[int, Any] | None:
        """Atomically claim an idempotency key; replay a stored response or refuse a duplicate in flight."""
        state, hit = self.store.idempotency.reserve(actor, key, fingerprint)
        if state == "replay":
            return hit
        if state == "pending":
            raise ApiError(
                "idempotency_in_progress",
                "A request with this idempotency key is still in progress.",
                fix="Retry after the original request completes.",
            )
        return None

    def _client_id_reserve(self, auth: AuthContext, cid_key: str | None, cid_fp: str) -> tuple[int, Any] | None:
        if not cid_key:
            return None
        return self._reserve_idempotency(auth.actor, cid_key, cid_fp)

    def _client_id_publish(
        self, auth: AuthContext, cid_key: str | None, cid_fp: str, status: int, payload: Any
    ) -> None:
        if cid_key:
            self.store.idempotency.publish(auth.actor, cid_key, cid_fp, status, payload)
            self.store._persist()

    def _client_id_release(self, auth: AuthContext, cid_key: str | None, cid_fp: str) -> None:
        if cid_key:
            self.store.idempotency.release(auth.actor, cid_key, cid_fp)

    def send_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_send")
        if inbox.is_deactivated():
            raise ApiError("inbox_deactivated", f"Inbox {inbox.inbox_id} is deactivated.")
        cid_key = self._client_id_key(body)
        cid_fp = request_fingerprint("POST", f"send:{inbox.inbox_id}", body)
        hit = self._client_id_reserve(auth, cid_key, cid_fp)
        if hit is not None:
            return hit[0], hit[1]
        published = False
        try:
            to = _recipients(body.get("to"), "to", required=True)
            cc = _recipients(body.get("cc"), "cc")
            bcc = _recipients(body.get("bcc"), "bcc")
            subject = str(body.get("subject") or "").strip() or "(no subject)"
            text = body.get("text")
            html = body.get("html")
            if text is None and html is None:
                raise ApiError("missing_parameter", "text or html is required.")
            if text is None:
                text = html_to_text(str(html))
            text = str(text)
            html_text = str(html) if html is not None else None
            text, html_text = _apply_signature(inbox, text, html_text)
            labels = _labels(body.get("labels"))
            self._check_label_permissions(auth, labels)
            attachments = self._store_attachments(body.get("attachments"))
            headers = body.get("headers")
            if headers is not None and not isinstance(headers, dict):
                raise ApiError("invalid_parameter", "headers must be an object of strings.")
            if isinstance(headers, dict) and len(headers) > MAX_HEADERS:
                raise ApiError("invalid_parameter", f"headers holds at most {MAX_HEADERS} entries.")
            clean_headers = {str(k): str(v) for k, v in (headers or {}).items()}
            if body.get("send_at") is not None:
                in_reply_to = body.get("in_reply_to")
                references = body.get("references")
                if references is not None and not isinstance(references, list):
                    raise ApiError("invalid_parameter", "references must be a list of message ids.")
                ref_list = [str(r) for r in (references or [])]
                reply_to = str(in_reply_to) if in_reply_to else None
                if reply_to:
                    self._find_visible_message(auth, inbox, reply_to, self._include_flags(query))
                send_at = parse_timestamp(body.get("send_at"), "send_at")
                if send_at is None:
                    raise ApiError("invalid_parameter", "send_at must be an ISO-8601 timestamp or epoch seconds.")
                now_ts = int(time.time())
                if send_at <= now_ts:
                    raise ApiError("invalid_parameter", "send_at must be in the future.")
                if send_at > now_ts + MAX_SCHEDULE_HORIZON:
                    raise ApiError("invalid_parameter", "send_at is more than a year away.")
                fields = {
                    "to": to, "cc": cc, "bcc": bcc, "subject": subject, "text": text, "html": html_text,
                    "labels": labels, "headers": clean_headers, "attachments": attachments,
                    "in_reply_to": reply_to, "references": ref_list,
                }
                rec, created = self.store.scheduled.schedule(
                    inbox.inbox_id, fields, send_at=send_at, client_id=body.get("client_id")
                )
                if rec.status == "scheduled":
                    start_scheduler(self.store)
                if created:
                    self.store._persist()
                status = 202 if created else 200
                result = {
                    "scheduled_send_id": rec.schedule_id,
                    "status": rec.status,
                    "send_at": rec.send_at,
                    "scheduled": rec.to_dict(),
                }
                self._client_id_publish(auth, cid_key, cid_fp, status, result)
                published = True
                return status, result
            code, payload = self.store.compose(
                inbox.email,
                ", ".join(to),
                subject,
                text,
                attachments=attachments,
                cc=", ".join(cc) or None,
                bcc=", ".join(bcc) or None,
                html=html_text,
                labels=labels,
                headers=clean_headers or None,
                from_name=inbox.display_name or None,
            )
            if code == 202:
                self._client_id_publish(auth, cid_key, cid_fp, 202, payload)
                published = True
                return 202, payload
            if code != 200:
                raise self._compose_error(payload, "send failed", code)
            thread = self.store.thread(payload["thread"]["id"])
            assert thread is not None
            message = payload.get("message") or thread["messages"][-1]
            result = {"message": self._message_view(inbox, thread, message), "thread_id": thread["id"], "message_id": message["id"]}
            self._client_id_publish(auth, cid_key, cid_fp, 200, result)
            published = True
            return 200, result
        finally:
            if not published:
                self._client_id_release(auth, cid_key, cid_fp)

    def reply_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_reply")
        if inbox.is_deactivated():
            raise ApiError("inbox_deactivated", f"Inbox {inbox.inbox_id} is deactivated.")
        cid_key = self._client_id_key(body)
        cid_fp = request_fingerprint("POST", f"reply:{inbox.inbox_id}:{message_id}", body)
        hit = self._client_id_reserve(auth, cid_key, cid_fp)
        if hit is not None:
            return hit[0], hit[1]
        published = False
        try:
            thread, original = self._find_visible_message(auth, inbox, message_id, self._include_flags(query))
            reply_all = bool(body.get("reply_all"))
            own = {a.lower() for a in inbox.addresses()}
            to: list[str] = []
            sender_keys = address_keys(original.get("from") or thread.get("from"))
            from_is_own = bool(sender_keys) and all(addr in own for addr in sender_keys)
            if from_is_own:
                # Replying to a message this inbox sent goes back to its recipients.
                for addr in address_keys(original.get("to") or thread.get("to")):
                    if addr not in own and addr not in to:
                        to.append(addr)
            else:
                for addr in sender_keys:
                    if addr not in own and addr not in to:
                        to.append(addr)
            cc: list[str] = []
            if reply_all:
                for addr in address_keys(original.get("to") or thread.get("to")) + address_keys(original.get("cc") or thread.get("cc")):
                    if addr not in own and addr not in to and addr not in cc:
                        cc.append(addr)
            extra_to = _recipients(body.get("to"), "to")
            for addr in extra_to:
                if addr not in to:
                    to.append(addr)
            if not to:
                raise ApiError("invalid_parameter", "No recipient to reply to.")
            subject = str(thread.get("subject") or "")
            if not subject.lower().startswith("re:"):
                subject = f"Re: {subject}"
            text = body.get("text")
            html = body.get("html")
            if text is None and html is None:
                raise ApiError("missing_parameter", "text or html is required.")
            if text is None:
                text = html_to_text(str(html))
            text = str(text)
            html_text = str(html) if html is not None else None
            text, html_text = _apply_signature(inbox, text, html_text)
            labels = _labels(body.get("labels"))
            self._check_label_permissions(auth, labels)
            attachments = self._store_attachments(body.get("attachments"))
            code, payload = self.store.compose(
                inbox.email,
                ", ".join(to),
                subject,
                text,
                reply_to_thread=thread["id"],
                attachments=attachments,
                cc=", ".join(cc) or None,
                html=html_text,
                labels=labels,
                in_reply_to=message_id,
                from_name=inbox.display_name or None,
            )
            if code == 202:
                self._client_id_publish(auth, cid_key, cid_fp, 202, payload)
                published = True
                return 202, payload
            if code != 200:
                raise self._compose_error(payload, "reply failed", code)
            full = self.store.thread(thread["id"])
            assert full is not None
            message = payload.get("message") or full["messages"][-1]
            result = {"message": self._message_view(inbox, full, message), "thread_id": full["id"], "message_id": message["id"]}
            self._client_id_publish(auth, cid_key, cid_fp, 200, result)
            published = True
            return 200, result
        finally:
            if not published:
                self._client_id_release(auth, cid_key, cid_fp)

    def forward_message(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, message_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_reply")
        if inbox.is_deactivated():
            raise ApiError("inbox_deactivated", f"Inbox {inbox.inbox_id} is deactivated.")
        cid_key = self._client_id_key(body)
        cid_fp = request_fingerprint("POST", f"forward:{inbox.inbox_id}:{message_id}", body)
        hit = self._client_id_reserve(auth, cid_key, cid_fp)
        if hit is not None:
            return hit[0], hit[1]
        published = False
        try:
            thread, original = self._find_visible_message(auth, inbox, message_id, self._include_flags(query))
            to = _recipients(body.get("to"), "to", required=True)
            subject = str(thread.get("subject") or "")
            if not subject.lower().startswith("fwd:"):
                subject = f"Fwd: {subject}"
            original_text = str(original.get("human_markdown") or original.get("text") or "")
            note = str(body.get("text") or "").strip()
            forwarded = (
                (note + "\n\n" if note else "")
                + "---------- Forwarded message ----------\n"
                + f"From: {original.get('from') or thread.get('from') or ''}\n"
                + f"Subject: {thread.get('subject') or ''}\n\n"
                + original_text
            )
            text, html_text = _apply_signature(inbox, forwarded, None)
            labels = _labels(body.get("labels"))
            self._check_label_permissions(auth, labels)
            hashes = [str(m.get("hash")) for m in (original.get("attachments") or []) if isinstance(m, dict) and m.get("hash")]
            code, payload = self.store.compose(
                inbox.email,
                ", ".join(to),
                subject,
                text,
                attachments=hashes,
                folder="sent",
                labels=labels,
                from_name=inbox.display_name or None,
            )
            if code == 202:
                self._client_id_publish(auth, cid_key, cid_fp, 202, payload)
                published = True
                return 202, payload
            if code != 200:
                raise self._compose_error(payload, "forward failed", code)
            full = self.store.thread(payload["thread"]["id"])
            assert full is not None
            message = payload.get("message") or full["messages"][-1]
            result = {"message": self._message_view(inbox, full, message), "thread_id": full["id"], "message_id": message["id"]}
            self._client_id_publish(auth, cid_key, cid_fp, 200, result)
            published = True
            return 200, result
        finally:
            if not published:
                self._client_id_release(auth, cid_key, cid_fp)

    # ---- drafts and scheduled sends ---------------------------------------
    def _draft_fields(self, auth: AuthContext, body: dict[str, Any], *, partial: bool) -> dict[str, Any]:
        fields: dict[str, Any] = {}
        if not partial or "to" in body:
            fields["to"] = _recipients(body.get("to"), "to")
        if not partial or "cc" in body:
            fields["cc"] = _recipients(body.get("cc"), "cc")
        if not partial or "bcc" in body:
            fields["bcc"] = _recipients(body.get("bcc"), "bcc")
        if not partial or "subject" in body:
            fields["subject"] = str(body.get("subject") or "").strip()
        if not partial or "text" in body:
            fields["text"] = str(body.get("text") or "")
        if not partial or "html" in body:
            fields["html"] = str(body["html"]) if body.get("html") is not None else None
        if not partial or "labels" in body:
            labels = _labels(body.get("labels"))
            self._check_label_permissions(auth, labels)
            fields["labels"] = labels
        if not partial or "headers" in body:
            headers = body.get("headers")
            if headers is not None and not isinstance(headers, dict):
                raise ApiError("invalid_parameter", "headers must be an object of strings.")
            if isinstance(headers, dict) and len(headers) > MAX_HEADERS:
                raise ApiError("invalid_parameter", f"headers holds at most {MAX_HEADERS} entries.")
            fields["headers"] = {str(k): str(v) for k, v in (headers or {}).items()}
        if not partial or "attachments" in body:
            fields["attachments"] = self._store_attachments(body.get("attachments"))
        if not partial or "in_reply_to" in body:
            irt = body.get("in_reply_to")
            fields["in_reply_to"] = str(irt) if irt else None
        if not partial or "references" in body:
            refs = body.get("references")
            if refs is not None and not isinstance(refs, list):
                raise ApiError("invalid_parameter", "references must be a list of message ids.")
            fields["references"] = [str(r) for r in (refs or [])]
        return fields

    def _draft_in_inbox(self, inbox: InboxRecord, draft_id: str) -> Any:
        rec = self.store.drafts.get(draft_id)
        if rec.inbox_id != inbox.inbox_id:
            raise ApiError("not_found", f"Draft {draft_id!r} was not found.")
        return rec

    def list_drafts(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "draft_read")
        limit = _limit(query)
        offset = _page_token(query)
        with self.store._lock:
            items, more = self.store.drafts.list(inbox.inbox_id, limit=limit, offset=offset)
        payload: dict[str, Any] = {"count": len(items), "drafts": [d.to_dict() for d in items]}
        if more:
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def create_draft(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "draft_create")
        if inbox.is_deactivated():
            raise ApiError("inbox_deactivated", f"Inbox {inbox.inbox_id} is deactivated.")
        fields = self._draft_fields(auth, body, partial=False)
        with self.store._lock:
            rec, created = self.store.drafts.create(inbox.inbox_id, fields, client_id=body.get("client_id"))
            if created:
                self.store._persist()
        return (201 if created else 200), rec.to_dict()

    def get_draft(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, draft_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "draft_read")
        return 200, self._draft_in_inbox(inbox, draft_id).to_dict()

    def update_draft(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, draft_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "draft_update")
        self._draft_in_inbox(inbox, draft_id)
        unknown = set(body) - set(DRAFT_FIELDS) - {"client_id"}
        if unknown:
            raise ApiError("invalid_parameter", f"Unknown field(s): {', '.join(sorted(unknown))}.")
        changes = self._draft_fields(auth, body, partial=True)
        with self.store._lock:
            rec = self.store.drafts.update(draft_id, changes)
            self.store._persist()
        return 200, rec.to_dict()

    def delete_draft(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, draft_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "draft_delete")
        self._draft_in_inbox(inbox, draft_id)
        with self.store._lock:
            self.store.drafts.delete(draft_id)
            self.store._persist()
        return 200, {"ok": True, "deleted": draft_id}

    def send_draft(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, draft_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "draft_send")
        rec = self._draft_in_inbox(inbox, draft_id)
        if inbox.is_deactivated():
            raise ApiError("inbox_deactivated", f"Inbox {inbox.inbox_id} is deactivated.")
        self._check_label_permissions(auth, rec.labels)
        with self.store._lock:
            rec = self.store.drafts.claim(draft_id)
            self.store._persist()
        try:
            if not rec.to:
                raise ApiError("invalid_parameter", "Draft has no recipients.")
            text = rec.text
            html_text = rec.html
            if not text and html_text:
                text = html_to_text(html_text)
            text, html_text = _apply_signature(inbox, text, html_text)
            reply_thread = None
            if rec.in_reply_to:
                thread, _original = self._find_visible_message(auth, inbox, rec.in_reply_to)
                reply_thread = thread["id"]
            kwargs: dict[str, Any] = {
                "attachments": rec.attachments or None,
                "cc": ", ".join(rec.cc) or None,
                "bcc": ", ".join(rec.bcc) or None,
                "html": html_text,
                "labels": rec.labels or None,
                "headers": rec.headers or None,
                "in_reply_to": rec.in_reply_to,
                "references": rec.references or None,
                "from_name": inbox.display_name or None,
                "origin": ("draft", draft_id),
            }
            kwargs["guard_source"] = ("draft", draft_id)
            if reply_thread:
                code, payload = self.store.compose(
                    inbox.email, ", ".join(rec.to), rec.subject or "(no subject)", text,
                    reply_to_thread=reply_thread, **kwargs,
                )
            else:
                code, payload = self.store.compose(
                    inbox.email, ", ".join(rec.to), rec.subject or "(no subject)", text, **kwargs
                )
            if code == 202:
                with self.store._lock:
                    held = self.store.drafts.drafts.get(draft_id)
                    if held is not None and held.status == "sending":
                        held.status = "held"
                        held.updated_at = int(time.time())
                    self.store._persist()
                payload = dict(payload)
                payload["draft"] = held.to_dict() if held is not None else None
                return 202, payload
            if code != 200:
                if code == 403 and payload.get("code"):
                    raise ApiError(
                        str(payload["code"]), str(payload.get("error") or "send failed"),
                        extra={"reason": payload.get("reason"), "decision": payload.get("decision")},
                    )
                raise ApiError("invalid_request", str(payload.get("error") or "send failed"))
            thread = self.store.thread(payload["thread"]["id"])
            assert thread is not None
            message = payload.get("message") or thread["messages"][-1]
            with self.store._lock:
                rec = self.store.drafts.mark_sent(draft_id, thread_id=thread["id"], message_id=message["id"])
                self.store._persist()
            return 200, {
                "ok": True,
                "draft": rec.to_dict(),
                "message": self._message_view(inbox, thread, message),
                "thread_id": thread["id"],
                "message_id": message["id"],
            }
        except BaseException:
            with self.store._lock:
                found = self.store._find_origin_message("draft", draft_id)
                if found is not None:
                    self.store.drafts.mark_sent(draft_id, thread_id=found[0], message_id=found[1])
                else:
                    self.store.drafts.rollback(draft_id)
                self.store._persist()
            raise

    def _scheduled_in_inbox(self, inbox: InboxRecord, schedule_id: str) -> Any:
        rec = self.store.scheduled.get(schedule_id)
        if rec.inbox_id != inbox.inbox_id:
            raise ApiError("not_found", f"Scheduled send {schedule_id!r} was not found.")
        return rec

    def list_scheduled(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        limit = _limit(query)
        offset = _page_token(query)
        with self.store._lock:
            items, more = self.store.scheduled.list(inbox.inbox_id, limit=limit, offset=offset)
        payload: dict[str, Any] = {"count": len(items), "scheduled": [s.to_dict() for s in items]}
        if more:
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def get_scheduled(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, schedule_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        return 200, self._scheduled_in_inbox(inbox, schedule_id).to_dict()

    def cancel_scheduled(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, schedule_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_send")
        self._scheduled_in_inbox(inbox, schedule_id)
        with self.store._lock:
            rec = self.store.scheduled.cancel(schedule_id)
            self.store._persist()
        return 200, {"ok": True, "scheduled": rec.to_dict()}

    # ---- send guard -------------------------------------------------------
    def _hold_visible(self, auth: AuthContext, hold: Any) -> bool:
        if auth.is_admin:
            return True
        key = auth.key
        if key is None:
            return False
        if key.scope.get("kind") == "org":
            return True
        return hold.inbox_id.lower() == str(key.scope.get("inbox_id") or "").lower()

    def _guard_hold(self, auth: AuthContext, hold_id: str) -> Any:
        hold = self.store.guard.get_hold(hold_id)
        if not self._hold_visible(auth, hold):
            raise ApiError("not_found", f"Hold {hold_id!r} was not found.")
        return hold

    def get_guard_policy(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "guard_read")
        inbox_id = _first(query, "inbox_id") or None
        scoped = False
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                own = str(key.scope.get("inbox_id") or "")
                if inbox_id is not None and inbox_id.strip().lower() != own.lower():
                    raise ApiError("forbidden", "An inbox-scoped key can only read its own inbox's guard policy.")
                inbox_id = own
                scoped = True
        if inbox_id is not None:
            inbox = self.store.inboxes.get(inbox_id.strip())
            inbox_id = inbox.inbox_id
        guard = self.store.guard
        inboxes = (
            {inbox_id: guard.policy_for(inbox_id)}
            if scoped and inbox_id
            else {key: guard.policy_for(key) for key in guard.inbox_policies}
        )
        return 200, {
            "policy": guard.policy_for(inbox_id),
            "org": guard.policy_for(None),
            "inboxes": inboxes,
        }

    def update_guard_policy(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "guard_update")
        inbox_id = body.get("inbox_id")
        if inbox_id is not None:
            if not isinstance(inbox_id, str) or not inbox_id.strip():
                raise ApiError("invalid_parameter", "inbox_id must be a non-empty string.")
            inbox = self.store.inboxes.get(inbox_id.strip())
            inbox_id = inbox.inbox_id
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                own = str(key.scope.get("inbox_id") or "")
                if inbox_id is None or inbox_id != own:
                    raise ApiError("forbidden", "An inbox-scoped key can only change its own inbox's guard policy.")
        changes = {k: v for k, v in body.items() if k != "inbox_id"}
        updated = self.store.guard.update_policy(changes, inbox_id=inbox_id)
        self.store.emit_event(
            "guard.policy_updated", {"inbox_id": inbox_id, "policy": updated}, inbox_id=inbox_id
        )
        self.store._persist()
        return 200, {"policy": updated, "inbox_id": inbox_id}

    def list_guard_holds(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "guard_read")
        limit = _limit(query)
        status = _first(query, "status") or None
        inbox_id = _first(query, "inbox_id") or None
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                inbox_id = str(key.scope.get("inbox_id") or "")
        holds = self.store.guard.list_holds(status=status, inbox_id=inbox_id, limit=limit)
        return 200, {"count": len(holds), "holds": [h.to_dict() for h in holds]}

    def get_guard_hold(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], hold_id: str) -> tuple[int, Any]:
        self._require(auth, "guard_read")
        return 200, self._guard_hold(auth, hold_id).to_dict()

    def _decision_reason(self, body: dict[str, Any]) -> str:
        reason = body.get("reason")
        if reason is None:
            reason = ""
        if not isinstance(reason, str) or len(reason) > 1000:
            raise ApiError("invalid_parameter", "reason must be a string of at most 1000 characters.")
        return reason

    def approve_guard_hold(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], hold_id: str) -> tuple[int, Any]:
        self._require(auth, "guard_update")
        self._guard_hold(auth, hold_id)
        reason = self._decision_reason(body)
        code, payload = self.store.approve_hold(hold_id, auth.actor, reason)
        if code != 200:
            raise ApiError(
                str(payload.get("code") or "message_rejected"), str(payload.get("error") or "send failed"),
                extra={"hold": payload["hold"]} if payload.get("hold") else None,
            )
        return 200, payload

    def reject_guard_hold(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], hold_id: str) -> tuple[int, Any]:
        self._require(auth, "guard_update")
        self._guard_hold(auth, hold_id)
        reason = self._decision_reason(body)
        rec = self.store.reject_hold(hold_id, auth.actor, reason)
        return 200, {"ok": True, "hold": rec.to_dict()}

    # ---- threads ----------------------------------------------------------
    def list_threads(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        limit = _limit(query)
        offset = _page_token(query)
        include = self._include_flags(query)
        labels_filter = _labels(query.get("labels") or [], "labels") if query.get("labels") else None
        threads = self._iter_inbox_threads(inbox)
        visible: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
        for thread in threads:
            messages = self._visible_thread_messages(auth, inbox, thread, include)
            if not messages:
                continue
            labels = self._labels_for_messages(thread, messages)
            if labels_filter and not set(labels_filter).issubset(set(labels)):
                continue
            visible.append((thread, messages))
        page = visible[offset : offset + limit]
        payload: dict[str, Any] = {"count": len(page), "threads": [self._thread_view(inbox, t, msgs) for t, msgs in page]}
        if offset + limit < len(visible):
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def search_threads(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        q = _first(query, "q").strip()
        limit = _limit(query)
        offset = _page_token(query)
        include = self._include_flags(query)
        threads = self._iter_inbox_threads(inbox)
        needle = q.lower()
        matched: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
        for thread in threads:
            messages = self._visible_thread_messages(auth, inbox, thread, include)
            if not messages:
                continue
            if needle:
                hay = " ".join(
                    [str(thread.get("subject") or "")]
                    + [
                        " ".join(
                            [
                                str(m.get("from") or ""),
                                str(m.get("to") or ""),
                                str(m.get("human_markdown") or ""),
                            ]
                        )
                        for m in messages
                    ]
                ).lower()
                if needle not in hay:
                    continue
            matched.append((thread, messages))
        page = matched[offset : offset + limit]
        payload: dict[str, Any] = {"query": q, "count": len(page), "threads": [self._thread_view(inbox, t, msgs) for t, msgs in page]}
        if offset + limit < len(matched):
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def get_thread(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, thread_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_read")
        thread = self._find_thread(inbox, thread_id)
        include = self._include_flags(query)
        messages = self._visible_thread_messages(auth, inbox, thread, include)
        if (thread.get("messages") or []) and not messages:
            raise ApiError("not_found", f"Thread {thread_id!r} was not found.")
        return 200, self._thread_view(inbox, thread, messages, include_messages=True)

    @staticmethod
    def _message_by_id(thread: dict[str, Any], message_id: str) -> dict[str, Any]:
        for message in thread.get("messages") or []:
            if message.get("id") == message_id:
                return message
        return {}

    def _require_thread_visible(
        self, auth: AuthContext, inbox: InboxRecord, thread: dict[str, Any], include: dict[str, bool]
    ) -> list[dict[str, Any]]:
        """All messages of a thread must be visible before a thread-wide mutation."""
        all_messages = list(thread.get("messages") or [])
        messages = self._visible_thread_messages(auth, inbox, thread, include)
        if all_messages and len(messages) != len(all_messages):
            raise ApiError(
                "forbidden",
                "This thread contains messages this key cannot access.",
                fix="Use a key that can see every message in the thread, or update messages individually.",
            )
        return messages

    def update_thread(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, thread_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_update")
        thread = self._find_thread(inbox, thread_id)
        if "add_labels" not in body and "remove_labels" not in body:
            raise ApiError("missing_parameter", "add_labels or remove_labels is required.")
        add = _labels(body.get("add_labels"), "add_labels")
        remove = _labels(body.get("remove_labels"), "remove_labels")
        self._check_label_permissions(auth, add + remove)
        include = self._include_flags(query)
        self._require_thread_visible(auth, inbox, thread, include)
        code, payload = self.store.update_thread_labels(thread["id"], add=add, remove=remove)
        if code != 200:
            raise ApiError("not_found", payload.get("error", "thread not found"))
        thread = self._find_thread(inbox, thread_id)
        after = {**include, **{label: True for label in add if label in LABEL_PERMISSIONS}}
        messages = self._visible_thread_messages(auth, inbox, thread, after)
        return 200, self._thread_view(inbox, thread, messages, include_messages=True)

    def delete_thread(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], inbox_id: str, thread_id: str) -> tuple[int, Any]:
        inbox = self._inbox(auth, inbox_id, "message_delete")
        thread = self._find_thread(inbox, thread_id)
        self._require_thread_visible(auth, inbox, thread, self._include_flags(query))
        code, payload = self.store.update_thread_labels(thread["id"], add=["trash"])
        if code != 200:
            raise ApiError("not_found", payload.get("error", "thread not found"))
        return 200, {"ok": True, "thread_id": thread_id, "labels": ["trash"]}

    # ---- organization-wide threads ---------------------------------------
    def list_all_threads(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "message_read")
        limit = _limit(query)
        offset = _page_token(query)
        include = self._include_flags(query)
        with self.store._lock:
            threads = sorted(self.store.threads, key=lambda t: (int(t.get("created_at") or 0), str(t.get("id") or "")), reverse=True)
        visible: list[tuple[dict[str, Any], InboxRecord, list[dict[str, Any]]]] = []
        for thread in threads:
            if not auth.is_admin:
                key = auth.key
                assert key is not None
                if key.scope.get("kind") == "inbox":
                    inbox = self.store.inboxes.get(str(key.scope.get("inbox_id") or ""))
                    if not self._thread_in_inbox(thread, inbox):
                        continue
                else:
                    inbox = self.store.inboxes.ensure_default()
            else:
                inbox = self._inbox_for_thread(thread)
            messages = self._org_visible_thread_messages(auth, thread, include)
            if not messages:
                continue
            visible.append((thread, inbox, messages))
        page = visible[offset : offset + limit]
        payload: dict[str, Any] = {
            "count": len(page),
            "threads": [self._thread_view(inbox, t, msgs) for t, inbox, msgs in page],
        }
        if offset + limit < len(visible):
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def _inbox_for_thread(self, thread: dict[str, Any]) -> InboxRecord:
        for inbox in self.store.inboxes.inboxes.values():
            if self._thread_in_inbox(thread, inbox):
                return inbox
        return self.store.inboxes.ensure_default()

    def search_all_threads(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any]) -> tuple[int, Any]:
        self._require(auth, "message_read")
        q = _first(query, "q").strip().lower()
        limit = _limit(query)
        offset = _page_token(query)
        include = self._include_flags(query)
        with self.store._lock:
            threads = sorted(self.store.threads, key=lambda t: (int(t.get("created_at") or 0), str(t.get("id") or "")), reverse=True)
        matched: list[tuple[dict[str, Any], InboxRecord, list[dict[str, Any]]]] = []
        for thread in threads:
            inbox = self._inbox_for_thread(thread)
            if not auth.is_admin:
                key = auth.key
                assert key is not None
                if key.scope.get("kind") == "inbox":
                    inbox = self.store.inboxes.get(str(key.scope.get("inbox_id") or ""))
                    if not self._thread_in_inbox(thread, inbox):
                        continue
            messages = self._org_visible_thread_messages(auth, thread, include)
            if not messages:
                continue
            if q:
                hay = " ".join(
                    [str(thread.get("subject") or "")]
                    + [
                        " ".join(
                            [
                                str(m.get("from") or ""),
                                str(m.get("to") or ""),
                                str(m.get("human_markdown") or ""),
                            ]
                        )
                        for m in messages
                    ]
                ).lower()
                if q not in hay:
                    continue
            matched.append((thread, inbox, messages))
        page = matched[offset : offset + limit]
        payload: dict[str, Any] = {
            "query": q,
            "count": len(page),
            "threads": [self._thread_view(inbox, t, msgs) for t, inbox, msgs in page],
        }
        if offset + limit < len(matched):
            payload["next_page_token"] = _make_page_token(offset + limit)
        return 200, payload

    def get_any_thread(self, auth: AuthContext, query: dict[str, list[str]], body: dict[str, Any], thread_id: str) -> tuple[int, Any]:
        self._require(auth, "message_read")
        thread = self.store.thread(thread_id)
        if thread is None:
            raise ApiError("not_found", f"Thread {thread_id!r} was not found.")
        inbox = self._inbox_for_thread(thread)
        if not auth.is_admin:
            key = auth.key
            assert key is not None
            if key.scope.get("kind") == "inbox":
                inbox = self.store.inboxes.get(str(key.scope.get("inbox_id") or ""))
                if not self._thread_in_inbox(thread, inbox):
                    raise ApiError("not_found", f"Thread {thread_id!r} was not found.")
        include = self._include_flags(query)
        messages = self._org_visible_thread_messages(auth, thread, include)
        if (thread.get("messages") or []) and not messages:
            raise ApiError("not_found", f"Thread {thread_id!r} was not found.")
        return 200, self._thread_view(inbox, thread, messages, include_messages=True)


def _match(pattern: str, segments: list[str]) -> dict[str, str] | None:
    parts = [p for p in pattern.strip("/").split("/") if p]
    if len(parts) != len(segments):
        return None
    params: dict[str, str] = {}
    for part, segment in zip(parts, segments):
        if part.startswith("{") and part.endswith("}"):
            if not segment:
                return None
            params[part[1:-1]] = segment
        elif part != segment:
            return None
    return params


#: Route table. Static segments must come before ``{param}`` patterns of the
#: same depth (``inboxes/search`` before ``inboxes/{inbox_id}``).
#: Route authorization used before replaying a cached idempotent response:
#: handler -> (permission, scope), where scope is "org" (organization-scoped
#: key required), "inbox" (the path's inbox_id must be accessible), "webhook"
#: (the webhook must be visible), "hold" (the hold must be visible), "thread"
#: (the thread must be visible) or "none" (permission only).
ROUTE_PERMISSIONS: dict[str, tuple[str, str]] = {
    "get_organization": ("org_read", "none"),
    "list_inboxes": ("inbox_read", "none"),
    "create_inbox": ("inbox_create", "none"),
    "search_inboxes": ("inbox_read", "none"),
    "get_inbox": ("inbox_read", "inbox"),
    "update_inbox": ("inbox_update", "inbox"),
    "delete_inbox": ("inbox_delete", "inbox"),
    "add_alias": ("inbox_update", "inbox"),
    "remove_alias": ("inbox_update", "inbox"),
    "list_api_keys": ("api_key_read", "none"),
    "create_api_key": ("api_key_create", "none"),
    "get_api_key": ("api_key_read", "none"),
    "update_api_key": ("api_key_update", "none"),
    "revoke_api_key": ("api_key_delete", "none"),
    "list_org_entries": ("list_read", "org"),
    "add_org_entry": ("list_create", "org"),
    "get_org_entry": ("list_read", "org"),
    "remove_org_entry": ("list_delete", "org"),
    "list_inbox_entries": ("list_read", "inbox"),
    "add_inbox_entry": ("list_create", "inbox"),
    "get_inbox_entry": ("list_read", "inbox"),
    "remove_inbox_entry": ("list_delete", "inbox"),
    "list_webhooks": ("webhook_read", "none"),
    "create_webhook": ("webhook_create", "none"),
    "get_webhook": ("webhook_read", "webhook"),
    "update_webhook": ("webhook_update", "webhook"),
    "delete_webhook": ("webhook_delete", "webhook"),
    "list_webhook_deliveries": ("webhook_read", "webhook"),
    "test_webhook": ("webhook_update", "webhook"),
    "list_events": ("webhook_read", "none"),
    "list_security_events": ("security_read", "none"),
    "list_inbox_security_events": ("security_read", "inbox"),
    "get_security_verdict": ("security_read", "inbox"),
    "release_message": ("security_release", "inbox"),
    "submit_security_feedback": ("security_feedback", "inbox"),
    "list_drafts": ("draft_read", "inbox"),
    "create_draft": ("draft_create", "inbox"),
    "get_draft": ("draft_read", "inbox"),
    "update_draft": ("draft_update", "inbox"),
    "delete_draft": ("draft_delete", "inbox"),
    "send_draft": ("draft_send", "inbox"),
    "list_scheduled": ("message_read", "inbox"),
    "get_scheduled": ("message_read", "inbox"),
    "cancel_scheduled": ("message_send", "inbox"),
    "list_messages": ("message_read", "inbox"),
    "search_messages": ("message_read", "inbox"),
    "send_message": ("message_send", "inbox"),
    "get_message": ("message_read", "inbox"),
    "update_message": ("message_update", "inbox"),
    "delete_message": ("message_delete", "inbox"),
    "reply_message": ("message_reply", "inbox"),
    "forward_message": ("message_reply", "inbox"),
    "get_raw_message": ("message_read", "inbox"),
    "get_attachment": ("message_read", "inbox"),
    "list_threads": ("message_read", "inbox"),
    "search_threads": ("message_read", "inbox"),
    "get_thread": ("message_read", "inbox"),
    "update_thread": ("message_update", "inbox"),
    "delete_thread": ("message_delete", "inbox"),
    "list_all_threads": ("message_read", "none"),
    "search_all_threads": ("message_read", "none"),
    "get_any_thread": ("message_read", "thread"),
    "get_guard_policy": ("guard_read", "none"),
    "update_guard_policy": ("guard_update", "none"),
    "list_guard_holds": ("guard_read", "none"),
    "get_guard_hold": ("guard_read", "hold"),
    "approve_guard_hold": ("guard_update", "hold"),
    "reject_guard_hold": ("guard_update", "hold"),
}

ROUTES: tuple[tuple[str, str, str], ...] = (
    ("GET", "organizations", "get_organization"),
    ("GET", "inboxes", "list_inboxes"),
    ("POST", "inboxes", "create_inbox"),
    ("GET", "inboxes/search", "search_inboxes"),
    ("GET", "inboxes/{inbox_id}", "get_inbox"),
    ("PATCH", "inboxes/{inbox_id}", "update_inbox"),
    ("DELETE", "inboxes/{inbox_id}", "delete_inbox"),
    ("POST", "inboxes/{inbox_id}/aliases", "add_alias"),
    ("DELETE", "inboxes/{inbox_id}/aliases/{address}", "remove_alias"),
    ("GET", "api-keys", "list_api_keys"),
    ("POST", "api-keys", "create_api_key"),
    ("GET", "api-keys/{key_id}", "get_api_key"),
    ("PATCH", "api-keys/{key_id}", "update_api_key"),
    ("DELETE", "api-keys/{key_id}", "revoke_api_key"),
    ("GET", "lists/{direction}/{type}", "list_org_entries"),
    ("POST", "lists/{direction}/{type}", "add_org_entry"),
    ("GET", "lists/{direction}/{type}/{entry}", "get_org_entry"),
    ("DELETE", "lists/{direction}/{type}/{entry}", "remove_org_entry"),
    ("GET", "inboxes/{inbox_id}/lists/{direction}/{type}", "list_inbox_entries"),
    ("POST", "inboxes/{inbox_id}/lists/{direction}/{type}", "add_inbox_entry"),
    ("GET", "inboxes/{inbox_id}/lists/{direction}/{type}/{entry}", "get_inbox_entry"),
    ("DELETE", "inboxes/{inbox_id}/lists/{direction}/{type}/{entry}", "remove_inbox_entry"),
    ("GET", "webhooks", "list_webhooks"),
    ("POST", "webhooks", "create_webhook"),
    ("GET", "webhooks/{webhook_id}", "get_webhook"),
    ("PATCH", "webhooks/{webhook_id}", "update_webhook"),
    ("DELETE", "webhooks/{webhook_id}", "delete_webhook"),
    ("GET", "webhooks/{webhook_id}/deliveries", "list_webhook_deliveries"),
    ("POST", "webhooks/{webhook_id}/test", "test_webhook"),
    ("GET", "events", "list_events"),
    ("GET", "security/events", "list_security_events"),
    ("GET", "inboxes/{inbox_id}/security/events", "list_inbox_security_events"),
    ("GET", "inboxes/{inbox_id}/messages/{message_id}/security", "get_security_verdict"),
    ("POST", "inboxes/{inbox_id}/messages/{message_id}/security/release", "release_message"),
    ("POST", "inboxes/{inbox_id}/messages/{message_id}/security/feedback", "submit_security_feedback"),
    ("GET", "guard/policy", "get_guard_policy"),
    ("PATCH", "guard/policy", "update_guard_policy"),
    ("GET", "guard/holds", "list_guard_holds"),
    ("GET", "guard/holds/{hold_id}", "get_guard_hold"),
    ("POST", "guard/holds/{hold_id}/approve", "approve_guard_hold"),
    ("POST", "guard/holds/{hold_id}/reject", "reject_guard_hold"),
    ("GET", "inboxes/{inbox_id}/drafts", "list_drafts"),
    ("POST", "inboxes/{inbox_id}/drafts", "create_draft"),
    ("GET", "inboxes/{inbox_id}/drafts/{draft_id}", "get_draft"),
    ("PATCH", "inboxes/{inbox_id}/drafts/{draft_id}", "update_draft"),
    ("DELETE", "inboxes/{inbox_id}/drafts/{draft_id}", "delete_draft"),
    ("POST", "inboxes/{inbox_id}/drafts/{draft_id}/send", "send_draft"),
    ("GET", "inboxes/{inbox_id}/scheduled", "list_scheduled"),
    ("GET", "inboxes/{inbox_id}/scheduled/{schedule_id}", "get_scheduled"),
    ("DELETE", "inboxes/{inbox_id}/scheduled/{schedule_id}", "cancel_scheduled"),
    ("GET", "inboxes/{inbox_id}/messages", "list_messages"),
    ("GET", "inboxes/{inbox_id}/messages/search", "search_messages"),
    ("POST", "inboxes/{inbox_id}/messages/send", "send_message"),
    ("GET", "inboxes/{inbox_id}/messages/{message_id}", "get_message"),
    ("PATCH", "inboxes/{inbox_id}/messages/{message_id}", "update_message"),
    ("DELETE", "inboxes/{inbox_id}/messages/{message_id}", "delete_message"),
    ("POST", "inboxes/{inbox_id}/messages/{message_id}/reply", "reply_message"),
    ("POST", "inboxes/{inbox_id}/messages/{message_id}/forward", "forward_message"),
    ("GET", "inboxes/{inbox_id}/messages/{message_id}/raw", "get_raw_message"),
    ("GET", "inboxes/{inbox_id}/messages/{message_id}/attachments/{attachment_id}", "get_attachment"),
    ("GET", "inboxes/{inbox_id}/threads", "list_threads"),
    ("GET", "inboxes/{inbox_id}/threads/search", "search_threads"),
    ("GET", "inboxes/{inbox_id}/threads/{thread_id}", "get_thread"),
    ("PATCH", "inboxes/{inbox_id}/threads/{thread_id}", "update_thread"),
    ("DELETE", "inboxes/{inbox_id}/threads/{thread_id}", "delete_thread"),
    ("GET", "threads", "list_all_threads"),
    ("GET", "threads/search", "search_all_threads"),
    ("GET", "threads/{thread_id}", "get_any_thread"),
)
