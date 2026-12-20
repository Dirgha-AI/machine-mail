"""Read-only JMAP subset (RFC 8620 request/response + RFC 8621 mail objects).

JMAP is the JSON-over-HTTP mail protocol: a client POSTs a request object
``{"using": [...], "methodCalls": [[name, args, callId], ...]}`` to one URL and
gets every result back in one response. This module implements the read side
only, over the same :class:`~inbox.store.InboxStore` that serves the console and
the IMAP gateway, so all three read the exact same state.

Implemented methods::

    Mailbox/get  Email/query  Email/get  Thread/get  Identity/get

Object model mapping
--------------------
* A JMAP **Mailbox** is one of the seven views the IMAP gateway advertises
  (:data:`~inbox.mailgw.MAILBOXES`); the thread predicate is imported from
  ``mailgw`` rather than re-derived, so the two protocols cannot disagree.
* A JMAP **Email** is one store **message**. Its id is ``e<uid>`` where ``uid``
  is the durable per-message UID the store keeps for IMAP, so an id a client
  saw over JMAP points at the same message it would see over IMAP.
* A JMAP **Thread** is one store **thread**; JMAP Threads group messages the
  way this product already groups a conversation (``th-001`` ...).

Everything is read-only: no ``Email/set``, no ``Email/import``, no uploads and
no state changes. Policy fields (``myRights``) say so explicitly.
"""
from __future__ import annotations

import datetime as _dt
from email.utils import parseaddr
from functools import cmp_to_key
from typing import Any, NamedTuple

from .mailgw import _imap_list, _mailbox_matches, _thread_folder

#: The one JMAP account this server exposes (the operator's inbox).
ACCOUNT_ID = "mm"
#: The local address served by the demo deployment.
USERNAME = "laptop@dirgha.mail"

CORE_CAPABILITY = "urn:ietf:params:jmap:core"
MAIL_CAPABILITY = "urn:ietf:params:jmap:mail"
SUPPORTED_CAPABILITIES = frozenset({CORE_CAPABILITY, MAIL_CAPABILITY})

NOT_REQUEST = "urn:ietf:params:jmap:error:notRequest"

#: Default and maximum page size for Email/query.
DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 200
#: Longest preview string in an Email object (RFC 8621 asks for a short one).
PREVIEW_CHARS = 120

#: Read-only rights: this server exposes no Email/set, so nothing is writable.
_MY_RIGHTS: dict[str, bool] = {
    "mayReadItems": True,
    "mayAddItems": False,
    "mayRemoveItems": False,
    "maySetSeen": False,
    "maySetKeywords": False,
    "mayCreateChild": False,
    "mayRename": False,
    "maySubmit": False,
    "mayDelete": False,
}

#: Keywords an Email/query ``hasKeyword`` filter may ask about.
_KNOWN_KEYWORDS = ("$seen", "$answered", "$flagged", "$draft", "$deleted")


class _MailboxSpec(NamedTuple):
    """A JMAP Mailbox: stable id, display name, RFC 6154 role and IMAP view."""

    id: str
    name: str
    role: str | None
    sort_order: int
    view: str  # canonical name in inbox.mailgw.MAILBOXES


#: The seven mailbox views, in the order clients discover them.
_MAILBOX_SPECS: tuple[_MailboxSpec, ...] = (
    _MailboxSpec("inbox", "Inbox", "inbox", 0, "INBOX"),
    _MailboxSpec("sent", "Sent", "sent", 1, "Sent"),
    _MailboxSpec("drafts", "Drafts", "drafts", 2, "Drafts"),
    _MailboxSpec("trash", "Trash", "trash", 3, "Trash"),
    _MailboxSpec("archive", "Archive", "archive", 4, "Archive"),
    _MailboxSpec("priority", "Priority", None, 5, "Priority"),
    _MailboxSpec("quarantine", "Quarantine", None, 6, "Quarantine"),
)

_MAILBOX_BY_ID: dict[str, _MailboxSpec] = {spec.id: spec for spec in _MAILBOX_SPECS}
_MAILBOX_BY_NAME: dict[str, _MailboxSpec] = {spec.view.lower(): spec for spec in _MAILBOX_SPECS}

#: Mailbox ids in discovery order.
MAILBOX_IDS: tuple[str, ...] = tuple(spec.id for spec in _MAILBOX_SPECS)


class JmapMethodError(Exception):
    """A per-method failure: reported as ``["error", {"type": ...}, callId]``."""

    def __init__(self, type_: str, detail: str = "") -> None:
        super().__init__(detail or type_)
        self.type = type_
        self.detail = detail


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _not_request(detail: str) -> dict[str, Any]:
    """Request-level error body (HTTP 400), per RFC 8620 section 3.6.2."""
    return {"type": NOT_REQUEST, "status": 400, "detail": detail}


def _iso(ts: Any) -> str:
    """ISO 8601 UTC timestamp from a UNIX epoch value (RFC 3339 form)."""
    try:
        seconds = int(ts)
    except (TypeError, ValueError):
        seconds = 0
    return _dt.datetime.fromtimestamp(seconds, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_date(value: Any) -> int | None:
    """Parse an ISO 8601 date/time string to epoch seconds (None if unparsable)."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return int(parsed.timestamp())


def _received_ts(thread: dict[str, Any], message: dict[str, Any]) -> int:
    """Epoch timestamp of a message (message time, else thread time)."""
    for raw in (message.get("created_at"), thread.get("created_at")):
        try:
            return int(raw)
        except (TypeError, ValueError):
            continue
    return 0


def _message_uid(message: dict[str, Any]) -> int:
    try:
        return int(message.get("uid") or 0)
    except (TypeError, ValueError):
        return 0


def email_id(uid: int) -> str:
    """Stable JMAP Email id for a durable message UID."""
    return f"e{int(uid)}"


def _parse_email_id(raw: Any) -> int | None:
    """Inverse of :func:`email_id` (None for anything that is not an id)."""
    text = str(raw if raw is not None else "").strip()
    if not text or text[0].lower() != "e":
        return None
    rest = text[1:]
    if not rest.isdigit() or int(rest) <= 0:
        return None
    return int(rest)


def _resolve_mailbox(value: Any) -> _MailboxSpec | None:
    """Resolve a mailbox id (``"inbox"``) or an IMAP name (``"INBOX"``)."""
    if value is None:
        return None
    key = str(value).strip().lower()
    return _MAILBOX_BY_ID.get(key) or _MAILBOX_BY_NAME.get(key)


def _keywords(thread: dict[str, Any], message: dict[str, Any]) -> dict[str, bool]:
    """JMAP keywords for a message, following the same rules as IMAP flags."""
    flags = message.get("flags") or {}
    return {
        "$seen": bool(flags.get("seen")),
        "$answered": bool(flags.get("answered")),
        "$flagged": bool(flags.get("flagged")) or bool(thread.get("starred")),
        "$draft": _thread_folder(thread) == "drafts",
        "$deleted": bool(flags.get("deleted")) or bool(thread.get("deleted")),
    }


def _addresses(raw: Any) -> list[dict[str, str | None]]:
    """Parse an address header into JMAP ``[{name, email}]`` entries."""
    text = str(raw or "").strip()
    if not text:
        return []
    parts = [part.strip() for part in text.replace(";", ",").split(",")]
    out: list[dict[str, str | None]] = []
    for part in parts:
        if not part:
            continue
        name, address = parseaddr(part)
        out.append({"name": name or None, "email": address or part})
    return out


def _entries(store: Any, spec: _MailboxSpec | None = None) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """``(thread, message)`` pairs in a mailbox view, or across the whole store.

    Messages keep the durable UID order when a mailbox is given (IMAP order);
    an unfiltered listing returns them in thread order.
    """
    if spec is not None:
        return [(entry["thread"], entry["msg"]) for entry in _imap_list(store, spec.view)]
    store.ensure_uids()
    out: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for thread in list(store.threads):
        for message in thread.get("messages") or []:
            if isinstance(message, dict):
                out.append((thread, message))
    return out


# ---------------------------------------------------------------------------
# Session resource (GET /.well-known/jmap)
# ---------------------------------------------------------------------------
def session_state(store: Any) -> str:
    """Short opaque state string: thread count plus the next message UID."""
    store.ensure_uids()
    return f"{len(list(store.threads))}:{store.uidnext()}"


def session_resource(store: Any) -> dict[str, Any]:
    """The JMAP session object advertising the read-only subset."""
    return {
        "capabilities": {
            CORE_CAPABILITY: {
                "maxSizeUpload": 8388608,
                "maxConcurrentUpload": 1,
                "maxSizeRequest": 1000000,
                "maxConcurrentRequests": 1,
                "maxCallsInRequest": 16,
                "maxObjectsInGet": 100,
                "maxObjectsInSet": 0,
                "collationAlgorithms": [],
            },
            MAIL_CAPABILITY: {},
        },
        "accounts": {
            ACCOUNT_ID: {
                "name": USERNAME,
                "isPersonal": True,
                "isReadOnly": True,
                "accountCapabilities": {CORE_CAPABILITY: {}, MAIL_CAPABILITY: {}},
            }
        },
        "primaryAccounts": {CORE_CAPABILITY: ACCOUNT_ID, MAIL_CAPABILITY: ACCOUNT_ID},
        "username": USERNAME,
        "apiUrl": "/jmap",
        "downloadUrl": "/api/attach/{blobId}",
        "uploadUrl": "/jmap/upload",
        "eventSourceUrl": "/api/events",
        "state": session_state(store),
    }


# ---------------------------------------------------------------------------
# Mailbox/get
# ---------------------------------------------------------------------------
def _mailbox_object(store: Any, spec: _MailboxSpec) -> dict[str, Any]:
    """One Mailbox object with live counts over the matching messages."""
    entries = _imap_list(store, spec.view)
    threads: set[str] = set()
    unread_threads: set[str] = set()
    unread = 0
    for entry in entries:
        thread_id = str(entry["thread"].get("id"))
        threads.add(thread_id)
        if not (entry["msg"].get("flags") or {}).get("seen"):
            unread += 1
            unread_threads.add(thread_id)
    return {
        "id": spec.id,
        "name": spec.name,
        "parentId": None,
        "role": spec.role,
        "sortOrder": spec.sort_order,
        "totalEmails": len(entries),
        "unreadEmails": unread,
        "totalThreads": len(threads),
        "unreadThreads": len(unread_threads),
        "myRights": dict(_MY_RIGHTS),
        "isSubscribed": True,
    }


def mailbox_get(store: Any, args: dict[str, Any]) -> dict[str, Any]:
    """Mailbox/get: all seven views, or the requested ones."""
    wanted = args.get("ids")
    not_found: list[str] = []
    if wanted is None:
        chosen = list(_MAILBOX_SPECS)
    else:
        if not isinstance(wanted, list):
            raise JmapMethodError("invalidArguments", "ids must be a list or null")
        chosen = []
        for raw in wanted:
            spec = _resolve_mailbox(raw)
            if spec is None:
                not_found.append(str(raw))
            elif spec not in chosen:
                chosen.append(spec)
    return {
        "accountId": ACCOUNT_ID,
        "state": session_state(store),
        "list": [_mailbox_object(store, spec) for spec in chosen],
        "notFound": not_found,
    }


# ---------------------------------------------------------------------------
# Email/query
# ---------------------------------------------------------------------------
def _matches(thread: dict[str, Any], message: dict[str, Any], cond: dict[str, Any]) -> bool:
    """Apply one JMAP filterCondition (fields are ANDed)."""
    text = cond.get("text")
    if text is not None:
        needle = str(text).strip().lower()
        if needle:
            haystack = " ".join(
                [
                    str(thread.get("subject") or ""),
                    str(message.get("from") or thread.get("from") or ""),
                    str(message.get("human_markdown") or ""),
                ]
            ).lower()
            if needle not in haystack:
                return False
    sender = cond.get("from")
    if sender is not None:
        needle = str(sender).strip().lower()
        if needle and needle not in str(message.get("from") or thread.get("from") or "").lower():
            return False
    subject = cond.get("subject")
    if subject is not None:
        needle = str(subject).strip().lower()
        if needle and needle not in str(thread.get("subject") or "").lower():
            return False
    has_keyword = cond.get("hasKeyword")
    if has_keyword is not None:
        wanted = has_keyword if isinstance(has_keyword, list) else [has_keyword]
        keywords = _keywords(thread, message)
        for raw in wanted:
            name = str(raw)
            if name not in _KNOWN_KEYWORDS:
                raise JmapMethodError("invalidArguments", f"unknown keyword: {name}")
            if not keywords.get(name):
                return False
    before = cond.get("before")
    if before is not None:
        limit = _parse_iso_date(before)
        if limit is None:
            raise JmapMethodError("invalidArguments", "before must be an ISO 8601 date")
        if not _received_ts(thread, message) < limit:
            return False
    after = cond.get("after")
    if after is not None:
        floor = _parse_iso_date(after)
        if floor is None:
            raise JmapMethodError("invalidArguments", "after must be an ISO 8601 date")
        if not _received_ts(thread, message) > floor:
            return False
    return True


def _sort_entries(
    entries: list[tuple[dict[str, Any], dict[str, Any]]], sort: Any
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Sort query results by the requested comparators (stable, multi-key)."""
    if sort is None:
        comparators: list[tuple[str, bool]] = [("receivedAt", False)]
    else:
        if not isinstance(sort, list) or not sort:
            raise JmapMethodError("invalidArguments", "sort must be a non-empty list")
        comparators = []
        for raw in sort:
            if not isinstance(raw, dict):
                raise JmapMethodError("invalidArguments", "sort entries must be objects")
            prop = str(raw.get("property") or "")
            if prop not in ("receivedAt", "sentAt", "subject", "id"):
                raise JmapMethodError("unsupportedSort", f"cannot sort by {prop!r}")
            comparators.append((prop, bool(raw.get("isAscending", True))))

    def value(entry: tuple[dict[str, Any], dict[str, Any]], prop: str) -> Any:
        thread, message = entry
        if prop in ("receivedAt", "sentAt"):
            return _received_ts(thread, message)
        if prop == "subject":
            return str(thread.get("subject") or "").lower()
        return _message_uid(message)

    def compare(left: tuple[dict[str, Any], dict[str, Any]],
                right: tuple[dict[str, Any], dict[str, Any]]) -> int:
        for prop, ascending in comparators:
            a, b = value(left, prop), value(right, prop)
            if a == b:
                continue
            outcome = -1 if a < b else 1
            return outcome if ascending else -outcome
        # Deterministic tie-break: newest durable UID first.
        return _message_uid(right[1]) - _message_uid(left[1])

    return sorted(entries, key=cmp_to_key(compare))


def email_query(store: Any, args: dict[str, Any]) -> dict[str, Any]:
    """Email/query: filter, sort and page over messages (read-only)."""
    cond = args.get("filter")
    if cond is None:
        cond = {}
    if not isinstance(cond, dict):
        raise JmapMethodError("invalidArguments", "filter must be an object")
    allowed = {"inMailbox", "text", "from", "subject", "hasKeyword", "before", "after"}
    unknown = sorted(set(cond) - allowed)
    if unknown:
        raise JmapMethodError("invalidArguments", f"unsupported filter condition: {unknown[0]}")

    spec: _MailboxSpec | None = None
    if cond.get("inMailbox") is not None:
        spec = _resolve_mailbox(cond["inMailbox"])
        if spec is None:
            raise JmapMethodError("invalidArguments", f"unknown mailbox: {cond['inMailbox']}")

    entries = _entries(store, spec)
    if cond:
        entries = [entry for entry in entries if _matches(entry[0], entry[1], cond)]
    entries = _sort_entries(entries, args.get("sort"))

    position = args.get("position", 0)
    if position is None:
        position = 0
    if not isinstance(position, int) or isinstance(position, bool) or position < 0:
        raise JmapMethodError("invalidArguments", "position must be a non-negative integer")
    limit = args.get("limit", DEFAULT_QUERY_LIMIT)
    if limit is None:
        limit = DEFAULT_QUERY_LIMIT
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise JmapMethodError("invalidArguments", "limit must be a positive integer")
    limit = min(limit, MAX_QUERY_LIMIT)

    page = entries[position:position + limit]
    return {
        "accountId": ACCOUNT_ID,
        "queryState": session_state(store),
        "canCalculateChanges": False,
        "position": position,
        "total": len(entries),
        "ids": [email_id(_message_uid(message)) for _thread, message in page],
    }


# ---------------------------------------------------------------------------
# Email/get
# ---------------------------------------------------------------------------
def _email_object(thread: dict[str, Any], message: dict[str, Any], uid: int) -> dict[str, Any]:
    """The full JMAP Email object for one store message."""
    body = str(message.get("human_markdown") or "")
    subject = str(thread.get("subject") or "")
    mailbox_ids = {
        spec.id: True for spec in _MAILBOX_SPECS if _mailbox_matches(spec.view, thread)
    }
    attachments = [
        {
            "blobId": meta.get("hash"),
            "name": meta.get("filename"),
            "type": meta.get("mime"),
            "size": meta.get("size"),
        }
        for meta in (message.get("attachments") or [])
        if isinstance(meta, dict)
    ]
    received = _received_ts(thread, message)
    return {
        "id": email_id(uid),
        "blobId": f"b{uid}",
        "threadId": thread.get("id"),
        "mailboxIds": mailbox_ids,
        "keywords": _keywords(thread, message),
        "size": len(body.encode("utf-8")) + len(subject.encode("utf-8")),
        "receivedAt": _iso(received),
        "sentAt": _iso(received),
        "from": _addresses(message.get("from") or thread.get("from")),
        "to": _addresses(message.get("to") or thread.get("to")),
        "subject": subject,
        "preview": body[:PREVIEW_CHARS],
        "hasAttachment": bool(attachments),
        "textBody": [{"partId": "1", "type": "text/plain"}],
        "htmlBody": [],
        "bodyValues": {
            "1": {"value": body, "isEncodingProblem": False, "isTruncated": False}
        },
        "attachments": attachments,
    }


def email_get(store: Any, args: dict[str, Any]) -> dict[str, Any]:
    """Email/get: messages addressed by ``e<uid>`` ids."""
    ids = args.get("ids")
    if not isinstance(ids, list):
        raise JmapMethodError("invalidArguments", "ids must be a list")
    properties = args.get("properties")
    if properties is not None and not isinstance(properties, list):
        raise JmapMethodError("invalidArguments", "properties must be a list or null")

    by_uid: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
    for thread, message in _entries(store):
        uid = _message_uid(message)
        if uid > 0:
            by_uid[uid] = (thread, message)

    objects: list[dict[str, Any]] = []
    not_found: list[str] = []
    for raw in ids:
        uid = _parse_email_id(raw)
        entry = by_uid.get(uid) if uid is not None else None
        if entry is None:
            not_found.append(str(raw))
            continue
        obj = _email_object(entry[0], entry[1], uid)
        if properties is not None:
            keep = {"id"} | {str(p) for p in properties}
            obj = {key: value for key, value in obj.items() if key in keep}
        objects.append(obj)
    return {
        "accountId": ACCOUNT_ID,
        "state": session_state(store),
        "list": objects,
        "notFound": not_found,
    }


# ---------------------------------------------------------------------------
# Thread/get and Identity/get
# ---------------------------------------------------------------------------
def thread_get(store: Any, args: dict[str, Any]) -> dict[str, Any]:
    """Thread/get: thread id -> the Email ids it contains."""
    ids = args.get("ids")
    if not isinstance(ids, list):
        raise JmapMethodError("invalidArguments", "ids must be a list")
    by_thread: dict[str, list[int]] = {}
    for thread, message in _entries(store):
        uid = _message_uid(message)
        if uid > 0:
            by_thread.setdefault(str(thread.get("id")), []).append(uid)
    objects: list[dict[str, Any]] = []
    not_found: list[str] = []
    for raw in ids:
        thread_id = str(raw)
        uids = by_thread.get(thread_id)
        if uids is None:
            not_found.append(thread_id)
            continue
        objects.append({"id": thread_id, "emailIds": [email_id(uid) for uid in sorted(uids)]})
    return {
        "accountId": ACCOUNT_ID,
        "state": session_state(store),
        "list": objects,
        "notFound": not_found,
    }


def identity_get(store: Any, args: dict[str, Any]) -> dict[str, Any]:
    """Identity/get: the single operator identity this account sends as."""
    identity = {
        "id": USERNAME,
        "name": "",
        "emailAddresses": [{"email": USERNAME}],
        "replyTo": None,
        "bcc": None,
        "textSignature": "",
        "htmlSignature": "",
    }
    wanted = args.get("ids")
    not_found: list[str] = []
    if wanted is None:
        objects = [identity]
    else:
        if not isinstance(wanted, list):
            raise JmapMethodError("invalidArguments", "ids must be a list or null")
        objects = [identity for raw in wanted if str(raw) == USERNAME]
        not_found = [str(raw) for raw in wanted if str(raw) != USERNAME]
    return {
        "accountId": ACCOUNT_ID,
        "state": session_state(store),
        "list": objects,
        "notFound": not_found,
    }


_METHODS = {
    "Mailbox/get": mailbox_get,
    "Email/query": email_query,
    "Email/get": email_get,
    "Thread/get": thread_get,
    "Identity/get": identity_get,
}


# ---------------------------------------------------------------------------
# Request handling (POST /jmap)
# ---------------------------------------------------------------------------
def handle_jmap_request(store: Any, body: Any) -> tuple[int, dict[str, Any]]:
    """Handle one JMAP request; returns ``(http_status, json_payload)``.

    A malformed request is an HTTP 400 ``notRequest`` error; per-method
    failures are reported inside ``methodResponses`` and leave the HTTP status
    at 200, as RFC 8620 requires.
    """
    if not isinstance(body, dict):
        return 400, _not_request("request body must be a JSON object")
    calls = body.get("methodCalls")
    using = body.get("using", [])
    if not isinstance(calls, list):
        return 400, _not_request("methodCalls must be a list")
    if not isinstance(using, list):
        return 400, _not_request("using must be a list")

    bad_capabilities = sorted(str(cap) for cap in using if str(cap) not in SUPPORTED_CAPABILITIES)

    responses: list[list[Any]] = []
    for call in calls:
        if not isinstance(call, list) or len(call) != 3:
            return 400, _not_request("each method call must be [name, arguments, callId]")
        name, args, call_id = call
        well_formed = (
            isinstance(name, str)
            and (args is None or isinstance(args, dict))
            and isinstance(call_id, str)
        )
        if not well_formed:
            return 400, _not_request("each method call must be [string, object|null, string]")
        arguments = args or {}
        if bad_capabilities:
            responses.append(["error", {"type": "unknownCapability"}, call_id])
            continue
        account = arguments.get("accountId")
        if account is not None and account != ACCOUNT_ID:
            responses.append(["error", {"type": "accountNotFound"}, call_id])
            continue
        handler = _METHODS.get(name)
        if handler is None:
            responses.append(["error", {"type": "unknownMethod"}, call_id])
            continue
        try:
            result = handler(store, arguments)
        except JmapMethodError as exc:
            error: dict[str, Any] = {"type": exc.type}
            if exc.detail:
                error["description"] = exc.detail
            responses.append(["error", error, call_id])
            continue
        responses.append([name, result, call_id])

    return 200, {"methodResponses": responses, "sessionState": session_state(store)}
