"""Outbound "new mail" webhook: POST a JSON event when local mail is created.

The store calls :func:`notify_new_mail` after it commits a new message (a new
thread in INBOX, or a reply appended to an existing thread). Delivery runs on a
daemon thread, so a slow, broken or missing endpoint can never block or fail
``compose``: every failure is logged, never raised into the store.

Configuration (environment, read when the event is enqueued):

``INBOX_NEW_MAIL_WEBHOOK``
    One URL or a comma-separated list of URLs. Unset/empty disables the feature
    (no threads, no requests, zero behaviour change).
``INBOX_WEBHOOK_SECRET``
    Optional HMAC-SHA256 key. When set, each request carries
    ``X-Machine-Mail-Signature: sha256=<hex>`` over the exact raw body, so the
    receiver can verify the payload was sent by this server.
``INBOX_WEBHOOK_TIMEOUT``
    Per-attempt socket timeout in seconds (default 5).
``INBOX_WEBHOOK_RETRIES``
    Retries after the first attempt (default 2, i.e. up to 3 attempts) with a
    small backoff (0.2 s, 0.5 s, ...).

Payload::

    {"event": "new_mail" | "new_reply",
     "thread_id", "message_id", "from", "to", "subject",
     "snippet" (first 200 chars of the body), "created_at", "folder"}

Headers: ``Content-Type: application/json``, ``User-Agent:
machine-mail-webhook/1``, ``X-Machine-Mail-Event``, ``X-Machine-Mail-Delivery``
(a fresh UUID per dispatch) and, with a secret, ``X-Machine-Mail-Signature``.

Dedupe: one message id is dispatched at most once per process. Delivery is
fire-and-forget with no persistent queue, so an event that fails every retry is
logged and lost (the mail itself is already committed and stays in the inbox).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

LOG = logging.getLogger("inbox.notify")

WEBHOOK_ENV = "INBOX_NEW_MAIL_WEBHOOK"
SECRET_ENV = "INBOX_WEBHOOK_SECRET"
TIMEOUT_ENV = "INBOX_WEBHOOK_TIMEOUT"
RETRIES_ENV = "INBOX_WEBHOOK_RETRIES"

DEFAULT_TIMEOUT = 5.0
DEFAULT_RETRIES = 2
#: Sleep between attempts; the last value repeats for any further retry.
BACKOFF = (0.2, 0.5, 1.0, 2.0)
USER_AGENT = "machine-mail-webhook/1"
#: Message ids already dispatched in this process (each is notified once).
SEEN_LIMIT = 4096

_LOCK = threading.Lock()
_THREADS: list[threading.Thread] = []
_SEEN: dict[str, None] = {}


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------
def webhook_urls() -> list[str]:
    """Configured HTTP(S) endpoints; empty when the feature is disabled."""
    raw = (os.environ.get(WEBHOOK_ENV) or "").strip()
    if not raw:
        return []
    urls: list[str] = []
    for part in raw.split(","):
        url = part.strip()
        if not url or not url.lower().startswith(("http://", "https://")):
            continue
        if url not in urls:
            urls.append(url)
    return urls


def _env_float(name: str, default: float) -> float:
    try:
        value = float((os.environ.get(name) or "").strip())
    except ValueError:
        return default
    return value if value > 0 else default


def _env_int(name: str, default: int) -> int:
    try:
        value = int((os.environ.get(name) or "").strip())
    except ValueError:
        return default
    return value if value >= 0 else default


# ---------------------------------------------------------------------------
# signing
# ---------------------------------------------------------------------------
def sign_body(body: bytes, secret: str) -> str:
    """``sha256=<hex hmac>`` header value for a raw request body."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(body: bytes, signature: str, secret: str) -> bool:
    """Constant-time check of a received ``X-Machine-Mail-Signature``."""
    if not secret or not signature:
        return False
    expected = sign_body(body, secret)
    return hmac.compare_digest(expected, signature.strip())


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------
def build_payload(
    *,
    event: str,
    thread_id: str,
    message_id: str,
    from_addr: str,
    to_addr: str,
    subject: str,
    body: str,
    created_at: int,
    folder: str,
) -> dict[str, Any]:
    """The JSON document POSTed to every configured endpoint."""
    return {
        "event": event,
        "thread_id": str(thread_id or ""),
        "message_id": str(message_id or ""),
        "from": str(from_addr or ""),
        "to": str(to_addr or ""),
        "subject": str(subject or ""),
        "snippet": str(body or "")[:200],
        "created_at": int(created_at or 0),
        "folder": str(folder or "inbox"),
    }


def notify_new_mail(
    *,
    event: str,
    thread_id: str,
    message_id: str,
    from_addr: str,
    to_addr: str,
    subject: str,
    body: str,
    created_at: int,
    folder: str,
) -> bool:
    """Enqueue one webhook delivery; return True when a dispatch was started.

    Never raises: the caller (``InboxStore.compose``) must not fail because a
    webhook is misconfigured. A disabled feature and a duplicate message id
    both return False without doing any I/O.
    """
    try:
        urls = webhook_urls()
        if not urls:
            return False
        key = str(message_id or "")
        with _LOCK:
            if key:
                if key in _SEEN:
                    return False
                _SEEN[key] = None
                while len(_SEEN) > SEEN_LIMIT:
                    _SEEN.pop(next(iter(_SEEN)))
        payload = build_payload(
            event=event,
            thread_id=thread_id,
            message_id=message_id,
            from_addr=from_addr,
            to_addr=to_addr,
            subject=subject,
            body=body,
            created_at=created_at,
            folder=folder,
        )
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "X-Machine-Mail-Event": str(event),
            "X-Machine-Mail-Delivery": str(uuid.uuid4()),
        }
        secret = (os.environ.get(SECRET_ENV) or "").strip()
        if secret:
            headers["X-Machine-Mail-Signature"] = sign_body(raw, secret)
        timeout = _env_float(TIMEOUT_ENV, DEFAULT_TIMEOUT)
        retries = _env_int(RETRIES_ENV, DEFAULT_RETRIES)
        thread = threading.Thread(
            target=_guarded_deliver,
            args=(urls, raw, headers, timeout, retries),
            name=f"inbox-webhook-{thread_id or 'mail'}",
            daemon=True,
        )
        with _LOCK:
            _THREADS.append(thread)
        thread.start()
        return True
    except Exception:  # pragma: no cover - defensive: compose must never fail here
        LOG.exception("new-mail webhook could not be enqueued")
        return False


def wait_pending(timeout: float = 2.0) -> int:
    """Join outstanding deliveries (test/CLI helper); returns threads awaited."""
    deadline = time.monotonic() + max(0.0, float(timeout))
    with _LOCK:
        threads = list(_THREADS)
    for thread in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(remaining)
    with _LOCK:
        _THREADS[:] = [t for t in _THREADS if t.is_alive()]
        return len(threads)


def reset() -> None:
    """Forget dispatched ids and finished threads (tests, long-lived processes)."""
    with _LOCK:
        _SEEN.clear()
        _THREADS[:] = [t for t in _THREADS if t.is_alive()]


# ---------------------------------------------------------------------------
# delivery (background thread)
# ---------------------------------------------------------------------------
def _guarded_deliver(
    urls: list[str], raw: bytes, headers: dict[str, str], timeout: float, retries: int
) -> None:
    try:
        for url in urls:
            deliver(url, raw, headers, timeout, retries)
    except Exception:  # pragma: no cover - a webhook must never kill the thread pool
        LOG.exception("new-mail webhook dispatch failed")


def deliver(
    url: str,
    raw: bytes,
    headers: dict[str, str],
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
) -> bool:
    """POST once, retrying non-2xx/network errors; True on a 2xx response."""
    attempts = max(0, int(retries)) + 1
    for attempt in range(attempts):
        request = urllib.request.Request(url, data=raw, headers=dict(headers), method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = int(getattr(response, "status", 0) or 0)
                if 200 <= status < 300:
                    return True
                LOG.warning("new-mail webhook %s returned HTTP %s", url, status)
        except urllib.error.HTTPError as exc:
            LOG.warning("new-mail webhook %s returned HTTP %s (attempt %d)", url, exc.code, attempt + 1)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            LOG.warning("new-mail webhook %s unreachable (attempt %d): %s", url, attempt + 1, exc)
        if attempt + 1 < attempts:
            time.sleep(BACKOFF[min(attempt, len(BACKOFF) - 1)])
    return False
