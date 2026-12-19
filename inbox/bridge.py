"""Bridge between Machine Mail (MIMP) envelopes and Inbox threads.

Accepts the dict shape produced by postboxd's `build_and_wrap_nip59` (rumor
with tags: from, from_did, to, subject, intent, p256_sig; content JSON with
human_markdown, typed_intent) and maps it to an Inbox message. No import of
postboxd is required, so Inbox runs standalone; when a postboxd daemon is
running, `fetch_from_postboxd` can pull its loopback API state.
"""
from __future__ import annotations

import json
import urllib.request
from typing import Any


def _tag(tags: list[list[str]], name: str, default: str = "") -> str:
    for t in tags:
        if len(t) >= 2 and t[0] == name:
            return t[1]
    return default


def from_mimp_rumor(rumor: dict[str, Any], *, trust: str = "UNVERIFIED_LEGACY", trust_score: int = 350) -> dict[str, Any]:
    """Map a MIMP rumor dict to an Inbox message dict."""
    tags = rumor.get("tags") or []
    content_raw = rumor.get("content", "{}")
    try:
        content = json.loads(content_raw) if isinstance(content_raw, str) else dict(content_raw)
    except (json.JSONDecodeError, TypeError):
        content = {}
    return {
        "id": str(rumor.get("id", "")),
        "from": _tag(tags, "from"),
        "from_did": _tag(tags, "from_did"),
        "trust": trust,
        "trust_score": trust_score,
        "intent": _tag(tags, "intent"),
        "human_markdown": content.get("human_markdown", ""),
        "typed_intent": content.get("typed_intent") or {},
        "postage": None,
        "capability": _tag(tags, "intent"),
        "created_at": int(rumor.get("created_at", 0)),
    }


def fetch_from_postboxd(base_url: str = "http://127.0.0.1:8080", timeout: float = 2.0) -> dict[str, Any] | None:
    """Try to read status from a running postboxd daemon; None when unreachable."""
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/api/v1/status", timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
