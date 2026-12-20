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


def _tags(tags: list[list[str]], name: str) -> list[str]:
    return [t[1] for t in tags if len(t) >= 2 and t[0] == name]


def from_mimp_rumor(rumor: dict[str, Any], *, trust: str = "UNVERIFIED_LEGACY", trust_score: int = 350) -> dict[str, Any]:
    """Map a MIMP/NIP-17 rumor dict to an Inbox message dict.

    Supports MIMP kind 1401/1402/1403 (JSON dual-plane content) and NIP-17
    kind 14 chat / kind 15 file rumors (plain-text content + file tags).
    """
    tags = rumor.get("tags") or []
    kind = int(rumor.get("kind", 0) or 0)
    if kind == 14:
        subject = _tag(tags, "subject")
        reply_to = _tag(tags, "e")
        participants = _tags(tags, "p")
        intent = _tag(tags, "intent", "nip17.chat.v1")
        return {
            "id": str(rumor.get("id", "")),
            "from": _tag(tags, "from") or str(rumor.get("pubkey", "")),
            "from_did": _tag(tags, "from_did"),
            "trust": trust,
            "trust_score": trust_score,
            "intent": intent,
            "human_markdown": str(rumor.get("content", "")),
            "typed_intent": {
                "command": intent,
                "args": {
                    "participants": participants,
                    "reply_to": reply_to,
                    "subject": subject,
                },
            },
            "postage": None,
            "capability": intent,
            "created_at": int(rumor.get("created_at", 0)),
            "reply_to": reply_to,
            "subject": subject,
        }
    if kind == 15:
        subject = _tag(tags, "subject")
        reply_to = _tag(tags, "e")
        intent = _tag(tags, "intent", "nip17.file.v1")
        file_args = {
            "url": str(rumor.get("content", "")),
            "file_type": _tag(tags, "file-type"),
            "encryption_algorithm": _tag(tags, "encryption-algorithm"),
            "decryption_key": _tag(tags, "decryption-key"),
            "decryption_nonce": _tag(tags, "decryption-nonce"),
            "x": _tag(tags, "x"),
            "ox": _tag(tags, "ox"),
            "size": _tag(tags, "size"),
            "participants": _tags(tags, "p"),
            "reply_to": reply_to,
            "subject": subject,
        }
        file_type = file_args["file_type"] or "application/octet-stream"
        return {
            "id": str(rumor.get("id", "")),
            "from": _tag(tags, "from") or str(rumor.get("pubkey", "")),
            "from_did": _tag(tags, "from_did"),
            "trust": trust,
            "trust_score": trust_score,
            "intent": intent,
            "human_markdown": f"Encrypted file ({file_type}): {file_args['url']}",
            "typed_intent": {"command": intent, "args": file_args},
            "postage": None,
            "capability": intent,
            "created_at": int(rumor.get("created_at", 0)),
            "reply_to": reply_to,
            "subject": subject,
        }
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
        "reply_to": _tag(tags, "reply") or _tag(tags, "e"),
        "subject": _tag(tags, "subject"),
    }


def fetch_from_postboxd(base_url: str = "http://127.0.0.1:8080", timeout: float = 2.0) -> dict[str, Any] | None:
    """Try to read status from a running postboxd daemon; None when unreachable."""
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/api/v1/status", timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
