"""Content-addressed attachments for Inbox (SHA-256, size-capped, sanitised).

Blobs are stored in memory and, when SQLite persistence is configured, in the
`blobs` table so attachments survive restarts. Nothing is written to the
filesystem under a user-controlled name.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import time
from typing import Any

MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def sanitise_filename(name: str) -> str:
    base = (name or "").replace("\\", "/").split("/")[-1].strip()
    base = _SAFE_NAME.sub("_", base)[:120].strip("._") or "attachment.bin"
    return base


def sanitise_mime(mime: str) -> str:
    m = (mime or "").strip().lower()
    return m if re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", m) else "application/octet-stream"


class AttachmentStore:
    def __init__(self, persistence: Any = None) -> None:
        self._mem: dict[str, dict[str, Any]] = {}
        self.persistence = persistence

    def put_b64(self, filename: str, mime: str, data_b64: str) -> tuple[int, dict[str, Any]]:
        if not isinstance(data_b64, str) or not data_b64:
            return 400, {"error": "data_b64 is required"}
        try:
            data = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            return 400, {"error": "invalid base64 data"}
        return self.put(filename, mime, data)

    def put(self, filename: str, mime: str, data: bytes) -> tuple[int, dict[str, Any]]:
        if not data:
            return 400, {"error": "empty attachment"}
        if len(data) > MAX_ATTACHMENT_BYTES:
            return 413, {"error": f"attachment exceeds {MAX_ATTACHMENT_BYTES} bytes"}
        h = hashlib.sha256(data).hexdigest()
        meta = {
            "hash": h,
            "filename": sanitise_filename(filename),
            "mime": sanitise_mime(mime),
            "size": len(data),
            "created_at": int(time.time()),
        }
        if h not in self._mem:
            self._mem[h] = {**meta, "data": bytes(data)}
            if self.persistence is not None:
                self.persistence.put_blob(h, meta["filename"], meta["mime"], data, meta["created_at"])
        return 200, meta

    def get(self, content_hash: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"[0-9a-f]{64}", content_hash or ""):
            return None
        rec = self._mem.get(content_hash)
        if rec is None and self.persistence is not None:
            rec = self.persistence.get_blob(content_hash)
            if rec is not None:
                self._mem[content_hash] = rec
        return rec

    def meta(self, content_hash: str) -> dict[str, Any] | None:
        rec = self.get(content_hash)
        if rec is None:
            return None
        return {k: rec[k] for k in ("hash", "filename", "mime", "size", "created_at") if k in rec}
