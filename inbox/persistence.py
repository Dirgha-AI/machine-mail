"""SQLite persistence for Inbox (stdlib sqlite3, WAL, snapshot transactions).

Design notes:
- One small database file holds a JSON snapshot of the store (threads, events,
  paid-inbox policies/bids/ledger, avatar memory) under the `kv` table, plus
  content-addressed attachment blobs in `blobs`.
- Every mutation writes the snapshot inside one transaction, so a crash leaves
  either the previous or the new state - never a half-written one.
- Connections are opened with ``check_same_thread=False`` and serialised by a
  lock, because the HTTP server handles requests on worker threads.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1


class SqlitePersistence:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=10.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS blobs ("
            "hash TEXT PRIMARY KEY, filename TEXT NOT NULL, mime TEXT NOT NULL, "
            "size INTEGER NOT NULL, created_at INTEGER NOT NULL, data BLOB NOT NULL)"
        )
        self._conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        self._conn.commit()

    # ---- snapshot ---------------------------------------------------------
    def save_snapshot(self, snapshot: dict[str, Any]) -> None:
        payload = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False)
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO kv(key, value) VALUES ('snapshot', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (payload,),
                )

    def load_snapshot(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = 'snapshot'").fetchone()
        if not row:
            return None
        return json.loads(row[0])

    # ---- generic key/value (app passwords, small settings) ----------------
    def kv_get(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def kv_put(self, key: str, value: str) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO kv(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, value),
                )

    def kv_delete(self, key: str) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute("DELETE FROM kv WHERE key = ?", (key,))

    # ---- attachment blobs -------------------------------------------------
    def put_blob(self, content_hash: str, filename: str, mime: str, data: bytes, created_at: int) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO blobs(hash, filename, mime, size, created_at, data) VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(hash) DO NOTHING",
                    (content_hash, filename, mime, len(data), created_at, sqlite3.Binary(data)),
                )

    def get_blob(self, content_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT hash, filename, mime, size, created_at, data FROM blobs WHERE hash = ?", (content_hash,)
            ).fetchone()
        if not row:
            return None
        return {"hash": row[0], "filename": row[1], "mime": row[2], "size": row[3], "created_at": row[4], "data": bytes(row[5])}

    def blob_meta(self, content_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT hash, filename, mime, size, created_at FROM blobs WHERE hash = ?", (content_hash,)).fetchone()
        if not row:
            return None
        return {"hash": row[0], "filename": row[1], "mime": row[2], "size": row[3], "created_at": row[4]}

    def close(self) -> None:
        with self._lock:
            self._conn.close()
