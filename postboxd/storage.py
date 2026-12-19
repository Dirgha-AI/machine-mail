"""
Step 4: Persistent SQLite Mail Store, Content-Addressed Attachment Store & Merkle Audit Log
===========================================================================================
Provides:
  - PostboxStorage: Thread-safe SQLite store for inbox/outbox messages, threads, encrypted
    out-of-band blobs (Iroh / Blossom content-addressed storage), and a Merkle-linked
    ESCORT_AUDIT compliance chain (`kind: 1402` hardware-signed receipts).
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from .crypto_hal import aead_decrypt_key, aead_encrypt_key, sha256_hex

#: kv_state key namespace for persisted Double Ratchet sessions.
RATCHET_SESSION_KEY_PREFIX = "ratchet_session:"


class PostboxStorage:
    """Persistent SQLite storage engine for a Postboxd device or org archive."""

    def __init__(self, db_path: str | Path = ":memory:", blossom_server_url: str | None = None) -> None:
        self.db_path = str(db_path)
        self.blossom_server_url: str | None = blossom_server_url or os.environ.get("BLOSSOM_SERVER_URL")
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self.conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    rumor_id TEXT PRIMARY KEY,
                    box TEXT NOT NULL,
                    kind INTEGER NOT NULL,
                    sender_addr TEXT NOT NULL,
                    sender_did TEXT NOT NULL,
                    recipient_addr TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    reply_to TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    human_markdown TEXT NOT NULL,
                    typed_intent_json TEXT NOT NULL,
                    p256_sig_tag_json TEXT NOT NULL,
                    attachments_json TEXT NOT NULL,
                    flags_json TEXT NOT NULL DEFAULT '[]',
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS blobs (
                    content_hash TEXT PRIMARY KEY,
                    mime_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    encrypted_json TEXT NOT NULL,
                    transport_uri TEXT NOT NULL,
                    filename TEXT NOT NULL DEFAULT 'attachment.bin',
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS kv_state (
                    state_key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS merkle_audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    receipt_rumor_id TEXT NOT NULL,
                    machine_addr TEXT NOT NULL,
                    enclave_profile TEXT NOT NULL,
                    p256_sig TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_merkle_root TEXT NOT NULL,
                    merkle_root TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                """
            )
            try:
                cur.execute("ALTER TABLE messages ADD COLUMN flags_json TEXT NOT NULL DEFAULT '[]'")
            except sqlite3.OperationalError:
                pass
            try:
                cur.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                        rumor_id UNINDEXED,
                        box UNINDEXED,
                        subject,
                        human_markdown,
                        sender_addr,
                        recipient_addr,
                        intent,
                        typed_intent_json
                    );
                    """
                )
                self._fts5_enabled = True
            except sqlite3.OperationalError:
                self._fts5_enabled = False
            self.conn.commit()

    # -----------------------------------------------------------------------
    # Inbox / Outbox Persistence
    # -----------------------------------------------------------------------

    def save_message(
        self,
        box: str,
        rumor: dict[str, Any],
    ) -> dict[str, Any]:
        tag_map: dict[str, list[str]] = {}
        attachments: list[list[str]] = []
        p256_tag: list[str] = []
        for t in rumor.get("tags", []):
            if t[0] == "attachment":
                attachments.append(t)
            elif t[0] == "p256_sig":
                p256_tag = t
            elif t[0] == "blob_payload":
                continue
            else:
                tag_map[t[0]] = t[1:]

        body = json.loads(rumor["content"])
        row = {
            "rumor_id": rumor["id"],
            "box": box,
            "kind": int(rumor["kind"]),
            "sender_addr": tag_map.get("from", [""])[0],
            "sender_did": tag_map.get("from_did", [""])[0],
            "recipient_addr": tag_map.get("to", [""])[0],
            "subject": tag_map.get("subject", [""])[0],
            "thread_id": tag_map.get("thread", [rumor["id"]])[0],
            "reply_to": tag_map.get("reply", [""])[0],
            "intent": tag_map.get("intent", ["text.message"])[0],
            "human_markdown": body.get("human_markdown", ""),
            "typed_intent_json": json.dumps(body.get("typed_intent", {})),
            "p256_sig_tag_json": json.dumps(p256_tag),
            "attachments_json": json.dumps(attachments),
            "flags_json": json.dumps(rumor.get("flags", [])),
            "created_at": int(rumor["created_at"]),
        }
        with self._lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO messages (
                    rumor_id, box, kind, sender_addr, sender_did, recipient_addr,
                    subject, thread_id, reply_to, intent, human_markdown,
                    typed_intent_json, p256_sig_tag_json, attachments_json, flags_json, created_at
                ) VALUES (
                    :rumor_id, :box, :kind, :sender_addr, :sender_did, :recipient_addr,
                    :subject, :thread_id, :reply_to, :intent, :human_markdown,
                    :typed_intent_json, :p256_sig_tag_json, :attachments_json, :flags_json, :created_at
                )
                """,
                row,
            )
            if getattr(self, "_fts5_enabled", False):
                self.conn.execute(
                    "DELETE FROM messages_fts WHERE rumor_id = ? AND box = ?",
                    (row["rumor_id"], row["box"]),
                )
                self.conn.execute(
                    """
                    INSERT INTO messages_fts (
                        rumor_id, box, subject, human_markdown, sender_addr,
                        recipient_addr, intent, typed_intent_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["rumor_id"],
                        row["box"],
                        row["subject"],
                        row["human_markdown"],
                        row["sender_addr"],
                        row["recipient_addr"],
                        row["intent"],
                        row["typed_intent_json"],
                    ),
                )
            self.conn.commit()
        return row

    def list_messages(self, box: str = "inbox", limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            cur = self.conn.execute(
                "SELECT * FROM messages WHERE box = ? ORDER BY created_at DESC LIMIT ?",
                (box, limit),
            )
            rows = [dict(r) for r in cur.fetchall()]
        for r in rows:
            r["typed_intent"] = json.loads(r.pop("typed_intent_json"))
            r["p256_sig_tag"] = json.loads(r.pop("p256_sig_tag_json"))
            r["attachments"] = json.loads(r.pop("attachments_json"))
            r["flags"] = json.loads(r.pop("flags_json", "[]") or "[]")
        return rows

    def get_thread(self, thread_id: str) -> list[dict[str, Any]]:
        with self._lock:
            cur = self.conn.execute(
                "SELECT * FROM messages WHERE thread_id = ? ORDER BY created_at ASC",
                (thread_id,),
            )
            rows = [dict(r) for r in cur.fetchall()]
        for r in rows:
            r["typed_intent"] = json.loads(r.pop("typed_intent_json"))
            r["p256_sig_tag"] = json.loads(r.pop("p256_sig_tag_json"))
            r["attachments"] = json.loads(r.pop("attachments_json"))
            r["flags"] = json.loads(r.pop("flags_json", "[]") or "[]")
        return rows

    def search_messages(
        self,
        query: str,
        box: str | None = "inbox",
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        """
        Searches messages using SQLite FTS5 BM25 ranking (with automatic token-overlap fallback)
        across subject, human_markdown, sender_addr, recipient_addr, intent, and typed_intent JSON.
        """
        q_clean = query.strip()
        if not q_clean:
            return self.list_messages(box=box or "inbox", limit=limit)

        tokens = [
            "".join(c for c in tok.lower() if c.isalnum() or c in "-_@.")
            for tok in q_clean.split()
        ]
        tokens = [t for t in tokens if t]

        matched_ids: list[str] = []
        if getattr(self, "_fts5_enabled", False) and tokens:
            fts_expr = " OR ".join(f'"{t}"' for t in tokens)
            try:
                with self._lock:
                    if box:
                        cur = self.conn.execute(
                            "SELECT rumor_id FROM messages_fts WHERE messages_fts MATCH ? AND box = ? ORDER BY rank LIMIT ?",
                            (fts_expr, box, limit),
                        )
                    else:
                        cur = self.conn.execute(
                            "SELECT rumor_id FROM messages_fts WHERE messages_fts MATCH ? ORDER BY rank LIMIT ?",
                            (fts_expr, limit),
                        )
                    matched_ids = [r["rumor_id"] for r in cur.fetchall()]
            except sqlite3.OperationalError:
                matched_ids = []

        with self._lock:
            if box:
                cur = self.conn.execute(
                    "SELECT * FROM messages WHERE box = ? ORDER BY created_at DESC",
                    (box,),
                )
            else:
                cur = self.conn.execute("SELECT * FROM messages ORDER BY created_at DESC")
            all_rows = [dict(r) for r in cur.fetchall()]

        scored: list[tuple[int, dict[str, Any]]] = []
        id_rank = {rid: idx for idx, rid in enumerate(matched_ids)}
        for r in all_rows:
            r["typed_intent"] = json.loads(r.pop("typed_intent_json"))
            r["p256_sig_tag"] = json.loads(r.pop("p256_sig_tag_json"))
            r["attachments"] = json.loads(r.pop("attachments_json"))
            r["flags"] = json.loads(r.pop("flags_json", "[]") or "[]")
            haystack = (
                f"{r['subject']} {r['human_markdown']} {r['sender_addr']} "
                f"{r['recipient_addr']} {r['intent']} {json.dumps(r['typed_intent'])}"
            ).lower()
            token_hits = sum(1 for t in tokens if t in haystack)
            fts_bonus = (len(matched_ids) - id_rank[r["rumor_id"]]) * 2 if r["rumor_id"] in id_rank else 0
            total_score = token_hits * 10 + fts_bonus
            if total_score > 0:
                r["search_score"] = total_score
                scored.append((total_score, r))

        scored.sort(key=lambda item: (item[0], item[1]["created_at"]), reverse=True)
        return [item[1] for item in scored[:limit]]

    def update_message_flags(
        self,
        rumor_id: str,
        flags: list[str],
        mode: str = "+FLAGS",
    ) -> list[str]:
        """Updates IMAP/JMAP message flags (`\\Seen`, `\\Answered`, `\\Flagged`, `\\Deleted`) in SQLite."""
        with self._lock:
            cur = self.conn.execute(
                "SELECT flags_json FROM messages WHERE rumor_id = ?",
                (rumor_id,),
            )
            row = cur.fetchone()
            if not row:
                return []
            existing: list[str] = json.loads(row["flags_json"] or "[]")
            upper_mode = mode.upper()
            if upper_mode.startswith("+"):
                for fl in flags:
                    if fl and fl not in existing:
                        existing.append(fl)
            elif upper_mode.startswith("-"):
                existing = [f for f in existing if f not in set(flags)]
            else:
                existing = [f for f in flags if f]
            self.conn.execute(
                "UPDATE messages SET flags_json = ? WHERE rumor_id = ?",
                (json.dumps(existing), rumor_id),
            )
            self.conn.commit()
            return existing

    def expunge_deleted_messages(self, box: str = "inbox") -> list[str]:
        """Deletes all messages in `box` carrying the `\\Deleted` IMAP flag and returns their rumor_ids."""
        with self._lock:
            cur = self.conn.execute(
                "SELECT rumor_id, flags_json FROM messages WHERE box = ?",
                (box,),
            )
            to_delete: list[str] = []
            for row in cur.fetchall():
                fls = json.loads(row["flags_json"] or "[]")
                if "\\Deleted" in fls:
                    to_delete.append(row["rumor_id"])
            for rid in to_delete:
                self.conn.execute(
                    "DELETE FROM messages WHERE rumor_id = ? AND box = ?",
                    (rid, box),
                )
            if to_delete:
                self.conn.commit()
            return to_delete

    # -----------------------------------------------------------------------
    # Content-Addressed Encrypted Attachment Store (Iroh / Blossom)
    # -----------------------------------------------------------------------

    def put_encrypted_blob(
        self,
        raw_bytes: bytes,
        mime_type: str = "application/octet-stream",
        node_id: str = "iroh1localnode",
        filename: str = "attachment.bin",
    ) -> list[str]:
        """
        Strips binary attachment from MIME, encrypts with a random 256-bit AEAD key, stores by
        content hash, and returns the canonical NIP-MIMP attachment tag:
        ['attachment', 'blake3:<hash>', mime_type, size_str, 'iroh://<node_id>/<hash>', aead_key_hex, filename]
        """
        aead_key = secrets.token_bytes(32)
        encrypted_env = aead_encrypt_key(aead_key, raw_bytes)
        encrypted_json = json.dumps(encrypted_env, sort_keys=True)
        content_hash = f"blake3:{sha256_hex(encrypted_json)}"
        uri = f"iroh://{node_id}/{content_hash}"

        with self._lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO blobs (
                    content_hash, mime_type, size_bytes, encrypted_json, transport_uri, filename, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (content_hash, mime_type, len(raw_bytes), encrypted_json, uri, filename, int(time.time())),
            )
            self.conn.commit()

        return ["attachment", content_hash, mime_type, str(len(raw_bytes)), uri, aead_key.hex(), filename]

    def get_blob_record(self, content_hash: str) -> dict[str, Any] | None:
        if not content_hash.startswith("blake3:"):
            content_hash = f"blake3:{content_hash}"
        with self._lock:
            cur = self.conn.execute(
                "SELECT * FROM blobs WHERE content_hash = ?",
                (content_hash,),
            )
            row = cur.fetchone()
        if row:
            return dict(row)
        if self.blossom_server_url:
            try:
                return self.pull_blob_from_blossom(content_hash, self.blossom_server_url)
            except Exception:
                return None
        return None

    def push_blob_to_blossom(self, content_hash: str, blossom_url: str | None = None) -> dict[str, Any]:
        """Pushes an AEAD-encrypted blob to a Blossom HTTP (`BUD-01`) content-addressed server (`PUT /upload`)."""
        if not content_hash.startswith("blake3:"):
            content_hash = f"blake3:{content_hash}"
        with self._lock:
            cur = self.conn.execute("SELECT * FROM blobs WHERE content_hash = ?", (content_hash,))
            row = cur.fetchone()
        if not row:
            raise KeyError(f"Blob not found locally to push: {content_hash}")
        rec = dict(row)
        target = (blossom_url or self.blossom_server_url or "").rstrip("/")
        if not target:
            raise ValueError("No blossom_url configured")
        req = urllib.request.Request(
            f"{target}/upload",
            data=json.dumps(rec).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Blossom-Hash": content_hash,
                "X-Content-Type": rec["mime_type"],
            },
            method="PUT",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def pull_blob_from_blossom(self, content_hash: str, blossom_url: str | None = None) -> dict[str, Any]:
        """Fetches an encrypted blob from a Blossom HTTP server (`GET /blossom/<hash>`), verifies hash, and pins it."""
        if not content_hash.startswith("blake3:"):
            content_hash = f"blake3:{content_hash}"
        target = (blossom_url or self.blossom_server_url or "").rstrip("/")
        if not target:
            raise ValueError("No blossom_url configured")
        req = urllib.request.Request(f"{target}/blossom/{content_hash}", method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            rec = json.loads(resp.read().decode("utf-8"))
        expected_hash = f"blake3:{sha256_hex(rec['encrypted_json'])}"
        if expected_hash != content_hash:
            raise ValueError(f"Blossom content-hash verification failed: expected {content_hash}, got {expected_hash}")
        self.replicate_blob_record(rec)
        return rec

    def replicate_blob_record(self, record: dict[str, Any]) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO blobs (
                    content_hash, mime_type, size_bytes, encrypted_json, transport_uri, filename, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["content_hash"],
                    record["mime_type"],
                    int(record["size_bytes"]),
                    record["encrypted_json"],
                    record["transport_uri"],
                    record.get("filename", "attachment.bin"),
                    int(record.get("created_at", time.time())),
                ),
            )
            self.conn.commit()

    def get_decrypted_blob(self, content_hash: str, aead_key_hex: str) -> bytes:
        rec = self.get_blob_record(content_hash)
        if not rec:
            raise KeyError(f"Blob not found in local Iroh/Blossom store: {content_hash}")
        env = json.loads(rec["encrypted_json"])
        return aead_decrypt_key(bytes.fromhex(aead_key_hex), env)

    def get_decrypted_blob_with_meta(self, content_hash: str, aead_key_hex: str) -> tuple[bytes, dict[str, Any]]:
        rec = self.get_blob_record(content_hash)
        if not rec:
            raise KeyError(f"Blob not found in local Iroh/Blossom store: {content_hash}")
        env = json.loads(rec["encrypted_json"])
        pt = aead_decrypt_key(bytes.fromhex(aead_key_hex), env)
        return pt, rec

    def set_kv(self, key: str, value: Any) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO kv_state (state_key, value_json, updated_at) VALUES (?, ?, ?)",
                (key, json.dumps(value, sort_keys=True), int(time.time())),
            )
            self.conn.commit()

    def get_kv(self, key: str) -> Any | None:
        with self._lock:
            cur = self.conn.execute("SELECT value_json FROM kv_state WHERE state_key = ?", (key,))
            row = cur.fetchone()
        return json.loads(row["value_json"]) if row else None

    # -----------------------------------------------------------------------
    # Double Ratchet session persistence
    # -----------------------------------------------------------------------

    def save_ratchet_session(self, session_id: str, session_dict: dict[str, Any]) -> None:
        """Persists a serialized Double Ratchet session under a namespaced kv key.

        SECURITY: the state contains private DH and chain keys - it is as
        sensitive as the device's long-term keys. Only store it on encrypted
        volumes and never log it.
        """
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        if not isinstance(session_dict, dict):
            raise ValueError("session_dict must be a dict")
        self.set_kv(RATCHET_SESSION_KEY_PREFIX + session_id, session_dict)

    def load_ratchet_session(self, session_id: str) -> dict[str, Any] | None:
        """Loads a persisted session dict (``None`` when absent); validate with ``from_dict``."""
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        value = self.get_kv(RATCHET_SESSION_KEY_PREFIX + session_id)
        if value is not None and not isinstance(value, dict):
            raise ValueError("stored ratchet session is not a dict")
        return value

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except Exception:
                pass

    # -----------------------------------------------------------------------
    # Tamper-Evident Merkle Compliance Chain (ESCORT_AUDIT kind: 1402)
    # -----------------------------------------------------------------------

    def append_merkle_audit_receipt(
        self,
        receipt_rumor_id: str,
        machine_addr: str,
        enclave_profile: str,
        p256_sig: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        payload_json = json.dumps(payload, sort_keys=True)
        with self._lock:
            cur = self.conn.execute(
                "SELECT merkle_root FROM merkle_audit_log ORDER BY seq DESC LIMIT 1"
            )
            last = cur.fetchone()
            prev_root = last["merkle_root"] if last else ("0" * 64)
            new_root = sha256_hex(
                f"{prev_root}:{receipt_rumor_id}:{machine_addr}:{p256_sig}:{payload_json}"
            )
            ts = int(time.time())
            self.conn.execute(
                """
                INSERT INTO merkle_audit_log (
                    receipt_rumor_id, machine_addr, enclave_profile, p256_sig,
                    payload_json, prev_merkle_root, merkle_root, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_rumor_id,
                    machine_addr,
                    enclave_profile,
                    p256_sig,
                    payload_json,
                    prev_root,
                    new_root,
                    ts,
                ),
            )
            self.conn.commit()
        return {
            "receipt_rumor_id": receipt_rumor_id,
            "machine_addr": machine_addr,
            "prev_merkle_root": prev_root,
            "merkle_root": new_root,
        }

    def verify_merkle_audit_chain(self) -> tuple[bool, int, str]:
        """Recomputes the entire Merkle chain from genesis to detect any tampering."""
        with self._lock:
            cur = self.conn.execute("SELECT * FROM merkle_audit_log ORDER BY seq ASC")
            rows = [dict(r) for r in cur.fetchall()]

        expected_prev = "0" * 64
        for r in rows:
            if r["prev_merkle_root"] != expected_prev:
                return False, r["seq"], "Broken prev_merkle_root link"
            recomputed = sha256_hex(
                f"{expected_prev}:{r['receipt_rumor_id']}:{r['machine_addr']}:"
                f"{r['p256_sig']}:{r['payload_json']}"
            )
            if recomputed != r["merkle_root"]:
                return False, r["seq"], "Tampered receipt payload or signature"
            expected_prev = recomputed

        return True, len(rows), expected_prev
