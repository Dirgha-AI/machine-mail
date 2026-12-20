"""SQLite FTS5 full-text index for Inbox threads (stdlib only).

Design
------
- The index lives in the *same* SQLite file the store persists its JSON
  snapshot to, using a normal (self-contained) FTS5 virtual table::

      threads_fts(thread_id UNINDEXED, subject, from_addr, body, to_addr)

  Because it is derived data, it is never part of the snapshot. A fingerprint
  of the indexed corpus is stored in ``fts_meta``; :meth:`FtsIndex.sync`
  compares the live corpus fingerprint with the stored one and rebuilds the
  table only when they differ (thread added/removed/edited/deleted). On store
  open this also rebuilds a missing or stale index from the restored snapshot
  (e.g. a database written by an older version that had no FTS table).
- A plain in-memory store (no ``db_path``) or a SQLite build without FTS5 uses
  :func:`scan_search`, which mirrors the same query language over the
  in-memory thread list and returns the same result dicts.

Query language (shared by both paths)
-------------------------------------
- plain words: ``spindle`` (all terms must match; implicit AND)
- quoted phrases: ``"spindle warm-up"``
- prefix terms: ``spin*``
- an empty or punctuation-only query matches nothing ([]).

User input is always wrapped in FTS5 double quotes (with embedded quotes
doubled), so FTS5 operators such as AND/OR/NOT/NEAR/column filters in user
input are treated as literal words and can never produce a syntax error.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
import sqlite3
import threading
from typing import Any, Iterable

FTS_TABLE = "threads_fts"
META_TABLE = "fts_meta"
SCHEMA = (
    "CREATE VIRTUAL TABLE IF NOT EXISTS threads_fts USING fts5("
    "thread_id UNINDEXED, subject, from_addr, body, to_addr, "
    "tokenize = 'unicode61 remove_diacritics 2')"
)
META_SCHEMA = "CREATE TABLE IF NOT EXISTS fts_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
FINGERPRINT_KEY = "fingerprint"
MAX_LIMIT = 200
DEFAULT_LIMIT = 50

# bm25 weights per column: thread_id (unindexed), subject, from_addr, body, to_addr
_BM25 = "bm25(threads_fts, 0.0, 10.0, 8.0, 1.0, 4.0)"

_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


@functools.lru_cache(maxsize=1)
def fts5_available() -> bool:
    """True when this Python's SQLite has FTS5 compiled in."""
    try:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE VIRTUAL TABLE _fts5_probe USING fts5(x)")
        finally:
            conn.close()
        return True
    except sqlite3.Error:
        return False


# ---------------------------------------------------------------------------
# Query parsing and thread documents
# ---------------------------------------------------------------------------

def parse_query(query: str) -> list[tuple[str, bool]]:
    """Split user input into ``(text, is_prefix)`` match units.

    Whitespace separates units; double quotes group a phrase. Quotes are
    stripped; the returned text never contains a double quote. Units with no
    alphanumeric character are dropped, so punctuation-only input yields [].
    """
    if not isinstance(query, str) or not query.strip():
        return []
    out: list[tuple[str, bool]] = []
    buf: list[str] = []
    in_quote = False

    def flush() -> None:
        raw = "".join(buf).strip()
        buf.clear()
        if not raw:
            return
        prefix = raw.endswith("*")
        if prefix:
            raw = raw.rstrip("*").strip()
        if not raw or not any(ch.isalnum() for ch in raw):
            return
        out.append((" ".join(raw.split()), prefix))

    for ch in query:
        if ch == '"':
            in_quote = not in_quote
            continue
        if ch.isspace() and not in_quote:
            flush()
            continue
        buf.append(ch)
    flush()
    return out


def build_match_query(query: str) -> str:
    """Build a safe FTS5 MATCH expression; empty string means 'no matches'."""
    parts: list[str] = []
    for text, prefix in parse_query(query):
        # parse_query drops double quotes, but escape defensively anyway.
        safe = text.replace('"', '""')
        parts.append(f'"{safe}"' + ("*" if prefix else ""))
    return " ".join(parts)


def thread_document(t: dict[str, Any]) -> dict[str, str]:
    """Flatten one thread into the indexed text fields."""
    msgs = t.get("messages") or []
    senders: list[str] = []
    recipients: list[str] = []
    dids: list[str] = []
    body_parts: list[str] = []

    def add(bucket: list[str], value: Any) -> None:
        s = str(value or "").strip()
        if s and s not in bucket:
            bucket.append(s)

    add(senders, t.get("from"))
    add(recipients, t.get("to"))
    add(dids, t.get("from_did"))
    for m in msgs:
        add(senders, m.get("from"))
        add(recipients, m.get("to"))
        add(dids, m.get("from_did"))
        body = str(m.get("human_markdown") or "")
        if body:
            body_parts.append(body)
        intent = str(m.get("intent") or "")
        if intent:
            body_parts.append(intent)
    return {
        "thread_id": str(t.get("id") or ""),
        "subject": str(t.get("subject") or ""),
        "from_addr": " ".join(senders + dids),
        "body": "\n".join(body_parts),
        "to_addr": " ".join(recipients),
    }


def _indexed_docs(threads: Iterable[dict[str, Any]]) -> list[tuple[str, str, str, str, str]]:
    """Rows for non-trashed threads."""
    rows: list[tuple[str, str, str, str, str]] = []
    for t in threads:
        if t.get("deleted"):
            continue
        d = thread_document(t)
        rows.append((d["thread_id"], d["subject"], d["from_addr"], d["body"], d["to_addr"]))
    return rows


def corpus_fingerprint(rows: list[tuple[str, str, str, str, str]]) -> str:
    payload = json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def clamp_limit(limit: Any, default: int = DEFAULT_LIMIT) -> int:
    try:
        value = int(limit)
    except (TypeError, ValueError):
        value = default
    return max(1, min(value, MAX_LIMIT))


# ---------------------------------------------------------------------------
# SQLite FTS5 index
# ---------------------------------------------------------------------------

class FtsIndex:
    """FTS5 virtual table managed on an existing SQLite connection.

    ``conn`` and ``lock`` are the persistence layer's connection and re-entrant
    serialisation lock, so the index shares the snapshot's database file and
    transaction discipline (no second writer connection).
    """

    def __init__(self, conn: sqlite3.Connection, lock: threading.Lock | None = None) -> None:
        self._conn = conn
        self._lock = lock or threading.Lock()
        with self._lock:
            with self._conn:
                self._conn.execute(SCHEMA)
                self._conn.execute(META_SCHEMA)

    def sync(self, threads: Iterable[dict[str, Any]]) -> bool:
        """Rebuild the index if the live corpus differs from the indexed one.

        Returns True when a rebuild happened. Rebuilding from scratch for a
        mailbox of dozens/hundreds of threads is sub-millisecond and avoids
        any drift between the in-memory state and the derived table.
        """
        rows = _indexed_docs(threads)
        fp = corpus_fingerprint(rows)
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM fts_meta WHERE key = ?", (FINGERPRINT_KEY,)
            ).fetchone()
            if row is not None and row[0] == fp:
                indexed = self._conn.execute("SELECT count(*) FROM threads_fts").fetchone()[0]
                if indexed == len(rows):
                    return False
            with self._conn:
                self._conn.execute("DELETE FROM threads_fts")
                if rows:
                    self._conn.executemany(
                        "INSERT INTO threads_fts(thread_id, subject, from_addr, body, to_addr) "
                        "VALUES (?, ?, ?, ?, ?)",
                        rows,
                    )
                self._conn.execute(
                    "INSERT INTO fts_meta(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (FINGERPRINT_KEY, fp),
                )
            return True

    def search(self, query: str, limit: int = DEFAULT_LIMIT) -> list[dict[str, Any]]:
        """Return ``[{id, snippet, score}]`` ranked best-first (score = -bm25)."""
        expr = build_match_query(query)
        lim = clamp_limit(limit)
        if not expr:
            return []
        sql = (
            "SELECT thread_id, "
            "snippet(threads_fts, -1, '<mark>', '</mark>', '...', 12), "
            f"{_BM25} AS rank "
            "FROM threads_fts WHERE threads_fts MATCH ? ORDER BY rank ASC LIMIT ?"
        )
        with self._lock:
            fetched = self._conn.execute(sql, (expr, lim)).fetchall()
        return [
            {"id": r[0], "snippet": r[1] or "", "score": round(-float(r[2]), 9)}
            for r in fetched
        ]


# ---------------------------------------------------------------------------
# In-memory fallback (same API, no SQLite required)
# ---------------------------------------------------------------------------

def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _count_phrase(tokens: list[str], q_tokens: list[str], prefix: bool) -> int:
    n = len(q_tokens)
    if n == 0 or len(tokens) < n:
        return 0
    count = 0
    last = n - 1
    for i in range(len(tokens) - n + 1):
        ok = True
        for j in range(n):
            a = tokens[i + j]
            q = q_tokens[j]
            if j == last and prefix:
                if not a.startswith(q):
                    ok = False
                    break
            elif a != q:
                ok = False
                break
        if ok:
            count += 1
    return count


def _snippet(body: str, subject: str, first_term: str) -> str:
    flat = " ".join((body or "").split())
    if not flat:
        flat = " ".join((subject or "").split())
    if not flat:
        return ""
    needle = (first_term or "").split(" ")[0].lower()
    idx = flat.lower().find(needle) if needle else -1
    if idx < 0:
        return flat[:160]
    start = max(0, idx - 60)
    end = min(len(flat), idx + 100)
    return ("..." if start > 0 else "") + flat[start:end] + ("..." if end < len(flat) else "")


def scan_search(threads: Iterable[dict[str, Any]], query: str, limit: int = DEFAULT_LIMIT) -> list[dict[str, Any]]:
    """Fallback search over in-memory threads with the FTS query language."""
    units = parse_query(query)
    lim = clamp_limit(limit)
    if not units:
        return []
    parsed: list[tuple[list[str], bool]] = []
    for text, prefix in units:
        toks = _tokenize(text)
        if toks:
            parsed.append((toks, prefix))
    if not parsed:
        return []
    fields_weights = (("subject", 3.0), ("from_addr", 2.0), ("to_addr", 1.0), ("body", 1.0))
    results: list[dict[str, Any]] = []
    for t in threads:
        if t.get("deleted"):
            continue
        doc = thread_document(t)
        tokenized = [(name, weight, _tokenize(doc[name])) for name, weight in fields_weights]
        total = 0.0
        for q_tokens, prefix in parsed:
            matched = False
            for _name, weight, tokens in tokenized:
                c = _count_phrase(tokens, q_tokens, prefix)
                if c:
                    total += weight * c
                    matched = True
            if not matched:
                total = 0.0
                break
        if total <= 0:
            continue
        results.append(
            {
                "id": doc["thread_id"],
                "subject": doc["subject"],
                "from": str(t.get("from") or ""),
                "snippet": _snippet(doc["body"], doc["subject"], units[0][0]),
                "score": float(total),
            }
        )
    results.sort(key=lambda r: (-r["score"], r["id"]))
    return results[:lim]
