"""Snapshot schema versions and forward migrations for the persisted inbox store.

The whole state of a Machine Mail inbox is one JSON document ("the snapshot")
kept under ``kv['snapshot']`` in the SQLite database, with content-addressed
attachment blobs and a few small key/value settings beside it. Because that
document *is* the source of truth, a build that adds a field has to teach older
databases about it - this module is that lesson.

Vocabulary
----------
``SCHEMA_VERSION``
    The snapshot layout this build writes and expects (``3``).
``MIGRATIONS``
    Ordered migration steps, each a :class:`Migration` of
    ``(from_version, to_version, migrate_fn, description)``. A ``migrate_fn``
    takes a snapshot dict, edits it in place and returns it. Steps must be
    idempotent (running one twice changes nothing) and must never drop a key
    they do not understand: unknown keys may belong to another feature or to a
    newer build, and losing one silently is worse than carrying it.
``schema_history``
    Audit trail written by :func:`migrate_snapshot`: a list of
    ``{"from", "to", "at", "desc"}`` entries, capped at
    :data:`MAX_SCHEMA_HISTORY` so a repeatedly-migrated file stays small.

Versions
--------
``0``
    Pre-versioning snapshots: no ``schema_version`` key at all (the demo seed
    fixtures and every database written before versioning existed).
``1``
    Durable per-message UIDs and flags, still without an explicit marker in the
    oldest files; a snapshot that *does* say ``"schema_version": 1`` is treated
    as this layout.
``2``
    Explicit ``schema_version``, ``next_uid``, ``outbox`` and ``events``
    guaranteed present.
``3``
    Current: adds the v1 API state container ``inboxes`` (inbox resources,
    scoped API keys and settings).

Reading and writing
-------------------
:meth:`inbox.store.InboxStore` runs :func:`migrate_snapshot` on every snapshot
it loads, so a legacy database upgrades itself on open and is written back
once. A snapshot whose version is *higher* than this build understands is
refused (:class:`SnapshotTooNewError`) rather than half-read, and
``scripts/migrate.py`` reports the same refusal with exit code 3.

There are no down-migrations: an older build cannot open a newer database, by
design. Restore a backup (``scripts/backup_restore.py``) to go back.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import time
from typing import Any, Callable, NamedTuple

#: Snapshot layout written and understood by this build.
SCHEMA_VERSION = 3

#: Key holding the JSON snapshot inside the ``kv`` table.
SNAPSHOT_KEY = "snapshot"

#: Longest audit trail kept in a snapshot (oldest entries are dropped first).
MAX_SCHEMA_HISTORY = 50

#: Thread flags that predate any explicit schema; absent means ``False``.
_LEGACY_THREAD_BOOLS = ("deleted", "archived", "starred", "priority")


class SnapshotError(ValueError):
    """The snapshot value is not a snapshot this module can reason about."""


class SnapshotTooNewError(SnapshotError):
    """The snapshot was written by a newer build (schema version ahead of ours)."""


class Migration(NamedTuple):
    """One forward step: ``from_version`` layout becomes ``to_version`` layout."""

    from_version: int
    to_version: int
    migrate_fn: Callable[[dict[str, Any]], dict[str, Any]]
    description: str


# ---------------------------------------------------------------------------
# helpers shared by the steps
# ---------------------------------------------------------------------------


def _message_timestamp(thread: dict[str, Any], message: dict[str, Any]) -> int:
    """UNIX timestamp used to number legacy messages (message first, then thread).

    Mirrors ``inbox.store._message_timestamp``; duplicated here so this module
    stays free of a circular import (``store`` imports ``migrations``). Both
    helpers must keep the same precedence or a legacy file would be numbered in
    a different order than the store's own upgrade path.
    """
    for raw in (message.get("created_at"), thread.get("created_at")):
        try:
            return int(raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
    return 0


def _ensure_list_field(snapshot: dict[str, Any], key: str) -> None:
    """Give ``snapshot[key]`` an empty list default without discarding data.

    ``None``/absent becomes ``[]`` (the documented default). A tuple or set is
    converted. Anything else is left exactly as it is: a surprising shape is
    evidence of a bug elsewhere, not permission to throw a payload away.
    """
    value = snapshot.get(key)
    if isinstance(value, list):
        return
    if value is None:
        snapshot[key] = []
    elif isinstance(value, (tuple, set, frozenset)):
        snapshot[key] = list(value)


# ---------------------------------------------------------------------------
# migration steps
# ---------------------------------------------------------------------------


def migrate_0_to_1(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Legacy (unversioned) snapshot -> layout with folders, flags and UIDs.

    Everything the store assumes but the oldest snapshots lack:

    * ``threads`` is a list, and every thread is a dict with a ``messages`` list;
    * every thread carries ``folder`` (default ``"inbox"``) and the boolean
      flags ``deleted`` / ``archived`` / ``starred`` / ``priority``;
    * every message carries ``flags`` (default ``{}``) and one positive integer
      ``uid``, numbered chronologically (message ``created_at``, then thread
      ``created_at``, then position) so the view order a reader had before the
      upgrade is the UID order afterwards.

    Messages that already hold a usable UID keep it; duplicate or invalid UIDs
    are renumbered so IMAP clients never see two messages at one UID. This is
    the same algorithm as ``InboxStore._assign_missing_uids`` - running both
    is a no-op, which is what keeps the auto-migration and the store's own
    tolerant upgrade from disagreeing.
    """
    threads = snapshot.get("threads")
    if not isinstance(threads, list):
        if threads is None:
            snapshot["threads"] = threads = []
        else:  # a single thread dict written by hand: keep it, wrap it
            snapshot["threads"] = threads = [threads]

    highest = 0
    used: set[int] = set()
    missing: list[tuple[tuple[int, int, int], dict[str, Any]]] = []

    for ti, thread in enumerate(threads):
        if not isinstance(thread, dict):
            continue
        folder = thread.get("folder")
        if not isinstance(folder, str) or not folder.strip():
            thread["folder"] = "inbox"
        for key in _LEGACY_THREAD_BOOLS:
            if not isinstance(thread.get(key), bool):
                thread[key] = bool(thread.get(key))
        messages = thread.get("messages")
        if not isinstance(messages, list):
            if messages is None:
                thread["messages"] = messages = []
            else:
                thread["messages"] = messages = [messages]
        for mi, message in enumerate(messages):
            if not isinstance(message, dict):
                continue
            if not isinstance(message.get("flags"), dict):
                message["flags"] = {}
            uid = message.get("uid")
            if isinstance(uid, int) and uid > 0 and uid not in used:
                used.add(uid)
                highest = max(highest, uid)
                continue
            if "uid" in message:
                message.pop("uid", None)
            missing.append(((_message_timestamp(thread, message), ti, mi), message))

    missing.sort(key=lambda item: item[0])
    for _key, message in missing:
        highest += 1
        message["uid"] = highest

    return snapshot


def migrate_1_to_2(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Version 1 -> 2: guarantee the store-wide counters and queues exist.

    ``next_uid`` becomes ``max(existing, highest uid + 1)`` - never lower than a
    UID already handed out, so deleted mail never returns its UID to a client.
    ``outbox`` and ``events`` get empty-list defaults. A thread's optional
    ``delivery`` record is left untouched (it is only ever written by the relay
    path; this step neither creates nor removes it).
    """
    _ensure_list_field(snapshot, "events")
    _ensure_list_field(snapshot, "outbox")

    highest = 0
    threads = snapshot.get("threads")
    if isinstance(threads, list):
        for thread in threads:
            if not isinstance(thread, dict):
                continue
            messages = thread.get("messages")
            if not isinstance(messages, list):
                continue
            for message in messages:
                if not isinstance(message, dict):
                    continue
                uid = message.get("uid")
                if isinstance(uid, int) and uid > 0:
                    highest = max(highest, uid)

    try:
        existing = int(snapshot.get("next_uid") or 0)
    except (TypeError, ValueError):
        existing = 0
    snapshot["next_uid"] = max(existing, highest + 1)
    return snapshot


def migrate_2_to_3(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Version 2 -> 3: guarantee the v1 API state container exists.

    ``inboxes`` holds the inbox resources, scoped API keys and settings. An
    older snapshot gets an empty container; the store registers the default
    owner inbox lazily on open. Unknown keys are never touched.
    """
    value = snapshot.get("inboxes")
    if not isinstance(value, dict):
        snapshot["inboxes"] = {"inboxes": [], "api_keys": [], "settings": {}}
    else:
        for key, default in (("inboxes", []), ("api_keys", []), ("settings", {})):
            if not isinstance(value.get(key), type(default)):
                value[key] = default
    return snapshot


#: Ordered forward migrations. Append ``(n, n+1, fn, description)`` to extend.
MIGRATIONS: list[Migration] = [
    Migration(
        0,
        1,
        migrate_0_to_1,
        "thread folder/flag defaults, per-message flags and chronological uids",
    ),
    Migration(
        1,
        2,
        migrate_1_to_2,
        "next_uid counter, outbox and events defaults",
    ),
    Migration(
        2,
        3,
        migrate_2_to_3,
        "v1 API state container: inboxes, API keys and settings",
    ),
]


# ---------------------------------------------------------------------------
# version detection
# ---------------------------------------------------------------------------


def detect_version(snapshot: dict[str, Any]) -> int:
    """Schema version of ``snapshot``; a snapshot with no marker is version 0."""
    if not isinstance(snapshot, dict):
        raise SnapshotError(f"snapshot must be a JSON object, got {type(snapshot).__name__}")
    raw = snapshot.get("schema_version")
    if raw is None:
        return 0
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise SnapshotError(f"schema_version must be an integer, got {raw!r}")
    text = str(raw).strip()
    try:
        version = int(text)
    except ValueError:
        raise SnapshotError(f"schema_version must be an integer, got {raw!r}") from None
    return max(0, version)


def pending_migrations(version: int) -> list[Migration]:
    """Steps still to apply, in order, for a snapshot at ``version``."""
    return [
        step
        for step in MIGRATIONS
        if step.from_version >= version and step.to_version <= SCHEMA_VERSION
    ]


# ---------------------------------------------------------------------------
# the runner
# ---------------------------------------------------------------------------


def migrate_snapshot(
    snapshot: dict[str, Any],
    *,
    at: int | None = None,
    record_history: bool = True,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Bring ``snapshot`` up to :data:`SCHEMA_VERSION`.

    Returns ``(snapshot, applied)`` where ``applied`` lists the history entries
    this call added - empty when nothing was pending, so a caller can tell a
    real migration from a no-op and skip the write-back.

    The input dict is never mutated: pending steps run on a deep copy, which is
    what makes the same snapshot safe to migrate twice (a test, a CLI dry run,
    two readers) with identical results. A snapshot already at the current
    version is returned as-is.

    Raises :class:`SnapshotTooNewError` when the file was written by a newer
    build (message: ``snapshot schema N newer than supported M``) and
    :class:`SnapshotError` when the value is not a snapshot at all.
    """
    version = detect_version(snapshot)
    if version > SCHEMA_VERSION:
        raise SnapshotTooNewError(
            f"snapshot schema {version} newer than supported {SCHEMA_VERSION}"
        )
    steps = pending_migrations(version)
    if not steps:
        return snapshot, []

    migrated = copy.deepcopy(snapshot)
    now = int(time.time()) if at is None else int(at)
    applied: list[dict[str, Any]] = []
    for step in steps:
        result = step.migrate_fn(migrated)
        if isinstance(result, dict):
            migrated = result
        migrated["schema_version"] = step.to_version
        applied.append(
            {"from": step.from_version, "to": step.to_version, "at": now, "desc": step.description}
        )

    migrated["schema_version"] = SCHEMA_VERSION
    if record_history and applied:
        trail = migrated.get("schema_history")
        trail = list(trail) if isinstance(trail, list) else []
        trail.extend(applied)
        migrated["schema_history"] = trail[-MAX_SCHEMA_HISTORY:]
    return migrated, applied


def snapshot_counts(snapshot: dict[str, Any] | None) -> dict[str, int]:
    """Cheap shape summary used by ``migrate.py`` and its tests."""
    if not isinstance(snapshot, dict):
        return {"threads": 0, "messages": 0, "outbox": 0, "events": 0}
    threads = snapshot.get("threads")
    threads = threads if isinstance(threads, list) else []
    messages = 0
    for thread in threads:
        if isinstance(thread, dict):
            entries = thread.get("messages")
            if isinstance(entries, list):
                messages += len(entries)
    outbox = snapshot.get("outbox")
    events = snapshot.get("events")
    return {
        "threads": len(threads),
        "messages": messages,
        "outbox": len(outbox) if isinstance(outbox, list) else 0,
        "events": len(events) if isinstance(events, list) else 0,
    }


def empty_snapshot() -> dict[str, Any]:
    """Minimal snapshot at the current version (what a missing snapshot becomes)."""
    return {
        "schema_version": SCHEMA_VERSION,
        "threads": [],
        "events": [],
        "outbox": [],
        "next_uid": 1,
    }


# ---------------------------------------------------------------------------
# SQLite helpers (shared by scripts/migrate.py and the store)
# ---------------------------------------------------------------------------


def has_kv_table(conn: sqlite3.Connection) -> bool:
    """True when ``conn`` looks like a Machine Mail database (has a ``kv`` table)."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'kv'"
    ).fetchone()
    return row is not None


def ensure_tables(conn: sqlite3.Connection) -> None:
    """Create the two tables this tool touches, if an empty database lacks them.

    The application creates ``blobs`` and the FTS shadow tables itself; this
    only guarantees the snapshot and its version marker have somewhere to live.
    """
    with conn:
        conn.execute("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")


def read_snapshot(conn: sqlite3.Connection) -> dict[str, Any] | None:
    """The stored snapshot, or ``None`` when this database has none yet."""
    if not has_kv_table(conn):
        return None
    row = conn.execute("SELECT value FROM kv WHERE key = ?", (SNAPSHOT_KEY,)).fetchone()
    if row is None or row[0] is None:
        return None
    try:
        snapshot = json.loads(row[0])
    except (TypeError, ValueError) as exc:
        raise SnapshotError(f"stored snapshot is not valid JSON ({exc})") from exc
    if not isinstance(snapshot, dict):
        raise SnapshotError(
            f"stored snapshot must be a JSON object, got {type(snapshot).__name__}"
        )
    return snapshot


def read_db_schema_version(conn: sqlite3.Connection) -> int | None:
    """The ``meta.schema_version`` row, or ``None`` when absent/unreadable."""
    try:
        row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    except sqlite3.Error:
        return None
    if row is None or row[0] is None:
        return None
    text = str(row[0]).strip()
    return int(text) if text.isdigit() else None


def write_snapshot(conn: sqlite3.Connection, snapshot: dict[str, Any]) -> None:
    """Store ``snapshot`` and its schema version in one transaction.

    The ``meta.schema_version`` row is written alongside the document so a
    backup manifest or an operator with ``sqlite3`` sees the same level as the
    snapshot itself, even when this tool (not the app) performed the upgrade.
    """
    ensure_tables(conn)
    try:
        version = detect_version(snapshot)
    except SnapshotError:
        version = SCHEMA_VERSION
    payload = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False)
    with conn:
        conn.execute(
            "INSERT INTO kv(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (SNAPSHOT_KEY, payload),
        )
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(version),),
        )
