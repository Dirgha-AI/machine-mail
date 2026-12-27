"""Snapshot schema migrations: legacy files, auto-upgrade on open, and the CLI.

Everything here is offline and stdlib-only. A "legacy database" is built by
writing the exact layout ``inbox.persistence`` uses (a ``kv`` row named
``snapshot`` holding JSON) with fields removed by hand, then handed to
``InboxStore`` or to ``scripts/migrate.py`` exactly as an operator would.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from inbox.migrations import (
    MIGRATIONS,
    SCHEMA_VERSION,
    SnapshotError,
    SnapshotTooNewError,
    detect_version,
    migrate_2_to_3,
    migrate_snapshot,
    pending_migrations,
    snapshot_counts,
)
from inbox.store import InboxStore

REPO_ROOT = Path(__file__).resolve().parent.parent
MIGRATE = REPO_ROOT / "scripts" / "migrate.py"
BACKUP_RESTORE = REPO_ROOT / "scripts" / "backup_restore.py"


# ---------------------------------------------------------------------------
# fixtures: databases as an older build left them
# ---------------------------------------------------------------------------


def make_db(path: Path, snapshot: dict | None, *, meta_version: int | None = None) -> None:
    """Create a SQLite file with the persistence layout and one snapshot row."""
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        if snapshot is not None:
            conn.execute(
                "INSERT OR REPLACE INTO kv(key, value) VALUES ('snapshot', ?)",
                (json.dumps(snapshot),),
            )
        if meta_version is not None:
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)",
                (str(meta_version),),
            )
        conn.commit()
    finally:
        conn.close()


def read_db(path: Path) -> dict | None:
    conn = sqlite3.connect(str(path))
    try:
        row = conn.execute("SELECT value FROM kv WHERE key = 'snapshot'").fetchone()
    finally:
        conn.close()
    return json.loads(row[0]) if row else None


def read_meta_version(path: Path) -> int | None:
    conn = sqlite3.connect(str(path))
    try:
        row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    finally:
        conn.close()
    return int(row[0]) if row else None


def legacy_snapshot_v0() -> dict:
    """A pre-versioning snapshot: no uid, no flags, no folder, no counters.

    Threads are listed *out of* chronological order on purpose: UID assignment
    must sort by timestamp, not by position, so the view order a reader had
    before the upgrade survives it.
    """
    return {
        "org": "dirgha.mail",
        "threads": [
            {
                "id": "th-leg-2",
                "subject": "Second by position, newest by time",
                "from": "b@vendor.example",
                "created_at": 200,
                "messages": [
                    {
                        "id": "m-2",
                        "from": "b@vendor.example",
                        "created_at": 200,
                        "human_markdown": "two",
                        "weird_key": {"kept": True},
                    }
                ],
            },
            {
                "id": "th-leg-1",
                "subject": "Legacy thread",
                "from": "a@vendor.example",
                "created_at": 100,
                "labels": ["ops"],
                "messages": [
                    {
                        "id": "m-1",
                        "from": "a@vendor.example",
                        "created_at": 100,
                        "human_markdown": "one",
                    },
                    {"id": "m-1b", "from": "a@vendor.example", "created_at": 150, "intent": "mail.reply.v1"},
                ],
            },
        ],
        "custom_top_level": {"keep": "me"},
    }


def versioned_snapshot_v1() -> dict:
    """A version-1 snapshot: durable UIDs, but no next_uid/outbox/events."""
    return {
        "schema_version": 1,
        "org": "dirgha.mail",
        "threads": [
            {
                "id": "th-v1",
                "subject": "Version one",
                "from": "ops@dirgha.mail",
                "created_at": 500,
                "folder": "sent",
                "delivery": {"status": "queued", "relay": "smtp"},
                "messages": [
                    {"id": "m-v1a", "created_at": 500, "uid": 7, "flags": {"seen": True}},
                    {"id": "m-v1b", "created_at": 400, "uid": 9, "flags": {}},
                ],
            }
        ],
    }


def messages_by_id(snapshot: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for thread in snapshot.get("threads") or []:
        for message in thread.get("messages") or []:
            out[message["id"]] = message
    return out


def threads_by_id(snapshot: dict) -> dict[str, dict]:
    return {thread["id"]: thread for thread in snapshot.get("threads") or []}


def run_migrate(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(MIGRATE), *args], capture_output=True, text=True, timeout=120
    )


def run_backup_restore(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(BACKUP_RESTORE), *args], capture_output=True, text=True, timeout=120
    )


# ---------------------------------------------------------------------------
# registry and pure migration functions
# ---------------------------------------------------------------------------


class TestMigrationRegistry(unittest.TestCase):
    def test_registry_forms_one_contiguous_chain_to_the_current_version(self) -> None:
        self.assertEqual(SCHEMA_VERSION, 3)
        version = 0
        for step in MIGRATIONS:
            self.assertEqual(step.from_version, version, f"gap before step {step}")
            self.assertEqual(step.to_version, step.from_version + 1)
            self.assertTrue(step.description.strip(), f"step {step} has no description")
            version = step.to_version
        self.assertEqual(version, SCHEMA_VERSION)

    def test_pending_migrations_by_version(self) -> None:
        self.assertEqual([s.to_version for s in pending_migrations(0)], [1, 2, 3])
        self.assertEqual([s.to_version for s in pending_migrations(1)], [2, 3])
        self.assertEqual([s.to_version for s in pending_migrations(2)], [3])
        self.assertEqual(pending_migrations(SCHEMA_VERSION), [])
        self.assertEqual(detect_version({}), 0)

    def test_missing_version_marker_is_legacy_zero(self) -> None:
        self.assertEqual(detect_version({"threads": []}), 0)
        self.assertEqual(detect_version({"schema_version": 1}), 1)
        self.assertEqual(detect_version({"schema_version": "2"}), 2)

    def test_current_snapshot_is_returned_untouched(self) -> None:
        snapshot = {"schema_version": SCHEMA_VERSION, "threads": []}
        migrated, applied = migrate_snapshot(snapshot)
        self.assertEqual(applied, [])
        self.assertEqual(migrated, snapshot)

    def test_migration_is_pure_and_idempotent(self) -> None:
        legacy = legacy_snapshot_v0()
        original = copy.deepcopy(legacy)
        migrated, applied = migrate_snapshot(legacy, at=1_700_000_000)
        self.assertEqual([e["to"] for e in applied], [1, 2, 3])
        self.assertEqual(len(migrated["schema_history"]), 3)
        self.assertEqual(migrated["schema_history"][0]["at"], 1_700_000_000)
        # The caller's dict is not mutated: the same file can be inspected twice.
        self.assertEqual(legacy, original)
        # Running again on the result changes nothing and adds no history.
        again, second = migrate_snapshot(migrated)
        self.assertEqual(second, [])
        self.assertEqual(again["schema_history"], migrated["schema_history"])
        self.assertEqual(again["threads"], migrated["threads"])

    def test_v0_step_fills_folders_flags_and_chronological_uids(self) -> None:
        migrated, _ = migrate_snapshot(legacy_snapshot_v0())
        self.assertEqual(migrated["schema_version"], 3)
        messages = messages_by_id(migrated)
        # 100 -> 1, 150 -> 2, 200 -> 3: timestamps, not list position.
        self.assertEqual({mid: m["uid"] for mid, m in messages.items()}, {"m-1": 1, "m-1b": 2, "m-2": 3})
        for message in messages.values():
            self.assertEqual(message["flags"], {})
        threads = threads_by_id(migrated)
        for thread in threads.values():
            self.assertEqual(thread["folder"], "inbox")
            for flag in ("deleted", "archived", "starred", "priority"):
                self.assertIs(thread[flag], False)
        # Nothing is lost, including keys this module has never heard of.
        self.assertEqual(migrated["custom_top_level"], {"keep": "me"})
        self.assertEqual(threads["th-leg-1"]["labels"], ["ops"])
        self.assertEqual(messages["m-2"]["weird_key"], {"kept": True})
        self.assertEqual(threads["th-leg-2"]["subject"], "Second by position, newest by time")

    def test_v1_step_adds_next_uid_outbox_events_and_keeps_uid_and_delivery(self) -> None:
        migrated, applied = migrate_snapshot(versioned_snapshot_v1())
        self.assertEqual([e["from"] for e in applied], [1, 2])
        self.assertEqual(migrated["schema_version"], 3)
        messages = messages_by_id(migrated)
        self.assertEqual(messages["m-v1a"]["uid"], 7)
        self.assertEqual(messages["m-v1b"]["uid"], 9)
        self.assertEqual(migrated["next_uid"], 10)
        self.assertEqual(migrated["outbox"], [])
        self.assertEqual(migrated["events"], [])
        self.assertEqual(threads_by_id(migrated)["th-v1"]["delivery"], {"status": "queued", "relay": "smtp"})
        self.assertEqual(threads_by_id(migrated)["th-v1"]["folder"], "sent")

    def test_v2_step_adds_the_v1_api_container_and_keeps_unknown_keys(self) -> None:
        snapshot = {
            "schema_version": 2,
            "threads": [],
            "events": [],
            "outbox": [],
            "next_uid": 1,
            "custom_top_level": {"keep": "me"},
        }
        migrated, applied = migrate_snapshot(snapshot)
        self.assertEqual([e["from"] for e in applied], [2])
        self.assertEqual(migrated["schema_version"], 3)
        self.assertEqual(migrated["inboxes"], {"inboxes": [], "api_keys": [], "settings": {}})
        self.assertEqual(migrated["custom_top_level"], {"keep": "me"})
        # Idempotent: running the step again changes nothing.
        again = migrate_2_to_3(copy.deepcopy(migrated))
        self.assertEqual(again["inboxes"], migrated["inboxes"])

    def test_duplicate_uids_are_renumbered_never_reused(self) -> None:
        snapshot = {
            "threads": [
                {
                    "id": "t1",
                    "messages": [
                        {"id": "a", "created_at": 1, "uid": 3},
                        {"id": "b", "created_at": 2, "uid": 3},
                        {"id": "c", "created_at": 3, "uid": -4},
                    ],
                }
            ]
        }
        migrated, _ = migrate_snapshot(snapshot)
        messages = messages_by_id(migrated)
        self.assertEqual(messages["a"]["uid"], 3)
        self.assertEqual(messages["b"]["uid"], 4)
        self.assertEqual(messages["c"]["uid"], 5)
        self.assertEqual(migrated["next_uid"], 6)

    def test_timestamp_fallback_order_is_message_then_thread_then_zero(self) -> None:
        snapshot = {
            "threads": [
                {"id": "t1", "created_at": 50, "messages": [{"id": "from-thread"}]},
                {"id": "t2", "messages": [{"id": "no-time"}]},
            ]
        }
        migrated, _ = migrate_snapshot(snapshot)
        messages = messages_by_id(migrated)
        self.assertEqual(messages["no-time"]["uid"], 1)
        self.assertEqual(messages["from-thread"]["uid"], 2)

    def test_next_uid_is_never_lowered(self) -> None:
        snapshot = {"schema_version": 1, "threads": [{"id": "t", "messages": [{"id": "a", "uid": 2}]}], "next_uid": 99}
        migrated, _ = migrate_snapshot(snapshot)
        self.assertEqual(migrated["next_uid"], 99)

    def test_newer_schema_is_refused(self) -> None:
        with self.assertRaises(SnapshotTooNewError) as ctx:
            migrate_snapshot({"schema_version": SCHEMA_VERSION + 1, "threads": []})
        self.assertIn(f"newer than supported {SCHEMA_VERSION}", str(ctx.exception))
        self.assertIsInstance(ctx.exception, ValueError)

    def test_unreadable_snapshot_is_rejected(self) -> None:
        with self.assertRaises(SnapshotError):
            migrate_snapshot({"schema_version": "two"})
        with self.assertRaises(SnapshotError):
            migrate_snapshot(["not", "a", "dict"])

    def test_snapshot_counts(self) -> None:
        self.assertEqual(snapshot_counts(None), {"threads": 0, "messages": 0, "outbox": 0, "events": 0})
        self.assertEqual(
            snapshot_counts(migrate_snapshot(legacy_snapshot_v0())[0]),
            {"threads": 2, "messages": 3, "outbox": 0, "events": 0},
        )


# ---------------------------------------------------------------------------
# store: a legacy file upgrades itself on open
# ---------------------------------------------------------------------------


class TestStoreAutoMigration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mm_migrations_")
        self.root = Path(self._tmp.name)
        self.db = self.root / "inbox.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_legacy_snapshot_is_migrated_on_open_and_written_back(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        store = InboxStore(db_path=str(self.db))
        try:
            self.assertEqual(len(store.state()["threads"]), 2)
            self.assertEqual(store.uidnext(), 4)
            self.assertEqual(
                sorted(m["uid"] for t in store.threads for m in t["messages"]), [1, 2, 3]
            )
        finally:
            store.close()

        stored = read_db(self.db)
        self.assertIsNotNone(stored)
        self.assertEqual(stored["schema_version"], 3)
        self.assertEqual(len(stored["schema_history"]), 3)
        self.assertEqual(stored["next_uid"], 4)
        # Thread- and message-level keys survive the upgrade and the save.
        self.assertEqual(threads_by_id(stored)["th-leg-1"]["labels"], ["ops"])
        self.assertEqual(messages_by_id(stored)["m-2"]["weird_key"], {"kept": True})
        self.assertEqual(read_meta_version(self.db), 3)

    def test_reopening_does_not_migrate_again(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        InboxStore(db_path=str(self.db)).close()
        first = read_db(self.db)
        self.assertEqual(len(first["schema_history"]), 3)
        uids = {mid: m["uid"] for mid, m in messages_by_id(first).items()}

        store = InboxStore(db_path=str(self.db))
        try:
            self.assertEqual(store.uidnext(), 4)
        finally:
            store.close()

        second = read_db(self.db)
        self.assertEqual(second["schema_version"], 3)
        self.assertEqual(second["schema_history"], first["schema_history"])
        self.assertEqual({mid: m["uid"] for mid, m in messages_by_id(second).items()}, uids)

    def test_fresh_store_writes_current_version_without_history(self) -> None:
        store = InboxStore(db_path=str(self.db))
        store.close()
        stored = read_db(self.db)
        self.assertEqual(stored["schema_version"], SCHEMA_VERSION)
        self.assertEqual(stored["schema_history"], [])

    def test_newer_snapshot_is_refused_by_the_store(self) -> None:
        newer = {"schema_version": SCHEMA_VERSION + 1, "threads": []}
        make_db(self.db, newer)
        with self.assertRaises(ValueError) as ctx:
            InboxStore(db_path=str(self.db))
        self.assertIn("newer than supported", str(ctx.exception))
        # Refusal is read-only: the file still says what it said.
        self.assertEqual(read_db(self.db), newer)

    def test_legacy_versioned_snapshot_round_trips(self) -> None:
        make_db(self.db, versioned_snapshot_v1())
        store = InboxStore(db_path=str(self.db))
        try:
            self.assertEqual(store.uidnext(), 10)
            self.assertEqual(store.thread("th-v1")["delivery"], {"status": "queued", "relay": "smtp"})
        finally:
            store.close()
        stored = read_db(self.db)
        self.assertEqual(stored["schema_version"], 3)
        self.assertEqual(stored["outbox"], [])
        self.assertEqual(messages_by_id(stored)["m-v1b"]["uid"], 9)


# ---------------------------------------------------------------------------
# scripts/migrate.py
# ---------------------------------------------------------------------------


class TestMigrateCli(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mm_migrate_cli_")
        self.root = Path(self._tmp.name)
        self.db = self.root / "inbox.db"
        self.backup = Path(str(self.db) + ".pre-migrate.bak")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_check_reports_pending_migrations_and_writes_nothing(self) -> None:
        legacy = legacy_snapshot_v0()
        make_db(self.db, legacy)
        before = self.db.read_bytes()

        proc = run_migrate("--db", str(self.db), "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["mode"], "check")
        self.assertEqual(report["before_version"], 0)
        self.assertEqual(report["after_version"], SCHEMA_VERSION)
        self.assertEqual([s["to"] for s in report["pending"]], [1, 2, 3])
        self.assertEqual(report["applied"], [])
        self.assertEqual(report["counts_before"], {"threads": 2, "messages": 3, "outbox": 0, "events": 0})
        self.assertIsNone(report["backup"])

        self.assertEqual(read_db(self.db), legacy)
        self.assertIsNone(read_meta_version(self.db), "a check must not stamp a version")
        self.assertFalse(self.backup.exists())

    def test_apply_bumps_version_writes_backup_and_keeps_counts(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        proc = run_migrate("--db", str(self.db), "--apply")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("0 -> 3", proc.stdout)
        self.assertTrue(self.backup.is_file(), "default pre-migration backup missing")

        backup_snapshot = read_db(self.backup)
        self.assertEqual(backup_snapshot["threads"], legacy_snapshot_v0()["threads"])

        stored = read_db(self.db)
        self.assertEqual(stored["schema_version"], 3)
        self.assertEqual(stored["next_uid"], 4)
        self.assertEqual(read_meta_version(self.db), 3)
        self.assertEqual(
            {mid: m.get("uid") for mid, m in messages_by_id(stored).items()},
            {"m-1": 1, "m-1b": 2, "m-2": 3},
        )

        store = InboxStore(db_path=str(self.db))
        try:
            self.assertEqual(len(store.state()["threads"]), 2)
        finally:
            store.close()

    def test_second_apply_is_a_noop(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        self.assertEqual(run_migrate("--db", str(self.db)).returncode, 0)
        first = read_db(self.db)

        proc = run_migrate("--db", str(self.db), "--apply", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["applied"], [])
        self.assertEqual(report["pending"], [])
        self.assertEqual(report["before_version"], 3)
        self.assertEqual(report["after_version"], 3)
        self.assertIsNone(report["backup"], "a no-op must not rewrite the backup")
        self.assertEqual(read_db(self.db)["schema_history"], first["schema_history"])
        self.assertEqual(report["counts_after"], report["counts_before"])

    def test_custom_backup_path(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        out = self.root / "copies" / "before.sqlite"
        proc = run_migrate("--db", str(self.db), "--apply", "--backup", str(out), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["backup"], str(out))
        self.assertTrue(out.is_file())
        self.assertEqual(read_db(out), legacy_snapshot_v0(), "the backup must be the pre-migration file")
        self.assertFalse(self.backup.exists())

    def test_no_backup_writes_no_copy(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        proc = run_migrate("--db", str(self.db), "--apply", "--no-backup", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNone(json.loads(proc.stdout)["backup"])
        self.assertFalse(self.backup.exists())
        self.assertEqual(read_db(self.db)["schema_version"], 3)

    def test_newer_schema_exits_3_and_leaves_the_file_alone(self) -> None:
        newer = {"schema_version": SCHEMA_VERSION + 1, "threads": []}
        make_db(self.db, newer)
        for flag in ("--check", "--apply"):
            proc = run_migrate("--db", str(self.db), flag, "--json")
            self.assertEqual(proc.returncode, 3, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["ok"])
            self.assertIn("newer than supported", report["error"])
        self.assertEqual(read_db(self.db), newer)
        self.assertFalse(self.backup.exists())

    def test_missing_database_exits_2(self) -> None:
        missing = self.root / "nope.db"
        for flag in ("--check", "--apply"):
            proc = run_migrate("--db", str(missing), flag)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("not found", proc.stderr)
        self.assertFalse(missing.exists())

    def test_directory_as_db_exits_2(self) -> None:
        proc = run_migrate("--db", str(self.root), "--check")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("directory", proc.stderr)

    def test_database_without_snapshot_gets_an_empty_current_version(self) -> None:
        make_db(self.db, None)
        proc = run_migrate("--db", str(self.db), "--apply", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["created"])
        self.assertEqual(report["after_version"], SCHEMA_VERSION)
        self.assertEqual(report["counts_after"], {"threads": 0, "messages": 0, "outbox": 0, "events": 0})
        stored = read_db(self.db)
        self.assertEqual(stored["schema_version"], SCHEMA_VERSION)
        self.assertEqual(stored["threads"], [])
        self.assertEqual(read_meta_version(self.db), SCHEMA_VERSION)

    def test_json_output_of_a_current_database(self) -> None:
        store = InboxStore(db_path=str(self.db))
        store.close()
        proc = run_migrate("--db", str(self.db), "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["before_version"], SCHEMA_VERSION)
        self.assertEqual(report["pending"], [])
        self.assertEqual(report["counts_before"]["threads"], 6)

    def test_text_output_names_the_steps_and_the_backup(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        proc = run_migrate("--db", str(self.db))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("schema: 0 -> 3 (3 applied)", proc.stdout)
        self.assertIn("0 -> 1:", proc.stdout)
        self.assertIn("1 -> 2:", proc.stdout)
        self.assertIn("2 -> 3:", proc.stdout)
        self.assertIn(str(self.backup), proc.stdout)

    def test_help_documents_the_stop_the_server_rule(self) -> None:
        proc = run_migrate("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Stop the server", proc.stdout)
        for option in ("--db", "--check", "--apply", "--backup", "--no-backup", "--json"):
            self.assertIn(option, proc.stdout)

    def test_backup_restore_sees_the_migrated_schema_version(self) -> None:
        make_db(self.db, legacy_snapshot_v0())
        InboxStore(db_path=str(self.db)).close()  # app-side migration, not the CLI
        archive = self.root / "post-migrate.tar.gz"
        proc = run_backup_restore("backup", "--db", str(self.db), "--out", str(archive))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        inspect = run_backup_restore("inspect", "--archive", str(archive), "--json")
        self.assertEqual(inspect.returncode, 0, inspect.stderr)
        manifest = json.loads(inspect.stdout)
        self.assertEqual(manifest["schema_version"], SCHEMA_VERSION)
        self.assertEqual(manifest["counts"], {"threads": 2, "messages": 3, "blobs": 0})


if __name__ == "__main__":
    unittest.main()
