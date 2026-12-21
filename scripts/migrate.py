#!/usr/bin/env python3
"""Apply forward schema migrations to a Machine Mail SQLite store.

Machine Mail keeps its whole state in one SQLite database: a JSON snapshot of
threads, events, outbox and paid-inbox state under ``kv['snapshot']``, the
attachment blobs in ``blobs`` and a few settings in ``kv``/``meta``. The
snapshot document is versioned (see :mod:`inbox.migrations`); an application
build migrates a legacy snapshot automatically when it opens the database, and
this script does the same job with an audit trail, a backup and no server.

Usage::

    migrate.py --db PATH --check            # report version, pending steps, counts
    migrate.py --db PATH                    # apply (default)
    migrate.py --db PATH --apply --backup OUT
    migrate.py --db PATH --apply --no-backup
    migrate.py --db PATH --check --json

Exit codes: 0 ok / nothing to do, 2 bad usage or missing database,
3 the snapshot was written by a newer build (there are no down-migrations).

Stop the server first. The server holds its own copy of the snapshot in memory
and re-saves it on the next mutation, which would overwrite a migration applied
underneath it; a backup/restore archive or an offline copy is the way to run
this against a live installation.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from inbox.migrations import (  # noqa: E402 - path bootstrap must run first
    SCHEMA_VERSION,
    Migration,
    SnapshotError,
    detect_version,
    empty_snapshot,
    has_kv_table,
    migrate_snapshot,
    pending_migrations,
    read_snapshot,
    snapshot_counts,
    write_snapshot,
)

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_NEWER = 3

DEFAULT_BACKUP_SUFFIX = ".pre-migrate.bak"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _step_entry(step: Migration) -> dict[str, Any]:
    return {"from": step.from_version, "to": step.to_version, "desc": step.description}


def _connect(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db), timeout=15.0)
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def _backup_db(db: Path, dest: Path) -> Path:
    """Copy ``db`` to ``dest`` through SQLite's online backup API."""
    if dest.resolve() == db.resolve():
        raise ValueError("the backup path must differ from --db")
    dest.parent.mkdir(parents=True, exist_ok=True)
    # A leftover file (or its journal) would otherwise be partially overwritten.
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(str(dest) + suffix).unlink(missing_ok=True)
    src = sqlite3.connect(str(db), timeout=30.0)
    try:
        dst = sqlite3.connect(str(dest))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return dest


def _take_backup(db: Path, dest: Path, report: dict[str, Any]) -> bool:
    """Write the pre-migration copy; on failure record why and stop (no write)."""
    try:
        report["backup"] = str(_backup_db(db, dest))
        return True
    except (OSError, sqlite3.Error, ValueError) as exc:
        report.update(ok=False, error=f"backup to {dest} failed ({exc}); database left untouched")
        return False


def _counts_text(counts: dict[str, int] | None) -> str:
    if not counts:
        return "(none)"
    return (
        f"threads={counts['threads']} messages={counts['messages']} "
        f"outbox={counts['outbox']} events={counts['events']}"
    )


def _schema_text(report: dict[str, Any]) -> str:
    before = report.get("before_version")
    after = report.get("after_version")
    applied = report.get("applied") or []
    pending = report.get("pending") or []
    if report.get("created"):
        if report.get("mode") == "check":
            return f"no snapshot -> would be {after} (an empty store)"
        return f"no snapshot -> {after} (empty snapshot written)"
    if before is None:
        return f"missing -> {after}"
    if before > SCHEMA_VERSION:
        return f"{before} (refused: newer than supported {SCHEMA_VERSION})"
    if applied:
        return f"{before} -> {after} ({len(applied)} applied)"
    if pending:
        return f"{before} -> {after} ({len(pending)} migration(s) pending)"
    return f"{before} -> {after} (up to date, nothing pending)"


# ---------------------------------------------------------------------------
# the operation
# ---------------------------------------------------------------------------


def migrate_db(
    path: str | Path,
    *,
    apply: bool = True,
    backup_path: str | Path | None = None,
    no_backup: bool = False,
    at: int | None = None,
) -> tuple[int, dict[str, Any]]:
    """Inspect or migrate one database; returns ``(exit_code, report)``."""
    db = Path(path)
    report: dict[str, Any] = {
        "db": str(db),
        "mode": "apply" if apply else "check",
        "ok": True,
        "created": False,
        "before_version": None,
        "after_version": None,
        "pending": [],
        "applied": [],
        "backup": None,
        "counts_before": None,
        "counts_after": None,
        "schema_history": [],
    }

    if db.is_dir():
        report.update(ok=False, error=f"{db} is a directory")
        return EXIT_USAGE, report
    if not db.is_file():
        report.update(ok=False, error=f"database not found: {db}")
        return EXIT_USAGE, report

    try:
        conn = _connect(db)
    except sqlite3.Error as exc:
        report.update(ok=False, error=f"cannot open {db} ({exc})")
        return EXIT_USAGE, report

    try:
        try:
            has_kv = has_kv_table(conn)
            snapshot = read_snapshot(conn) if has_kv else None
        except sqlite3.Error as exc:
            report.update(ok=False, error=f"not a readable SQLite database ({exc})")
            return EXIT_USAGE, report
        except SnapshotError as exc:
            report.update(ok=False, error=str(exc))
            return EXIT_USAGE, report

        # ---- no snapshot yet: an empty store, or a database without a kv table
        if snapshot is None:
            report["created"] = True
            report["before_version"] = None
            report["after_version"] = SCHEMA_VERSION
            report["pending"] = []
            report["applied"] = []
            if not apply:
                return EXIT_OK, report
            if not no_backup:
                dest = Path(backup_path) if backup_path else db.with_name(
                    db.name + DEFAULT_BACKUP_SUFFIX
                )
                if not _take_backup(db, dest, report):
                    return EXIT_USAGE, report
            fresh = empty_snapshot()
            write_snapshot(conn, fresh)
            report["counts_after"] = snapshot_counts(fresh)
            return EXIT_OK, report

        # ---- a snapshot exists: this is a normal versioned upgrade
        before = detect_version(snapshot)
        report["before_version"] = before
        report["counts_before"] = snapshot_counts(snapshot)
        if before > SCHEMA_VERSION:
            report.update(
                ok=False,
                after_version=before,
                error=f"snapshot schema {before} newer than supported {SCHEMA_VERSION}",
            )
            return EXIT_NEWER, report

        steps = pending_migrations(before)
        report["pending"] = [_step_entry(step) for step in steps]

        if not apply:
            # --check never writes: after_version is what an --apply would reach.
            report["after_version"] = SCHEMA_VERSION if steps else before
            if not steps:
                report["counts_after"] = report["counts_before"]
                report["schema_history"] = snapshot.get("schema_history") or []
            return EXIT_OK, report

        if not steps:
            report["after_version"] = before
            report["counts_after"] = report["counts_before"]
            report["schema_history"] = snapshot.get("schema_history") or []
            return EXIT_OK, report

        if not no_backup:
            dest = Path(backup_path) if backup_path else db.with_name(
                db.name + DEFAULT_BACKUP_SUFFIX
            )
            if not _take_backup(db, dest, report):
                return EXIT_USAGE, report

        try:
            migrated, applied = migrate_snapshot(snapshot, at=at)
            write_snapshot(conn, migrated)
        except SnapshotError as exc:
            report.update(ok=False, error=str(exc))
            return EXIT_USAGE, report

        report["applied"] = applied
        report["after_version"] = detect_version(migrated)
        report["counts_after"] = snapshot_counts(migrated)
        report["schema_history"] = migrated.get("schema_history") or []
        return EXIT_OK, report
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------


def print_report(report: dict[str, Any], *, stream: Any = None) -> None:
    """Human-readable report (the JSON form is printed by ``main``)."""
    out = stream or sys.stdout
    if not report.get("ok"):
        print(f"migrate FAILED: {report.get('error')}", file=sys.stderr)
    print(f"db: {report['db']}", file=out)
    print(f"mode: {report['mode']}", file=out)
    print(f"schema: {_schema_text(report)}", file=out)
    for step in report.get("applied") or report.get("pending") or []:
        marker = "applied" if report.get("applied") else "pending"
        print(f"  - {step['from']} -> {step['to']}: {step['desc']} ({marker})", file=out)
    if report.get("created"):
        if report["mode"] == "check":
            print("  (the database has no snapshot; --apply would write an empty one)", file=out)
        else:
            print("  (the database had no snapshot; one was written empty)", file=out)
    print(f"counts before: {_counts_text(report.get('counts_before'))}", file=out)
    if report.get("counts_after") is not None:
        print(f"counts after:  {_counts_text(report.get('counts_after'))}", file=out)
    if report.get("backup"):
        print(f"backup: {report['backup']} (written before the upgrade)", file=out)
    elif report["mode"] == "apply" and (report.get("applied") or report.get("created")):
        print("backup: none (--no-backup)", file=out)
    elif report["mode"] == "check":
        print("write: none (--check only reports)", file=out)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="migrate.py",
        description="Upgrade a Machine Mail SQLite store to the current snapshot schema.",
        epilog=(
            "Stop the server first: a running server keeps its own copy of the "
            "snapshot in memory and re-saves it on the next mutation, undoing a "
            "migration applied underneath it. --check writes nothing. --apply (the "
            "default) copies the database with SQLite's online backup API before "
            "touching it. Exit codes: 0 ok or nothing to do, 2 bad usage or missing "
            "database, 3 the snapshot came from a newer build (no down-migrations: "
            "restore a backup instead)."
        ),
    )
    parser.add_argument("--db", required=True, metavar="PATH", help="SQLite database to upgrade")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="report the current version, pending migrations and counts; write nothing",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="apply pending migrations (the default when neither flag is given)",
    )
    keep = parser.add_mutually_exclusive_group()
    keep.add_argument(
        "--backup",
        metavar="OUT",
        default=None,
        help=f"write the pre-migration copy here (default: <db>{DEFAULT_BACKUP_SUFFIX})",
    )
    keep.add_argument(
        "--no-backup",
        action="store_true",
        help="apply without taking a backup copy first",
    )
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    code, report = migrate_db(
        args.db,
        apply=not args.check,
        backup_path=args.backup,
        no_backup=args.no_backup,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print_report(report)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
