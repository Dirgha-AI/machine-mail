#!/usr/bin/env python3
"""Back up, verify, restore and inspect Machine Mail SQLite state.

Machine Mail keeps its whole state in one SQLite database
(``python -m inbox serve --db PATH``): a JSON snapshot of threads, events and
paid-inbox state in ``kv``, content-addressed attachments in ``blobs`` and the
schema version in ``meta``. While the server runs, SQLite also owns
``PATH-wal`` and ``PATH-shm``, so a plain file copy is only consistent when the
server is stopped. This script uses SQLite's online backup API instead and
therefore works with a live server.

An archive is a ``.tar.gz`` containing::

    db.sqlite                 consistent snapshot taken via the backup API
    manifest.json             format, created_at, label, app, counts, sha256, bytes
    <db>.k9-secret.json       optional companion secret (``--include-sidecars``)

Commands::

    backup  --db PATH --out FILE [--label TEXT] [--include-sidecars] [--force]
    verify  --archive FILE
    restore --archive FILE --db PATH [--force] [--no-verify] [--no-sidecars]
    inspect --archive FILE [--json]

Exit codes: 0 ok, 2 usage or missing file, 3 verification failed,
4 target exists without ``--force``.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

APP = "machine-mail"
FORMAT_VERSION = 1
MANIFEST_NAME = "manifest.json"
DB_NAME = "db.sqlite"
SIDECAR_SUFFIX = ".k9-secret.json"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_VERIFY = 3
EXIT_TARGET_EXISTS = 4

_CHUNK = 1 << 20


class ArchiveError(Exception):
    """Raised for unusable input: missing/unreadable DB or archive."""


class TargetExists(Exception):
    """Raised when an output path exists and ``--force`` was not given."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _db_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Thread/message/blob counts read from a Machine Mail database."""
    try:
        row = conn.execute("SELECT value FROM kv WHERE key = 'snapshot'").fetchone()
        blob_row = conn.execute("SELECT COUNT(*) FROM blobs").fetchone()
    except sqlite3.Error as exc:
        raise ArchiveError(f"not a Machine Mail database ({exc})") from exc
    threads = 0
    messages = 0
    if row is not None and row[0]:
        try:
            snapshot = json.loads(row[0])
        except ValueError as exc:
            raise ArchiveError(f"snapshot value is not valid JSON ({exc})") from exc
        thread_list = snapshot.get("threads") if isinstance(snapshot, dict) else None
        if isinstance(thread_list, list):
            threads = len(thread_list)
            messages = sum(
                len(t.get("messages") or []) for t in thread_list if isinstance(t, dict)
            )
    blobs = int(blob_row[0]) if blob_row else 0
    return {"threads": threads, "messages": messages, "blobs": blobs}


def _snapshot_db(db: Path, dest: Path) -> None:
    """Copy ``db`` into ``dest`` through SQLite's online backup API."""
    try:
        src = sqlite3.connect(str(db), timeout=30.0)
    except sqlite3.Error as exc:
        raise ArchiveError(f"cannot open {db} ({exc})") from exc
    try:
        dst = sqlite3.connect(str(dest))
        try:
            src.backup(dst)
        finally:
            dst.close()
    except sqlite3.Error as exc:
        raise ArchiveError(f"online backup failed ({exc})") from exc
    finally:
        src.close()


def _sidecar_for(db: Path) -> Path:
    return Path(f"{db}{SIDECAR_SUFFIX}")


def _normalise(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """Reproducible archive members regardless of the host clock or user."""
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mode = 0o644
    return info


def _write_archive(members: Iterable[tuple[Path, str]], dest: Path) -> None:
    """Write a deterministic ``.tar.gz`` (sorted members, fixed metadata)."""
    with dest.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for path, arcname in members:
                    tar.add(path, arcname=arcname, filter=_normalise)


def _open_archive(archive: Path) -> tarfile.TarFile:
    try:
        return tarfile.open(archive, "r:gz")
    except FileNotFoundError as exc:
        raise ArchiveError(f"archive not found: {archive}") from exc
    except (tarfile.TarError, OSError) as exc:
        raise ArchiveError(f"not a readable .tar.gz archive ({exc})") from exc


def _safe_member_name(name: str) -> str | None:
    """Return a reason the member name is unsafe, or ``None`` when it is fine."""
    if not name or name.startswith(("/", "\\", ".")):
        return "unsafe member name"
    if "/" in name or "\\" in name or ".." in name:
        return "member name must be a plain file name"
    return None


def _read_manifest(archive: Path) -> dict[str, Any]:
    try:
        with _open_archive(archive) as tar:
            try:
                member = tar.getmember(MANIFEST_NAME)
            except KeyError:
                raise ArchiveError(f"archive has no {MANIFEST_NAME}") from None
            fh = tar.extractfile(member)
            if fh is None:
                raise ArchiveError(f"{MANIFEST_NAME} is not a regular file")
            raw = fh.read()
    except (EOFError, OSError, tarfile.TarError) as exc:
        raise ArchiveError(f"archive is damaged ({exc})") from exc
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ArchiveError(f"{MANIFEST_NAME} is not valid JSON ({exc})") from exc
    if not isinstance(manifest, dict):
        raise ArchiveError(f"{MANIFEST_NAME} must be a JSON object")
    return manifest


def _manifest_problems(manifest: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    if manifest.get("format") != FORMAT_VERSION:
        problems.append(f"manifest format is {manifest.get('format')!r}, expected {FORMAT_VERSION}")
    if manifest.get("app") != APP:
        problems.append(f"manifest app is {manifest.get('app')!r}, expected {APP!r}")
    created = manifest.get("created_at")
    if not isinstance(created, str):
        problems.append("manifest created_at is missing")
    else:
        try:
            datetime.fromisoformat(created.replace("Z", "+00:00"))
        except ValueError:
            problems.append(f"manifest created_at is not ISO 8601: {created!r}")
    if not isinstance(manifest.get("label"), str):
        problems.append("manifest label is missing")
    counts = manifest.get("counts")
    if not isinstance(counts, dict) or any(
        not isinstance(counts.get(k), int) for k in ("threads", "messages", "blobs")
    ):
        problems.append("manifest counts must be an object with integer threads/messages/blobs")
    digest = manifest.get("sha256")
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        problems.append("manifest sha256 is not a 64-character hex digest")
    if not isinstance(manifest.get("bytes"), int):
        problems.append("manifest bytes is missing")
    return problems


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------


@dataclass
class Verification:
    manifest: dict[str, Any] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    counts: dict[str, int] | None = None
    sha256: str = ""
    sidecars: list[str] = field(default_factory=list)
    integrity: str = ""

    @property
    def ok(self) -> bool:
        return not self.problems


def verify_archive(archive: Path) -> Verification:
    """Validate members, manifest, checksum and DB integrity of an archive."""
    result = Verification()
    try:
        with _open_archive(archive) as tar:
            members = tar.getmembers()
            by_name = {}
            for member in members:
                reason = _safe_member_name(member.name)
                if reason is not None:
                    result.problems.append(f"{reason}: {member.name!r}")
                    continue
                if not member.isfile():
                    result.problems.append(f"member is not a regular file: {member.name!r}")
                    continue
                by_name[member.name] = member

            if MANIFEST_NAME not in by_name:
                result.problems.append(f"archive has no {MANIFEST_NAME}")
                return result
            if DB_NAME not in by_name:
                result.problems.append(f"archive has no {DB_NAME}")
                return result

            raw_manifest = tar.extractfile(by_name[MANIFEST_NAME])
            if raw_manifest is None:
                result.problems.append(f"{MANIFEST_NAME} is not a regular file")
                return result
            try:
                manifest = json.loads(raw_manifest.read().decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                result.problems.append(f"{MANIFEST_NAME} is not valid JSON ({exc})")
                return result
            if not isinstance(manifest, dict):
                result.problems.append(f"{MANIFEST_NAME} must be a JSON object")
                return result
            result.manifest = manifest
            result.problems.extend(_manifest_problems(manifest))

            sidecars = manifest.get("sidecars") or []
            if not isinstance(sidecars, list):
                result.problems.append("manifest sidecars must be a list")
                sidecars = []
            for entry in sidecars:
                name = entry.get("name") if isinstance(entry, dict) else None
                if not isinstance(name, str):
                    result.problems.append("manifest sidecar entry has no name")
                    continue
                if name not in by_name:
                    result.problems.append(f"manifest lists a sidecar missing from the archive: {name}")
                    continue
                result.sidecars.append(name)

            expected_bytes = manifest.get("bytes")
            member_db = by_name[DB_NAME]
            if isinstance(expected_bytes, int) and member_db.size != expected_bytes:
                result.problems.append(
                    f"size mismatch: manifest says {expected_bytes} bytes, db.sqlite is {member_db.size}"
                )

            db_source = tar.extractfile(member_db)
            if db_source is None:
                result.problems.append(f"{DB_NAME} is not a regular file")
                return result
            with tempfile.TemporaryDirectory(prefix="mm-verify-") as tmp:
                extracted = Path(tmp) / DB_NAME
                with extracted.open("wb") as fh:
                    shutil.copyfileobj(db_source, fh)
                result.sha256 = _sha256_file(extracted)
                expected_sha = manifest.get("sha256")
                if isinstance(expected_sha, str) and result.sha256 != expected_sha:
                    result.problems.append(
                        f"sha256 mismatch: manifest {expected_sha}, db.sqlite {result.sha256}"
                    )
                try:
                    conn = sqlite3.connect(str(extracted))
                except sqlite3.Error as exc:
                    result.problems.append(f"cannot open db.sqlite ({exc})")
                    return result
                try:
                    try:
                        row = conn.execute("PRAGMA integrity_check").fetchone()
                        result.integrity = str(row[0]) if row else "unknown"
                        if result.integrity.lower() != "ok":
                            result.problems.append(f"PRAGMA integrity_check: {result.integrity}")
                        result.counts = _db_counts(conn)
                    except sqlite3.Error as exc:
                        result.problems.append(f"database check failed ({exc})")
                        return result
                finally:
                    conn.close()
                expected_counts = manifest.get("counts")
                if isinstance(expected_counts, dict) and result.counts is not None:
                    for key in ("threads", "messages", "blobs"):
                        if key in expected_counts and expected_counts[key] != result.counts[key]:
                            result.problems.append(
                                f"count mismatch for {key}: "
                                f"manifest {expected_counts[key]}, database {result.counts[key]}"
                            )
    except ArchiveError as exc:
        result.problems.append(str(exc))
    except (EOFError, OSError, tarfile.TarError) as exc:
        result.problems.append(f"archive is damaged ({exc})")
    return result


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_backup(args: argparse.Namespace) -> int:
    db = Path(args.db)
    out = Path(args.out)
    if db.is_dir():
        print(f"backup FAILED: {db} is a directory", file=sys.stderr)
        return EXIT_USAGE
    if not db.is_file():
        print(f"backup FAILED: database not found: {db}", file=sys.stderr)
        return EXIT_USAGE
    if out.exists() and not args.force:
        print(
            f"backup FAILED: {out} already exists (use --force to overwrite)",
            file=sys.stderr,
        )
        return EXIT_TARGET_EXISTS

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_archive = out.with_name(out.name + ".tmp")
    workdir = Path(tempfile.mkdtemp(prefix="mm-backup-"))
    try:
        snapshot = workdir / DB_NAME
        _snapshot_db(db, snapshot)

        conn = sqlite3.connect(str(snapshot))
        try:
            counts = _db_counts(conn)
            try:
                row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            except sqlite3.Error:
                row = None
        finally:
            conn.close()
        schema_version = int(row[0]) if row and str(row[0]).isdigit() else None

        members: list[tuple[Path, str]] = [(snapshot, DB_NAME)]

        sidecar_entries: list[dict[str, Any]] = []
        sidecar = _sidecar_for(db)
        if args.include_sidecars and sidecar.is_file():
            members.append((sidecar, sidecar.name))
            sidecar_entries.append(
                {
                    "name": sidecar.name,
                    "bytes": sidecar.stat().st_size,
                    "sha256": _sha256_file(sidecar),
                }
            )

        manifest: dict[str, Any] = {
            "format": FORMAT_VERSION,
            "app": APP,
            "created_at": _utc_now(),
            "label": args.label or "",
            "source_db": db.name,
            "schema_version": schema_version,
            "counts": counts,
            "sha256": _sha256_file(snapshot),
            "bytes": snapshot.stat().st_size,
            "sidecars": sidecar_entries,
        }
        manifest_path = workdir / MANIFEST_NAME
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        members.append((manifest_path, MANIFEST_NAME))

        _write_archive(sorted(members, key=lambda m: m[1]), tmp_archive)
        os.replace(tmp_archive, out)
    except ArchiveError as exc:
        print(f"backup FAILED: {exc}", file=sys.stderr)
        return EXIT_USAGE
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        if tmp_archive.exists():
            tmp_archive.unlink(missing_ok=True)

    print(f"backup OK: {out}")
    print(f"  label: {manifest['label'] or '(none)'}")
    print(
        f"  threads: {counts['threads']}  messages: {counts['messages']}  "
        f"blobs: {counts['blobs']}"
    )
    print(f"  db: {manifest['bytes']} bytes  sha256: {manifest['sha256']}")
    if sidecar_entries:
        for entry in sidecar_entries:
            print(f"  sidecar: {entry['name']} ({entry['bytes']} bytes, included)")
    elif args.include_sidecars:
        print("  sidecar: none found")
    else:
        print("  sidecar: not requested (use --include-sidecars)")
    return EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    archive = Path(args.archive)
    if not archive.is_file():
        print(f"verify FAILED: archive not found: {archive}", file=sys.stderr)
        return EXIT_USAGE
    result = verify_archive(archive)
    if not result.ok:
        for problem in result.problems:
            print(f"  - {problem}", file=sys.stderr)
        print(f"verify FAILED: {archive.name}: {result.problems[0]}", file=sys.stderr)
        return EXIT_VERIFY

    manifest = result.manifest
    counts = result.counts or {}
    print(f"verify OK: {archive}")
    print(f"  format: {manifest['format']}  app: {manifest['app']}")
    print(f"  created_at: {manifest['created_at']}  label: {manifest['label'] or '(none)'}")
    print(
        f"  threads: {counts.get('threads')}  messages: {counts.get('messages')}  "
        f"blobs: {counts.get('blobs')}"
    )
    print(f"  sha256: {result.sha256} (matches manifest)")
    print(f"  integrity_check: {result.integrity}")
    if result.sidecars:
        print(f"  sidecars: {', '.join(result.sidecars)}")
    return EXIT_OK


def _extract_member(tar: tarfile.TarFile, name: str, dest: Path) -> None:
    member = tar.getmember(name)
    fh = tar.extractfile(member)
    if fh is None:
        raise ArchiveError(f"{name} is not a regular file")
    with dest.open("wb") as out:
        shutil.copyfileobj(fh, out)
        out.flush()
        os.fsync(out.fileno())


def cmd_restore(args: argparse.Namespace) -> int:
    archive = Path(args.archive)
    target = Path(args.db)
    if not archive.is_file():
        print(f"restore FAILED: archive not found: {archive}", file=sys.stderr)
        return EXIT_USAGE
    if target.exists() and target.is_dir():
        print(f"restore FAILED: {target} is a directory", file=sys.stderr)
        return EXIT_USAGE

    if args.no_verify:
        try:
            manifest = _read_manifest(archive)
        except ArchiveError as exc:
            print(f"restore FAILED: {exc}", file=sys.stderr)
            return EXIT_VERIFY
    else:
        result = verify_archive(archive)
        if not result.ok:
            for problem in result.problems:
                print(f"  - {problem}", file=sys.stderr)
            print(f"restore FAILED: archive did not verify: {result.problems[0]}", file=sys.stderr)
            return EXIT_VERIFY
        manifest = result.manifest

    if target.exists() and not args.force:
        print(
            f"restore FAILED: {target} already exists (use --force to replace it)",
            file=sys.stderr,
        )
        print("  stop the server first: a running server holds the database open.",
              file=sys.stderr)
        return EXIT_TARGET_EXISTS

    target.parent.mkdir(parents=True, exist_ok=True)
    sidecars = [
        entry["name"]
        for entry in (manifest.get("sidecars") or [])
        if isinstance(entry, dict) and isinstance(entry.get("name"), str)
    ]
    sidecar_restored: list[str] = []
    sidecar_skipped: list[str] = []
    workdir = Path(tempfile.mkdtemp(prefix="mm-restore-"))
    staging = Path(str(target) + ".tmp")
    try:
        with _open_archive(archive) as tar:
            try:
                staged = workdir / DB_NAME
                _extract_member(tar, DB_NAME, staged)
            except (KeyError, ArchiveError) as exc:
                print(f"restore FAILED: archive has no usable {DB_NAME} ({exc})", file=sys.stderr)
                return EXIT_VERIFY

            conn = sqlite3.connect(str(staged))
            try:
                counts = _db_counts(conn)
            except ArchiveError as exc:
                print(f"restore FAILED: {exc}", file=sys.stderr)
                return EXIT_VERIFY
            finally:
                conn.close()

            # Stale WAL/SHM from the previous database would be replayed into
            # the restored file, so remove them before and after the swap.
            for suffix in ("-wal", "-shm"):
                Path(f"{target}{suffix}").unlink(missing_ok=True)

            # fsync needs a writable handle on Windows, so write the staging
            # copy ourselves rather than copying and re-opening it read-only.
            with staged.open("rb") as src_fh, staging.open("wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
            os.replace(staging, target)

            for suffix in ("-wal", "-shm"):
                Path(f"{target}{suffix}").unlink(missing_ok=True)

            for name in sidecars:
                if args.no_sidecars:
                    sidecar_skipped.append(name)
                    continue
                dest = Path(str(target) + SIDECAR_SUFFIX)
                if dest.exists() and not args.force:
                    sidecar_skipped.append(name)
                    continue
                try:
                    _extract_member(tar, name, dest)
                    try:
                        os.chmod(dest, 0o600)
                    except OSError:
                        pass
                    sidecar_restored.append(name)
                except (KeyError, ArchiveError) as exc:
                    print(f"  warning: sidecar {name} not restored ({exc})", file=sys.stderr)
                    sidecar_skipped.append(name)
    except ArchiveError as exc:
        print(f"restore FAILED: {exc}", file=sys.stderr)
        return EXIT_VERIFY
    except (EOFError, OSError, tarfile.TarError) as exc:
        print(f"restore FAILED: archive is damaged ({exc})", file=sys.stderr)
        return EXIT_VERIFY
    except sqlite3.Error as exc:
        print(f"restore FAILED: database error ({exc})", file=sys.stderr)
        return EXIT_VERIFY
    finally:
        staging.unlink(missing_ok=True)
        shutil.rmtree(workdir, ignore_errors=True)

    print(f"restore OK: {target}")
    print(f"  from: {archive}  label: {manifest.get('label') or '(none)'}")
    print(
        f"  threads: {counts['threads']}  messages: {counts['messages']}  "
        f"blobs: {counts['blobs']}"
    )
    if sidecar_restored:
        print(f"  sidecars restored: {', '.join(sidecar_restored)}")
    if sidecar_skipped:
        print(f"  sidecars skipped: {', '.join(sidecar_skipped)}")
    return EXIT_OK


def cmd_inspect(args: argparse.Namespace) -> int:
    archive = Path(args.archive)
    if not archive.is_file():
        print(f"inspect FAILED: archive not found: {archive}", file=sys.stderr)
        return EXIT_USAGE
    try:
        manifest = _read_manifest(archive)
    except ArchiveError as exc:
        print(f"inspect FAILED: {exc}", file=sys.stderr)
        return EXIT_VERIFY
    if args.json:
        print(json.dumps(manifest, indent=2, sort_keys=True))
        return EXIT_OK
    counts = manifest.get("counts") if isinstance(manifest.get("counts"), dict) else {}
    print(f"archive: {archive}")
    print(f"  format: {manifest.get('format')}")
    print(f"  app: {manifest.get('app')}")
    print(f"  created_at: {manifest.get('created_at')}")
    print(f"  label: {manifest.get('label') or '(none)'}")
    print(f"  schema_version: {manifest.get('schema_version')}")
    print(
        f"  threads: {counts.get('threads')}  messages: {counts.get('messages')}  "
        f"blobs: {counts.get('blobs')}"
    )
    print(f"  db: {manifest.get('bytes')} bytes  sha256: {manifest.get('sha256')}")
    sidecars = manifest.get("sidecars") or []
    if sidecars:
        names = [e.get("name") for e in sidecars if isinstance(e, dict)]
        print(f"  sidecars: {', '.join(str(n) for n in names)}")
    else:
        print("  sidecars: none")
    return EXIT_OK


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="backup_restore.py",
        description="Back up, verify, restore and inspect Machine Mail SQLite state.",
        epilog=(
            "Backups use SQLite's online backup API, so they are consistent even "
            "while the server is running. Restoring replaces the database file: "
            "stop the server first (the restore refuses an existing database "
            "unless --force is given)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="{backup,verify,restore,inspect}")

    p_backup = sub.add_parser(
        "backup",
        help="snapshot the database into a .tar.gz archive",
        description="Take a consistent snapshot of a live database and write a .tar.gz archive.",
    )
    p_backup.add_argument("--db", required=True, metavar="PATH", help="SQLite database to back up")
    p_backup.add_argument("--out", required=True, metavar="FILE", help="archive to write (.tar.gz)")
    p_backup.add_argument("--label", default="", metavar="TEXT", help="free-form note stored in the manifest")
    p_backup.add_argument(
        "--include-sidecars",
        action="store_true",
        help="also archive the companion <db>%s secret when it exists" % SIDECAR_SUFFIX,
    )
    p_backup.add_argument("--force", action="store_true", help="overwrite --out when it exists")
    p_backup.set_defaults(func=cmd_backup)

    p_verify = sub.add_parser(
        "verify",
        help="check an archive's manifest, checksum and database integrity",
        description="Validate archive members, manifest fields, sha256 and PRAGMA integrity_check.",
    )
    p_verify.add_argument("--archive", required=True, metavar="FILE", help="archive to verify")
    p_verify.set_defaults(func=cmd_verify)

    p_restore = sub.add_parser(
        "restore",
        help="replace a database file with the archive contents",
        description=(
            "Verify the archive, then replace the target database atomically. "
            "Stop the server first: a running server keeps the database open, so "
            "the restore refuses an existing file unless --force is given."
        ),
    )
    p_restore.add_argument("--archive", required=True, metavar="FILE", help="archive to restore")
    p_restore.add_argument("--db", required=True, metavar="PATH", help="database file to replace")
    p_restore.add_argument(
        "--force",
        action="store_true",
        help="replace an existing database (and sidecar) instead of refusing",
    )
    p_restore.add_argument("--no-verify", action="store_true", help="skip archive verification")
    p_restore.add_argument(
        "--no-sidecars", action="store_true", help="do not restore companion secret files"
    )
    p_restore.set_defaults(func=cmd_restore)

    p_inspect = sub.add_parser(
        "inspect",
        help="print archive metadata without extracting it",
        description="Read manifest.json from an archive and print its fields.",
    )
    p_inspect.add_argument("--archive", required=True, metavar="FILE", help="archive to inspect")
    p_inspect.add_argument("--json", action="store_true", help="emit the manifest as JSON")
    p_inspect.set_defaults(func=cmd_inspect)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
