"""Backup/restore CLI tests: online snapshot, verify, restore, and refusals.

Each test builds a real DB-backed ``InboxStore``, then drives
``scripts/backup_restore.py`` as a subprocess exactly as an operator would.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from inbox.store import InboxStore

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "backup_restore.py"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=120,
    )


def _rewrite_member(src: Path, dest: Path, name: str, payload: bytes) -> None:
    """Copy an archive, replacing one regular member's bytes."""
    with tarfile.open(src, "r:gz") as tin, tarfile.open(dest, "w:gz") as tout:
        for member in tin.getmembers():
            fh = tin.extractfile(member)
            data = fh.read() if fh is not None else b""
            if member.name == name:
                data = payload
            info = tarfile.TarInfo(member.name)
            info.size = len(data)
            info.mode = member.mode
            tout.addfile(info, io.BytesIO(data))


class BackupRestoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mm_backup_")
        self.root = Path(self._tmp.name)
        self.db = self.root / "inbox.db"
        self.archive = self.root / "inbox-backup.tar.gz"

        store = InboxStore(db_path=str(self.db))
        code, _ = store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Backup me", "first body")
        self.assertEqual(code, 200)
        code, _ = store.compose(
            "laptop@dirgha.mail", "cnc-01@dirgha.mail", "Re: CNC", "ok", reply_to_thread="th-002"
        )
        self.assertEqual(code, 200)
        code, meta = store.attach(
            "note.txt", "text/plain", base64.b64encode(b"backup me").decode()
        )
        self.assertEqual(code, 200)
        code, _ = store.compose(
            "laptop@dirgha.mail",
            "ops@dirgha.mail",
            "With attachment",
            "attached",
            attachments=[meta["hash"]],
        )
        self.assertEqual(code, 200)
        snapshot = store.persistence.load_snapshot()
        self._snapshot = snapshot
        self.expected_counts = {
            "threads": len(snapshot["threads"]),
            "messages": sum(len(t["messages"]) for t in snapshot["threads"]),
            "blobs": 1,
        }
        store.close()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ---- helpers ----------------------------------------------------------

    def backup(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return run_cli(
            "backup", "--db", str(self.db), "--out", str(self.archive), "--label", "nightly", *extra
        )

    def manifest(self, archive: Path | None = None) -> dict:
        with tarfile.open(archive or self.archive, "r:gz") as tar:
            fh = tar.extractfile("manifest.json")
            assert fh is not None
            return json.loads(fh.read().decode("utf-8"))

    def member_bytes(self, name: str) -> bytes:
        with tarfile.open(self.archive, "r:gz") as tar:
            fh = tar.extractfile(name)
            assert fh is not None
            return fh.read()

    def subjects(self) -> list[str]:
        return sorted(t["subject"] for t in self._snapshot["threads"])

    # ---- backup -----------------------------------------------------------

    def test_backup_writes_archive_manifest_and_checksum(self) -> None:
        proc = self.backup()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(self.archive.is_file())
        self.assertIn("backup OK", proc.stdout)

        with tarfile.open(self.archive, "r:gz") as tar:
            names = sorted(tar.getnames())
        self.assertEqual(names, ["db.sqlite", "manifest.json"])

        manifest = self.manifest()
        self.assertEqual(manifest["format"], 1)
        self.assertEqual(manifest["app"], "machine-mail")
        self.assertEqual(manifest["label"], "nightly")
        self.assertTrue(manifest["created_at"].endswith("Z"))
        self.assertEqual(manifest["counts"], self.expected_counts)

        db_bytes = self.member_bytes("db.sqlite")
        self.assertEqual(manifest["bytes"], len(db_bytes))
        self.assertEqual(manifest["sha256"], hashlib.sha256(db_bytes).hexdigest())

    def test_backup_includes_sidecar_only_on_request(self) -> None:
        sidecar = Path(f"{self.db}.k9-secret.json")
        sidecar.write_text(json.dumps({"user": "laptop@dirgha.mail", "secret": "s3cret"}), encoding="utf-8")

        self.assertEqual(self.backup().returncode, 0)
        self.assertEqual(self.manifest()["sidecars"], [])

        self.assertEqual(self.backup("--include-sidecars", "--force").returncode, 0)
        manifest = self.manifest()
        self.assertEqual([e["name"] for e in manifest["sidecars"]], [sidecar.name])
        self.assertEqual(
            manifest["sidecars"][0]["sha256"], hashlib.sha256(sidecar.read_bytes()).hexdigest()
        )
        with tarfile.open(self.archive, "r:gz") as tar:
            self.assertIn(sidecar.name, tar.getnames())

    def test_backup_refuses_existing_out_without_force(self) -> None:
        self.archive.write_bytes(b"previous archive")
        proc = self.backup()
        self.assertEqual(proc.returncode, 4)
        self.assertIn("--force", proc.stderr)
        self.assertEqual(self.archive.read_bytes(), b"previous archive")

        proc = self.backup("--force")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.manifest()["counts"], self.expected_counts)

    def test_backup_while_store_connection_is_open(self) -> None:
        db = self.root / "live.db"
        store = InboxStore(db_path=str(db))
        try:
            code, _ = store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Live", "still running")
            self.assertEqual(code, 200)
            expected = store.persistence.load_snapshot()
            # Server still running: the WAL holds recent commits.
            self.assertTrue(Path(f"{db}-wal").exists())
            proc = run_cli(
                "backup", "--db", str(db), "--out", str(self.archive), "--label", "online"
            )
        finally:
            store.close()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        manifest = self.manifest()
        self.assertEqual(manifest["counts"]["threads"], len(expected["threads"]))
        self.assertEqual(
            manifest["counts"]["messages"],
            sum(len(t["messages"]) for t in expected["threads"]),
        )
        self.assertEqual(run_cli("verify", "--archive", str(self.archive)).returncode, 0)

    # ---- verify -----------------------------------------------------------

    def test_verify_passes_with_counts(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        proc = run_cli("verify", "--archive", str(self.archive))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("verify OK", proc.stdout)
        self.assertIn(f"threads: {self.expected_counts['threads']}", proc.stdout)
        self.assertIn("integrity_check: ok", proc.stdout)

    def test_verify_detects_tampered_database(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        tampered = self.root / "tampered.tar.gz"
        _rewrite_member(self.archive, tampered, "db.sqlite", b"not a sqlite database")
        proc = run_cli("verify", "--archive", str(tampered))
        self.assertEqual(proc.returncode, 3)
        self.assertIn("verify FAILED", proc.stderr)

    def test_verify_rejects_non_archive(self) -> None:
        self.archive.write_bytes(b"\x1f\x8bnot really a tarball")
        proc = run_cli("verify", "--archive", str(self.archive))
        self.assertEqual(proc.returncode, 3)
        self.assertIn("verify FAILED", proc.stderr)

    def test_verify_rejects_truncated_archive(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        data = self.archive.read_bytes()
        self.archive.write_bytes(data[: len(data) // 2])
        proc = run_cli("verify", "--archive", str(self.archive))
        self.assertEqual(proc.returncode, 3)
        self.assertIn("verify FAILED", proc.stderr)

    def test_verify_missing_archive_exits_2(self) -> None:
        proc = run_cli("verify", "--archive", str(self.root / "missing.tar.gz"))
        self.assertEqual(proc.returncode, 2)

    # ---- restore ----------------------------------------------------------

    def test_restore_to_new_path_round_trip(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        restored = self.root / "restored" / "inbox.db"
        proc = run_cli("restore", "--archive", str(self.archive), "--db", str(restored))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("restore OK", proc.stdout)
        self.assertTrue(restored.is_file())

        store = InboxStore(db_path=str(restored))
        try:
            self.assertEqual(sorted(t["subject"] for t in store.state()["threads"]), self.subjects())
            thread = store.thread("th-c001")
            self.assertIsNotNone(thread)
            self.assertEqual(thread["messages"][0]["human_markdown"], "first body")
            self.assertEqual(len(store.thread("th-002")["messages"]), 2)
        finally:
            store.close()

    def test_restore_sidecar_behaviour(self) -> None:
        sidecar = Path(f"{self.db}.k9-secret.json")
        sidecar.write_text('{"secret": "keep"}', encoding="utf-8")
        self.assertEqual(self.backup("--include-sidecars").returncode, 0)

        with_sidecar = self.root / "a" / "inbox.db"
        proc = run_cli("restore", "--archive", str(self.archive), "--db", str(with_sidecar))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(Path(f"{with_sidecar}.k9-secret.json").read_bytes(), sidecar.read_bytes())

        without = self.root / "b" / "inbox.db"
        proc = run_cli(
            "restore", "--archive", str(self.archive), "--db", str(without), "--no-sidecars"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(Path(f"{without}.k9-secret.json").exists())

    def test_restore_refuses_existing_db_without_force(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        original = b"existing database bytes"
        self.db.write_bytes(original)
        proc = run_cli("restore", "--archive", str(self.archive), "--db", str(self.db))
        self.assertEqual(proc.returncode, 4)
        self.assertIn("--force", proc.stderr)
        self.assertIn("stop the server", proc.stderr)
        self.assertEqual(self.db.read_bytes(), original)

    def test_restore_force_replaces_and_removes_stale_wal(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        self.db.write_bytes(b"stale database")
        stale = [Path(f"{self.db}-wal"), Path(f"{self.db}-shm")]
        for path in stale:
            path.write_bytes(b"stale")
        proc = run_cli("restore", "--archive", str(self.archive), "--db", str(self.db), "--force")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for path in stale:
            self.assertFalse(path.exists(), f"{path.name} should have been removed")
        conn = sqlite3.connect(str(self.db))
        try:
            snapshot = json.loads(conn.execute("SELECT value FROM kv WHERE key='snapshot'").fetchone()[0])
        finally:
            conn.close()
        self.assertEqual(len(snapshot["threads"]), self.expected_counts["threads"])
        self.assertEqual(
            sum(len(t["messages"]) for t in snapshot["threads"]), self.expected_counts["messages"]
        )

    def test_restore_fails_on_corrupted_archive(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        tampered = self.root / "tampered.tar.gz"
        _rewrite_member(self.archive, tampered, "db.sqlite", b"garbage")
        target = self.root / "fresh.db"
        proc = run_cli("restore", "--archive", str(tampered), "--db", str(target))
        self.assertEqual(proc.returncode, 3)
        self.assertFalse(target.exists())

    def test_restore_no_verify_skips_checks(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        target = self.root / "no-verify.db"
        proc = run_cli(
            "restore", "--archive", str(self.archive), "--db", str(target), "--no-verify"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        conn = sqlite3.connect(str(target))
        try:
            value = conn.execute("SELECT value FROM kv WHERE key='snapshot'").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(len(json.loads(value)["threads"]), self.expected_counts["threads"])

    # ---- inspect / usage --------------------------------------------------

    def test_inspect_json_and_text(self) -> None:
        self.assertEqual(self.backup().returncode, 0)
        proc = run_cli("inspect", "--archive", str(self.archive), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        manifest = json.loads(proc.stdout)
        self.assertEqual(manifest["format"], 1)
        self.assertEqual(manifest["counts"], self.expected_counts)
        self.assertEqual(len(manifest["sha256"]), 64)

        text = run_cli("inspect", "--archive", str(self.archive))
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("label: nightly", text.stdout)
        self.assertNotIn("{", text.stdout)

    def test_missing_database_exits_2(self) -> None:
        proc = run_cli(
            "backup", "--db", str(self.root / "nope.db"), "--out", str(self.root / "x.tar.gz")
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not found", proc.stderr)
        self.assertFalse((self.root / "x.tar.gz").exists())

    def test_help_documents_stop_server(self) -> None:
        top = run_cli("--help")
        self.assertEqual(top.returncode, 0)
        for command in ("backup", "verify", "restore", "inspect"):
            self.assertIn(command, top.stdout)
        restore_help = run_cli("restore", "--help")
        self.assertEqual(restore_help.returncode, 0)
        self.assertIn("stop the server", " ".join(restore_help.stdout.split()).lower())
        self.assertIn("--no-verify", restore_help.stdout)


if __name__ == "__main__":
    unittest.main()
