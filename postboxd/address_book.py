"""Local address book for machine contacts (SQLite, stdlib only).

Each contact can carry a Nostr pubkey (64-char hex), a DID (``did:key`` /
``did:web`` / other DID), relay hints and free-form labels. Persistence uses a
single SQLite file with the same thread-safe, commit-per-write style as
``PostboxStorage``. No network calls are made here.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .discovery import validate_relay_url

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DID_RE = re.compile(r"^did:[a-z0-9]+:[^\s]+$")


class AddressBookError(ValueError):
    """Typed address-book validation error."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


@dataclass(frozen=True)
class Contact:
    pubkey: str | None
    did: str | None
    name: str | None
    relays: tuple[str, ...]
    labels: tuple[str, ...]
    nip05: str | None
    updated_at: int

    @property
    def key(self) -> str:
        if self.pubkey:
            return f"pubkey:{self.pubkey}"
        assert self.did is not None
        return f"did:{self.did}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "pubkey": self.pubkey,
            "did": self.did,
            "name": self.name,
            "relays": list(self.relays),
            "labels": list(self.labels),
            "nip05": self.nip05,
            "updated_at": self.updated_at,
        }


def _validate_pubkey(pubkey: str | None) -> str | None:
    if pubkey is None:
        return None
    if not isinstance(pubkey, str) or not _HEX64_RE.fullmatch(pubkey):
        raise AddressBookError("INVALID_PUBKEY", "pubkey must be 64-char lowercase hex")
    return pubkey


def _validate_did(did: str | None) -> str | None:
    if did is None:
        return None
    if not isinstance(did, str) or not _DID_RE.fullmatch(did):
        raise AddressBookError("INVALID_DID", "DID must look like did:<method>:<identifier>")
    return did


def _validate_relays(relays: Iterable[str] | None) -> tuple[str, ...]:
    if relays is None:
        return ()
    if isinstance(relays, str):
        relays = [relays]
    out: list[str] = []
    for relay in relays:
        if not isinstance(relay, str):
            raise AddressBookError("INVALID_RELAY", "relay entries must be strings")
        try:
            validate_relay_url(relay)
        except ValueError as exc:
            raise AddressBookError("INVALID_RELAY", str(exc)) from exc
        if relay not in out:
            out.append(relay)
    return tuple(out)


def _validate_labels(labels: Iterable[str] | None) -> tuple[str, ...]:
    if labels is None:
        return ()
    if isinstance(labels, str):
        labels = [labels]
    out: list[str] = []
    for label in labels:
        if not isinstance(label, str):
            raise AddressBookError("INVALID_LABEL", "labels must be strings")
        norm = label.strip()
        if not norm:
            raise AddressBookError("INVALID_LABEL", "labels must not be empty")
        if len(norm) > 64 or any(ch.isspace() for ch in norm):
            raise AddressBookError("INVALID_LABEL", "labels must be <=64 chars without whitespace")
        if norm not in out:
            out.append(norm)
    return tuple(out)


def _validate_nip05(nip05: str | None) -> str | None:
    if nip05 is None:
        return None
    if not isinstance(nip05, str) or nip05.count("@") != 1 or any(ch.isspace() for ch in nip05):
        raise AddressBookError("INVALID_NIP05", "nip05 must be name@domain")
    return nip05


class AddressBook:
    """SQLite-backed contact store with CRUD and label filtering."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS contacts (
                    contact_key TEXT PRIMARY KEY,
                    pubkey TEXT UNIQUE,
                    did TEXT UNIQUE,
                    name TEXT,
                    relays_json TEXT NOT NULL,
                    labels_json TEXT NOT NULL,
                    nip05 TEXT,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS address_book_meta (
                    meta_key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            self.conn.commit()

    def _row_to_contact(self, row: sqlite3.Row) -> Contact:
        return Contact(
            pubkey=row["pubkey"],
            did=row["did"],
            name=row["name"],
            relays=tuple(json.loads(row["relays_json"])),
            labels=tuple(json.loads(row["labels_json"])),
            nip05=row["nip05"],
            updated_at=int(row["updated_at"]),
        )

    def _find_row(self, pubkey: str | None, did: str | None) -> sqlite3.Row | None:
        if pubkey:
            row = self.conn.execute("SELECT * FROM contacts WHERE pubkey = ?", (pubkey,)).fetchone()
            if row:
                return row
        if did:
            row = self.conn.execute("SELECT * FROM contacts WHERE did = ?", (did,)).fetchone()
            if row:
                return row
        return None

    def _check_conflicts(
        self, pubkey: str | None, did: str | None, exclude_key: str | None
    ) -> None:
        if pubkey:
            row = self.conn.execute("SELECT contact_key FROM contacts WHERE pubkey = ?", (pubkey,)).fetchone()
            if row is not None and row["contact_key"] != exclude_key:
                raise AddressBookError("DUPLICATE_CONTACT", "pubkey belongs to another contact")
        if did:
            row = self.conn.execute("SELECT contact_key FROM contacts WHERE did = ?", (did,)).fetchone()
            if row is not None and row["contact_key"] != exclude_key:
                raise AddressBookError("DUPLICATE_CONTACT", "DID belongs to another contact")

    def upsert_contact(
        self,
        *,
        pubkey: str | None = None,
        did: str | None = None,
        relays: Iterable[str] | None = None,
        labels: Iterable[str] | None = None,
        name: str | None = None,
        nip05: str | None = None,
    ) -> Contact:
        pubkey = _validate_pubkey(pubkey)
        did = _validate_did(did)
        if pubkey is None and did is None:
            raise AddressBookError("INVALID_CONTACT", "a contact requires a pubkey and/or DID")
        relays_norm = _validate_relays(relays) if relays is not None else None
        labels_norm = _validate_labels(labels) if labels is not None else None
        nip05_norm = _validate_nip05(nip05) if nip05 is not None else None
        if name is not None and (not isinstance(name, str) or not name.strip()):
            raise AddressBookError("INVALID_NAME", "name must be a non-empty string")

        now = int(time.time())
        with self._lock:
            existing = self._find_row(pubkey, did)
            if existing is not None:
                # Preserve fields that were not supplied in an update.
                merged_pubkey = pubkey if pubkey is not None else existing["pubkey"]
                merged_did = did if did is not None else existing["did"]
                merged_name = name.strip() if name is not None else existing["name"]
                merged_relays = (
                    list(relays_norm) if relays_norm is not None else json.loads(existing["relays_json"])
                )
                merged_labels = (
                    list(labels_norm) if labels_norm is not None else json.loads(existing["labels_json"])
                )
                merged_nip05 = nip05_norm if nip05_norm is not None else existing["nip05"]
                # If adding a pubkey/DID that is already owned by a different row, fail clearly.
                self._check_conflicts(merged_pubkey, merged_did, existing["contact_key"])
                key = existing["contact_key"]
                if key != f"pubkey:{merged_pubkey}" and key != f"did:{merged_did}":
                    key = f"pubkey:{merged_pubkey}" if merged_pubkey else f"did:{merged_did}"
                self.conn.execute(
                    """
                    UPDATE contacts
                       SET contact_key = ?, pubkey = ?, did = ?, name = ?,
                           relays_json = ?, labels_json = ?, nip05 = ?, updated_at = ?
                     WHERE contact_key = ?
                    """,
                    (
                        key,
                        merged_pubkey,
                        merged_did,
                        merged_name,
                        json.dumps(merged_relays),
                        json.dumps(merged_labels),
                        merged_nip05,
                        now,
                        existing["contact_key"],
                    ),
                )
            else:
                self._check_conflicts(pubkey, did, None)
                key = f"pubkey:{pubkey}" if pubkey else f"did:{did}"
                self.conn.execute(
                    """
                    INSERT INTO contacts
                        (contact_key, pubkey, did, name, relays_json, labels_json, nip05, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        pubkey,
                        did,
                        name.strip() if name is not None else None,
                        json.dumps(list(relays_norm or ())),
                        json.dumps(list(labels_norm or ())),
                        nip05_norm,
                        now,
                    ),
                )
            self.conn.commit()
        contact = self.get_contact(pubkey=pubkey, did=did)
        assert contact is not None
        return contact

    def get_contact(self, *, pubkey: str | None = None, did: str | None = None) -> Contact | None:
        if pubkey is None and did is None:
            raise AddressBookError("INVALID_LOOKUP", "provide pubkey or did")
        pubkey = _validate_pubkey(pubkey)
        did = _validate_did(did)
        with self._lock:
            row = self._find_row(pubkey, did)
        return self._row_to_contact(row) if row is not None else None

    def delete_contact(self, *, pubkey: str | None = None, did: str | None = None) -> bool:
        if pubkey is None and did is None:
            raise AddressBookError("INVALID_LOOKUP", "provide pubkey or did")
        pubkey = _validate_pubkey(pubkey)
        did = _validate_did(did)
        with self._lock:
            row = self._find_row(pubkey, did)
            if row is None:
                return False
            self.conn.execute("DELETE FROM contacts WHERE contact_key = ?", (row["contact_key"],))
            self.conn.commit()
            return True

    def list_contacts(self, *, label: str | None = None) -> list[Contact]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM contacts ORDER BY updated_at, contact_key").fetchall()
        contacts = [self._row_to_contact(row) for row in rows]
        if label is not None:
            contacts = [c for c in contacts if label in c.labels]
        return contacts

    def set_self_relays(self, relays: Iterable[str]) -> tuple[str, ...]:
        normalized = _validate_relays(relays)
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO address_book_meta (meta_key, value_json, updated_at)
                VALUES ('self_relays', ?, ?)
                ON CONFLICT(meta_key) DO UPDATE SET value_json = excluded.value_json,
                                                    updated_at = excluded.updated_at
                """,
                (json.dumps(list(normalized)), int(time.time())),
            )
            self.conn.commit()
        return normalized

    def get_self_relays(self) -> tuple[str, ...]:
        with self._lock:
            row = self.conn.execute(
                "SELECT value_json FROM address_book_meta WHERE meta_key = 'self_relays'"
            ).fetchone()
        if row is None:
            return ()
        return tuple(json.loads(row["value_json"]))

    def close(self) -> None:
        with self._lock:
            self.conn.close()
