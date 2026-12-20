"""Mail-client authentication for the IMAP/SMTP gateway.

App passwords are per-device secrets: the gateway stores only a salted
PBKDF2-HMAC-SHA256 hash of the secret, never the secret itself. Each record
carries scopes (``imap``, ``smtp``), an optional expiry timestamp and a
revocation timestamp. Failed logins are counted per ``(scope, username)`` and
locked out for a cool-down window.

Nothing here depends on a network stack, so it is usable from the CLI
(``python -m inbox app-password ...``), the gateways and tests alike.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass, replace
from typing import Any, Callable, Iterable, Protocol

KNOWN_SCOPES: tuple[str, ...] = ("imap", "smtp")
TOKEN_PREFIX = "mmap"
DEFAULT_ITERATIONS = 210_000
SALT_BYTES = 16
DEFAULT_MAX_FAILURES = 5
DEFAULT_LOCKOUT_SECONDS = 300.0


def _now() -> float:
    return time.time()


def _monotonic() -> float:
    return time.monotonic()


def hash_secret(secret: str, salt: bytes, iterations: int) -> str:
    """PBKDF2-HMAC-SHA256, hex encoded. Used for both storage and checks."""
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations).hex()


class KeyValueStore(Protocol):
    """Minimal durable key/value interface (see SqlitePersistence)."""

    def kv_get(self, key: str) -> str | None: ...

    def kv_put(self, key: str, value: str) -> None: ...


@dataclass(frozen=True)
class AppPassword:
    """One per-device credential; only the hash is ever persisted."""

    id: str
    username: str
    label: str
    scopes: tuple[str, ...]
    salt_hex: str
    hash_hex: str
    iterations: int
    created_at: float
    expires_at: float | None = None
    revoked_at: float | None = None
    last_used_at: float | None = None

    def public(self) -> dict[str, Any]:
        """Metadata safe to list or log (no salt, hash or secret)."""
        return {
            "id": self.id,
            "username": self.username,
            "label": self.label,
            "scopes": list(self.scopes),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
        }

    def to_record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "label": self.label,
            "scopes": list(self.scopes),
            "salt_hex": self.salt_hex,
            "hash_hex": self.hash_hex,
            "iterations": self.iterations,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
        }

    @classmethod
    def from_record(cls, rec: dict[str, Any]) -> "AppPassword":
        return cls(
            id=str(rec["id"]),
            username=str(rec["username"]),
            label=str(rec.get("label", "")),
            scopes=tuple(str(s) for s in rec.get("scopes") or ()),
            salt_hex=str(rec["salt_hex"]),
            hash_hex=str(rec["hash_hex"]),
            iterations=int(rec["iterations"]),
            created_at=float(rec["created_at"]),
            expires_at=None if rec.get("expires_at") is None else float(rec["expires_at"]),
            revoked_at=None if rec.get("revoked_at") is None else float(rec["revoked_at"]),
            last_used_at=None if rec.get("last_used_at") is None else float(rec["last_used_at"]),
        )


class AppPasswordStore:
    """Thread-safe app-password registry, optionally persisted as JSON in a
    key/value store (the Inbox SQLite database reuses its ``kv`` table)."""

    KV_KEY = "app_passwords"

    def __init__(
        self,
        persistence: KeyValueStore | None = None,
        *,
        clock: Callable[[], float] = _now,
        iterations: int = DEFAULT_ITERATIONS,
        token_bytes: int = 32,
    ) -> None:
        self._persistence = persistence
        self._clock = clock
        self._iterations = int(iterations)
        self._token_bytes = int(token_bytes)
        self._lock = threading.Lock()
        self._records: dict[str, AppPassword] = {}
        self._load()

    # ---- persistence -----------------------------------------------------
    def _load(self) -> None:
        if self._persistence is None:
            return
        raw = self._persistence.kv_get(self.KV_KEY)
        if not raw:
            return
        for rec in json.loads(raw):
            pw = AppPassword.from_record(rec)
            self._records[pw.id] = pw

    def _save(self) -> None:
        if self._persistence is None:
            return
        payload = json.dumps([r.to_record() for r in self._records.values()], separators=(",", ":"))
        self._persistence.kv_put(self.KV_KEY, payload)

    # ---- lifecycle -------------------------------------------------------
    def create(
        self,
        username: str,
        *,
        label: str = "",
        scopes: Iterable[str] = KNOWN_SCOPES,
        ttl_days: float | None = None,
        now: float | None = None,
    ) -> tuple[AppPassword, str]:
        """Create a credential and return ``(record, secret)``.

        The secret is returned exactly once; only its hash is kept.
        """
        username = username.strip()
        if not username:
            raise ValueError("username is required")
        scope_tuple = tuple(dict.fromkeys(str(s).strip().lower() for s in scopes))
        if not scope_tuple:
            raise ValueError("at least one scope is required")
        bad = [s for s in scope_tuple if s not in KNOWN_SCOPES]
        if bad:
            raise ValueError(f"unknown scope(s) {bad}; known: {list(KNOWN_SCOPES)}")
        ts = self._clock() if now is None else now
        expires_at = None if ttl_days is None else ts + float(ttl_days) * 86400.0
        pid = secrets.token_hex(6)
        secret = secrets.token_urlsafe(self._token_bytes)
        salt = secrets.token_bytes(SALT_BYTES)
        pw = AppPassword(
            id=pid,
            username=username,
            label=label.strip(),
            scopes=scope_tuple,
            salt_hex=salt.hex(),
            hash_hex=hash_secret(secret, salt, self._iterations),
            iterations=self._iterations,
            created_at=ts,
            expires_at=expires_at,
        )
        with self._lock:
            self._records[pid] = pw
            self._save()
        return pw, f"{TOKEN_PREFIX}_{pid}_{secret}"

    def verify(
        self,
        username: str,
        token: str,
        scope: str,
        *,
        now: float | None = None,
    ) -> AppPassword | None:
        """Check a presented app password for ``scope``.

        Returns the matching record on success, ``None`` otherwise. Revoked,
        expired, out-of-scope and wrong-user tokens all fail the same way.
        """
        username = (username or "").strip()
        scope = (scope or "").strip().lower()
        parts = (token or "").split("_", 2)
        record: AppPassword | None = None
        secret = ""
        if len(parts) == 3 and parts[0] == TOKEN_PREFIX and parts[2]:
            secret = parts[2]
            with self._lock:
                record = self._records.get(parts[1])
        # Always pay the hash cost so a missing id is not distinguishable by
        # timing from a wrong secret.
        salt = bytes.fromhex(record.salt_hex) if record is not None else b"\x00" * SALT_BYTES
        iterations = record.iterations if record is not None else self._iterations
        candidate = hash_secret(secret or "-", salt, iterations)
        if record is None:
            return None
        ts = self._clock() if now is None else now
        if record.revoked_at is not None or (record.expires_at is not None and ts >= record.expires_at):
            return None
        if scope not in record.scopes:
            return None
        if not hmac.compare_digest(record.username.lower(), username.lower()):
            return None
        if not hmac.compare_digest(record.hash_hex, candidate):
            return None
        with self._lock:
            current = self._records.get(record.id)
            if current is None:
                return None
            self._records[record.id] = replace(current, last_used_at=ts)
            self._save()
            return self._records[record.id]

    def revoke(self, password_id: str, *, now: float | None = None) -> bool:
        ts = self._clock() if now is None else now
        with self._lock:
            rec = self._records.get(password_id)
            if rec is None or rec.revoked_at is not None:
                return False
            self._records[password_id] = replace(rec, revoked_at=ts)
            self._save()
            return True

    def get(self, password_id: str) -> AppPassword | None:
        with self._lock:
            return self._records.get(password_id)

    def list(self, username: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            records = sorted(self._records.values(), key=lambda r: (r.created_at, r.id))
        if username is not None:
            records = [r for r in records if r.username.lower() == username.strip().lower()]
        return [r.public() for r in records]


class AuthThrottle:
    """Failure counter with lockout, keyed by ``(scope, username)``.

    The clock is injectable so tests can advance time instead of sleeping.
    """

    def __init__(
        self,
        max_failures: int = DEFAULT_MAX_FAILURES,
        lockout_seconds: float = DEFAULT_LOCKOUT_SECONDS,
        *,
        clock: Callable[[], float] = _monotonic,
    ) -> None:
        if max_failures < 1:
            raise ValueError("max_failures must be >= 1")
        self.max_failures = int(max_failures)
        self.lockout_seconds = float(lockout_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    @staticmethod
    def key(scope: str, username: str) -> str:
        return f"{(scope or '').strip().lower()}:{(username or '').strip().lower()}"

    def locked_for(self, scope: str, username: str) -> float:
        """Seconds left on the lockout (0 when not locked)."""
        key = self.key(scope, username)
        now = self._clock()
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return 0.0
            remaining = until - now
            if remaining <= 0:
                self._locked_until.pop(key, None)
                self._failures.pop(key, None)
                return 0.0
            return remaining

    def failure(self, scope: str, username: str) -> float:
        """Record one failure; returns lockout seconds if this locked the key."""
        key = self.key(scope, username)
        now = self._clock()
        with self._lock:
            until = self._locked_until.get(key, 0.0)
            if until > now:
                return until - now
            count = self._failures.get(key, 0) + 1
            if count >= self.max_failures:
                self._failures[key] = 0
                self._locked_until[key] = now + self.lockout_seconds
                return self.lockout_seconds
            self._failures[key] = count
            return 0.0

    def success(self, scope: str, username: str) -> None:
        key = self.key(scope, username)
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()


class MailAuth:
    """Authenticator used by the IMAP/SMTP gateways.

    ``allow_dev_login`` accepts any non-empty credentials and must only be
    enabled together with an explicitly cleartext loopback gateway.
    """

    def __init__(
        self,
        passwords: AppPasswordStore | None = None,
        throttle: AuthThrottle | None = None,
        *,
        allow_dev_login: bool = False,
    ) -> None:
        self.passwords = passwords
        self.throttle = throttle
        self.allow_dev_login = bool(allow_dev_login)

    def locked_for(self, scope: str, username: str) -> float:
        return self.throttle.locked_for(scope, username) if self.throttle is not None else 0.0

    def authenticate(self, username: str, secret: str, scope: str) -> bool:
        user = (username or "").strip()
        if not user or not secret:
            return False
        if self.throttle is not None and self.throttle.locked_for(scope, user) > 0:
            return False
        ok = False
        if self.passwords is not None:
            ok = self.passwords.verify(user, secret, scope) is not None
        if not ok and self.allow_dev_login:
            ok = True
        if self.throttle is not None:
            if ok:
                self.throttle.success(scope, user)
            else:
                self.throttle.failure(scope, user)
        return ok
