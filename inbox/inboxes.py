"""Inbox resources, scoped API keys and the permission catalog for the v1 API.

The store's threads are the mail; an :class:`InboxRecord` is the addressable
resource an agent platform provisions: a main address, aliases, display name,
signature, metadata and an optional deactivation time. An
:class:`ApiKeyRecord` is a bearer credential scoped to the organization or to
one inbox, carrying a whitelist of permissions.

Semantics (kept deliberately close to the agent-inbox API conventions):

* **Whitelist permissions.** A key created without a ``permissions`` object
  has every permission its scope allows, except opt-in permissions such as
  ``security_release``. A key created with a ``permissions`` object has only
  the permissions explicitly set to ``true``.
* **Scope intersection.** An inbox-scoped key never gains organization-level
  capabilities (``inbox_create``, ``org_*``, ``audit_read``, ``domain_*``),
  even when the permission is set to ``true``.
* **No privilege escalation.** A restricted key cannot create a child key with
  a permission it does not hold itself.
* **Secrets are shown once.** Only a SHA-256 hash of the key secret is stored;
  the plaintext token is returned by the create call and never again.
* **Idempotent creates.** A ``client_id`` makes inbox and key creation safe to
  retry: the same ``client_id`` with the same request returns the original
  resource; a different request under the same ``client_id`` is a 409.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .errors import ApiError

#: (name, group, description, opt_in) in catalog order.
PERMISSION_SPECS: tuple[tuple[str, str, str, bool], ...] = (
    ("inbox_read", "Inboxes", "Read inbox details", False),
    ("inbox_create", "Inboxes", "Create new inboxes", False),
    ("inbox_update", "Inboxes", "Update inbox settings, aliases and signatures", False),
    ("inbox_delete", "Inboxes", "Delete inboxes", False),
    ("message_read", "Messages", "Read messages and threads", False),
    ("message_send", "Messages", "Send new messages", False),
    ("message_reply", "Messages", "Reply, reply-all and forward", False),
    ("message_update", "Messages", "Update message and thread labels", False),
    ("message_delete", "Messages", "Trash and delete messages and threads", False),
    ("label_spam_read", "Label visibility", "Access messages labeled spam", False),
    ("label_blocked_read", "Label visibility", "Access messages labeled blocked", False),
    ("label_unauthenticated_read", "Label visibility", "Access messages labeled unauthenticated", False),
    ("label_trash_read", "Label visibility", "Access messages labeled trash", False),
    ("draft_read", "Drafts", "Read drafts", False),
    ("draft_create", "Drafts", "Create drafts", False),
    ("draft_update", "Drafts", "Update drafts", False),
    ("draft_delete", "Drafts", "Delete drafts", False),
    ("draft_send", "Drafts", "Send drafts", False),
    ("webhook_read", "Webhooks", "Read webhook subscriptions", False),
    ("webhook_create", "Webhooks", "Create webhook subscriptions", False),
    ("webhook_update", "Webhooks", "Update webhook subscriptions", False),
    ("webhook_delete", "Webhooks", "Delete webhook subscriptions", False),
    ("list_read", "Lists", "Read allow and block lists", False),
    ("list_create", "Lists", "Add and remove list entries", False),
    ("list_delete", "Lists", "Delete list entries", False),
    ("security_read", "Security", "Read message security verdicts", False),
    ("security_release", "Security", "Release mail held for security review", True),
    ("security_feedback", "Security", "Send verdict feedback", False),
    ("guard_read", "Send guard", "Read the outbound send guard policy and holds", False),
    ("guard_update", "Send guard", "Change the send guard policy and release holds", False),
    ("audit_read", "Audit", "Read the audit log", False),
    ("metrics_read", "Metrics", "Read usage and event metrics", False),
    ("domain_read", "Domains", "Read domains and DNS records", False),
    ("domain_create", "Domains", "Add domains", False),
    ("domain_update", "Domains", "Verify and update domains", False),
    ("domain_delete", "Domains", "Delete domains", False),
    ("contact_read", "Contacts", "Read contacts", False),
    ("contact_create", "Contacts", "Create contacts", False),
    ("contact_update", "Contacts", "Update contacts", False),
    ("contact_delete", "Contacts", "Delete contacts", False),
    ("template_read", "Templates", "Read message templates", False),
    ("template_create", "Templates", "Create message templates", False),
    ("template_update", "Templates", "Update message templates", False),
    ("template_delete", "Templates", "Delete message templates", False),
    ("api_key_read", "API keys", "List and read API keys", False),
    ("api_key_create", "API keys", "Create API keys", False),
    ("api_key_update", "API keys", "Update API keys", False),
    ("api_key_delete", "API keys", "Revoke API keys", False),
    ("org_read", "Organization", "Read organization details and usage", False),
    ("org_update", "Organization", "Update organization settings", False),
)

PERMISSIONS: tuple[str, ...] = tuple(spec[0] for spec in PERMISSION_SPECS)
PERMISSION_GROUPS: dict[str, list[str]] = {}
for _name, _group, _desc, _opt in PERMISSION_SPECS:
    PERMISSION_GROUPS.setdefault(_group, []).append(_name)

#: Permissions that no key holds unless it was granted explicitly.
OPT_IN_PERMISSIONS: frozenset[str] = frozenset(
    name for name, _g, _d, opt_in in PERMISSION_SPECS if opt_in
)

#: Organization-level capabilities an inbox-scoped key can never hold.
ORG_ONLY_PERMISSIONS: frozenset[str] = frozenset(
    {
        "inbox_create",
        "org_read",
        "org_update",
        "audit_read",
        "domain_read",
        "domain_create",
        "domain_update",
        "domain_delete",
    }
)

MAX_ALIASES = 5
MAX_METADATA_KEYS = 256
MAX_METADATA_KEY_LEN = 256
MAX_METADATA_VALUE_LEN = 256
MAX_SIGNATURE_TEXT = 1000
MAX_SIGNATURE_HTML = 4000
MAX_DISPLAY_NAME = 200

_ADDRESS_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _now(now: int | float | None = None) -> int:
    return int(time.time() if now is None else now)


def _iso(ts: int | None) -> str | None:
    if ts is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts)))


def parse_timestamp(value: Any, field_name: str = "expires_at") -> int | None:
    """Accept an ISO-8601 UTC string or an epoch integer; ``None`` passes through."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ApiError("invalid_parameter", f"{field_name} must be a timestamp.")
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            from datetime import datetime

            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ApiError("invalid_parameter", f"{field_name} is not an ISO-8601 timestamp.") from exc
        if parsed.tzinfo is None:
            from datetime import timezone

            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())
    raise ApiError("invalid_parameter", f"{field_name} must be a timestamp.")


def validate_address(address: Any, *, field_name: str = "address") -> str:
    """Normalise and validate one mailbox address (no ``+`` tags)."""
    if not isinstance(address, str):
        raise ApiError("invalid_parameter", f"{field_name} must be a string.")
    text = address.strip().lower()
    if not text or len(text) > 254 or "+" in text or not _ADDRESS_RE.match(text):
        raise ApiError(
            "invalid_parameter",
            f"{field_name} is not a valid address: {address!r}.",
            fix="Use local@domain with letters, digits, dots, hyphens or underscores; no plus signs.",
        )
    return text


def validate_client_id(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _CLIENT_ID_RE.match(value):
        raise ApiError(
            "invalid_parameter",
            "client_id must be 1-128 URL-safe characters (letters, digits, . _ : -).",
        )
    return value


def validate_metadata(metadata: Any, *, merge: bool = False) -> dict[str, Any] | None:
    """Validate inbox metadata; ``None`` clears it (or is rejected on create)."""
    if metadata is None:
        return None
    if not isinstance(metadata, dict):
        raise ApiError("invalid_parameter", "metadata must be an object.")
    if len(metadata) > MAX_METADATA_KEYS:
        raise ApiError("invalid_parameter", f"metadata holds at most {MAX_METADATA_KEYS} keys.")
    out: dict[str, Any] = {}
    for key, value in metadata.items():
        if not isinstance(key, str) or not key or len(key) > MAX_METADATA_KEY_LEN:
            raise ApiError("invalid_parameter", "metadata keys must be 1-256 character strings.")
        if value is None and merge:
            out[key] = None
            continue
        if isinstance(value, str):
            if len(value) > MAX_METADATA_VALUE_LEN:
                raise ApiError("invalid_parameter", f"metadata value for {key!r} is longer than {MAX_METADATA_VALUE_LEN} characters.")
            out[key] = value
        elif isinstance(value, bool):
            out[key] = value
        elif isinstance(value, (int, float)):
            out[key] = value
        else:
            raise ApiError("invalid_parameter", f"metadata value for {key!r} must be a string, number or boolean.")
    return out


def validate_signature(signature: Any) -> dict[str, str] | None:
    if signature is None:
        return None
    if not isinstance(signature, dict):
        raise ApiError("invalid_parameter", "signature must be an object with a text field, or null.")
    text = signature.get("text")
    html = signature.get("html")
    if not isinstance(text, str) or not text.strip():
        raise ApiError("invalid_parameter", "signature.text is required and must be a non-empty string.")
    if len(text) > MAX_SIGNATURE_TEXT:
        raise ApiError("invalid_parameter", f"signature.text is limited to {MAX_SIGNATURE_TEXT} characters.")
    if html is not None:
        if not isinstance(html, str):
            raise ApiError("invalid_parameter", "signature.html must be a string.")
        if len(html) > MAX_SIGNATURE_HTML:
            raise ApiError("invalid_parameter", f"signature.html is limited to {MAX_SIGNATURE_HTML} characters.")
    return {"text": text, "html": html} if html is not None else {"text": text}


@dataclass
class InboxRecord:
    inbox_id: str
    email: str
    aliases: list[str] = field(default_factory=list)
    display_name: str = ""
    signature: dict[str, str] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    deactivate_at: int | None = None
    created_at: int = 0
    pod_id: str | None = None
    client_id: str | None = None
    request_fingerprint: str | None = None

    def addresses(self) -> list[str]:
        out = [self.email, self.inbox_id]
        for alias in self.aliases:
            if alias not in out:
                out.append(alias)
        return out

    def is_deactivated(self, now: int | None = None) -> bool:
        return self.deactivate_at is not None and self.deactivate_at <= _now(now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "inbox_id": self.inbox_id,
            "email": self.email,
            "aliases": list(self.aliases),
            "display_name": self.display_name,
            "signature": dict(self.signature) if self.signature else None,
            "metadata": dict(self.metadata),
            "deactivate_at": self.deactivate_at,
            "deactivated": self.is_deactivated(),
            "created_at": self.created_at,
            "pod_id": self.pod_id,
            "client_id": self.client_id,
            "request_fingerprint": self.request_fingerprint,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "InboxRecord":
        return cls(
            inbox_id=str(data.get("inbox_id") or ""),
            email=str(data.get("email") or data.get("inbox_id") or ""),
            aliases=[str(a) for a in (data.get("aliases") or [])],
            display_name=str(data.get("display_name") or ""),
            signature=dict(data["signature"]) if isinstance(data.get("signature"), dict) else None,
            metadata=dict(data.get("metadata") or {}),
            deactivate_at=data.get("deactivate_at") if isinstance(data.get("deactivate_at"), int) else None,
            created_at=int(data.get("created_at") or 0),
            pod_id=data.get("pod_id") if isinstance(data.get("pod_id"), str) else None,
            client_id=data.get("client_id") if isinstance(data.get("client_id"), str) else None,
            request_fingerprint=(
                data.get("request_fingerprint") if isinstance(data.get("request_fingerprint"), str) else None
            ),
        )


@dataclass
class ApiKeyRecord:
    api_key_id: str
    name: str
    prefix: str
    hash: str
    scope: dict[str, Any]
    permissions: dict[str, bool] | None = None
    expires_at: int | None = None
    client_id: str | None = None
    created_at: int = 0
    revoked_at: int | None = None
    last_used_at: int | None = None
    type: str = "bearer"

    def to_dict(self, *, include_secret: str | None = None, include_hash: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "api_key_id": self.api_key_id,
            "name": self.name,
            "prefix": self.prefix,
            "type": self.type,
            "scope": dict(self.scope),
            "permissions": dict(self.permissions) if self.permissions is not None else None,
            "expires_at": self.expires_at,
            "client_id": self.client_id,
            "created_at": self.created_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
        }
        if include_secret is not None:
            out["api_key"] = include_secret
        if include_hash:
            out["hash"] = self.hash
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApiKeyRecord":
        perms = data.get("permissions")
        return cls(
            api_key_id=str(data.get("api_key_id") or ""),
            name=str(data.get("name") or ""),
            prefix=str(data.get("prefix") or ""),
            hash=str(data.get("hash") or ""),
            scope=dict(data.get("scope") or {"kind": "org"}),
            permissions={str(k): bool(v) for k, v in perms.items()} if isinstance(perms, dict) else None,
            expires_at=data.get("expires_at") if isinstance(data.get("expires_at"), int) else None,
            client_id=data.get("client_id") if isinstance(data.get("client_id"), str) else None,
            created_at=int(data.get("created_at") or 0),
            revoked_at=data.get("revoked_at") if isinstance(data.get("revoked_at"), int) else None,
            last_used_at=data.get("last_used_at") if isinstance(data.get("last_used_at"), int) else None,
            type=str(data.get("type") or "bearer"),
        )


class InboxRegistry:
    """Inboxes, API keys and settings for one organization (snapshot-backed)."""

    def __init__(self, org: str, *, default_owner: str | None = None) -> None:
        self.org = org
        self.default_owner = (default_owner or f"laptop@{org}").lower()
        self.inboxes: dict[str, InboxRecord] = {}
        self.api_keys: dict[str, ApiKeyRecord] = {}
        self.settings: dict[str, Any] = {}

    # ---- persistence ------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "inboxes": [i.to_dict() for i in self.inboxes.values()],
            "api_keys": [k.to_dict(include_hash=True) for k in self.api_keys.values()],
            "settings": dict(self.settings),
        }

    @classmethod
    def from_dict(cls, org: str, data: Any, *, default_owner: str | None = None) -> "InboxRegistry":
        reg = cls(org, default_owner=default_owner)
        if not isinstance(data, dict):
            return reg
        for item in data.get("inboxes") or []:
            if isinstance(item, dict) and item.get("inbox_id"):
                rec = InboxRecord.from_dict(item)
                reg.inboxes[rec.inbox_id] = rec
        for item in data.get("api_keys") or []:
            if isinstance(item, dict) and item.get("api_key_id"):
                rec = ApiKeyRecord.from_dict(item)
                reg.api_keys[rec.api_key_id] = rec
        if isinstance(data.get("settings"), dict):
            reg.settings = dict(data["settings"])
        return reg

    def ensure_default(self, now: int | None = None) -> InboxRecord:
        """Register the store's default owner as an inbox when none exists."""
        if not self.inboxes:
            rec = InboxRecord(
                inbox_id=self.default_owner,
                email=self.default_owner,
                display_name="Default inbox",
                created_at=_now(now),
            )
            self.inboxes[rec.inbox_id] = rec
        return next(iter(self.inboxes.values()))

    # ---- lookups ----------------------------------------------------------
    def _find(self, ref: str) -> InboxRecord | None:
        key = str(ref or "").strip().lower()
        if not key:
            return None
        if key in self.inboxes:
            return self.inboxes[key]
        for rec in self.inboxes.values():
            if key == rec.email or key in rec.aliases:
                return rec
        return None

    def get(self, ref: str) -> InboxRecord:
        rec = self._find(ref)
        if rec is None:
            raise ApiError("not_found", f"Inbox {ref!r} was not found.")
        return rec

    def _address_taken(self, address: str, *, ignore: InboxRecord | None = None) -> bool:
        for rec in self.inboxes.values():
            if rec is ignore:
                continue
            if address in rec.addresses():
                return True
        return False

    def list(self, *, limit: int = 50, offset: int = 0, search: str | None = None) -> tuple[list[InboxRecord], bool]:
        items = list(self.inboxes.values())
        if search:
            needle = search.strip().lower()
            items = [
                r
                for r in items
                if needle in r.inbox_id or needle in r.email or needle in r.display_name.lower()
                or (r.client_id or "").lower() == needle
                or any(needle in a for a in r.aliases)
            ]
        items.sort(key=lambda r: (r.created_at, r.inbox_id))
        page = items[offset : offset + limit]
        return page, offset + limit < len(items)

    # ---- inbox CRUD -------------------------------------------------------
    def create_inbox(
        self,
        *,
        email: str | None = None,
        username: str | None = None,
        domain: str | None = None,
        display_name: str = "",
        signature: Any = None,
        metadata: Any = None,
        client_id: Any = None,
        pod_id: str | None = None,
        now: int | None = None,
    ) -> tuple[InboxRecord, bool]:
        """Create an inbox; returns ``(record, created)`` (False on client_id replay)."""
        cid = validate_client_id(client_id)
        if not isinstance(display_name, str) or len(display_name) > MAX_DISPLAY_NAME:
            raise ApiError("invalid_parameter", f"display_name must be a string of at most {MAX_DISPLAY_NAME} characters.")
        sig = validate_signature(signature)
        meta = validate_metadata(metadata) if metadata is not None else {}
        canonical_email: str | None = None
        canonical_username: str | None = None
        canonical_domain: str | None = None
        if email is not None:
            address = validate_address(email, field_name="email")
            canonical_email = address
        else:
            if username is not None:
                local = str(username).strip().lower()
                if not local or "+" in local or not re.match(r"^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$", local):
                    raise ApiError("invalid_parameter", f"username is not valid: {username!r}.")
                dom = (domain or self.org).strip().lower()
                address = validate_address(f"{local}@{dom}", field_name="email")
                canonical_username = local
                canonical_domain = dom
            else:
                dom = (domain or self.org).strip().lower()
                address = validate_address(f"agent-{secrets.token_hex(4)}@{dom}", field_name="email")
                canonical_domain = dom
        # Fingerprint the *request* (not the generated address) so a retry of a
        # create that let the server pick the address is still idempotent.
        canonical = {
            "email": canonical_email,
            "username": canonical_username,
            "domain": canonical_domain,
            "display_name": display_name,
            "signature": sig,
            "metadata": meta or {},
            "pod_id": pod_id,
        }
        fingerprint = hashlib.sha256(
            json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if cid is not None:
            for rec in self.inboxes.values():
                if rec.client_id == cid:
                    if rec.request_fingerprint is not None:
                        same = rec.request_fingerprint == fingerprint
                    else:
                        same = (
                            rec.email == address
                            and rec.display_name == display_name
                            and rec.signature == sig
                            and rec.metadata == (meta or {})
                            and rec.pod_id == pod_id
                        )
                    if same:
                        return rec, False
                    raise ApiError("conflict", f"client_id {cid!r} was already used for a different inbox.")
        if self._address_taken(address):
            raise ApiError("conflict", f"Address {address!r} is already in use.", fix="Choose another username or domain.")
        rec = InboxRecord(
            inbox_id=address,
            email=address,
            display_name=display_name,
            signature=sig,
            metadata=dict(meta or {}),
            created_at=_now(now),
            pod_id=pod_id,
            client_id=cid,
            request_fingerprint=fingerprint if cid is not None else None,
        )
        self.inboxes[rec.inbox_id] = rec
        return rec, True

    def update_inbox(self, ref: str, changes: dict[str, Any], *, now: int | None = None) -> InboxRecord:
        rec = self.get(ref)
        if not changes:
            raise ApiError("invalid_request", "An update must include at least one field.")
        allowed = {"email", "display_name", "signature", "metadata", "deactivate_at", "deactivated"}
        unknown = set(changes) - allowed
        if unknown:
            raise ApiError("invalid_parameter", f"Unknown field(s): {', '.join(sorted(unknown))}.")
        if "email" in changes:
            new_email = validate_address(changes["email"], field_name="email")
            if new_email != rec.email:
                if self._address_taken(new_email, ignore=rec):
                    raise ApiError("conflict", f"Address {new_email!r} is already in use.")
                old = rec.email
                if old not in rec.aliases:
                    if len(rec.aliases) >= MAX_ALIASES:
                        raise ApiError("limit_exceeded", f"An inbox holds at most {MAX_ALIASES} aliases.")
                    rec.aliases.append(old)
                rec.email = new_email
        if "display_name" in changes:
            value = changes["display_name"]
            if not isinstance(value, str) or len(value) > MAX_DISPLAY_NAME:
                raise ApiError("invalid_parameter", f"display_name must be a string of at most {MAX_DISPLAY_NAME} characters.")
            rec.display_name = value
        if "signature" in changes:
            rec.signature = validate_signature(changes["signature"])
        if "metadata" in changes:
            value = changes["metadata"]
            if value is None:
                rec.metadata = {}
            else:
                validated = validate_metadata(value, merge=True) or {}
                merged = dict(rec.metadata)
                for key, item in validated.items():
                    if item is None:
                        merged.pop(key, None)
                    else:
                        merged[key] = item
                if len(merged) > MAX_METADATA_KEYS:
                    raise ApiError("invalid_parameter", f"metadata holds at most {MAX_METADATA_KEYS} keys.")
                rec.metadata = merged
        if "deactivate_at" in changes:
            rec.deactivate_at = parse_timestamp(changes["deactivate_at"], "deactivate_at")
        if "deactivated" in changes:
            if not isinstance(changes["deactivated"], bool):
                raise ApiError("invalid_parameter", "deactivated must be a boolean.")
            rec.deactivate_at = _now(now) if changes["deactivated"] else None
        return rec

    def delete_inbox(self, ref: str) -> InboxRecord:
        rec = self.get(ref)
        del self.inboxes[rec.inbox_id]
        for key in self.api_keys.values():
            if key.scope.get("kind") == "inbox" and key.scope.get("inbox_id") == rec.inbox_id and key.revoked_at is None:
                key.revoked_at = _now()
        return rec

    def add_alias(self, ref: str, address: Any) -> InboxRecord:
        rec = self.get(ref)
        alias = validate_address(address)
        if alias in rec.addresses():
            raise ApiError("conflict", f"Address {alias!r} is already on this inbox.")
        if self._address_taken(alias, ignore=rec):
            raise ApiError("conflict", f"Address {alias!r} is already in use.")
        if len(rec.aliases) >= MAX_ALIASES:
            raise ApiError("limit_exceeded", f"An inbox holds at most {MAX_ALIASES} aliases.")
        rec.aliases.append(alias)
        return rec

    def remove_alias(self, ref: str, address: str) -> InboxRecord:
        rec = self.get(ref)
        alias = str(address or "").strip().lower()
        if alias == rec.inbox_id or alias == rec.email:
            raise ApiError("invalid_request", "The main address and the original address cannot be removed.")
        if alias not in rec.aliases:
            raise ApiError("not_found", f"Alias {alias!r} was not found on this inbox.")
        rec.aliases.remove(alias)
        return rec

    # ---- API keys ---------------------------------------------------------
    @staticmethod
    def _hash_secret(secret: str) -> str:
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()

    def _scope_allowed(self, scope: dict[str, Any]) -> set[str]:
        if scope.get("kind") == "inbox":
            return set(PERMISSIONS) - ORG_ONLY_PERMISSIONS
        return set(PERMISSIONS)

    def effective_permissions(self, key: ApiKeyRecord) -> set[str]:
        allowed = self._scope_allowed(key.scope)
        if key.permissions is None:
            return allowed - OPT_IN_PERMISSIONS
        return {name for name in allowed if key.permissions.get(name) is True}

    def has_permission(self, key: ApiKeyRecord, permission: str) -> bool:
        return permission in self.effective_permissions(key)

    def can_access_inbox(self, key: ApiKeyRecord, inbox: InboxRecord) -> bool:
        if key.scope.get("kind") == "org":
            return True
        return str(key.scope.get("inbox_id") or "").lower() in {a.lower() for a in inbox.addresses()}

    def create_api_key(
        self,
        *,
        name: str = "",
        scope: Any = None,
        permissions: Any = None,
        expires_at: Any = None,
        client_id: Any = None,
        creator: ApiKeyRecord | None = None,
        now: int | None = None,
    ) -> tuple[ApiKeyRecord, str | None]:
        """Create a bearer key; returns ``(record, token)`` (token None on replay)."""
        now_ts = _now(now)
        cid = validate_client_id(client_id)
        if not isinstance(name, str) or len(name) > 200:
            raise ApiError("invalid_parameter", "name must be a string of at most 200 characters.")
        if scope is None:
            scope = {"kind": "org"}
        if not isinstance(scope, dict) or scope.get("kind") not in ("org", "inbox"):
            raise ApiError("invalid_parameter", "scope must be {\"kind\": \"org\"} or {\"kind\": \"inbox\", \"inbox_id\": ...}.")
        if scope["kind"] == "inbox":
            inbox = self.get(str(scope.get("inbox_id") or ""))
            scope = {"kind": "inbox", "inbox_id": inbox.inbox_id}
        else:
            scope = {"kind": "org"}
        requested: set[str] = set()
        perms_norm: dict[str, bool] | None = None
        if permissions is not None:
            if not isinstance(permissions, dict):
                raise ApiError("invalid_parameter", "permissions must be an object of permission booleans.")
            unknown = set(permissions) - set(PERMISSIONS)
            if unknown:
                raise ApiError("invalid_parameter", f"Unknown permission(s): {', '.join(sorted(unknown))}.")
            if any(not isinstance(v, bool) for v in permissions.values()):
                raise ApiError("invalid_parameter", "permission values must be booleans.")
            requested = {k for k, v in permissions.items() if v is True}
            perms_norm = {k: True for k in sorted(requested)}
        expiry = parse_timestamp(expires_at, "expires_at")
        if creator is not None:
            if creator.scope.get("kind") == "inbox":
                if scope["kind"] != "inbox" or scope.get("inbox_id") != creator.scope.get("inbox_id"):
                    raise ApiError("forbidden", "An inbox-scoped key can only create keys for its own inbox.")
        creator_eff = self.effective_permissions(creator) if creator is not None else set(PERMISSIONS)
        if perms_norm is None:
            if creator is not None and creator.permissions is not None:
                perms: dict[str, bool] | None = {
                    k: v for k, v in creator.permissions.items() if k in self._scope_allowed(scope)
                }
            else:
                perms = None
        else:
            over = requested - creator_eff
            if over:
                raise ApiError(
                    "missing_permission",
                    f"A key cannot grant permission(s) it does not hold: {', '.join(sorted(over))}.",
                    fix="Grant only permissions the creating key holds.",
                )
            perms = perms_norm
        if creator is not None:
            child_eff = (
                (self._scope_allowed(scope) - OPT_IN_PERMISSIONS)
                if perms is None
                else {k for k in perms if k in self._scope_allowed(scope)}
            )
            if not child_eff <= creator_eff:
                raise ApiError(
                    "missing_permission",
                    "A restricted key cannot create a key with more access than itself.",
                    fix="Grant only permissions the creating key holds.",
                )
        if expiry is None and creator is not None:
            expiry = creator.expires_at
        if creator is not None and creator.expires_at is not None and expiry is not None and expiry > creator.expires_at:
            raise ApiError(
                "invalid_parameter",
                "expires_at cannot be later than the creating key's expiry.",
            )
        # Replay comparison runs on the resolved request (defaults applied) so a
        # retry that omitted permissions/expires_at still matches the stored key.
        if cid is not None:
            for existing in self.api_keys.values():
                if existing.client_id == cid:
                    same = (
                        existing.name == name
                        and existing.scope == scope
                        and existing.permissions == perms
                        and existing.expires_at == expiry
                    )
                    if same:
                        return existing, None
                    raise ApiError("conflict", f"client_id {cid!r} was already used for a different key.")
        if expiry is not None and expiry <= now_ts:
            raise ApiError("invalid_parameter", "expires_at must be in the future.")
        key_id = f"key_{uuid.uuid4().hex[:20]}"
        prefix = secrets.token_hex(4)
        secret = secrets.token_urlsafe(32)
        token = f"mm_{prefix}_{secret}"
        rec = ApiKeyRecord(
            api_key_id=key_id,
            name=name,
            prefix=prefix,
            hash=self._hash_secret(secret),
            scope=scope,
            permissions=perms,
            expires_at=expiry,
            client_id=cid,
            created_at=now_ts,
        )
        self.api_keys[key_id] = rec
        return rec, token

    @staticmethod
    def _normalise_permissions(permissions: Any) -> dict[str, bool] | None:
        if permissions is None:
            return None
        if not isinstance(permissions, dict):
            return None
        return {str(k): bool(v) for k, v in permissions.items() if v is True}

    def verify_token(self, token: str, *, now: int | None = None) -> ApiKeyRecord | None:
        """Return the live key for a bearer token, or None (constant-time hash)."""
        if not isinstance(token, str) or not token.startswith("mm_"):
            return None
        parts = token.split("_", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            return None
        prefix, secret = parts[1], parts[2]
        candidate = self._hash_secret(secret)
        for rec in self.api_keys.values():
            if rec.prefix != prefix:
                continue
            if not hmac.compare_digest(rec.hash, candidate):
                continue
            if rec.revoked_at is not None:
                return None
            if rec.expires_at is not None and rec.expires_at <= _now(now):
                return None
            rec.last_used_at = _now(now)
            return rec
        return None

    def get_api_key(self, key_id: str) -> ApiKeyRecord:
        rec = self.api_keys.get(str(key_id or ""))
        if rec is None:
            raise ApiError("not_found", f"API key {key_id!r} was not found.")
        return rec

    def list_api_keys(self, *, scope_inbox: str | None = None, limit: int = 50, offset: int = 0) -> tuple[list[ApiKeyRecord], bool]:
        items = list(self.api_keys.values())
        if scope_inbox is not None:
            items = [k for k in items if k.scope.get("kind") == "inbox" and k.scope.get("inbox_id") == scope_inbox]
        items.sort(key=lambda k: (k.created_at, k.api_key_id))
        return items[offset : offset + limit], offset + limit < len(items)

    def update_api_key(self, key_id: str, changes: dict[str, Any], *, creator: ApiKeyRecord | None = None) -> ApiKeyRecord:
        rec = self.get_api_key(key_id)
        if not changes:
            raise ApiError("invalid_request", "An update must include at least one field.")
        unknown = set(changes) - {"name", "permissions"}
        if unknown:
            raise ApiError("invalid_parameter", f"Unknown field(s): {', '.join(sorted(unknown))}.")
        if "name" in changes:
            value = changes["name"]
            if not isinstance(value, str) or len(value) > 200:
                raise ApiError("invalid_parameter", "name must be a string of at most 200 characters.")
            rec.name = value
        if "permissions" in changes:
            value = changes["permissions"]
            if value is not None and not isinstance(value, dict):
                raise ApiError("invalid_parameter", "permissions must be an object of permission booleans or null.")
            if isinstance(value, dict):
                unknown_p = set(value) - set(PERMISSIONS)
                if unknown_p:
                    raise ApiError("invalid_parameter", f"Unknown permission(s): {', '.join(sorted(unknown_p))}.")
                if any(not isinstance(v, bool) for v in value.values()):
                    raise ApiError("invalid_parameter", "permission values must be booleans.")
                requested = {k for k, v in value.items() if v is True}
                if creator is not None:
                    over = requested - self.effective_permissions(creator)
                    if over:
                        raise ApiError("missing_permission", f"A key cannot grant permission(s) it does not hold: {', '.join(sorted(over))}.")
                rec.permissions = {k: True for k in sorted(requested)}
            else:
                if creator is not None:
                    full_target = self._scope_allowed(rec.scope) - OPT_IN_PERMISSIONS
                    if not full_target <= self.effective_permissions(creator):
                        raise ApiError(
                            "missing_permission",
                            "A restricted key cannot grant full access.",
                            fix="Grant only permissions the creating key holds.",
                        )
                rec.permissions = None
        return rec

    def revoke_api_key(self, key_id: str, *, now: int | None = None) -> ApiKeyRecord:
        rec = self.get_api_key(key_id)
        if rec.revoked_at is None:
            rec.revoked_at = _now(now)
        return rec
