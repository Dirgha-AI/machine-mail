"""NIP-17 Private Direct Messages over the NIP-59 gift-wrap flow.

Implements the draft NIP-17 rumor kinds on top of the stdlib NIP-44/NIP-59
primitives in :mod:`postboxd.crypto_hal`:

* kind ``14`` chat messages (plain-text ``content``, ``p``/``e``/``subject`` tags),
* kind ``15`` file messages (encrypted file URL + ``file-type``,
  ``encryption-algorithm``, ``decryption-key``, ``decryption-nonce``, ``x``, ``ox``, ...),
* wrapping each rumor in a kind ``13`` Seal + kind ``1059`` Gift Wrap per
  recipient (including an optional sender copy, as NIP-17 recommends),
* unwrapping/verification and room/thread grouping.

Rumors are unsigned NIP-01 events whose ``id`` is the canonical hash of the
full event (no hardware ``p256_sig`` tag is appended to NIP-17 rumors, because
the signature cannot be part of its own id and standard clients verify the
canonical rumor id directly). Seal and Gift-Wrap ``content`` fields are bare
NIP-44 v2 base64 ciphertext strings per NIP-59; no participant, subject, or
rumor kind leaks into the outer wrap tags/timestamp.
"""
from __future__ import annotations

import time
from typing import Any, Iterable

from .crypto_hal import (
    NIP17_KIND_CHAT,
    NIP17_KIND_FILE,
    NIP59_KIND_GIFT_WRAP,
    build_nip59_gift_wrap,
    build_nip59_seal,
    compute_event_id,
    schnorr_derive_pubkey,
    unwrap_nip59_layers,
)

KIND_CHAT = NIP17_KIND_CHAT
KIND_FILE = NIP17_KIND_FILE
KIND_SEAL = 13
KIND_GIFT_WRAP = NIP59_KIND_GIFT_WRAP

_HEX = frozenset("0123456789abcdef")


def _validate_pubkey(value: Any, what: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(ch not in _HEX for ch in value):
        raise ValueError(f"{what} must be 64 lowercase hex characters")
    return value


def _recipients(recipient_pubs: Iterable[str]) -> list[str]:
    seen: list[str] = []
    for pub in recipient_pubs:
        pub = _validate_pubkey(pub, "recipient pubkey")
        if pub not in seen:
            seen.append(pub)
    if not seen:
        raise ValueError("at least one recipient pubkey is required")
    return seen


def _base_tags(
    recipient_pubs: Iterable[str],
    reply_to: str,
    subject: str,
    extra_tags: Iterable[Iterable[str]] | None,
) -> list[list[str]]:
    tags: list[list[str]] = [["p", pub] for pub in _recipients(recipient_pubs)]
    if reply_to:
        tags.append(["e", str(reply_to)])
    if subject:
        tags.append(["subject", str(subject)])
    for tag in extra_tags or []:
        tags.append([str(part) for part in tag])
    return tags


def build_chat_rumor(
    sender_pubkey: str,
    recipient_pubkeys: Iterable[str],
    content: str,
    *,
    created_at: int | None = None,
    reply_to: str = "",
    subject: str = "",
    extra_tags: Iterable[Iterable[str]] | None = None,
) -> dict[str, Any]:
    """Build an unsigned kind-14 NIP-17 chat rumor with canonical NIP-01 id."""
    sender = _validate_pubkey(sender_pubkey, "sender pubkey")
    if not isinstance(content, str):
        raise ValueError("NIP-17 chat content must be a string")
    ts = int(time.time()) if created_at is None else int(created_at)
    tags = _base_tags(recipient_pubkeys, reply_to, subject, extra_tags)
    rumor: dict[str, Any] = {
        "pubkey": sender,
        "created_at": ts,
        "kind": KIND_CHAT,
        "tags": tags,
        "content": content,
    }
    rumor["id"] = compute_event_id(rumor)
    return {
        "id": rumor["id"],
        "pubkey": rumor["pubkey"],
        "created_at": rumor["created_at"],
        "kind": rumor["kind"],
        "tags": rumor["tags"],
        "content": rumor["content"],
    }


def build_file_rumor(
    sender_pubkey: str,
    recipient_pubkeys: Iterable[str],
    url: str,
    *,
    file_type: str,
    decryption_key: str,
    decryption_nonce: str,
    sha256: str,
    encryption_algorithm: str = "aes-gcm",
    original_sha256: str = "",
    size: int | None = None,
    created_at: int | None = None,
    reply_to: str = "",
    subject: str = "",
    extra_tags: Iterable[Iterable[str]] | None = None,
) -> dict[str, Any]:
    """Build an unsigned kind-15 NIP-17 file-message rumor.

    ``url`` is the ciphertext file location (kind-15 ``content``), ``sha256``
    is the hex digest of the encrypted file (``x``), and
    ``original_sha256`` is the optional digest of the plaintext (``ox``).
    """
    sender = _validate_pubkey(sender_pubkey, "sender pubkey")
    if not isinstance(url, str) or not url:
        raise ValueError("NIP-17 file content must be a non-empty URL string")
    tags = _base_tags(recipient_pubkeys, reply_to, subject, None)
    tags.extend(
        [
            ["file-type", str(file_type)],
            ["encryption-algorithm", str(encryption_algorithm)],
            ["decryption-key", str(decryption_key)],
            ["decryption-nonce", str(decryption_nonce)],
            ["x", str(sha256)],
        ]
    )
    if original_sha256:
        tags.append(["ox", str(original_sha256)])
    if size is not None:
        tags.append(["size", str(int(size))])
    for tag in extra_tags or []:
        tags.append([str(part) for part in tag])
    ts = int(time.time()) if created_at is None else int(created_at)
    rumor: dict[str, Any] = {
        "pubkey": sender,
        "created_at": ts,
        "kind": KIND_FILE,
        "tags": tags,
        "content": url,
    }
    rumor["id"] = compute_event_id(rumor)
    return {
        "id": rumor["id"],
        "pubkey": rumor["pubkey"],
        "created_at": rumor["created_at"],
        "kind": rumor["kind"],
        "tags": rumor["tags"],
        "content": rumor["content"],
    }


def validate_rumor(rumor: Any) -> dict[str, Any]:
    """Validate a NIP-17 rumor (kind 14/15) and its canonical NIP-01 id."""
    if not isinstance(rumor, dict):
        raise ValueError("rumor must be an object")
    if "sig" in rumor:
        raise ValueError("NIP-17 rumor must be unsigned")
    if rumor.get("kind") not in (KIND_CHAT, KIND_FILE):
        raise ValueError(f"unexpected NIP-17 rumor kind: {rumor.get('kind')!r}")
    _validate_pubkey(rumor.get("pubkey"), "rumor pubkey")
    if not isinstance(rumor.get("created_at"), int) or isinstance(rumor.get("created_at"), bool):
        raise ValueError("rumor created_at must be an integer")
    if not isinstance(rumor.get("tags"), list) or not isinstance(rumor.get("content"), str):
        raise ValueError("rumor tags must be a list and content a string")
    if compute_event_id(rumor) != rumor.get("id"):
        raise ValueError("rumor id does not match its content")
    return rumor


def wrap_rumor(
    rumor: dict[str, Any],
    sender_priv_hex: str,
    recipient_pub_hex: str,
    *,
    wrap_priv_hex: str | None = None,
    seal_created_at: int | None = None,
    wrap_created_at: int | None = None,
    seal_nonce: bytes | None = None,
    wrap_nonce: bytes | None = None,
    now: int | None = None,
    extra_wrap_tags: list[list[str]] | None = None,
    kind: int = KIND_GIFT_WRAP,
) -> dict[str, Any]:
    """Seal + gift-wrap one NIP-17 rumor for a single recipient."""
    validate_rumor(rumor)
    sender_pub = schnorr_derive_pubkey(sender_priv_hex)
    if rumor["pubkey"] != sender_pub:
        raise ValueError("sender private key does not match rumor pubkey")
    recipient = _validate_pubkey(recipient_pub_hex, "recipient pubkey")
    base_ts = int(now) if now is not None else int(rumor["created_at"])
    seal = build_nip59_seal(
        rumor,
        sender_priv_hex,
        recipient,
        now=base_ts,
        created_at=seal_created_at,
        nonce=seal_nonce,
    )
    return build_nip59_gift_wrap(
        seal,
        recipient,
        wrap_priv_hex=wrap_priv_hex,
        now=base_ts,
        created_at=wrap_created_at,
        nonce=wrap_nonce,
        extra_tags=extra_wrap_tags,
        kind=kind,
    )


def wrap_rumor_to_recipients(
    rumor: dict[str, Any],
    sender_priv_hex: str,
    recipient_pubkeys: Iterable[str],
    *,
    include_sender_copy: bool = True,
    **wrap_kwargs: Any,
) -> list[dict[str, Any]]:
    """Wrap one rumor separately for each recipient, plus the sender copy by default."""
    recipients = _recipients(recipient_pubkeys)
    sender_pub = schnorr_derive_pubkey(sender_priv_hex)
    targets = list(recipients)
    if include_sender_copy and sender_pub not in targets:
        targets.append(sender_pub)
    wraps: list[dict[str, Any]] = []
    for recipient in targets:
        kwargs = dict(wrap_kwargs)
        kwargs.setdefault("now", rumor["created_at"])
        wraps.append(wrap_rumor(rumor, sender_priv_hex, recipient, **kwargs))
    return wraps


def unwrap_rumor(
    recipient_priv_hex: str,
    gift_wrap: dict[str, Any],
    *,
    allowed_kinds: tuple[int, ...] | None = (KIND_CHAT, KIND_FILE),
) -> dict[str, Any]:
    """Verify and unwrap a NIP-59 gift wrap carrying a NIP-17 rumor."""
    rumor, _seal = unwrap_nip59_layers(
        gift_wrap,
        recipient_priv_hex,
        require_p256_kinds=(),
        allowed_rumor_kinds=allowed_kinds,
    )
    validate_rumor(rumor)
    return rumor


# ---------------------------------------------------------------------------
# Thread / room handling
# ---------------------------------------------------------------------------

def _tag_values(rumor: dict[str, Any], name: str) -> list[str]:
    return [
        t[1]
        for t in (rumor.get("tags") or [])
        if isinstance(t, list) and len(t) >= 2 and t[0] == name
    ]


def room_participants(rumor: dict[str, Any]) -> list[str]:
    """Return the sorted pubkey+p-tag participant set that defines a NIP-17 room."""
    participants = {str(rumor.get("pubkey", ""))}
    for p in _tag_values(rumor, "p"):
        if p:
            participants.add(p)
    participants.discard("")
    return sorted(participants)


def room_key(rumor: dict[str, Any]) -> str:
    """Deterministic NIP-17 room identifier (pubkey + p tags)."""
    return ":".join(room_participants(rumor))


def parent_rumor_id(rumor: dict[str, Any]) -> str:
    """Direct parent id from the first ``e`` tag, or empty string for a root."""
    values = _tag_values(rumor, "e")
    return values[0] if values else ""


def subject_of(rumor: dict[str, Any]) -> str:
    values = _tag_values(rumor, "subject")
    return values[0] if values else ""


def group_rumors_into_threads(rumors: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group NIP-17 rumors into rooms/threads with deterministic ordering.

    Each thread carries the room participants, latest ``subject`` tag, root
    rumor id and messages ordered by ``(created_at, id)``. Replies keep their
    ``reply_to`` parent id from the ``e`` tag.
    """
    rooms: dict[str, list[dict[str, Any]]] = {}
    for rumor in rumors:
        validate_rumor(rumor)
        rooms.setdefault(room_key(rumor), []).append(rumor)
    threads: list[dict[str, Any]] = []
    for key, members in rooms.items():
        ordered = sorted(members, key=lambda r: (int(r["created_at"]), str(r["id"])))
        subject = ""
        for rumor in ordered:
            subj = subject_of(rumor)
            if subj:
                subject = subj
        roots = [r for r in ordered if not parent_rumor_id(r)]
        root = roots[0] if roots else ordered[0]
        messages = [
            {
                "id": r["id"],
                "kind": r["kind"],
                "pubkey": r["pubkey"],
                "created_at": r["created_at"],
                "content": r["content"],
                "reply_to": parent_rumor_id(r),
                "subject": subject_of(r),
                "tags": r["tags"],
            }
            for r in ordered
        ]
        threads.append(
            {
                "id": root["id"],
                "room": key,
                "participants": room_participants(ordered[0]),
                "subject": subject,
                "root_id": root["id"],
                "created_at": ordered[0]["created_at"],
                "updated_at": ordered[-1]["created_at"],
                "messages": messages,
            }
        )
    threads.sort(key=lambda t: (int(t["updated_at"]), str(t["id"])))
    return threads


def thread_rumors(rumors: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Alias for :func:`group_rumors_into_threads`."""
    return group_rumors_into_threads(rumors)
