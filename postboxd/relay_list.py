"""Relay-list metadata bridge: MIMP kind 10051 <-> NIP-65 kind 10002.

Provides:
  - Parsing/building/signing NIP-65 relay-list events (kind 10002, ``r`` tags
    with optional ``read``/``write`` markers; omitted marker means both).
  - Parsing/building MIMP kind 10051 inbox-policy events whose relay hints can
    be legacy ``relay`` tags (both read+write; ``tcp://`` normalised to
    ``ws://``) or NIP-65-style ``r`` tags with markers.
  - NIP-65 outbox relay selection (author write relays + read relays of tagged
    users) plus source/mention helpers.
  - Thin publish wrappers that validate kind before handing an event to a
    NIP-01 relay client.

Nothing here performs network I/O unless a caller supplies a relay client;
events are signed locally with the existing BIP-340 helpers.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlparse

from .crypto_hal import compute_event_id, curve_sign, curve_verify, derive_pub
from .discovery import validate_relay_url

NIP65_KIND = 10002
MIMP_POLICY_KIND = 10051


class RelayListError(ValueError):
    """Typed relay-list parsing/building error."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


@dataclass(frozen=True)
class Relay:
    """A relay URL with NIP-65 read/write markers."""

    url: str
    read: bool = True
    write: bool = True

    def __post_init__(self) -> None:
        if not self.read and not self.write:
            raise RelayListError("INVALID_MARKER", "relay must be readable, writable, or both")
        try:
            validate_relay_url(self.url)
        except ValueError as exc:
            raise RelayListError("INVALID_RELAY", str(exc)) from exc

    def to_nip65_tag(self) -> list[str]:
        if self.read and self.write:
            return ["r", self.url]
        return ["r", self.url, "read" if self.read else "write"]


@dataclass(frozen=True)
class InboxPolicy:
    event_id: str
    pubkey: str
    created_at: int
    address: str | None
    did: str | None
    p256_pub: str | None
    enclave_profile: str | None
    x509_cert: dict[str, Any] | None
    relays: tuple[Relay, ...]


def _merge_relay(into: dict[str, Relay], relay: Relay) -> None:
    existing = into.get(relay.url)
    if existing is None:
        into[relay.url] = relay
        return
    into[relay.url] = Relay(
        relay.url,
        read=existing.read or relay.read,
        write=existing.write or relay.write,
    )


def merge_relays(relays: Iterable[Relay]) -> list[Relay]:
    merged: dict[str, Relay] = {}
    for relay in relays:
        _merge_relay(merged, relay)
    return list(merged.values())


def coerce_relays(items: Any) -> list[Relay]:
    """Accept Relay, URL strings, or ``(url, marker)`` pairs."""
    if items is None:
        return []
    if isinstance(items, (Relay, str)):
        items = [items]
    merged: dict[str, Relay] = {}
    for item in items:
        if isinstance(item, Relay):
            relay = item
        elif isinstance(item, str):
            try:
                relay = Relay(validate_relay_url(item))
            except ValueError as exc:
                raise RelayListError("INVALID_RELAY", str(exc)) from exc
        elif isinstance(item, (tuple, list)) and len(item) == 2 and isinstance(item[0], str):
            url, marker = item
            try:
                url = validate_relay_url(url)
            except ValueError as exc:
                raise RelayListError("INVALID_RELAY", str(exc)) from exc
            if marker in ("", "both", "rw"):
                relay = Relay(url, True, True)
            elif marker == "read":
                relay = Relay(url, True, False)
            elif marker == "write":
                relay = Relay(url, False, True)
            else:
                raise RelayListError("INVALID_MARKER", f"unknown relay marker: {marker!r}")
        elif isinstance(item, dict) and isinstance(item.get("url"), str):
            url = item["url"]
            try:
                url = validate_relay_url(url)
            except ValueError as exc:
                raise RelayListError("INVALID_RELAY", str(exc)) from exc
            relay = Relay(url, bool(item.get("read", True)), bool(item.get("write", True)))
        else:
            raise RelayListError("INVALID_RELAY", f"unsupported relay entry: {item!r}")
        _merge_relay(merged, relay)
    return list(merged.values())


def relay_list_to_tags(relays: Iterable[Relay]) -> list[list[str]]:
    return [r.to_nip65_tag() for r in merge_relays(coerce_relays(relays))]


def _verify_event(event: dict[str, Any], error_cls: type[RelayListError] = RelayListError) -> None:
    ev_id = event.get("id")
    pubkey = event.get("pubkey")
    sig = event.get("sig")
    if not isinstance(ev_id, str) or len(ev_id) != 64:
        raise error_cls("INVALID_EVENT", "event id must be 64 hex characters")
    if not isinstance(pubkey, str) or len(pubkey) != 64:
        raise error_cls("INVALID_EVENT", "event pubkey must be 64 hex characters")
    if not isinstance(sig, str) or len(sig) != 128:
        raise error_cls("INVALID_EVENT", "event sig must be 128 hex characters")
    if compute_event_id(event) != ev_id:
        raise error_cls("INVALID_ID", "event id does not match its content")
    if not curve_verify(pubkey, ev_id, sig, "secp256k1"):
        raise error_cls("INVALID_SIGNATURE", "event signature verification failed")


def _parse_r_tag(tag: list[Any]) -> Relay:
    if len(tag) < 2 or not isinstance(tag[1], str):
        raise RelayListError("INVALID_TAG", "r tag requires a relay URL string")
    try:
        url = validate_relay_url(tag[1])
    except ValueError as exc:
        raise RelayListError("INVALID_RELAY", str(exc)) from exc
    marker = tag[2] if len(tag) >= 3 else ""
    if not isinstance(marker, str):
        raise RelayListError("INVALID_MARKER", "relay marker must be a string")
    if marker in ("", "rw", "both"):
        return Relay(url, True, True)
    if marker == "read":
        return Relay(url, True, False)
    if marker == "write":
        return Relay(url, False, True)
    raise RelayListError("INVALID_MARKER", f"relay marker must be 'read', 'write', or omitted: {marker!r}")


def parse_nip65_event(event: dict[str, Any], *, verify: bool = False) -> list[Relay]:
    """Parse a kind 10002 relay-list event into merged Relay entries."""
    if not isinstance(event, dict):
        raise RelayListError("INVALID_EVENT", "event must be an object")
    if event.get("kind") != NIP65_KIND:
        raise RelayListError("INVALID_KIND", f"expected kind {NIP65_KIND}, got {event.get('kind')!r}")
    if verify:
        _verify_event(event)
    tags = event.get("tags")
    if not isinstance(tags, list):
        raise RelayListError("INVALID_EVENT", "event tags must be an array")
    merged: dict[str, Relay] = {}
    for tag in tags:
        if not isinstance(tag, list) or not tag:
            raise RelayListError("INVALID_TAG", "event tag must be a non-empty array")
        if tag[0] != "r":
            continue
        _merge_relay(merged, _parse_r_tag(tag))
    return list(merged.values())


def _normalize_tcp_relay(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme == "tcp":
        return "ws://" + url[len("tcp://") :]
    return url


def parse_policy_event(event: dict[str, Any], *, verify: bool = False) -> InboxPolicy:
    """Parse a kind 10051 inbox-policy event and its relay hints."""
    if not isinstance(event, dict):
        raise RelayListError("INVALID_EVENT", "event must be an object")
    if event.get("kind") != MIMP_POLICY_KIND:
        raise RelayListError("INVALID_KIND", f"expected kind {MIMP_POLICY_KIND}, got {event.get('kind')!r}")
    if verify:
        _verify_event(event)
    tags = event.get("tags")
    if not isinstance(tags, list):
        raise RelayListError("INVALID_EVENT", "event tags must be an array")

    merged: dict[str, Relay] = {}
    address: str | None = None
    did: str | None = None
    p256_pub: str | None = None
    enclave_profile: str | None = None
    x509_cert: dict[str, Any] | None = None

    for tag in tags:
        if not isinstance(tag, list) or not tag:
            raise RelayListError("INVALID_TAG", "event tag must be a non-empty array")
        name = tag[0]
        if name == "d" and len(tag) >= 2 and isinstance(tag[1], str):
            address = tag[1]
        elif name == "did" and len(tag) >= 2 and isinstance(tag[1], str):
            did = tag[1]
        elif name == "p256_pub" and len(tag) >= 2 and isinstance(tag[1], str):
            p256_pub = tag[1]
            if len(tag) >= 3 and isinstance(tag[2], str):
                enclave_profile = tag[2]
        elif name == "x509_cert" and len(tag) >= 2 and isinstance(tag[1], str):
            try:
                parsed_cert = json.loads(tag[1])
            except json.JSONDecodeError as exc:
                raise RelayListError("INVALID_POLICY", "x509_cert tag is not valid JSON") from exc
            if not isinstance(parsed_cert, dict):
                raise RelayListError("INVALID_POLICY", "x509_cert tag must encode an object")
            x509_cert = parsed_cert
        elif name == "relay" and len(tag) >= 2 and isinstance(tag[1], str):
            try:
                url = validate_relay_url(tag[1], allow_tcp=True)
            except ValueError as exc:
                raise RelayListError("INVALID_RELAY", str(exc)) from exc
            url = _normalize_tcp_relay(url)
            _merge_relay(merged, Relay(url, True, True))
        elif name == "r":
            _merge_relay(merged, _parse_r_tag(tag))

    return InboxPolicy(
        event_id=str(event.get("id", "")),
        pubkey=str(event.get("pubkey", "")),
        created_at=int(event.get("created_at", 0)),
        address=address,
        did=did,
        p256_pub=p256_pub,
        enclave_profile=enclave_profile,
        x509_cert=x509_cert,
        relays=tuple(merged.values()),
    )


def policy_to_relay_list(event: dict[str, Any], *, verify: bool = False) -> list[Relay]:
    return list(parse_policy_event(event, verify=verify).relays)


def _sign_event(priv_hex: str, pubkey_hex: str, kind: int, tags: list[list[str]], content: str = "", created_at: int | None = None) -> dict[str, Any]:
    if not isinstance(priv_hex, str) or len(priv_hex) != 64:
        raise RelayListError("INVALID_KEY", "private key must be 64 hex characters")
    if not isinstance(pubkey_hex, str) or len(pubkey_hex) != 64:
        raise RelayListError("INVALID_KEY", "public key must be 64 hex characters")
    pubkey = pubkey_hex.lower()
    derived = derive_pub(priv_hex, "secp256k1").lower()
    if derived != pubkey:
        raise RelayListError("PUBKEY_MISMATCH", "public key does not match private key")
    ts = int(time.time()) if created_at is None else int(created_at)
    body = {
        "pubkey": pubkey,
        "created_at": ts,
        "kind": int(kind),
        "tags": tags,
        "content": content,
    }
    ev_id = compute_event_id(body)
    return {
        "id": ev_id,
        "pubkey": pubkey,
        "created_at": ts,
        "kind": int(kind),
        "tags": tags,
        "content": content,
        "sig": curve_sign(priv_hex, ev_id, "secp256k1"),
    }


def build_nip65_event(
    priv_hex: str,
    pubkey_hex: str,
    relays: Iterable[Any],
    *,
    created_at: int | None = None,
    content: str = "",
) -> dict[str, Any]:
    """Build and sign a kind 10002 NIP-65 relay-list event."""
    tags = relay_list_to_tags(relays)
    return _sign_event(priv_hex, pubkey_hex, NIP65_KIND, tags, content, created_at)


def policy_event_from_relay_list(
    priv_hex: str,
    pubkey_hex: str,
    address: str,
    relays: Iterable[Any],
    *,
    did: str | None = None,
    p256_pub: str | None = None,
    enclave_profile: str | None = None,
    x509_cert: dict[str, Any] | None = None,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build and sign a kind 10051 policy event carrying NIP-65 ``r`` relay tags."""
    if not isinstance(address, str) or not address or any(ch.isspace() for ch in address):
        raise RelayListError("INVALID_ADDRESS", "address must be a non-empty string without whitespace")
    tags: list[list[str]] = [["d", address]]
    if did:
        tags.append(["did", did])
    if p256_pub:
        p256_tag = ["p256_pub", p256_pub]
        if enclave_profile:
            p256_tag.append(enclave_profile)
        tags.append(p256_tag)
    if x509_cert is not None:
        tags.append(["x509_cert", json.dumps(x509_cert, sort_keys=True)])
    tags.extend(relay_list_to_tags(relays))
    return _sign_event(priv_hex, pubkey_hex, MIMP_POLICY_KIND, tags, "", created_at)


def publish_nip65_event(client: Any, event: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(event, dict) or event.get("kind") != NIP65_KIND:
        raise RelayListError("INVALID_KIND", f"only kind {NIP65_KIND} events may be published as relay lists")
    return client.publish_event(event)


def publish_policy_event(client: Any, event: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(event, dict) or event.get("kind") != MIMP_POLICY_KIND:
        raise RelayListError("INVALID_KIND", f"only kind {MIMP_POLICY_KIND} events may be published as inbox policies")
    return client.publish_event(event)


# ---------------------------------------------------------------------------
# NIP-65 relay selection
# ---------------------------------------------------------------------------

def select_write_relays(relays: Iterable[Any]) -> list[str]:
    return [r.url for r in coerce_relays(relays) if r.write]


def select_read_relays(relays: Iterable[Any]) -> list[str]:
    return [r.url for r in coerce_relays(relays) if r.read]


def select_source_relays(author_relays: Iterable[Any]) -> list[str]:
    """Relays to download an author's events from (their write relays)."""
    return select_write_relays(author_relays)


def select_mention_relays(author_relays: Iterable[Any]) -> list[str]:
    """Relays to download events that mention/tag a user (their read relays)."""
    return select_read_relays(author_relays)


def select_outbox_relays(
    author_relays: Iterable[Any],
    tagged_read_lists: Iterable[Iterable[Any]] = (),
    *,
    extra_relays: Iterable[str] = (),
    max_relays: int | None = None,
) -> list[str]:
    """Select publish targets per NIP-65 outbox model.

    Author write relays come first, then read relays of each tagged user, then
    any explicit extras. Duplicates are removed preserving order.
    """
    selected: list[str] = []
    seen: set[str] = set()

    def _add(url: str) -> None:
        if url not in seen:
            seen.add(url)
            selected.append(url)

    for url in select_write_relays(author_relays):
        _add(url)
    for tagged in tagged_read_lists:
        for url in select_read_relays(tagged):
            _add(url)
    for url in extra_relays:
        try:
            validated = validate_relay_url(url)
        except ValueError as exc:
            raise RelayListError("INVALID_RELAY", str(exc)) from exc
        _add(validated)
    if max_relays is not None:
        if max_relays < 0:
            raise RelayListError("INVALID_LIMIT", "max_relays must be non-negative")
        selected = selected[:max_relays]
    return selected
