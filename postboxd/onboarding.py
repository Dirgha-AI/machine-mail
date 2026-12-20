"""QR onboarding payload encode/parse (``mimp://onboard?...``).

The payload is a plain, unencrypted URI intended for camera scanning on a
trusted LAN or out-of-band sharing. It can carry a DID, NIP-19 ``npub``,
relay hints, an optional NIP-05 identifier, a MIMP address, an invite token
and a label. It intentionally carries no private keys or secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import parse_qs, urlparse

from .crypto_hal import _b58decode
from .discovery import parse_nip05_identifier, validate_relay_url, did_web_url, DidWebError
from .nip19 import Nip19Error, decode_npub

ONBOARD_SCHEME = "mimp"
ONBOARD_HOST = "onboard"
ONBOARD_VERSION = 1
_MAX_LABEL = 64
_DID_RE = re.compile(r"^did:[a-z0-9]+:[^\s]+$")
_SINGLETON_PARAMS = ("v", "did", "npub", "nip05", "address", "invite", "label")
_ALLOWED_PARAMS = set(_SINGLETON_PARAMS) | {"relay"}


class OnboardingPayloadError(ValueError):
    """Typed onboarding payload error."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


def _validate_did(did: str | None) -> str | None:
    if did is None:
        return None
    if not isinstance(did, str) or not _DID_RE.fullmatch(did):
        raise OnboardingPayloadError("INVALID_DID", "DID must look like did:<method>:<identifier>")
    if did.startswith("did:key:"):
        body = did[len("did:key:") :]
        if not body.startswith("z") or len(body) < 2:
            raise OnboardingPayloadError("INVALID_DID", "did:key must use base58btc multibase 'z'")
        try:
            raw = _b58decode(body[1:])
        except ValueError as exc:
            raise OnboardingPayloadError("INVALID_DID", "did:key is not valid base58btc") from exc
        if len(raw) < 33:
            raise OnboardingPayloadError("INVALID_DID", "did:key payload is too short")
    elif did.startswith("did:web:"):
        try:
            did_web_url(did)
        except DidWebError as exc:
            raise OnboardingPayloadError("INVALID_DID", exc.message) from exc
    return did


def _validate_relays(relays: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for relay in relays:
        if not isinstance(relay, str):
            raise OnboardingPayloadError("INVALID_RELAY", "relay hints must be strings")
        try:
            validate_relay_url(relay)
        except ValueError as exc:
            raise OnboardingPayloadError("INVALID_RELAY", str(exc)) from exc
        if relay not in out:
            out.append(relay)
    return tuple(out)


@dataclass(frozen=True)
class OnboardingPayload:
    did: str | None = None
    npub: str | None = None
    relays: tuple[str, ...] = ()
    nip05: str | None = None
    address: str | None = None
    invite: str | None = None
    label: str | None = None
    version: int = ONBOARD_VERSION

    def __post_init__(self) -> None:
        if self.version != ONBOARD_VERSION:
            raise OnboardingPayloadError("UNSUPPORTED_VERSION", f"unsupported onboarding version {self.version}")
        did = _validate_did(self.did)
        if self.npub is not None:
            try:
                decode_npub(self.npub)
            except Nip19Error as exc:
                raise OnboardingPayloadError("INVALID_NPUB", f"invalid npub: {exc.code}") from exc
        relays = _validate_relays(self.relays)
        if self.nip05 is not None:
            try:
                parse_nip05_identifier(self.nip05)
            except Exception as exc:
                raise OnboardingPayloadError("INVALID_NIP05", str(exc)) from exc
        if self.address is not None:
            if (
                not isinstance(self.address, str)
                or self.address.count("@") != 1
                or any(ch.isspace() for ch in self.address)
                or self.address.startswith("@")
                or self.address.endswith("@")
            ):
                raise OnboardingPayloadError("INVALID_ADDRESS", "address must be local@domain")
        for field_name, value in (("invite", self.invite), ("label", self.label)):
            if value is not None:
                if not isinstance(value, str) or not value or value != value.strip():
                    raise OnboardingPayloadError("INVALID_PAYLOAD", f"{field_name} must be a non-empty trimmed string")
                if any(ord(ch) < 32 for ch in value):
                    raise OnboardingPayloadError("INVALID_PAYLOAD", f"{field_name} contains control characters")
        if self.label is not None and len(self.label) > _MAX_LABEL:
            raise OnboardingPayloadError("INVALID_PAYLOAD", f"label exceeds {_MAX_LABEL} characters")
        if did is None and self.npub is None and self.invite is None:
            raise OnboardingPayloadError(
                "EMPTY_PAYLOAD", "onboarding payload requires did, npub, or invite"
            )
        object.__setattr__(self, "did", did)
        object.__setattr__(self, "relays", relays)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "did": self.did,
            "npub": self.npub,
            "relays": list(self.relays),
            "nip05": self.nip05,
            "address": self.address,
            "invite": self.invite,
            "label": self.label,
        }


def encode_onboarding_uri(payload: OnboardingPayload) -> str:
    from urllib.parse import urlencode

    params: list[tuple[str, str]] = [("v", str(payload.version))]
    if payload.did:
        params.append(("did", payload.did))
    if payload.npub:
        params.append(("npub", payload.npub))
    for relay in payload.relays:
        params.append(("relay", relay))
    if payload.nip05:
        params.append(("nip05", payload.nip05))
    if payload.address:
        params.append(("address", payload.address))
    if payload.invite:
        params.append(("invite", payload.invite))
    if payload.label:
        params.append(("label", payload.label))
    return f"{ONBOARD_SCHEME}://{ONBOARD_HOST}?{urlencode(params)}"


def parse_onboarding_uri(uri: str) -> OnboardingPayload:
    if not isinstance(uri, str) or not uri:
        raise OnboardingPayloadError("INVALID_URI", "onboarding URI must be a non-empty string")
    parsed = urlparse(uri.strip())
    if parsed.scheme != ONBOARD_SCHEME:
        raise OnboardingPayloadError("INVALID_URI", f"URI scheme must be {ONBOARD_SCHEME}://")
    if parsed.netloc != ONBOARD_HOST or parsed.path not in ("", "/"):
        raise OnboardingPayloadError("INVALID_URI", f"URI must be {ONBOARD_SCHEME}://{ONBOARD_HOST}?...")
    if parsed.fragment:
        raise OnboardingPayloadError("INVALID_URI", "onboarding URI must not include a fragment")
    raw_qs = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False)
    if not raw_qs:
        raise OnboardingPayloadError("INVALID_URI", "onboarding URI has no query parameters")
    for key in raw_qs:
        if key not in _ALLOWED_PARAMS:
            raise OnboardingPayloadError("UNKNOWN_PARAMETER", f"unknown onboarding parameter: {key!r}")
    for key in _SINGLETON_PARAMS:
        if key in raw_qs and len(raw_qs[key]) != 1:
            raise OnboardingPayloadError("DUPLICATE_PARAMETER", f"parameter {key!r} may appear only once")
    if "v" not in raw_qs:
        raise OnboardingPayloadError("MISSING_VERSION", "onboarding URI requires v=1")
    try:
        version = int(raw_qs["v"][0])
    except ValueError as exc:
        raise OnboardingPayloadError("INVALID_VERSION", "v must be an integer") from exc
    if version != ONBOARD_VERSION:
        raise OnboardingPayloadError("UNSUPPORTED_VERSION", f"unsupported onboarding version {version}")

    def _one(name: str) -> str | None:
        if name not in raw_qs:
            return None
        value = raw_qs[name][0]
        if value == "":
            raise OnboardingPayloadError("INVALID_PAYLOAD", f"parameter {name!r} must not be empty")
        return value

    relays = tuple(raw_qs.get("relay", []))
    if any(r == "" for r in relays):
        raise OnboardingPayloadError("INVALID_PAYLOAD", "relay parameter must not be empty")
    return OnboardingPayload(
        version=version,
        did=_one("did"),
        npub=_one("npub"),
        relays=relays,
        nip05=_one("nip05"),
        address=_one("address"),
        invite=_one("invite"),
        label=_one("label"),
    )


def payload_from_node(
    node: Any,
    *,
    relays: Iterable[str] = (),
    nip05: str | None = None,
    invite: str | None = None,
    label: str | None = None,
) -> OnboardingPayload:
    from .nip19 import encode_npub

    return OnboardingPayload(
        did=node.hal.did_key,
        npub=encode_npub(node.hal.nostr_pub_hex),
        relays=tuple(relays),
        nip05=nip05,
        address=node.address,
        invite=invite,
        label=label,
    )


def render_onboarding_qr(payload: OnboardingPayload, *, module_px: int = 5, border: int = 3) -> str:
    """Render the payload URI as an inline SVG QR code (pure Python)."""
    from .qr_onboarding import generate_qr_svg

    return generate_qr_svg(encode_onboarding_uri(payload), module_px=module_px, border=border)
