"""
Transport capability registry: one honesty label per bearer
============================================================
Every transport the daemon can speak is listed here with an explicit honesty
label so the CLI, docs and any UI never claim more than the code delivers:

- ``real``: the shipped code speaks the actual protocol over the actual
  boundary (e.g. the in-tree NIP-01 relay client/server).
- ``simulated``: the protocol is modelled in-tree (framing, state machine) but
  the peer, hardware or external process is not real in this environment.
- ``mock``: only an injected mock/fixture boundary is present (tests).
- ``unavailable``: the optional module, binary, server URL or boundary is
  absent. Callers must say so instead of silently degrading.

The registry is dependency-free: probing uses ``sys.modules`` and
``importlib.util.find_spec`` and never imports an optional transport stack.
Injected boundaries may declare ``honesty = "mock"`` (or any label) as an
attribute; otherwise an injected boundary is honestly ``simulated``.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Iterator

__all__ = [
    "HonestyLabel",
    "TransportCapability",
    "TransportRegistry",
    "LICENSE_PERMISSIVE",
    "LICENSE_INJECTABLE_ONLY",
    "LICENSE_NOT_BUNDLED",
    "normalize_honesty",
    "module_available",
    "build_transport_registry",
    "default_transport_registry",
]

#: Dependency is permissive and either in-tree or a user-installed optional extra.
LICENSE_PERMISSIVE = "permissive"
#: No third-party code ships; the boundary is injected by the caller.
LICENSE_INJECTABLE_ONLY = "injectable-only"
#: Third-party code exists but is never bundled or imported: external process/device only.
LICENSE_NOT_BUNDLED = "not-bundled"

LICENSE_STATUSES = (LICENSE_PERMISSIVE, LICENSE_INJECTABLE_ONLY, LICENSE_NOT_BUNDLED)


class HonestyLabel(str, Enum):
    """How much of a transport is actually proven here."""

    REAL = "real"
    SIMULATED = "simulated"
    MOCK = "mock"
    UNAVAILABLE = "unavailable"


def normalize_honesty(value: str | HonestyLabel) -> HonestyLabel:
    """Coerce a label (enum or string) and reject unknown labels loudly."""
    if isinstance(value, HonestyLabel):
        return value
    try:
        return HonestyLabel(str(value).strip().lower())
    except ValueError as exc:
        allowed = ", ".join(label.value for label in HonestyLabel)
        raise ValueError(f"unknown transport honesty label {value!r} (allowed: {allowed})") from exc


def module_available(name: str) -> bool:
    """True when ``import name`` would find a module, without importing it.

    Mirrors import semantics for the project's ``sys.modules`` test pattern: a
    ``None`` entry means absent, a stub module means present.
    """
    if name in sys.modules:
        return sys.modules[name] is not None
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


@dataclass(frozen=True)
class TransportCapability:
    """One transport's availability, honesty label and licence boundary."""

    key: str
    honesty: HonestyLabel
    available: bool
    detail: str
    extra: str | None = None
    license_status: str = LICENSE_PERMISSIVE
    ships: bool = True

    def __post_init__(self) -> None:
        if not self.key:
            raise ValueError("transport capability key must be non-empty")
        object.__setattr__(self, "honesty", normalize_honesty(self.honesty))
        if self.license_status not in LICENSE_STATUSES:
            raise ValueError(
                f"unknown licence status {self.license_status!r} (allowed: {', '.join(LICENSE_STATUSES)})"
            )
        # The label is the single source of truth: unavailable <=> not available.
        if self.available != (self.honesty is not HonestyLabel.UNAVAILABLE):
            raise ValueError(
                f"{self.key}: available={self.available} contradicts honesty={self.honesty.value!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "honesty": self.honesty.value,
            "available": self.available,
            "detail": self.detail,
            "extra": self.extra,
            "license_status": self.license_status,
            "ships": self.ships,
        }


class TransportRegistry:
    """Ordered, immutable-ish collection of :class:`TransportCapability` rows."""

    def __init__(self, capabilities: Iterable[TransportCapability] = ()) -> None:
        self._capabilities: dict[str, TransportCapability] = {}
        for capability in capabilities:
            if capability.key in self._capabilities:
                raise ValueError(f"duplicate transport capability key: {capability.key}")
            self._capabilities[capability.key] = capability

    def __iter__(self) -> Iterator[TransportCapability]:
        return iter(self._capabilities.values())

    def __len__(self) -> int:
        return len(self._capabilities)

    def __contains__(self, key: object) -> bool:
        return key in self._capabilities

    def get(self, key: str) -> TransportCapability:
        return self._capabilities[key]

    def entries(self) -> tuple[TransportCapability, ...]:
        return tuple(self._capabilities.values())

    def available(self) -> tuple[TransportCapability, ...]:
        return tuple(capability for capability in self if capability.available)

    def labels(self) -> dict[str, str]:
        return {capability.key: capability.honesty.value for capability in self}

    def to_dict(self) -> list[dict[str, Any]]:
        return [capability.to_dict() for capability in self]

    def render_lines(self) -> list[str]:
        """Human-readable one-line-per-transport status for the CLI."""
        rows = [
            (capability.key, capability.honesty.value, capability.detail)
            for capability in self
        ]
        key_width = max((len(row[0]) for row in rows), default=0)
        label_width = max((len(row[1]) for row in rows), default=0)
        return [
            f"{key:<{key_width}}  {label:<{label_width}}  {detail}"
            for key, label, detail in rows
        ]


def _injected_honesty(boundary: Any, *, default: HonestyLabel) -> HonestyLabel:
    declared = getattr(boundary, "honesty", None)
    if declared is None:
        return default
    return normalize_honesty(declared)


def build_transport_registry(
    *,
    iroh_available: bool | None = None,
    blossom_url: str | None = None,
    reticulum_sidecar: Any = None,
    meshtastic_boundary: Any = None,
    ble_gatt: Any = None,
) -> TransportRegistry:
    """Probe every transport and return its honest capability row.

    Probes are cheap and side-effect free: no optional import, no network call,
    no process start. A boundary object that is injected here is only inspected
    for its ``honesty`` attribute.
    """
    capabilities: list[TransportCapability] = []

    capabilities.append(
        TransportCapability(
            key="nostr-relay",
            honesty=HonestyLabel.REAL,
            available=True,
            detail=(
                "NIP-01 relay client (TCP/WebSocket) and in-process relay are in-tree; "
                "interop is verified against the in-process relay, not a public relay."
            ),
            license_status=LICENSE_PERMISSIVE,
        )
    )

    iroh_present = module_available("iroh") if iroh_available is None else bool(iroh_available)
    if iroh_present:
        capabilities.append(
            TransportCapability(
                key="iroh",
                honesty=HonestyLabel.SIMULATED,
                available=True,
                detail=(
                    "optional 'iroh' extra installed: QUIC streams are real, but blob transfer is "
                    "in-tree framing over an open stream pair and dial()/accept() are not exposed "
                    "by the Python bindings."
                ),
                extra="iroh",
                license_status=LICENSE_PERMISSIVE,
            )
        )
    else:
        capabilities.append(
            TransportCapability(
                key="iroh",
                honesty=HonestyLabel.UNAVAILABLE,
                available=False,
                detail=(
                    "optional 'iroh' extra not installed (pip install 'postboxd[iroh]'); "
                    "no hard dependency."
                ),
                extra="iroh",
                license_status=LICENSE_PERMISSIVE,
            )
        )

    if blossom_url:
        capabilities.append(
            TransportCapability(
                key="blossom",
                honesty=HonestyLabel.REAL,
                available=True,
                detail=(
                    f"HTTP BUD-01 upload/download via stdlib urllib against {blossom_url}; "
                    "downloads verify the SHA-256 content hash."
                ),
                license_status=LICENSE_PERMISSIVE,
            )
        )
    else:
        capabilities.append(
            TransportCapability(
                key="blossom",
                honesty=HonestyLabel.UNAVAILABLE,
                available=False,
                detail=(
                    "no Blossom server configured (set BLOSSOM_SERVER_URL); the stdlib HTTP "
                    "adapter ships but needs a URL."
                ),
                license_status=LICENSE_PERMISSIVE,
            )
        )

    injected = (
        (
            "reticulum-sidecar",
            reticulum_sidecar,
            "Reticulum/LXMF is custom-licensed: it stays an external sidecar process and is "
            "never imported or bundled. The in-tree adapter speaks a JSON-lines sidecar protocol.",
            LICENSE_NOT_BUNDLED,
        ),
        (
            "meshtastic",
            meshtastic_boundary,
            "The vendor client is never imported. The in-tree adapter speaks a thin JSON frame "
            "model over an injected serial/TCP boundary.",
            LICENSE_NOT_BUNDLED,
        ),
        (
            "ble-courier",
            ble_gatt,
            "Courier store-and-forward logic is in-tree over an injected GATT boundary; the "
            "platform radio stack is not bundled.",
            LICENSE_INJECTABLE_ONLY,
        ),
    )
    for key, boundary, detail, license_status in injected:
        if boundary is None:
            capabilities.append(
                TransportCapability(
                    key=key,
                    honesty=HonestyLabel.UNAVAILABLE,
                    available=False,
                    detail=f"no boundary injected. {detail}",
                    license_status=license_status,
                )
            )
            continue
        honesty = _injected_honesty(boundary, default=HonestyLabel.SIMULATED)
        capabilities.append(
            TransportCapability(
                key=key,
                honesty=honesty,
                available=honesty is not HonestyLabel.UNAVAILABLE,
                detail=(
                    f"injected {type(boundary).__name__} boundary ({honesty.value}). {detail}"
                ),
                license_status=license_status,
            )
        )

    return TransportRegistry(capabilities)


def default_transport_registry() -> TransportRegistry:
    """Registry with no injected boundaries: only what this checkout really has."""
    return build_transport_registry()
