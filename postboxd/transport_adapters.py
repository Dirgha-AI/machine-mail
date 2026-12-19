"""
Transport adapters with injectable boundaries
=============================================
Concrete bearers for the capability registry in ``transport_registry``. None of
them imports a third-party transport stack at module load; every external
boundary (HTTP opener, sidecar process pipe, serial/TCP port, BLE GATT
characteristic) is injected by the caller, so the core stays dependency-free and
copyleft or custom-licensed stacks stay outside the tree.

- :class:`BlossomBlobAdapter` - HTTP BUD-01 blob upload/download; every download
  is verified against its SHA-256 content hash before it is returned.
- :class:`ReticulumSidecarAdapter` - JSON-lines request/response protocol over an
  injected sidecar transport (the Reticulum process itself is never imported).
- :class:`MeshtasticAdapter` - thin length-prefixed JSON client over an injected
  serial/TCP boundary (the vendor client is never imported).
- :class:`BLECourier` - store-and-forward courier with fragment reassembly,
  duplicate suppression, TTL expiry and spray-and-wait copy budgets over an
  injected GATT boundary.

These adapters model protocols; they do not ship a radio stack, a sidecar or a
vendor client. See ``docs/31-TRANSPORT-LICENSE-BOUNDARY.md`` for what ships and
what stays optional.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import struct
import time
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable

from .transport import Transport, TransportUnavailable

__all__ = [
    "BlossomBlobAdapter",
    "SidecarProtocolError",
    "ReticulumSidecarAdapter",
    "MeshtasticFrameError",
    "MeshtasticAdapter",
    "BLEFrameError",
    "CourierEntry",
    "BLECourier",
]

Clock = Callable[[], float]


# ---------------------------------------------------------------------------
# Blossom blob store (HTTP, content-hash verified)
# ---------------------------------------------------------------------------


class BlossomBlobAdapter:
    """Minimal Blossom (BUD-01) blob client: ``PUT /upload`` and ``GET /<sha256>``.

    The adapter only speaks HTTP through an injectable ``opener`` (stdlib
    ``urllib.request.urlopen`` by default). Downloads hash the body as it is
    read and raise ``ValueError`` on any mismatch, so a malicious or buggy
    server can never hand back bytes under the wrong content address.
    """

    DEFAULT_MAX_BYTES = 64 * 1024 * 1024
    MAX_DESCRIPTOR_BYTES = 64 * 1024

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 5.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        base = str(base_url or "").strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError(f"Blossom base_url must be http(s): {base_url!r}")
        if max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")
        self.base_url = base
        self.timeout = float(timeout)
        self.max_bytes = int(max_bytes)
        self._opener = opener or urllib.request.urlopen

    @staticmethod
    def content_hash(data: bytes) -> str:
        """SHA-256 hex digest - the Blossom content address."""
        return hashlib.sha256(bytes(data)).hexdigest()

    @staticmethod
    def normalize_hash(value: str) -> str:
        """Accept ``<64 hex>`` or ``sha256:<64 hex>``; reject anything else."""
        digest = str(value or "").strip().lower()
        for prefix in ("sha256:", "sha-256:"):
            if digest.startswith(prefix):
                digest = digest[len(prefix) :]
                break
        if len(digest) != 64:
            raise ValueError(f"not a SHA-256 content address: {value!r}")
        try:
            bytes.fromhex(digest)
        except ValueError as exc:
            raise ValueError(f"not a SHA-256 content address: {value!r}") from exc
        return digest

    def upload(self, data: bytes, mime_type: str = "application/octet-stream") -> dict[str, Any]:
        """Upload one blob and return ``{sha256, url, descriptor}``.

        A descriptor that declares a different hash is rejected; a descriptor
        without a hash field is accepted because the address is ours.
        """
        raw = bytes(data)
        digest = self.content_hash(raw)
        request = urllib.request.Request(
            f"{self.base_url}/upload",
            data=raw,
            method="PUT",
            headers={
                "Content-Type": mime_type,
                "Content-Length": str(len(raw)),
                "X-Content-SHA256": digest,
            },
        )
        with self._opener(request, timeout=self.timeout) as response:
            body = response.read(self.MAX_DESCRIPTOR_BYTES)
        descriptor: dict[str, Any] = {}
        if body:
            try:
                parsed = json.loads(body.decode("utf-8"))
                descriptor = parsed if isinstance(parsed, dict) else {"value": parsed}
            except (UnicodeDecodeError, json.JSONDecodeError):
                descriptor = {"raw": body.decode("utf-8", errors="replace")}
        declared = descriptor.get("sha256") or descriptor.get("hash")
        if declared is not None and self.normalize_hash(str(declared)) != digest:
            raise ValueError(
                f"Blossom upload descriptor hash mismatch: sent {digest}, server said {declared}"
            )
        return {"sha256": digest, "url": f"{self.base_url}/{digest}", "descriptor": descriptor}

    def download(self, content_hash: str, *, max_bytes: int | None = None) -> bytes:
        """Fetch by content address and verify the SHA-256 before returning."""
        wanted = self.normalize_hash(content_hash)
        cap = self.max_bytes if max_bytes is None else int(max_bytes)
        if cap < 0:
            raise ValueError("max_bytes must be non-negative")
        request = urllib.request.Request(f"{self.base_url}/{wanted}", method="GET")
        with self._opener(request, timeout=self.timeout) as response:
            headers = getattr(response, "headers", None)
            declared_length = headers.get("Content-Length") if headers is not None else None
            if declared_length is not None:
                try:
                    length = int(declared_length)
                except (TypeError, ValueError):
                    length = None
                if length is not None and length > cap:
                    raise ValueError(
                        f"Blossom blob declares {length} bytes, above max_bytes {cap}"
                    )
            data = response.read(cap + 1)
        if len(data) > cap:
            raise ValueError(f"Blossom blob exceeds max_bytes {cap}")
        actual = hashlib.sha256(data).hexdigest()
        if actual != wanted:
            raise ValueError(
                f"Blossom content-hash verification failed: expected {wanted}, got {actual}"
            )
        return data


# ---------------------------------------------------------------------------
# Reticulum sidecar (external process protocol, JSON lines)
# ---------------------------------------------------------------------------


class SidecarProtocolError(RuntimeError):
    """The injected sidecar closed, answered malformed JSON or reported an error."""


class ReticulumSidecarAdapter(Transport):
    """JSON-lines client for a local Reticulum/LXMF sidecar process.

    The boundary only needs ``write(bytes)`` and ``readline() -> bytes`` (a
    ``subprocess.Popen`` stdin/stdout pair, a socket, or a mock). The sidecar
    protocol is ours::

        request:  {"v": 1, "id": <int>, "op": "status" | "send" | "recv", ...}
        response: {"v": 1, "id": <int>, "ok": true, ...}
                  {"v": 1, "id": <int>, "ok": false, "error": "..."}

    Lines whose ``id`` does not match the pending request are kept as events
    (``drain_events()``), never mistaken for the answer. Reticulum itself is a
    custom-licensed external process: this module never imports ``RNS``.
    """

    PROTOCOL_VERSION = 1
    MAX_SKIPPED_LINES = 1000

    def __init__(self, sidecar: Any, *, timeout: float | None = None) -> None:
        if sidecar is None:
            raise TransportUnavailable(
                "no Reticulum sidecar transport injected; Reticulum stays an external process"
            )
        for attribute in ("write", "readline"):
            if not callable(getattr(sidecar, attribute, None)):
                raise TypeError(f"sidecar boundary must provide {attribute}()")
        self._sidecar = sidecar
        self.timeout = timeout  # advisory: the injected boundary owns its own deadline
        self._ids = itertools.count(1)
        self._events: list[dict[str, Any]] = []
        self._closed = False

    @property
    def name(self) -> str:
        return "reticulum-sidecar"

    @property
    def mtu_hint(self) -> None:
        return None

    @property
    def sidecar(self) -> Any:
        return self._sidecar

    def _readline(self) -> bytes:
        raw = self._sidecar.readline()
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if not raw:
            raise SidecarProtocolError("sidecar closed the connection")
        return raw

    def _request(self, op: str, **fields: Any) -> dict[str, Any]:
        self._ensure_open()
        request_id = next(self._ids)
        line = json.dumps(
            {"v": self.PROTOCOL_VERSION, "id": request_id, "op": op, **fields},
            sort_keys=True,
            separators=(",", ":"),
        )
        self._sidecar.write((line + "\n").encode("utf-8"))
        for _ in range(self.MAX_SKIPPED_LINES):
            try:
                message = json.loads(self._readline().decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SidecarProtocolError(f"sidecar sent malformed JSON: {exc}") from exc
            if not isinstance(message, dict):
                raise SidecarProtocolError(f"sidecar sent a non-object message: {message!r}")
            if message.get("id") != request_id:
                self._events.append(message)
                continue
            if message.get("v") not in (None, self.PROTOCOL_VERSION):
                raise SidecarProtocolError(
                    f"unsupported sidecar protocol version {message.get('v')!r}"
                )
            if not message.get("ok", True):
                raise SidecarProtocolError(str(message.get("error") or "sidecar reported an error"))
            return message
        raise SidecarProtocolError(
            f"no response for sidecar request {request_id} after {self.MAX_SKIPPED_LINES} lines"
        )

    @staticmethod
    def _result(reply: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in reply.items() if key not in ("v", "id", "ok")}

    def status(self) -> dict[str, Any]:
        return self._result(self._request("status"))

    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        payload = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        reply = self._request(
            "send",
            destination=str(envelope.get("destination", "")),
            payload_b64=base64.b64encode(payload).decode("ascii"),
        )
        return {
            "transport": self.name,
            "ok": True,
            "id": str(reply.get("message_id", envelope.get("id", ""))),
            "detail": self._result(reply),
        }

    def receive(self) -> list[dict[str, Any]]:
        reply = self._request("recv")
        messages = reply.get("messages", [])
        if not isinstance(messages, list):
            raise SidecarProtocolError("sidecar 'recv' reply did not carry a messages list")
        out: list[dict[str, Any]] = []
        for message in messages:
            if not isinstance(message, dict):
                raise SidecarProtocolError("sidecar 'recv' message is not an object")
            item = dict(message)
            encoded = item.pop("payload_b64", None)
            if encoded is not None:
                item["payload_bytes"] = base64.b64decode(encoded)
            out.append(item)
        return out

    def drain_events(self) -> list[dict[str, Any]]:
        events, self._events = self._events, []
        return events

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        closer = getattr(self._sidecar, "close", None)
        if callable(closer):
            closer()


# ---------------------------------------------------------------------------
# Meshtastic thin client (injectable serial/TCP boundary)
# ---------------------------------------------------------------------------


class MeshtasticFrameError(ValueError):
    """A frame is oversized, truncated or not the expected JSON object."""


class MeshtasticAdapter(Transport):
    """Thin length-prefixed JSON client over an injected serial/TCP boundary.

    The boundary only needs ``read(size) -> bytes`` and ``write(bytes)``; a
    pyserial port, a socket, or an in-memory fixture all qualify. ``read`` may
    return ``b""`` (timeout) or raise ``BlockingIOError``/``TimeoutError``.

    This is deliberately *not* the vendor protobuf PhoneAPI client: importing
    that stack is forbidden by its licence. The shipped frame codec is a JSON
    model so the routing/queueing behaviour can be tested without it; a real
    protobuf codec can be injected later behind the same boundary.
    """

    HEADER = struct.Struct(">I")
    MAX_FRAME_BYTES = 64 * 1024

    def __init__(self, boundary: Any, *, max_frame_bytes: int = MAX_FRAME_BYTES) -> None:
        if boundary is None:
            raise TransportUnavailable(
                "no Meshtastic serial/TCP boundary injected; the vendor client is never imported"
            )
        for attribute in ("read", "write"):
            if not callable(getattr(boundary, attribute, None)):
                raise TypeError(f"Meshtastic boundary must provide {attribute}()")
        if max_frame_bytes <= 0:
            raise ValueError("max_frame_bytes must be positive")
        self._boundary = boundary
        self.max_frame_bytes = int(max_frame_bytes)
        self._buffer = bytearray()
        self._ids = itertools.count(1)
        self._closed = False

    @property
    def name(self) -> str:
        return "meshtastic"

    @property
    def mtu_hint(self) -> int:
        return self.max_frame_bytes

    @property
    def boundary(self) -> Any:
        return self._boundary

    @classmethod
    def encode_frame(cls, message: dict[str, Any]) -> bytes:
        body = json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return cls.HEADER.pack(len(body)) + body

    def _extract_frames(self) -> list[dict[str, Any]]:
        frames: list[dict[str, Any]] = []
        while len(self._buffer) >= self.HEADER.size:
            (length,) = self.HEADER.unpack(bytes(self._buffer[: self.HEADER.size]))
            if length > self.max_frame_bytes:
                raise MeshtasticFrameError(
                    f"declared frame length {length} exceeds max {self.max_frame_bytes}"
                )
            end = self.HEADER.size + length
            if len(self._buffer) < end:
                break
            body = bytes(self._buffer[self.HEADER.size : end])
            del self._buffer[:end]
            try:
                message = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise MeshtasticFrameError(f"frame body is not JSON: {exc}") from exc
            if not isinstance(message, dict):
                raise MeshtasticFrameError("frame body is not a JSON object")
            frames.append(message)
        return frames

    def _read_available(self, max_reads: int = 64) -> list[dict[str, Any]]:
        if self._closed:
            raise RuntimeError(f"{self.name} transport is closed")
        frames: list[dict[str, Any]] = []
        for _ in range(max_reads):
            try:
                chunk = self._boundary.read(4096)
            except (BlockingIOError, TimeoutError):
                break
            if not chunk:
                break
            self._buffer.extend(chunk)
            frames.extend(self._extract_frames())
        return frames

    def _write(self, message: dict[str, Any]) -> int:
        self._ensure_open()
        data = self.encode_frame(message)
        sent = 0
        while sent < len(data):
            written = self._boundary.write(data[sent:])
            if written is None:
                sent = len(data)
            elif written <= 0:
                raise OSError("Meshtastic boundary write returned 0 bytes")
            else:
                sent += written
        return sent

    def device_info(self) -> dict[str, Any]:
        """Ask the attached device who it is; raises if it never answers."""
        self._write({"type": "get_device_info"})
        for frame in self._read_available():
            if frame.get("type") == "device_info":
                return frame
        raise MeshtasticFrameError("device did not answer get_device_info")

    def send_text(
        self,
        text: str,
        *,
        destination: str = "broadcast",
        channel: int = 0,
    ) -> dict[str, Any]:
        packet_id = f"{next(self._ids):08x}"
        self._write(
            {
                "type": "send_text",
                "packet_id": packet_id,
                "to": str(destination),
                "channel": int(channel),
                "text": str(text),
            }
        )
        return {
            "transport": self.name,
            "ok": True,
            "id": packet_id,
            "destination": str(destination),
            "channel": int(channel),
        }

    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        text = envelope.get("text")
        if text is None:
            text = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        receipt = self.send_text(
            str(text),
            destination=str(envelope.get("destination", "broadcast")),
            channel=int(envelope.get("channel", 0)),
        )
        if envelope.get("id"):
            receipt["id"] = str(envelope["id"])
        return receipt

    def receive(self) -> list[dict[str, Any]]:
        return self._read_available()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        closer = getattr(self._boundary, "close", None)
        if callable(closer):
            closer()


# ---------------------------------------------------------------------------
# BLE courier (injectable GATT boundary, store-and-forward)
# ---------------------------------------------------------------------------


class BLEFrameError(ValueError):
    """A courier frame is malformed, truncated or inconsistent."""


@dataclass
class CourierEntry:
    """One spooled message: payload, expiry deadline and remaining copies."""

    msg_id: str
    payload: bytes
    created_at: float
    expires_at: float
    copies: int = 1


class BLECourier(Transport):
    """Store-and-forward courier over an injected GATT boundary.

    The boundary only needs ``write(characteristic, data)`` and
    ``read(characteristic) -> bytes`` (one complete frame, or ``b""`` when
    nothing is pending). No Bluetooth stack is bundled or imported.

    Semantics:

    - **Fragmentation/reassembly** - a payload is split into frames carrying
      ``msg_id``, fragment index/total and a TTL.
    - **Duplicate suppression** - repeated fragments and completed messages are
      dropped by a bounded seen-set, so flooding the same packet twice delivers
      once.
    - **TTL expiry** - an entry expires ``ttl`` seconds after ingest; expired
      entries are dropped on forward, never delivered late.
    - **Store-and-forward** - accepted messages are spooled until an encounter
      flushes them; ``copies`` models the spray-and-wait copy budget and each
      forward decrements it.
    """

    MAGIC = b"MC"
    VERSION = 1
    HEADER = struct.Struct(">2sBH16sHHH")  # magic, ver, ttl, msg_id, idx, total, chunk_len
    DEFAULT_MTU = 500
    DEFAULT_TTL = 3600
    DEFAULT_CHARACTERISTIC = "courier"
    MAX_TTL = 0xFFFF
    MAX_FRAGMENTS = 0xFFFF
    MAX_SEEN = 4096

    def __init__(
        self,
        gatt: Any,
        *,
        clock: Clock | None = None,
        mtu: int = DEFAULT_MTU,
        default_ttl: int = DEFAULT_TTL,
        max_seen: int = MAX_SEEN,
        characteristic: str = DEFAULT_CHARACTERISTIC,
    ) -> None:
        if gatt is None:
            raise TransportUnavailable(
                "no BLE GATT boundary injected; the platform radio stack is never bundled"
            )
        for attribute in ("write", "read"):
            if not callable(getattr(gatt, attribute, None)):
                raise TypeError(f"GATT boundary must provide {attribute}()")
        if mtu <= self.HEADER.size:
            raise ValueError(f"mtu must exceed the {self.HEADER.size}-byte courier header")
        if max_seen <= 0:
            raise ValueError("max_seen must be positive")
        self._gatt = gatt
        self._clock: Clock = clock or time.monotonic
        self.mtu = int(mtu)
        self.default_ttl = int(default_ttl)
        self.max_seen = int(max_seen)
        self.characteristic = str(characteristic)
        self._spool: OrderedDict[str, CourierEntry] = OrderedDict()
        self._seen_fragments: OrderedDict[tuple[str, int], None] = OrderedDict()
        self._seen_messages: OrderedDict[str, None] = OrderedDict()
        self._reassembly: dict[str, dict[int, bytes]] = {}
        self._reassembly_meta: dict[str, dict[str, int]] = {}
        self._closed = False
        self.stats = {
            "accepted": 0,
            "duplicates": 0,
            "expired": 0,
            "forwarded_frames": 0,
            "forwarded_messages": 0,
        }

    @property
    def name(self) -> str:
        return "ble-courier"

    @property
    def mtu_hint(self) -> int:
        return self.mtu

    @property
    def gatt(self) -> Any:
        return self._gatt

    @property
    def spooled_ids(self) -> list[str]:
        return list(self._spool)

    def spool_size(self) -> int:
        return len(self._spool)

    def _remember(self, store: OrderedDict[Any, None], key: Any) -> None:
        store[key] = None
        while len(store) > self.max_seen:
            store.popitem(last=False)

    def _fragment_frames(self, msg_id: str, payload: bytes, ttl: int) -> list[bytes]:
        identifier = bytes.fromhex(msg_id)
        if len(identifier) != 16:
            raise ValueError("courier message id must be 16 bytes")
        chunk_size = self.mtu - self.HEADER.size
        chunks = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)] or [b""]
        if len(chunks) > self.MAX_FRAGMENTS:
            raise ValueError(f"payload needs {len(chunks)} fragments, above {self.MAX_FRAGMENTS}")
        ttl_field = max(0, min(int(ttl), self.MAX_TTL))
        return [
            self.HEADER.pack(
                self.MAGIC, self.VERSION, ttl_field, identifier, index, len(chunks), len(chunk)
            )
            + chunk
            for index, chunk in enumerate(chunks)
        ]

    @classmethod
    def unpack_frame(cls, frame: bytes) -> dict[str, Any]:
        raw = bytes(frame)
        if len(raw) < cls.HEADER.size:
            raise BLEFrameError(f"frame shorter than {cls.HEADER.size}-byte courier header")
        magic, version, ttl, msg_id, index, total, chunk_len = cls.HEADER.unpack(
            raw[: cls.HEADER.size]
        )
        if magic != cls.MAGIC or version != cls.VERSION:
            raise BLEFrameError("invalid courier magic/version")
        if total == 0 or index >= total:
            raise BLEFrameError(f"invalid fragment {index}/{total}")
        chunk = raw[cls.HEADER.size :]
        if len(chunk) != chunk_len:
            raise BLEFrameError(
                f"fragment declares {chunk_len} bytes but carries {len(chunk)}"
            )
        return {
            "ttl": ttl,
            "msg_id": msg_id.hex(),
            "frag_idx": index,
            "frag_total": total,
            "chunk": chunk,
        }

    def enqueue(self, payload: bytes, *, ttl: int | None = None, copies: int = 1) -> str:
        """Spool one payload locally; returns its message id (idempotent per id)."""
        self._ensure_open()
        raw = bytes(payload)
        message_id = hashlib.sha256(raw).hexdigest()[:32]
        lifetime = self.default_ttl if ttl is None else int(ttl)
        if lifetime < 0:
            raise ValueError("ttl must be non-negative")
        if message_id in self._spool:
            return message_id
        now = self._clock()
        self._spool[message_id] = CourierEntry(
            msg_id=message_id,
            payload=raw,
            created_at=now,
            expires_at=now + lifetime,
            copies=max(1, int(copies)),
        )
        return message_id

    def ingest(self, frame: bytes) -> dict[str, Any]:
        """Accept one frame from a peer; dedupe by fragment and by message."""
        self._ensure_open()
        parsed = self.unpack_frame(frame)
        message_id = parsed["msg_id"]
        fragment_key = (message_id, parsed["frag_idx"])
        if fragment_key in self._seen_fragments:
            self.stats["duplicates"] += 1
            return {"status": "duplicate_fragment", "id": message_id}
        self._remember(self._seen_fragments, fragment_key)

        meta = self._reassembly_meta.setdefault(
            message_id, {"total": parsed["frag_total"], "ttl": parsed["ttl"]}
        )
        if meta["total"] != parsed["frag_total"]:
            self._reassembly.pop(message_id, None)
            self._reassembly_meta.pop(message_id, None)
            return {"status": "invalid", "id": message_id, "reason": "fragment total changed"}
        meta["ttl"] = min(meta["ttl"], parsed["ttl"])
        fragments = self._reassembly.setdefault(message_id, {})
        fragments[parsed["frag_idx"]] = parsed["chunk"]
        if len(fragments) < parsed["frag_total"]:
            return {
                "status": "fragment_buffered",
                "id": message_id,
                "received": len(fragments),
                "total": parsed["frag_total"],
            }

        payload = b"".join(fragments[index] for index in range(parsed["frag_total"]))
        ttl = meta["ttl"]
        del self._reassembly[message_id]
        del self._reassembly_meta[message_id]
        if message_id in self._seen_messages:
            self.stats["duplicates"] += 1
            return {"status": "duplicate_message", "id": message_id}
        self._remember(self._seen_messages, message_id)
        if ttl <= 0:
            self.stats["expired"] += 1
            return {"status": "expired", "id": message_id}
        now = self._clock()
        self._spool[message_id] = CourierEntry(
            msg_id=message_id,
            payload=payload,
            created_at=now,
            expires_at=now + ttl,
            copies=1,
        )
        self.stats["accepted"] += 1
        return {"status": "accepted", "id": message_id, "bytes": len(payload)}

    def _expire(self, now: float) -> int:
        dropped = 0
        for message_id in [key for key, entry in self._spool.items() if entry.expires_at <= now]:
            del self._spool[message_id]
            dropped += 1
        self.stats["expired"] += dropped
        return dropped

    def forward(self) -> dict[str, Any]:
        """Flush the spool to the GATT boundary, decrementing copy budgets."""
        self._ensure_open()
        now = self._clock()
        expired = self._expire(now)
        frames = 0
        messages = 0
        for message_id in list(self._spool):
            entry = self._spool[message_id]
            remaining = entry.expires_at - now
            if remaining <= 0:
                del self._spool[message_id]
                self.stats["expired"] += 1
                continue
            ttl_left = max(1, int(remaining))
            for frame in self._fragment_frames(message_id, entry.payload, ttl_left):
                self._gatt.write(self.characteristic, frame)
                frames += 1
            entry.copies -= 1
            messages += 1
            if entry.copies <= 0:
                del self._spool[message_id]
        self.stats["forwarded_frames"] += frames
        self.stats["forwarded_messages"] += messages
        return {"status": "forwarded", "frames": frames, "messages": messages, "expired": expired}

    def _drain_inbound(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        while True:
            frame = self._gatt.read(self.characteristic)
            if not frame:
                break
            results.append(self.ingest(frame))
        return results

    def encounter(self) -> dict[str, Any]:
        """One proximity encounter: flush outbound, then ingest inbound frames."""
        forwarded = self.forward()
        received = self._drain_inbound()
        return {"forwarded": forwarded, "received": received}

    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        raw = envelope.get("raw_bytes")
        if raw is None:
            raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        elif not isinstance(raw, (bytes, bytearray)):
            raise TypeError("envelope['raw_bytes'] must be bytes")
        ttl = envelope.get("ttl")
        message_id = self.enqueue(
            bytes(raw),
            ttl=None if ttl is None else int(ttl),
            copies=int(envelope.get("copies", 1)),
        )
        return {"transport": self.name, "ok": True, "id": message_id}

    def receive(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for result in self._drain_inbound():
            if result.get("status") != "accepted":
                continue
            entry = self._spool.get(str(result["id"]))
            if entry is None:
                continue
            item: dict[str, Any] = {"id": entry.msg_id, "payload_hex": entry.payload.hex()}
            try:
                item["envelope"] = json.loads(entry.payload)
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
            out.append(item)
        return out

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        closer = getattr(self._gatt, "close", None)
        if callable(closer):
            closer()
