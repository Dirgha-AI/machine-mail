"""
Transport Extras: one envelope interface over loopback Nostr, remote Nostr,
iroh QUIC streams and content-addressed blobs
==========================================================================================
Stdlib core + optional extras (see docs/13-LANDSCAPE-AUDIT.md): every real
transport needs an extra or a sidecar, so the core stays dependency-free and
each bearer is opt-in.

- LoopbackRelayTransport: in-process LocalNostrRelayServer; the default when no
  external relay is configured.
- NostrRelayTransport: NostrRelayClient to a ws:// / wss:// / tcp:// relay URL.
- IrohTransport: OPTIONAL, needs the ``iroh`` extra (official PyPI wheels, QUIC
  streams). iroh-blobs is not exposed to Python yet, so blob transfer is
  implemented ourselves as BlobStreamProtocol framing over a QUIC stream pair
  (send_blob/recv_blob); dial()/accept() remain documented streams-only stubs.
- BlobTransport: content-addressed local blob store (PostboxStorage) with
  optional Blossom HTTP mirroring when BLOSSOM_SERVER_URL is set.

Envelopes are plain dicts. Relay-backed transports hand them to NIP-01 ingest,
so they must be signed Nostr events (``id``, ``pubkey``, ``sig``, ``created_at``,
``kind``, ``tags``, ``content``); the blob transport stores any dict.

``name`` and ``mtu_hint`` are read as attributes (``transport.name``), not
called.
"""

from __future__ import annotations

import abc
import hashlib
import itertools
import json
import struct
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .nostr_relay import MAX_FRAME_BYTES, LocalNostrRelayServer, NostrRelayClient
from .storage import PostboxStorage

__all__ = [
    "Transport",
    "TransportUnavailable",
    "BlobStreamProtocol",
    "LoopbackRelayTransport",
    "NostrRelayTransport",
    "IrohTransport",
    "BlobTransport",
    "get_default_transport",
]

_DEFAULT_RELAY_PORTS = {"ws": 80, "wss": 443, "tcp": 7777}


class TransportUnavailable(RuntimeError):
    """Raised when an optional transport's extra or configuration is absent."""


class Transport(abc.ABC):
    """One envelope interface shared by every bearer (relay, stream, blob)."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Short, stable transport identifier used in receipts and logs."""

    @property
    @abc.abstractmethod
    def mtu_hint(self) -> int | None:
        """Advisory maximum envelope size in bytes; None means no practical limit."""

    @abc.abstractmethod
    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Deliver one envelope and return a JSON-serialisable receipt dict."""

    @abc.abstractmethod
    def receive(self) -> list[dict[str, Any]]:
        """Return the envelopes currently available (non-blocking; may be empty)."""

    @abc.abstractmethod
    def close(self) -> None:
        """Release resources; must be idempotent."""

    def _ensure_open(self) -> None:
        if getattr(self, "_closed", False):
            raise RuntimeError(f"{self.name} transport is closed")

    def __enter__(self) -> Transport:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False


class BlobStreamProtocol:
    """SHA-256-verified blob transfer over any duplex byte stream (socket, iroh QUIC).

    Frame layout, all integers big-endian::

        version:u8 (0x01) | op:u8 (0x01 put / 0x02 get) | total_length:u64
        then, repeated until total_length bytes are carried:
        chunk_length:u32 | chunk

    ``put`` writes one PUT frame carrying the blob and returns its SHA-256 hex
    digest. ``get`` writes one GET request frame carrying the 32-byte expected
    digest, then reads the PUT response frame, hashing as it streams.
    ``read_get`` consumes that request on the responder side. It raises
    ValueError on a digest mismatch, a declared length above ``max_bytes``, an
    unknown version/op, a malformed chunk or a truncated stream.
    """

    VERSION = 0x01
    OP_PUT = 0x01
    OP_GET = 0x02
    CHUNK_SIZE = 65_536
    DIGEST_SIZE = 32
    DEFAULT_MAX_BYTES = 64 * 1024 * 1024
    _HEADER = struct.Struct(">BBQ")
    _CHUNK_HEADER = struct.Struct(">I")

    @classmethod
    def put(cls, stream: Any, data: bytes) -> str:
        """Write one PUT frame carrying ``data``; return the SHA-256 hex digest."""
        payload = bytes(data)
        cls._write_header(stream, cls.OP_PUT, len(payload))
        for offset in range(0, len(payload), cls.CHUNK_SIZE):
            chunk = payload[offset : offset + cls.CHUNK_SIZE]
            stream.sendall(cls._CHUNK_HEADER.pack(len(chunk)) + chunk)
        return hashlib.sha256(payload).hexdigest()

    @classmethod
    def get(
        cls,
        stream: Any,
        expected_hash: str,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> bytes:
        """Request the blob with ``expected_hash`` and return it after verification."""
        wanted = expected_hash.strip().lower()
        try:
            digest_bytes = bytes.fromhex(wanted)
        except ValueError as exc:
            raise ValueError(f"expected_hash is not hex: {expected_hash!r}") from exc
        if len(digest_bytes) != cls.DIGEST_SIZE:
            raise ValueError("expected_hash must be a 32-byte SHA-256 hex digest")
        if max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")

        # GET request: the payload is the expected digest itself.
        cls._write_header(stream, cls.OP_GET, len(digest_bytes))
        stream.sendall(cls._CHUNK_HEADER.pack(len(digest_bytes)) + digest_bytes)

        op, total = cls._read_header(stream)
        if op != cls.OP_PUT:
            raise ValueError(f"expected a put frame (0x01) in response, got op 0x{op:02x}")
        if total > max_bytes:
            raise ValueError(f"declared blob length {total} exceeds max_bytes {max_bytes}")

        digest = hashlib.sha256()
        payload = bytearray()
        received = 0
        while received < total:
            raw_length = cls._read_exactly(stream, cls._CHUNK_HEADER.size)
            length = cls._CHUNK_HEADER.unpack(raw_length)[0]
            if length == 0 or length > total - received:
                raise ValueError(
                    f"invalid chunk length {length} with {total - received} bytes remaining"
                )
            chunk = cls._read_exactly(stream, length)
            digest.update(chunk)
            payload.extend(chunk)
            received += length
        actual = digest.hexdigest()
        if actual != wanted:
            raise ValueError(f"blob hash mismatch: expected {wanted}, got {actual}")
        return bytes(payload)

    @classmethod
    def read_get(cls, stream: Any) -> str:
        """Read one GET request frame; return the expected SHA-256 hex digest.

        This is the responder side of the protocol: ``get`` writes the request,
        the peer reads it here, resolves the blob by digest and answers with
        ``put``. The request must be consumed before the response is written,
        otherwise its bytes are parsed as the next frame header.
        """
        op, total = cls._read_header(stream)
        if op != cls.OP_GET:
            raise ValueError(f"expected a get frame (0x02), got op 0x{op:02x}")
        if total != cls.DIGEST_SIZE:
            raise ValueError(f"get frame carries {total} bytes, expected {cls.DIGEST_SIZE}")
        raw_length = cls._read_exactly(stream, cls._CHUNK_HEADER.size)
        length = cls._CHUNK_HEADER.unpack(raw_length)[0]
        if length != cls.DIGEST_SIZE:
            raise ValueError(f"get frame chunk is {length} bytes, expected {cls.DIGEST_SIZE}")
        return cls._read_exactly(stream, cls.DIGEST_SIZE).hex()

    @classmethod
    def _write_header(cls, stream: Any, op: int, total_length: int) -> None:
        stream.sendall(cls._HEADER.pack(cls.VERSION, op, total_length))

    @classmethod
    def _read_header(cls, stream: Any) -> tuple[int, int]:
        version, op, total = cls._HEADER.unpack(cls._read_exactly(stream, cls._HEADER.size))
        if version != cls.VERSION:
            raise ValueError(f"unsupported blob frame version 0x{version:02x}")
        if op not in (cls.OP_PUT, cls.OP_GET):
            raise ValueError(f"unsupported blob frame op 0x{op:02x}")
        return op, total

    @staticmethod
    def _read_exactly(stream: Any, size: int) -> bytes:
        buffer = bytearray()
        while len(buffer) < size:
            chunk = stream.recv(size - len(buffer))
            if not chunk:
                raise ValueError(f"truncated stream: wanted {size} bytes, got {len(buffer)}")
            buffer.extend(chunk)
        return bytes(buffer)


class LoopbackRelayTransport(Transport):
    """In-process NIP-01 relay transport; the default when nothing external is configured.

    A caller-supplied relay is never started or stopped by this transport (the
    caller owns its lifecycle); an internally created relay is started on
    construction and stopped by close().
    """

    def __init__(self, relay: LocalNostrRelayServer | None = None) -> None:
        self._owns_relay = relay is None
        self._relay = relay if relay is not None else LocalNostrRelayServer("127.0.0.1", 0)
        if self._owns_relay:
            self._relay.start()
        self.host, self.port = self._relay.host, self._relay.port
        self._closed = False

    @property
    def name(self) -> str:
        return "loopback"

    @property
    def mtu_hint(self) -> int:
        return MAX_FRAME_BYTES

    @property
    def relay(self) -> LocalNostrRelayServer:
        return self._relay

    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        self._ensure_open()
        ok, reason = self._relay.ingest_event(envelope)
        return {
            "transport": self.name,
            "ok": ok,
            "reason": reason,
            "id": str(envelope.get("id", "")),
        }

    def receive(self) -> list[dict[str, Any]]:
        self._ensure_open()
        return self._relay.query_events([{}])

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._owns_relay:
            self._relay.stop()


class NostrRelayTransport(Transport):
    """NostrRelayClient over raw TCP NIP-01 to a ws://, wss:// or tcp:// relay URL.

    The scheme addresses the relay and supplies the default port; the client
    speaks line-delimited NIP-01 over plain TCP, which LocalNostrRelayServer
    accepts on the same port as its WebSocket upgrade. A wss:// (TLS
    WebSocket-only) relay needs PublicNostrWSClient instead.
    """

    def __init__(self, relay_url: str, timeout: float = 5.0) -> None:
        if "://" not in relay_url:
            relay_url = f"ws://{relay_url}"
        parsed = urlparse(relay_url)
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_RELAY_PORTS:
            raise ValueError(f"unsupported relay URL scheme: {scheme!r} (use ws, wss or tcp)")
        self.relay_url = relay_url
        self.scheme = scheme
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or _DEFAULT_RELAY_PORTS[scheme]
        self._client = NostrRelayClient(self.host, self.port, timeout=timeout)
        self._sub_counter = itertools.count(1)
        self._closed = False

    @property
    def name(self) -> str:
        return "nostr"

    @property
    def mtu_hint(self) -> int:
        return MAX_FRAME_BYTES

    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        self._ensure_open()
        ok, reason = self._client.publish_event(envelope)
        return {
            "transport": self.name,
            "relay": self.relay_url,
            "ok": ok,
            "reason": reason,
            "id": str(envelope.get("id", "")),
        }

    def receive(self, *filters: dict[str, Any]) -> list[dict[str, Any]]:
        self._ensure_open()
        sub_id = f"transport-{next(self._sub_counter)}"
        return self._client.query(sub_id, *(filters or ({},)))

    def close(self) -> None:
        # NostrRelayClient opens a short-lived connection per call; nothing to tear down.
        self._closed = True


class IrohTransport(Transport):
    """OPTIONAL iroh QUIC-stream transport; requires the ``iroh`` extra.

    The official ``iroh`` Python wheels expose QUIC streams only: iroh-blobs is
    not exposed to Python yet. Blob transfer is therefore implemented here as
    BlobStreamProtocol framing over an already-open stream pair
    (send_blob/recv_blob) instead of being faked; dial()/accept() stay
    documented stubs for opening those streams.
    """

    def __init__(self) -> None:
        try:
            import iroh  # noqa: F401 - optional extra, never imported at module load
        except ImportError as exc:
            raise TransportUnavailable("iroh extra not installed: pip install iroh") from exc
        self._iroh = iroh
        self._closed = False

    @staticmethod
    def available() -> bool:
        """True only when the optional ``iroh`` extra is importable."""
        try:
            import iroh  # noqa: F401
        except ImportError:
            return False
        return True

    @property
    def name(self) -> str:
        return "iroh"

    @property
    def mtu_hint(self) -> int:
        # Advisory chunk size for stream framing; QUIC does its own segmentation.
        return 65_536

    def dial(self, node_addr: Any) -> Any:
        raise NotImplementedError(
            "iroh Python bindings are streams-only: dial a QUIC stream and use "
            "length-prefixed JSON framing - iroh-blobs (blob transfer) is not exposed to Python yet"
        )

    def accept(self) -> Any:
        raise NotImplementedError(
            "iroh Python bindings are streams-only: accept a QUIC stream and use "
            "length-prefixed JSON framing - iroh-blobs (blob transfer) is not exposed to Python yet"
        )

    def send_blob(self, stream: Any, data: bytes) -> str:
        """Put one blob over an open iroh QUIC stream pair; return its SHA-256 hex.

        Uses BlobStreamProtocol framing. Untested without the ``iroh`` extra.
        """
        self._ensure_open()
        return BlobStreamProtocol.put(stream, data)

    def recv_blob(
        self,
        stream: Any,
        expected_hash: str,
        max_bytes: int = BlobStreamProtocol.DEFAULT_MAX_BYTES,
    ) -> bytes:
        """Get and verify one blob from an open iroh QUIC stream pair.

        Uses BlobStreamProtocol framing. Untested without the ``iroh`` extra.
        """
        self._ensure_open()
        return BlobStreamProtocol.get(stream, expected_hash, max_bytes=max_bytes)

    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError(
            "no iroh stream is open: call dial()/accept() first; blob transfer is not "
            "available in the iroh Python extra"
        )

    def receive(self) -> list[dict[str, Any]]:
        raise NotImplementedError(
            "no iroh stream is open: call dial()/accept() first; blob transfer is not "
            "available in the iroh Python extra"
        )

    def close(self) -> None:
        self._closed = True


class BlobTransport(Transport):
    """Content-addressed blob transport over PostboxStorage, optionally mirrored to Blossom.

    The local store is always real (SQLite-backed, AEAD-encrypted at rest).
    HTTP mirroring only happens when BLOSSOM_SERVER_URL (or ``blossom_url``) is
    configured, and only on an explicit mirror() call. Retrieval is pull-based
    by content hash, so receive() is always empty.
    """

    def __init__(
        self,
        store: PostboxStorage | None = None,
        db_path: str | Path = ":memory:",
        blossom_url: str | None = None,
    ) -> None:
        self._owns_store = store is None
        self._store = store if store is not None else PostboxStorage(db_path, blossom_server_url=blossom_url)
        self._blossom_url = (blossom_url or self._store.blossom_server_url or "").rstrip("/") or None
        self._closed = False

    @property
    def name(self) -> str:
        return "blob"

    @property
    def mtu_hint(self) -> None:
        # HTTP uploads have no practical single-frame limit.
        return None

    @property
    def store(self) -> PostboxStorage:
        return self._store

    @property
    def blossom_url(self) -> str | None:
        return self._blossom_url

    def put(
        self,
        raw_bytes: bytes,
        mime_type: str = "application/octet-stream",
        filename: str = "attachment.bin",
    ) -> list[str]:
        """Store bytes locally and return the canonical NIP-MIMP attachment tag."""
        self._ensure_open()
        return self._store.put_encrypted_blob(raw_bytes, mime_type=mime_type, filename=filename)

    def fetch(self, content_hash: str, aead_key_hex: str) -> bytes:
        """Retrieve and decrypt a blob by content hash (local first, Blossom fallback)."""
        self._ensure_open()
        return self._store.get_decrypted_blob(content_hash, aead_key_hex)

    def mirror(self, content_hash: str) -> dict[str, Any]:
        """Push a stored blob to the configured Blossom HTTP server."""
        self._ensure_open()
        if not self._blossom_url:
            raise TransportUnavailable(
                "no Blossom server configured: set BLOSSOM_SERVER_URL or pass blossom_url"
            )
        return self._store.push_blob_to_blossom(content_hash, self._blossom_url)

    def send(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Store an envelope as a blob; ``envelope['raw_bytes']`` (bytes) wins over JSON."""
        self._ensure_open()
        raw = envelope.get("raw_bytes")
        if raw is None:
            raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        elif not isinstance(raw, (bytes, bytearray)):
            raise TypeError("envelope['raw_bytes'] must be bytes")
        tag = self.put(
            bytes(raw),
            mime_type=str(envelope.get("mime_type", "application/octet-stream")),
            filename=str(envelope.get("filename", "attachment.bin")),
        )
        receipt: dict[str, Any] = {
            "transport": self.name,
            "ok": True,
            "id": tag[1],
            "content_hash": tag[1],
            "uri": tag[4],
            "size": int(tag[3]),
            "attachment": tag,
        }
        if self._blossom_url:
            receipt["blossom"] = self._blossom_url
        return receipt

    def receive(self) -> list[dict[str, Any]]:
        # Content-addressed store: fetch(content_hash, key) is the retrieval path.
        return []

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._owns_store:
            self._store.close()


def get_default_transport(mesh_or_relay: Any = None) -> Transport:
    """Pick a transport for a mesh/relay handle.

    Nothing configured -> LoopbackRelayTransport. A LocalNostrRelayServer
    (directly or as ``.relay``) -> loopback. A relay URL string (or
    ``.relay_url``) -> NostrRelayTransport. An existing Transport is returned
    unchanged.
    """
    if isinstance(mesh_or_relay, Transport):
        return mesh_or_relay
    if mesh_or_relay is None:
        return LoopbackRelayTransport()
    if isinstance(mesh_or_relay, LocalNostrRelayServer):
        return LoopbackRelayTransport(mesh_or_relay)
    if isinstance(mesh_or_relay, str):
        if not mesh_or_relay.strip():
            return LoopbackRelayTransport()
        return NostrRelayTransport(mesh_or_relay)
    relay = getattr(mesh_or_relay, "relay", None)
    if isinstance(relay, LocalNostrRelayServer):
        return LoopbackRelayTransport(relay)
    relay_url = getattr(mesh_or_relay, "relay_url", None)
    if isinstance(relay_url, str) and relay_url.strip():
        return NostrRelayTransport(relay_url)
    return LoopbackRelayTransport()
