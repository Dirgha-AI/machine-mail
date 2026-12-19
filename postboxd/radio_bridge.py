"""
Serial Radio Bridges: KISS Codec, Serial Transport & RNode Bridge (`postboxd/radio_bridge.py`)
===============================================================================================
The BLE/LoRa modules elsewhere in this package are framing models. This module is the serial
edge that real radios actually attach over: RNode speaks KISS over USB serial, Meshtastic
speaks a protobuf PhoneAPI, and microReticulum (Apache-2.0) runs on ESP32 MCUs.

Implemented and tested here (no radio hardware involved):
  - KISS framing exactly as RNode uses it: FEND (0xC0) delimits frames, FESC (0xDB) escapes
    an in-frame FEND as TFEND (0xDC) and an in-frame FESC as TFESC (0xDD). Data frames carry
    type 0x00, RNode command frames type 0x01. Back-to-back frames, frames split across
    reads, invalid escape sequences and leading garbage are all handled.
  - KissSerialTransport over any object with read/write/close (a socketpair or pipe in the
    tests). open_port() uses pyserial when it is installed and raises TransportUnavailable
    otherwise - pyserial is an optional extra, never a hard dependency.
  - RadioBridge (ABC) and RNodeKissBridge, which maps our LXMF-LoRa packets onto RNode KISS
    data frames with an MTU check in both directions.
  - lxmf_packet_to_radio(), which reuses LXMFLoRaPacket.wire_bytes from
    `postboxd/lora_lxmf_bridge.py`.

NOT hardware-tested: RNodeKissBridge speaks the real RNode KISS serial protocol, but it has
never been run against an actual RNode here - the tests use socketpairs and in-memory ports.
RNode configuration commands (frequency, bandwidth, spreading factor, TX power) are passed
through as raw KISS type-0x01 command frames; no RNode command ROM is implemented. Meshtastic
PhoneAPI and microReticulum are not implemented.
"""

from __future__ import annotations

import abc
from typing import Any

from .lora_lxmf_bridge import LXMFLoRaPacket

# KISS special bytes (RNode / TNC framing).
KISS_FEND = 0xC0
KISS_FESC = 0xDB
KISS_TFEND = 0xDC
KISS_TFESC = 0xDD

# KISS frame types used by RNode: 0x00 carries the packet, 0x01 carries a command.
KISS_FRAME_TYPE_DATA = 0x00
KISS_FRAME_TYPE_COMMAND = 0x01

# Conservative default for an RNode over serial (matches the Reticulum RNode convention).
# The real limit depends on the firmware version and LoRa configuration, so override it.
RNODE_KISS_DEFAULT_MTU = 508

DEFAULT_MAX_FRAME_BYTES = 64 * 1024


class TransportUnavailable(RuntimeError):
    """Raised when a real serial transport cannot be opened (e.g. pyserial is not installed)."""


def kiss_encode(frame_type: int, payload: bytes) -> bytes:
    """
    Encodes one KISS frame: FEND || type || escaped payload || FEND.

    Every 0xC0 in the type/payload becomes FESC TFEND and every 0xDB becomes FESC TFESC,
    so FEND appears only as a frame delimiter on the wire.
    """
    if not isinstance(frame_type, int) or not 0 <= frame_type <= 0xFF:
        raise ValueError(f"KISS frame type must be one byte (0..255), got {frame_type!r}")
    raw = bytes([frame_type]) + bytes(payload)
    out = bytearray([KISS_FEND])
    for byte in raw:
        if byte == KISS_FEND:
            out += bytes([KISS_FESC, KISS_TFEND])
        elif byte == KISS_FESC:
            out += bytes([KISS_FESC, KISS_TFESC])
        else:
            out.append(byte)
    out.append(KISS_FEND)
    return bytes(out)


class KissStreamDecoder:
    """
    Incremental KISS decoder for a byte stream that arrives in arbitrary chunks.

    Rules (robust against garbage):
      - bytes before the first FEND are discarded (stream sync),
      - FEND closes a frame and immediately opens the next one, so back-to-back frames
        and the double FEND between two encoded frames produce no empty frame,
      - an invalid escape (FESC not followed by TFEND/TFESC) or a dangling FESC before
        FEND discards that whole frame,
      - frames larger than `max_frame_bytes` are discarded instead of growing memory.

    A syntactically valid segment of garbage cannot be told apart from a real frame at
    this layer; consumers filter by frame type and validate the payload (the LXMF header
    and hardware signature do this for MIMP).
    """

    def __init__(self, max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> None:
        self.max_frame_bytes = max_frame_bytes
        self._buf = bytearray()
        self._synced = False
        self._escape_next = False
        self._corrupt = False
        self._discarded = 0

    @property
    def discarded_frames(self) -> int:
        """Number of frames dropped because they were corrupt or oversized."""
        return self._discarded

    @property
    def pending_bytes(self) -> int:
        """Bytes of an incomplete frame currently buffered."""
        return len(self._buf)

    def feed(self, data: bytes) -> list[tuple[int, bytes]]:
        """Consumes a chunk and returns every frame completed by it as (type, payload)."""
        frames: list[tuple[int, bytes]] = []
        for byte in bytes(data):
            if byte == KISS_FEND:
                if self._corrupt or self._escape_next:
                    self._discarded += 1
                elif self._synced and self._buf:
                    frames.append((self._buf[0], bytes(self._buf[1:])))
                self._buf.clear()
                self._synced = True
                self._escape_next = False
                self._corrupt = False
                continue
            if not self._synced or self._corrupt:
                continue
            if self._escape_next:
                self._escape_next = False
                if byte == KISS_TFEND:
                    self._buf.append(KISS_FEND)
                elif byte == KISS_TFESC:
                    self._buf.append(KISS_FESC)
                else:
                    self._corrupt = True
                    self._buf.clear()
                continue
            if byte == KISS_FESC:
                self._escape_next = True
                continue
            self._buf.append(byte)
            if len(self._buf) > self.max_frame_bytes:
                self._corrupt = True
                self._buf.clear()
        return frames


def kiss_decode(stream_buffer: bytes) -> list[tuple[int, bytes]]:
    """
    Decodes every complete KISS frame in a captured buffer into (frame_type, payload).

    The buffer is treated like a serial capture: leading garbage is discarded and a
    trailing partial frame (no closing FEND) is not returned. For data that arrives in
    pieces, keep a KissStreamDecoder instead so partial frames survive across reads.
    """
    return KissStreamDecoder().feed(stream_buffer)


class KissSerialTransport:
    """
    KISS transport over any serial-like object exposing read(size), write(bytes), close().

    Tests pass a socketpair file or an in-memory port. On real hardware, open_port()
    wraps a pyserial `serial.Serial`; pyserial (module name `serial`) is optional and a
    missing install raises TransportUnavailable instead of failing at import time.
    """

    def __init__(
        self,
        serial_like: Any,
        read_chunk_size: int = 256,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    ) -> None:
        self._serial = serial_like
        self.read_chunk_size = read_chunk_size
        self._decoder = KissStreamDecoder(max_frame_bytes=max_frame_bytes)

    @classmethod
    def open_port(
        cls,
        path: str,
        baudrate: int = 115200,
        timeout: float = 0.5,
        read_chunk_size: int = 256,
    ) -> "KissSerialTransport":
        """Opens a real serial port with pyserial, or raises TransportUnavailable."""
        try:
            import serial  # type: ignore[import-not-found]
        except ImportError as exc:
            raise TransportUnavailable(
                "pyserial is required to open a real KISS serial port; install it with 'pip install pyserial'"
            ) from exc
        port = serial.Serial(path, baudrate=baudrate, timeout=timeout)
        return cls(port, read_chunk_size=read_chunk_size)

    @property
    def raw(self) -> Any:
        """The underlying serial-like object (a pyserial port on real hardware)."""
        return self._serial

    def write_frame(self, frame_type: int, payload: bytes) -> int:
        """Encodes and fully writes one KISS frame; returns the number of bytes written."""
        data = kiss_encode(frame_type, payload)
        view = memoryview(data)
        sent = 0
        while sent < len(data):
            written = self._serial.write(view[sent:].tobytes())
            if not written:
                raise OSError("KISS serial transport write returned 0 bytes")
            sent += written
        flush = getattr(self._serial, "flush", None)
        if callable(flush):
            flush()
        return sent

    def read_frames(self, max_reads: int = 64) -> list[tuple[int, bytes]]:
        """
        Reads up to max_reads chunks and returns the frames completed by them.

        Stops early once a frame is decoded, on a read timeout, or when the transport
        returns no data (peer closed / serial timeout).
        """
        frames: list[tuple[int, bytes]] = []
        for _ in range(max_reads):
            try:
                chunk = self._serial.read(self.read_chunk_size)
            except (TimeoutError, BlockingIOError):
                break
            if not chunk:
                break
            frames.extend(self._decoder.feed(chunk))
            if frames:
                break
        return frames

    def close(self) -> None:
        self._serial.close()


class RadioBridge(abc.ABC):
    """
    Common surface for a serial radio that carries LXMF-LoRa packets.

    `mtu_hint` is the largest LXMF packet (bytes) the bridge will accept, 0 meaning
    unbounded/unknown. Concrete bridges enforce it in both directions.
    """

    mtu_hint: int = 0

    @abc.abstractmethod
    def send_lxmf_frame(self, packet_bytes: bytes) -> int:
        """Transmits one LXMF packet; returns the number of payload bytes accepted."""

    @abc.abstractmethod
    def receive_lxmf_frame(self) -> bytes | None:
        """Returns the next complete LXMF packet, or None if nothing arrived."""

    def close(self) -> None:
        """Releases the underlying transport (no-op by default)."""


class RNodeKissBridge(RadioBridge):
    """
    Real RNode serial path: LXMF-LoRa packets travel as KISS data frames (type 0x00).

    RNode firmware handles the LoRa modulation, fragmentation and airtime; this bridge
    only speaks KISS to it over the serial transport. Documented as the real serial path
    but untested on RNode hardware here - the tests drive it over a socketpair.
    """

    def __init__(self, transport: KissSerialTransport, mtu: int = RNODE_KISS_DEFAULT_MTU) -> None:
        if mtu <= 0:
            raise ValueError("RNode MTU must be a positive number of bytes")
        self.transport = transport
        self.mtu_hint = mtu

    def send_lxmf_frame(self, packet_bytes: bytes) -> int:
        packet = bytes(packet_bytes)
        if len(packet) > self.mtu_hint:
            raise ValueError(
                f"LXMF packet of {len(packet)} bytes exceeds the RNode MTU of {self.mtu_hint} bytes"
            )
        self.transport.write_frame(KISS_FRAME_TYPE_DATA, packet)
        return len(packet)

    def receive_lxmf_frame(self) -> bytes | None:
        for frame_type, payload in self.transport.read_frames():
            if frame_type != KISS_FRAME_TYPE_DATA:
                continue  # RNode command/status frames are not LXMF packets
            if len(payload) > self.mtu_hint:
                continue  # cannot have come off the radio intact; treat as corruption
            return payload
        return None

    def close(self) -> None:
        self.transport.close()


def lxmf_packet_to_radio(packet: LXMFLoRaPacket) -> bytes:
    """
    Returns the radio-ready bytes for a packed LXMF-LoRa packet.

    Reuses LXMFLoRaPacket.wire_bytes (98-byte header + compressed payload) so the serial
    bridge and the LoRa framing model cannot disagree about the on-air layout.
    """
    return packet.wire_bytes
