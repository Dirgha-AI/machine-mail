"""Tests for the serial KISS radio bridge (postboxd/radio_bridge.py)."""
from __future__ import annotations

import socket
import sys
import unittest
from unittest import mock

from postboxd.lora_lxmf_bridge import LXMFLoRaPacket
from postboxd.radio_bridge import (
    KISS_FEND,
    KISS_FESC,
    KISS_FRAME_TYPE_COMMAND,
    KISS_FRAME_TYPE_DATA,
    KISS_TFEND,
    KISS_TFESC,
    KissSerialTransport,
    KissStreamDecoder,
    RNodeKissBridge,
    TransportUnavailable,
    kiss_decode,
    kiss_encode,
    lxmf_packet_to_radio,
)


class _MemoryPort:
    """Minimal read/write/close serial stand-in backed by bytes in memory."""

    def __init__(self, read_data: bytes = b"") -> None:
        self.read_data = bytearray(read_data)
        self.written = bytearray()
        self.closed = False

    def read(self, size: int) -> bytes:
        chunk = bytes(self.read_data[:size])
        del self.read_data[:size]
        return chunk

    def write(self, data: bytes) -> int:
        self.written += data
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class TestKissCodec(unittest.TestCase):
    def test_escaping_of_special_bytes_in_payload(self) -> None:
        payload = b"A\xc0B\xdbC\xc0\xdb"
        encoded = kiss_encode(KISS_FRAME_TYPE_DATA, payload)
        self.assertEqual(encoded[0], KISS_FEND)
        self.assertEqual(encoded[-1], KISS_FEND)
        body = encoded[1:-1]
        # No raw FEND survives inside the frame; every FESC/0xDB is an escape prefix.
        self.assertNotIn(bytes([KISS_FEND]), body)
        self.assertEqual(body.count(bytes([KISS_FESC])), 4)
        self.assertIn(bytes([KISS_FESC, KISS_TFEND]), body)
        self.assertIn(bytes([KISS_FESC, KISS_TFESC]), body)
        self.assertEqual(kiss_decode(encoded), [(KISS_FRAME_TYPE_DATA, payload)])

    def test_multiple_back_to_back_frames(self) -> None:
        stream = (
            kiss_encode(KISS_FRAME_TYPE_DATA, b"one")
            + kiss_encode(KISS_FRAME_TYPE_COMMAND, b"two")
            + kiss_encode(KISS_FRAME_TYPE_DATA, b"")
        )
        self.assertEqual(
            kiss_decode(stream),
            [
                (KISS_FRAME_TYPE_DATA, b"one"),
                (KISS_FRAME_TYPE_COMMAND, b"two"),
                (KISS_FRAME_TYPE_DATA, b""),
            ],
        )

    def test_garbage_between_frames_ignored(self) -> None:
        leading = b"boot noise \xff\x00"  # before the first FEND: discarded
        bad_escape = b"\xde\xad\xdb\x11\xbe\xef"  # FESC followed by an invalid 0x11
        dangling_escape = b"\x01\x02\xdb"  # FESC immediately before the next FEND
        stream = (
            leading
            + kiss_encode(KISS_FRAME_TYPE_DATA, b"keep-1")
            + bad_escape
            + kiss_encode(KISS_FRAME_TYPE_DATA, b"keep-2")
            + dangling_escape
            + kiss_encode(KISS_FRAME_TYPE_COMMAND, b"keep-3")
        )
        self.assertEqual(
            kiss_decode(stream),
            [
                (KISS_FRAME_TYPE_DATA, b"keep-1"),
                (KISS_FRAME_TYPE_DATA, b"keep-2"),
                (KISS_FRAME_TYPE_COMMAND, b"keep-3"),
            ],
        )

    def test_no_delimiter_and_partial_tail(self) -> None:
        self.assertEqual(kiss_decode(b"garbage without a delimiter"), [])
        self.assertEqual(kiss_decode(b""), [])
        self.assertEqual(kiss_decode(kiss_encode(KISS_FRAME_TYPE_DATA, b"abc")[:-1]), [])

    def test_oversized_frame_dropped_then_recovers(self) -> None:
        decoder = KissStreamDecoder(max_frame_bytes=8)
        frames = decoder.feed(kiss_encode(KISS_FRAME_TYPE_DATA, b"x" * 9) + kiss_encode(KISS_FRAME_TYPE_DATA, b"ok"))
        self.assertEqual(frames, [(KISS_FRAME_TYPE_DATA, b"ok")])
        self.assertEqual(decoder.discarded_frames, 1)

    def test_split_frame_reassembly_across_reads(self) -> None:
        payload = bytes(range(256))  # includes every byte value, FEND and FESC among them
        encoded = kiss_encode(KISS_FRAME_TYPE_DATA, payload) + kiss_encode(KISS_FRAME_TYPE_COMMAND, b"cmd")
        expected = [(KISS_FRAME_TYPE_DATA, payload), (KISS_FRAME_TYPE_COMMAND, b"cmd")]
        for chunk_size in (1, 2, 3, 5, 7, 64):
            with self.subTest(chunk_size=chunk_size):
                decoder = KissStreamDecoder()
                frames: list[tuple[int, bytes]] = []
                for i in range(0, len(encoded), chunk_size):
                    frames.extend(decoder.feed(encoded[i : i + chunk_size]))
                self.assertEqual(frames, expected)
                self.assertEqual(decoder.pending_bytes, 0)

    def test_encode_rejects_invalid_frame_type(self) -> None:
        for bad in (-1, 256, "0"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    kiss_encode(bad, b"")  # type: ignore[arg-type]


class TestRNodeKissBridge(unittest.TestCase):
    def test_socketpair_bridge_roundtrip(self) -> None:
        left_sock, right_sock = socket.socketpair()
        for sock in (left_sock, right_sock):
            sock.settimeout(5.0)
        left_file = left_sock.makefile("rwb", buffering=0)
        right_file = right_sock.makefile("rwb", buffering=0)
        left = RNodeKissBridge(KissSerialTransport(left_file, read_chunk_size=13))
        right = RNodeKissBridge(KissSerialTransport(right_file, read_chunk_size=13))
        try:
            payload = b"mimp-\xc0\xdb-frame " * 8  # contains escapes and spans many reads
            self.assertEqual(left.send_lxmf_frame(payload), len(payload))
            self.assertEqual(right.receive_lxmf_frame(), payload)

            reply = b"\xdb\xc0reply"
            right.send_lxmf_frame(reply)
            self.assertEqual(left.receive_lxmf_frame(), reply)
        finally:
            left.close()
            right.close()
            left_sock.close()
            right_sock.close()

    def test_mtu_rejection(self) -> None:
        port = _MemoryPort()
        bridge = RNodeKissBridge(KissSerialTransport(port), mtu=8)
        self.assertEqual(bridge.mtu_hint, 8)

        self.assertEqual(bridge.send_lxmf_frame(b"12345678"), 8)  # exactly MTU is fine
        written_after_boundary = len(port.written)

        with self.assertRaises(ValueError):
            bridge.send_lxmf_frame(b"123456789")
        # The oversize frame was rejected before anything reached the wire.
        self.assertEqual(len(port.written), written_after_boundary)
        self.assertEqual(bytes(port.written), kiss_encode(KISS_FRAME_TYPE_DATA, b"12345678"))

    def test_receive_ignores_command_frames(self) -> None:
        port = _MemoryPort(
            read_data=kiss_encode(KISS_FRAME_TYPE_COMMAND, b"cmd") + kiss_encode(KISS_FRAME_TYPE_DATA, b"data")
        )
        bridge = RNodeKissBridge(KissSerialTransport(port))
        self.assertEqual(bridge.receive_lxmf_frame(), b"data")
        self.assertIsNone(bridge.receive_lxmf_frame())  # nothing left in the port

    def test_receive_drops_frames_over_mtu(self) -> None:
        port = _MemoryPort(read_data=kiss_encode(KISS_FRAME_TYPE_DATA, b"too-big") + kiss_encode(KISS_FRAME_TYPE_DATA, b"ok"))
        bridge = RNodeKissBridge(KissSerialTransport(port), mtu=4)
        self.assertEqual(bridge.receive_lxmf_frame(), b"ok")

    def test_close_closes_transport(self) -> None:
        port = _MemoryPort()
        bridge = RNodeKissBridge(KissSerialTransport(port))
        bridge.close()
        self.assertTrue(port.closed)

    def test_open_port_without_pyserial_raises_transport_unavailable(self) -> None:
        with mock.patch.dict(sys.modules, {"serial": None}):
            with self.assertRaises(TransportUnavailable):
                KissSerialTransport.open_port("COM13")


class TestLxmfIntegration(unittest.TestCase):
    def test_lxmf_packet_to_radio_matches_wire_bytes(self) -> None:
        packet = LXMFLoRaPacket(
            dest_hash_16b=bytes(range(16)),
            src_hash_16b=bytes(range(16, 32)),
            p256_sig_64b=bytes(range(64)),
            pow_nonce_u16=0xBEEF,
            compressed_payload=b"zlib-ish \xc0\xdb payload",
        )
        wire = lxmf_packet_to_radio(packet)
        self.assertEqual(wire, packet.wire_bytes)
        self.assertEqual(len(wire), 98 + len(packet.compressed_payload))
        self.assertEqual(wire[96:98], b"\xbe\xef")

    def test_lxmf_packet_roundtrips_through_bridge(self) -> None:
        packet = LXMFLoRaPacket(
            dest_hash_16b=b"\x01" * 16,
            src_hash_16b=b"\x02" * 16,
            p256_sig_64b=b"\x03" * 64,
            pow_nonce_u16=1,
            compressed_payload=b"\xc0\xdb" * 32,
        )
        wire = lxmf_packet_to_radio(packet)
        port = _MemoryPort()
        sender = RNodeKissBridge(KissSerialTransport(port))
        self.assertEqual(sender.send_lxmf_frame(wire), len(wire))

        receiver = RNodeKissBridge(KissSerialTransport(_MemoryPort(read_data=bytes(port.written))))
        self.assertEqual(receiver.receive_lxmf_frame(), wire)


if __name__ == "__main__":
    unittest.main()
