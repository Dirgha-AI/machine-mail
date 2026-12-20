"""BlobStreamProtocol blob framing over a socketpair (runs without iroh), plus
IrohTransport's blob hooks: the absent-extra path, and send_blob/recv_blob over a
stream pair with a stub ``iroh`` module."""
from __future__ import annotations

import hashlib
import socket
import struct
import sys
import threading
import types
import unittest
from unittest import mock

from postboxd.transport import BlobStreamProtocol, IrohTransport, TransportUnavailable

CHUNK = BlobStreamProtocol.CHUNK_SIZE
HDR = struct.Struct(">BBQ")  # version, op, total length
CHDR = struct.Struct(">I")  # chunk length


class TestBlobStreamProtocolRoundtrip(unittest.TestCase):
    def _roundtrip(self, payload: bytes) -> None:
        sender_sock, receiver_sock = socket.socketpair()
        expected = hashlib.sha256(payload).hexdigest()
        served: list[str] = []
        hashes: list[str] = []
        errors: list[BaseException] = []

        def serve() -> None:
            try:
                # The protocol is request/response: consume the GET request
                # before answering, so nothing is left unread on the stream
                # and the writer is never blocked when the receiver returns.
                served.append(BlobStreamProtocol.read_get(sender_sock))
                hashes.append(BlobStreamProtocol.put(sender_sock, payload))
            except BaseException as exc:  # surfaced in the main thread below
                errors.append(exc)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            got = BlobStreamProtocol.get(receiver_sock, expected)
        finally:
            thread.join(timeout=10)
            receiver_sock.close()
            sender_sock.close()
        self.assertFalse(thread.is_alive(), "blob transfer deadlocked")
        self.assertEqual(errors, [])
        self.assertEqual(served, [expected])
        self.assertEqual(hashes, [expected])
        self.assertEqual(got, payload)

    def test_zero_bytes(self) -> None:
        self._roundtrip(b"")

    def test_one_byte(self) -> None:
        self._roundtrip(b"\x00")

    def test_100_kib(self) -> None:
        self._roundtrip(bytes(range(256)) * 400)  # exactly 102_400 bytes

    def test_exactly_one_chunk(self) -> None:
        self._roundtrip(b"\xa5" * CHUNK)

    def test_exactly_two_chunks(self) -> None:
        self._roundtrip(bytes(range(256)) * (2 * CHUNK // 256))


class TestBlobStreamProtocolRejects(unittest.TestCase):
    def setUp(self) -> None:
        self.sender, self.receiver = socket.socketpair()

    def tearDown(self) -> None:
        self.sender.close()
        self.receiver.close()

    def test_hash_mismatch(self) -> None:
        BlobStreamProtocol.put(self.sender, b"real payload")
        with self.assertRaises(ValueError) as ctx:
            BlobStreamProtocol.get(self.receiver, hashlib.sha256(b"other payload").hexdigest())
        self.assertIn("mismatch", str(ctx.exception))

    def test_max_bytes(self) -> None:
        payload = b"x" * 1000
        BlobStreamProtocol.put(self.sender, payload)
        with self.assertRaises(ValueError) as ctx:
            BlobStreamProtocol.get(self.receiver, hashlib.sha256(payload).hexdigest(), max_bytes=999)
        self.assertIn("max_bytes", str(ctx.exception))

    def test_unknown_version(self) -> None:
        self.sender.sendall(HDR.pack(0x02, 0x01, 0))
        with self.assertRaises(ValueError) as ctx:
            BlobStreamProtocol.get(self.receiver, "00" * 32)
        self.assertIn("version", str(ctx.exception))

    def test_unknown_op(self) -> None:
        self.sender.sendall(HDR.pack(0x01, 0x7F, 0))
        with self.assertRaises(ValueError) as ctx:
            BlobStreamProtocol.get(self.receiver, "00" * 32)
        self.assertIn("op", str(ctx.exception))

    def test_get_op_as_response_rejected(self) -> None:
        self.sender.sendall(HDR.pack(0x01, BlobStreamProtocol.OP_GET, 0))
        with self.assertRaises(ValueError):
            BlobStreamProtocol.get(self.receiver, "00" * 32)

    def test_truncated_chunk(self) -> None:
        payload = b"1234567890"
        self.sender.sendall(HDR.pack(0x01, 0x01, len(payload)) + CHDR.pack(len(payload)) + payload[:3])
        self.sender.shutdown(socket.SHUT_WR)
        with self.assertRaises(ValueError) as ctx:
            BlobStreamProtocol.get(self.receiver, hashlib.sha256(payload).hexdigest())
        self.assertIn("truncated", str(ctx.exception))

    def test_truncated_header(self) -> None:
        self.sender.sendall(b"\x01\x01\x00")
        self.sender.shutdown(socket.SHUT_WR)
        with self.assertRaises(ValueError):
            BlobStreamProtocol.get(self.receiver, "00" * 32)

    def test_read_get_rejects_a_put_frame(self) -> None:
        BlobStreamProtocol.put(self.sender, b"payload")
        with self.assertRaises(ValueError) as ctx:
            BlobStreamProtocol.read_get(self.receiver)
        self.assertIn("get frame", str(ctx.exception))

    def test_read_get_rejects_a_wrong_digest_length(self) -> None:
        self.sender.sendall(HDR.pack(0x01, BlobStreamProtocol.OP_GET, 31))
        self.sender.sendall(CHDR.pack(31) + b"0" * 31)
        with self.assertRaises(ValueError) as ctx:
            BlobStreamProtocol.read_get(self.receiver)
        self.assertIn("32", str(ctx.exception))


class TestIrohBlobTransport(unittest.TestCase):
    def test_missing_extra_raises_transport_unavailable(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": None}):
            with self.assertRaises(TransportUnavailable):
                IrohTransport()

    def test_send_recv_blob_over_stream_pair_with_stub_iroh(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": types.ModuleType("iroh")}):
            transport = IrohTransport()
        payload = b"iroh blob over a QUIC stream" * 1000
        expected = hashlib.sha256(payload).hexdigest()
        sender_sock, receiver_sock = socket.socketpair()
        served: list[str] = []
        hashes: list[str] = []
        errors: list[BaseException] = []

        def serve() -> None:
            try:
                # Request/response, as a blob server would: read the GET first.
                served.append(BlobStreamProtocol.read_get(sender_sock))
                hashes.append(transport.send_blob(sender_sock, payload))
            except BaseException as exc:  # surfaced in the main thread below
                errors.append(exc)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            got = transport.recv_blob(receiver_sock, expected)
        finally:
            thread.join(timeout=10)
            receiver_sock.close()
            sender_sock.close()
            transport.close()
        self.assertFalse(thread.is_alive(), "blob transfer deadlocked")
        self.assertEqual(errors, [])
        self.assertEqual(served, [expected])
        self.assertEqual(hashes, [expected])
        self.assertEqual(got, payload)

    def test_blob_hooks_refuse_a_closed_transport(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": types.ModuleType("iroh")}):
            transport = IrohTransport()
        transport.close()
        with self.assertRaises(RuntimeError):
            transport.send_blob(None, b"x")


if __name__ == "__main__":
    unittest.main()
