"""Connection-level admission control (L0) for the loopback servers."""
from __future__ import annotations

import unittest

from postboxd.bridges import LoopbackIMAPServer, LoopbackJMAPServer, LoopbackSMTPServer
from postboxd.nostr_relay import LocalNostrRelayServer
from postboxd.ratelimit import TokenBucketLimiter
from postboxd.teams import ServerlessOrgMesh


class TestConnectionLimits(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mesh = ServerlessOrgMesh(org_domain="dirgha.mail")

    def _verify_sequence(self, server, key: str = "127.0.0.1") -> list[bool]:
        return [server._server.verify_request(None, (key, 5000)) for _ in range(3)]

    def test_smtp_admits_burst_then_refuses(self) -> None:
        srv = LoopbackSMTPServer(self.mesh, "127.0.0.1", 0, limiter=TokenBucketLimiter(rate=1.0, burst=2.0))
        self.assertEqual(self._verify_sequence(srv), [True, True, False])
        srv.stop()

    def test_imap_admits_burst_then_refuses(self) -> None:
        srv = LoopbackIMAPServer(self.mesh, "127.0.0.1", 0, limiter=TokenBucketLimiter(rate=1.0, burst=2.0))
        self.assertEqual(self._verify_sequence(srv), [True, True, False])
        srv.stop()

    def test_http_admits_burst_then_refuses(self) -> None:
        srv = LoopbackJMAPServer(self.mesh, "127.0.0.1", 0, limiter=TokenBucketLimiter(rate=1.0, burst=2.0))
        self.assertEqual(self._verify_sequence(srv), [True, True, False])
        srv.stop()

    def test_relay_admits_burst_then_refuses(self) -> None:
        srv = LocalNostrRelayServer("127.0.0.1", 0, limiter=TokenBucketLimiter(rate=1.0, burst=2.0))
        self.assertEqual(self._verify_sequence(srv), [True, True, False])
        srv.stop()

    def test_keys_are_independent(self) -> None:
        srv = LoopbackSMTPServer(self.mesh, "127.0.0.1", 0, limiter=TokenBucketLimiter(rate=1.0, burst=1.0))
        self.assertTrue(srv._server.verify_request(None, ("10.0.0.1", 1)))
        self.assertFalse(srv._server.verify_request(None, ("10.0.0.1", 1)))
        self.assertTrue(srv._server.verify_request(None, ("10.0.0.2", 1)))
        srv.stop()

    def test_defaults_are_permissive_enough_for_tests(self) -> None:
        srv = LoopbackSMTPServer(self.mesh, "127.0.0.1", 0)
        self.assertIsNotNone(srv._server.limiter)
        self.assertTrue(srv._server.verify_request(None, ("127.0.0.1", 1)))
        srv.stop()


if __name__ == "__main__":
    unittest.main()
