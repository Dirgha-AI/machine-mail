"""App-password lifecycle, hashing-at-rest and lockout for the mail gateway."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from inbox.mailauth import AppPasswordStore, AuthThrottle, MailAuth
from inbox.persistence import SqlitePersistence


class FakeClock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class TestAppPasswordStore(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.store = AppPasswordStore(clock=self.clock, iterations=1000)

    def test_create_returns_secret_once_and_stores_only_a_hash(self) -> None:
        record, secret = self.store.create(
            "laptop@dirgha.mail", label="phone", scopes=("imap", "smtp"), ttl_days=30
        )
        self.assertTrue(secret.startswith("mmap_"))
        self.assertIn(record.id, secret)
        self.assertNotIn(secret, json.dumps(record.to_record()))
        self.assertNotEqual(record.hash_hex, secret)
        self.assertNotIn("secret", record.to_record())
        self.assertIsNotNone(self.store.verify("laptop@dirgha.mail", secret, "imap"))

    def test_scope_is_enforced(self) -> None:
        _record, secret = self.store.create("u@example.test", scopes=("imap",))
        self.assertIsNotNone(self.store.verify("u@example.test", secret, "imap"))
        self.assertIsNone(self.store.verify("u@example.test", secret, "smtp"))

    def test_expiry(self) -> None:
        _record, secret = self.store.create("u@example.test", ttl_days=1)
        start = self.clock.t
        self.assertIsNotNone(self.store.verify("u@example.test", secret, "imap", now=start + 86_399))
        self.assertIsNone(self.store.verify("u@example.test", secret, "imap", now=start + 86_400))

    def test_revoke(self) -> None:
        record, secret = self.store.create("u@example.test")
        self.assertTrue(self.store.revoke(record.id))
        self.assertIsNone(self.store.verify("u@example.test", secret, "imap"))
        self.assertFalse(self.store.revoke(record.id))  # already revoked

    def test_wrong_user_and_garbage_tokens_fail(self) -> None:
        _record, secret = self.store.create("u@example.test")
        self.assertIsNone(self.store.verify("other@example.test", secret, "imap"))
        for token in ("", "nope", "mmap_deadbeef", "mmap_deadbeef_secret", "other_" + secret):
            self.assertIsNone(self.store.verify("u@example.test", token, "imap"))

    def test_list_never_exposes_secret_material(self) -> None:
        self.store.create("u@example.test", label="laptop")
        rows = self.store.list()
        self.assertEqual(len(rows), 1)
        for key in ("salt_hex", "hash_hex", "secret", "token"):
            self.assertNotIn(key, rows[0])

    def test_last_used_is_recorded(self) -> None:
        record, secret = self.store.create("u@example.test")
        self.clock.advance(10)
        self.store.verify("u@example.test", secret, "imap")
        again = self.store.get(record.id)
        assert again is not None
        self.assertEqual(again.last_used_at, self.clock.t)

    def test_unknown_scope_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.store.create("u@example.test", scopes=("pop3",))
        with self.assertRaises(ValueError):
            self.store.create("u@example.test", scopes=())

    def test_persists_across_store_instances(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            persistence = SqlitePersistence(os.path.join(tmp, "inbox.db"))
            try:
                first = AppPasswordStore(persistence, iterations=1000)
                _record, secret = first.create("u@example.test", scopes=("imap",))
                second = AppPasswordStore(persistence, iterations=1000)
                self.assertIsNotNone(second.verify("u@example.test", secret, "imap"))
            finally:
                persistence.close()


class TestAuthThrottle(unittest.TestCase):
    def test_lockout_after_max_failures(self) -> None:
        clock = FakeClock(0)
        throttle = AuthThrottle(max_failures=3, lockout_seconds=60, clock=clock)
        self.assertEqual(throttle.failure("imap", "u"), 0.0)
        self.assertEqual(throttle.failure("imap", "u"), 0.0)
        self.assertEqual(throttle.failure("imap", "u"), 60.0)
        self.assertGreater(throttle.locked_for("imap", "u"), 0)
        clock.advance(61)
        self.assertEqual(throttle.locked_for("imap", "u"), 0.0)

    def test_success_clears_and_scopes_are_independent(self) -> None:
        clock = FakeClock(0)
        throttle = AuthThrottle(max_failures=2, lockout_seconds=30, clock=clock)
        throttle.failure("imap", "u")
        throttle.success("imap", "u")
        self.assertEqual(throttle.failure("imap", "u"), 0.0)  # counter restarted
        throttle.failure("imap", "u")
        self.assertEqual(throttle.locked_for("imap", "u"), 30.0)
        self.assertEqual(throttle.locked_for("smtp", "u"), 0.0)


class TestMailAuth(unittest.TestCase):
    def test_locked_user_is_rejected_even_with_the_right_password(self) -> None:
        clock = FakeClock(0)
        passwords = AppPasswordStore(iterations=1000)
        _record, secret = passwords.create("u@example.test")
        auth = MailAuth(passwords, AuthThrottle(max_failures=2, lockout_seconds=30, clock=clock))
        self.assertFalse(auth.authenticate("u@example.test", "wrong", "imap"))
        self.assertFalse(auth.authenticate("u@example.test", "wrong", "imap"))
        self.assertGreater(auth.locked_for("imap", "u@example.test"), 0)
        self.assertFalse(auth.authenticate("u@example.test", secret, "imap"))
        clock.advance(31)
        self.assertTrue(auth.authenticate("u@example.test", secret, "imap"))

    def test_dev_login_requires_explicit_opt_in(self) -> None:
        auth = MailAuth(None)
        self.assertFalse(auth.authenticate("u", "p", "imap"))
        dev = MailAuth(None, allow_dev_login=True)
        self.assertTrue(dev.authenticate("u", "p", "imap"))
        self.assertFalse(dev.authenticate("", "p", "imap"))

    def test_empty_secret_never_authenticates(self) -> None:
        passwords = AppPasswordStore(iterations=1000)
        _record, _secret = passwords.create("u@example.test")
        auth = MailAuth(passwords, allow_dev_login=True)
        self.assertFalse(auth.authenticate("u@example.test", "", "imap"))


if __name__ == "__main__":
    unittest.main()
