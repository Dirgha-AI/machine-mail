"""Compose delivery: local @org recipients land in INBOX; external recipients go to Sent."""
import unittest

from inbox.store import InboxStore


class TestComposeLocalDelivery(unittest.TestCase):
    def test_local_recipient_goes_to_inbox(self) -> None:
        store = InboxStore()
        code, out = store.compose("laptop@dirgha.mail", "laptop@dirgha.mail", "Test local", "hello")
        self.assertEqual(code, 200)
        t = out["thread"]
        self.assertEqual(t["folder"], "inbox")
        full = next(x for x in store.threads if x["id"] == t["id"])
        self.assertEqual(full["to"], "laptop@dirgha.mail")
        self.assertEqual(full["messages"][0]["to"], "laptop@dirgha.mail")

    def test_phone_recipient_also_local(self) -> None:
        store = InboxStore() if False else InboxStore()
        code, out = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "To phone", "hi phone")
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "inbox")

    def test_external_recipient_goes_to_sent(self) -> None:
        store = InboxStore()
        code, out = store.compose("laptop@dirgha.mail", "someone@example.org", "External", "hi")
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "sent")

    def test_identical_resubmit_is_deduped(self) -> None:
        store = InboxStore()
        n0 = len(store.threads)
        code1, a = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Dedupe me", "same body")
        code2, b = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Dedupe me", "same body")
        self.assertEqual((code1, code2), (200, 200))
        self.assertEqual(a["thread"]["id"], b["thread"]["id"])
        self.assertTrue(b.get("deduped"))
        self.assertEqual(len(store.threads), n0 + 1)
        # a different body is a new message
        code3, c = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Dedupe me", "other body")
        self.assertEqual(code3, 200)
        self.assertNotEqual(c["thread"]["id"], a["thread"]["id"])


if __name__ == "__main__":
    unittest.main()
