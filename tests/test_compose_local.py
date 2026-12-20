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


if __name__ == "__main__":
    unittest.main()
