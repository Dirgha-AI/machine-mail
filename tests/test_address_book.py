"""Address book CRUD, validation and SQLite persistence tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from postboxd.address_book import AddressBook, AddressBookError

PUBKEY_A = "aa" * 32
PUBKEY_B = "bb" * 32


class TestAddressBook(unittest.TestCase):
    def test_crud_and_label_filter(self) -> None:
        ab = AddressBook(":memory:")
        try:
            a = ab.upsert_contact(
                pubkey=PUBKEY_A,
                did="did:key:zQ3shA",
                name="edge-node",
                relays=["wss://relay.example", "ws://127.0.0.1:7777"],
                labels=["ops", "prod"],
                nip05="edge@example.com",
            )
            self.assertEqual(a.pubkey, PUBKEY_A)
            self.assertEqual(a.did, "did:key:zQ3shA")
            self.assertEqual(a.relays, ("wss://relay.example", "ws://127.0.0.1:7777"))
            self.assertEqual(a.labels, ("ops", "prod"))
            self.assertEqual(ab.get_contact(pubkey=PUBKEY_A), a)
            self.assertEqual(ab.get_contact(did="did:key:zQ3shA"), a)

            b = ab.upsert_contact(did="did:web:example.com", labels=["ops"])
            self.assertIsNone(b.pubkey)
            self.assertEqual(b.did, "did:web:example.com")
            self.assertCountEqual(
                [c.did for c in ab.list_contacts(label="ops")],
                ["did:key:zQ3shA", "did:web:example.com"],
            )
            self.assertEqual([c.key for c in ab.list_contacts(label="prod")], [f"pubkey:{PUBKEY_A}"])

            updated = ab.upsert_contact(pubkey=PUBKEY_A, labels=["ops", "staging"], relays=["wss://new.example"])
            self.assertEqual(updated.did, "did:key:zQ3shA")
            self.assertEqual(updated.name, "edge-node")
            self.assertEqual(updated.nip05, "edge@example.com")
            self.assertEqual(updated.relays, ("wss://new.example",))
            self.assertEqual(updated.labels, ("ops", "staging"))
            self.assertEqual(len(ab.list_contacts()), 2)

            self.assertTrue(ab.delete_contact(pubkey=PUBKEY_A))
            self.assertFalse(ab.delete_contact(pubkey=PUBKEY_A))
            self.assertIsNone(ab.get_contact(pubkey=PUBKEY_A))
            self.assertTrue(ab.delete_contact(did="did:web:example.com"))
            self.assertEqual(ab.list_contacts(), [])
        finally:
            ab.close()

    def test_duplicate_linkage_rejected(self) -> None:
        ab = AddressBook(":memory:")
        try:
            ab.upsert_contact(pubkey=PUBKEY_A, did="did:key:zA")
            ab.upsert_contact(pubkey=PUBKEY_B, did="did:key:zB")
            with self.assertRaises(AddressBookError) as ctx:
                ab.upsert_contact(pubkey=PUBKEY_A, did="did:key:zB")
            self.assertEqual(ctx.exception.code, "DUPLICATE_CONTACT")
            # Updating one contact with a new unowned DID is allowed.
            linked = ab.upsert_contact(pubkey=PUBKEY_A, did="did:web:example.com")
            self.assertEqual(linked.pubkey, PUBKEY_A)
            self.assertEqual(linked.did, "did:web:example.com")
            # The old DID is now free for another contact.
            other = ab.upsert_contact(pubkey=PUBKEY_B, did="did:key:zA")
            self.assertEqual(other.did, "did:key:zA")
        finally:
            ab.close()

    def test_validation_errors(self) -> None:
        ab = AddressBook(":memory:")
        try:
            cases = [
                ({"pubkey": "AA" * 32}, "INVALID_PUBKEY"),
                ({"pubkey": "ab" * 31}, "INVALID_PUBKEY"),
                ({"did": "not-a-did"}, "INVALID_DID"),
                ({"pubkey": PUBKEY_A, "relays": ["https://relay.example"]}, "INVALID_RELAY"),
                ({"pubkey": PUBKEY_A, "labels": ["has space"]}, "INVALID_LABEL"),
                ({"pubkey": PUBKEY_A, "labels": [""]}, "INVALID_LABEL"),
                ({"pubkey": PUBKEY_A, "nip05": "missing-at"}, "INVALID_NIP05"),
                ({"pubkey": PUBKEY_A, "name": "   "}, "INVALID_NAME"),
                ({}, "INVALID_CONTACT"),
            ]
            for kwargs, code in cases:
                with self.assertRaises(AddressBookError) as ctx:
                    ab.upsert_contact(**kwargs)
                self.assertEqual(ctx.exception.code, code, kwargs)
            with self.assertRaises(AddressBookError) as ctx:
                ab.get_contact()
            self.assertEqual(ctx.exception.code, "INVALID_LOOKUP")
        finally:
            ab.close()

    def test_sqlite_persistence_and_self_relays(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "address_book.sqlite3"
            ab = AddressBook(path)
            ab.upsert_contact(
                pubkey=PUBKEY_B,
                did="did:key:zPersist",
                relays=["wss://relay.example"],
                labels=["fleet"],
                name="robot-7",
            )
            ab.set_self_relays(["wss://self.example", "ws://127.0.0.1:7777"])
            ab.close()

            reopened = AddressBook(path)
            try:
                contact = reopened.get_contact(pubkey=PUBKEY_B)
                self.assertIsNotNone(contact)
                self.assertEqual(contact.did, "did:key:zPersist")
                self.assertEqual(contact.relays, ("wss://relay.example",))
                self.assertEqual(contact.labels, ("fleet",))
                self.assertEqual(reopened.get_self_relays(), ("wss://self.example", "ws://127.0.0.1:7777"))
                self.assertEqual([c.to_dict()["labels"] for c in reopened.list_contacts()], [["fleet"]])
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
