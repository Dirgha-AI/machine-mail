"""NIP-05 and did:web resolver tests (offline; injectable fake fetchers only)."""
from __future__ import annotations

import base64
import json
import unittest

from postboxd.crypto_hal import _b58encode
from postboxd.discovery import (
    DidWebError,
    DidWebResolver,
    DiscoveryError,
    HttpResponse,
    Nip05Error,
    Nip05Resolver,
    default_https_fetcher,
    did_web_url,
    parse_nip05_identifier,
    validate_relay_url,
)

PUBKEY = "b0635d6a9851d3aed0cd6c495b282167acf761729078d975fc341b22650b07b9"


class FakeFetcher:
    def __init__(self, responses):
        self.responses = responses
        self.calls: list[str] = []

    def __call__(self, url: str) -> HttpResponse:
        self.calls.append(url)
        if url not in self.responses:
            return HttpResponse(404, b'{"error":"missing"}')
        value = self.responses[url]
        if isinstance(value, Exception):
            raise value
        if callable(value):
            return value(url)
        return value


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def json_resp(doc, status: int = 200) -> HttpResponse:
    body = doc if isinstance(doc, (bytes, str)) else json.dumps(doc)
    return HttpResponse(status, body, {"content-type": "application/json"})


class TestNip05Resolver(unittest.TestCase):
    def setUp(self) -> None:
        self.url = "https://example.com/.well-known/nostr.json?name=bob"
        self.good_doc = {
            "names": {"bob": PUBKEY, "_": PUBKEY},
            "relays": {
                PUBKEY: ["wss://relay.example", "ws://127.0.0.1:7777"],
                "other": ["not-a-relay"],
            },
        }

    def test_parse_identifier_and_root(self) -> None:
        self.assertEqual(parse_nip05_identifier("bob@example.com"), ("bob", "example.com"))
        self.assertEqual(parse_nip05_identifier("_@example.com"), ("_", "example.com"))
        self.assertEqual(parse_nip05_identifier("bob@EXAMPLE.com"), ("bob", "example.com"))
        for bad in ("bob", "bob@", "@example.com", "Bob@example.com", "bob@exa mple.com",
                    "bob@@example.com", "bob@https://example.com", "bob@example.com:443",
                    "bob@example..com", "bob@-bad.example", "bob@example.com/path"):
            with self.assertRaises(Nip05Error) as ctx:
                parse_nip05_identifier(bad)
            self.assertEqual(ctx.exception.code, "INVALID_IDENTIFIER", bad)

    def test_success_and_relays(self) -> None:
        fetcher = FakeFetcher({self.url: json_resp(self.good_doc)})
        resolver = Nip05Resolver(fetcher)
        res = resolver.resolve("bob@example.com", expected_pubkey=PUBKEY)
        self.assertEqual(res.identifier, "bob@example.com")
        self.assertEqual(res.name, "bob")
        self.assertEqual(res.domain, "example.com")
        self.assertEqual(res.pubkey, PUBKEY)
        self.assertEqual(res.relays, ("wss://relay.example", "ws://127.0.0.1:7777"))
        self.assertEqual(res.url, self.url)
        self.assertEqual(fetcher.calls, [self.url])

    def test_root_underscore_identifier(self) -> None:
        url = "https://example.com/.well-known/nostr.json?name=_"
        fetcher = FakeFetcher({url: json_resp(self.good_doc)})
        res = Nip05Resolver(fetcher).resolve("_@example.com")
        self.assertEqual(res.name, "_")
        self.assertEqual(res.pubkey, PUBKEY)
        self.assertEqual(fetcher.calls, [url])

    def test_404_is_not_found(self) -> None:
        fetcher = FakeFetcher({self.url: HttpResponse(404, b"not found")})
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher).resolve("bob@example.com")
        self.assertEqual(ctx.exception.code, "NOT_FOUND")

    def test_redirect_is_rejected(self) -> None:
        fetcher = FakeFetcher({self.url: HttpResponse(302, b"", {"location": "https://evil.example"})})
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher).resolve("bob@example.com")
        self.assertEqual(ctx.exception.code, "REDIRECT_NOT_ALLOWED")

    def test_http_error_and_network_error(self) -> None:
        fetcher = FakeFetcher({self.url: HttpResponse(500, b"oops")})
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher).resolve("bob@example.com")
        self.assertEqual(ctx.exception.code, "HTTP_ERROR")
        fetcher = FakeFetcher({self.url: OSError("connection refused")})
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher).resolve("bob@example.com")
        self.assertEqual(ctx.exception.code, "NETWORK_ERROR")

    def test_malformed_json_and_document(self) -> None:
        cases = [
            (b"{not json", "INVALID_JSON"),
            (b"[]", "INVALID_DOCUMENT"),
            (json.dumps({"relays": {}}).encode(), "INVALID_DOCUMENT"),
            (json.dumps({"names": []}).encode(), "INVALID_DOCUMENT"),
        ]
        for body, code in cases:
            fetcher = FakeFetcher({self.url: HttpResponse(200, body)})
            with self.assertRaises(Nip05Error) as ctx:
                Nip05Resolver(fetcher).resolve("bob@example.com")
            self.assertEqual(ctx.exception.code, code, body)

    def test_missing_name_and_invalid_pubkey(self) -> None:
        fetcher = FakeFetcher({self.url: json_resp({"names": {"alice": PUBKEY}})})
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher).resolve("bob@example.com")
        self.assertEqual(ctx.exception.code, "NAME_NOT_FOUND")

        for bad in (PUBKEY.upper(), "npub1" + "q" * 58, "ab" * 31, 123, None):
            fetcher = FakeFetcher({self.url: json_resp({"names": {"bob": bad}})})
            with self.assertRaises(Nip05Error) as ctx:
                Nip05Resolver(fetcher).resolve("bob@example.com")
            self.assertEqual(ctx.exception.code, "INVALID_PUBKEY", repr(bad))

    def test_invalid_relays(self) -> None:
        bad_docs = [
            {"names": {"bob": PUBKEY}, "relays": []},
            {"names": {"bob": PUBKEY}, "relays": {PUBKEY: "wss://relay.example"}},
            {"names": {"bob": PUBKEY}, "relays": {PUBKEY: ["https://relay.example"]}},
            {"names": {"bob": PUBKEY}, "relays": {PUBKEY: [123]}},
        ]
        for doc in bad_docs:
            fetcher = FakeFetcher({self.url: json_resp(doc)})
            with self.assertRaises(Nip05Error) as ctx:
                Nip05Resolver(fetcher).resolve("bob@example.com")
            self.assertEqual(ctx.exception.code, "INVALID_RELAYS", doc)

    def test_expected_pubkey_mismatch(self) -> None:
        fetcher = FakeFetcher({self.url: json_resp(self.good_doc)})
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher).resolve("bob@example.com", expected_pubkey="ab" * 32)
        self.assertEqual(ctx.exception.code, "PUBKEY_MISMATCH")
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher).resolve("bob@example.com", expected_pubkey="not-hex")
        self.assertEqual(ctx.exception.code, "INVALID_PUBKEY")

    def test_oversized_response_rejected(self) -> None:
        big = json.dumps({"names": {"bob": PUBKEY}, "pad": "x" * 5000})
        fetcher = FakeFetcher({self.url: HttpResponse(200, big)})
        with self.assertRaises(Nip05Error) as ctx:
            Nip05Resolver(fetcher, max_response_bytes=1024).resolve("bob@example.com")
        self.assertEqual(ctx.exception.code, "RESPONSE_TOO_LARGE")

    def test_cache_hits_and_ttl_expiry(self) -> None:
        clock = FakeClock()
        fetcher = FakeFetcher({self.url: json_resp(self.good_doc)})
        resolver = Nip05Resolver(fetcher, cache_ttl=60.0, clock=clock)
        resolver.resolve("bob@example.com")
        resolver.resolve("bob@example.com")
        self.assertEqual(len(fetcher.calls), 1)
        clock.now += 61.0
        resolver.resolve("bob@example.com")
        self.assertEqual(len(fetcher.calls), 2)
        resolver.clear_cache()
        resolver.resolve("bob@example.com")
        self.assertEqual(len(fetcher.calls), 3)
        # use_cache=False bypasses the cache
        resolver.resolve("bob@example.com", use_cache=False)
        self.assertEqual(len(fetcher.calls), 4)

    def test_default_fetcher_rejects_non_https_without_network(self) -> None:
        with self.assertRaises(DiscoveryError) as ctx:
            default_https_fetcher("http://example.com/.well-known/nostr.json")
        self.assertEqual(ctx.exception.code, "INVALID_URL")

    def test_validate_relay_url(self) -> None:
        self.assertEqual(validate_relay_url("wss://relay.example/path"), "wss://relay.example/path")
        self.assertEqual(validate_relay_url("tcp://127.0.0.1:7777", allow_tcp=True), "tcp://127.0.0.1:7777")
        for bad in ("https://relay.example", "wss://", "wss://user:pw@relay.example",
                    "wss://relay.example/#frag", "wss://relay.example:99999", " wss://relay.example"):
            with self.assertRaises(ValueError):
                validate_relay_url(bad)


class TestDidWebResolver(unittest.TestCase):
    def setUp(self) -> None:
        self.did = "did:web:example.com"
        self.url = "https://example.com/.well-known/did.json"
        self.x_bytes = bytes(range(32))
        self.x_b64 = base64.urlsafe_b64encode(self.x_bytes).decode("ascii").rstrip("=")

    def _doc(self, did=None, **overrides):
        doc = {
            "id": did or self.did,
            "verificationMethod": [
                {
                    "id": f"{self.did}#key-1",
                    "type": "JsonWebKey2020",
                    "controller": self.did,
                    "publicKeyJwk": {"kty": "EC", "crv": "secp256k1", "x": self.x_b64},
                }
            ],
            "authentication": [f"{self.did}#key-1"],
        }
        doc.update(overrides)
        return doc

    def test_did_web_url_mapping(self) -> None:
        self.assertEqual(did_web_url("did:web:example.com"), "https://example.com/.well-known/did.json")
        self.assertEqual(
            did_web_url("did:web:example.com:user:alice"),
            "https://example.com/user/alice/did.json",
        )
        self.assertEqual(
            did_web_url("did:web:localhost%3A8080"),
            "https://localhost:8080/.well-known/did.json",
        )
        for bad in ("did:key:zabc", "did:web:", "did:web:example.com::x",
                    "did:web:example.com:..:x", "did:web:https://example.com",
                    "did:web:user@example.com", "did:web:example.com:bad%2Fseg"):
            with self.assertRaises(DidWebError) as ctx:
                did_web_url(bad)
            self.assertEqual(ctx.exception.code, "INVALID_DID", bad)

    def test_resolve_jwk_key(self) -> None:
        fetcher = FakeFetcher({self.url: json_resp(self._doc())})
        doc = DidWebResolver(fetcher).resolve(self.did)
        self.assertEqual(doc.did, self.did)
        self.assertEqual(doc.url, self.url)
        self.assertEqual(len(doc.keys), 1)
        key = doc.keys[0]
        self.assertEqual(key.id, f"{self.did}#key-1")
        self.assertEqual(key.type, "JsonWebKey2020")
        self.assertEqual(key.controller, self.did)
        self.assertEqual(key.key_bytes, self.x_bytes)
        self.assertEqual(key.public_key_jwk["kty"], "EC")
        self.assertEqual(doc.authentication, (f"{self.did}#key-1",))
        self.assertEqual(fetcher.calls, [self.url])

    def test_resolve_multibase_base58_hex_keys(self) -> None:
        raw = b"\xed\x01" + bytes(range(32))
        multibase = "z" + _b58encode(raw)
        hex_key = "02" + "11" * 32
        doc = self._doc(
            verificationMethod=[
                {"id": f"{self.did}#mb", "type": "Multikey", "publicKeyMultibase": multibase},
                {"id": f"{self.did}#b58", "type": "Ed25519VerificationKey2018",
                 "publicKeyBase58": _b58encode(bytes(range(32)))},
                {"id": f"{self.did}#hex", "type": "EcdsaSecp256k1VerificationKey2019",
                 "publicKeyHex": hex_key},
            ],
            authentication=[],
        )
        fetcher = FakeFetcher({self.url: json_resp(doc)})
        resolved = DidWebResolver(fetcher).resolve(self.did)
        self.assertEqual([k.id for k in resolved.keys], [f"{self.did}#mb", f"{self.did}#b58", f"{self.did}#hex"])
        self.assertEqual(resolved.keys[0].key_bytes, raw)
        self.assertEqual(resolved.keys[1].key_bytes, bytes(range(32)))
        self.assertEqual(resolved.keys[2].key_bytes, bytes.fromhex(hex_key))
        self.assertEqual(resolved.keys[0].controller, self.did)
        self.assertEqual(resolved.authentication, ())

    def test_did_web_path_document(self) -> None:
        did = "did:web:example.com:user:alice"
        url = "https://example.com/user/alice/did.json"
        fetcher = FakeFetcher({url: json_resp(self._doc(did=did))})
        doc = DidWebResolver(fetcher).resolve(did)
        self.assertEqual(doc.did, did)
        self.assertEqual(fetcher.calls, [url])

    def test_http_errors(self) -> None:
        fetcher = FakeFetcher({self.url: HttpResponse(404, b"{}")})
        with self.assertRaises(DidWebError) as ctx:
            DidWebResolver(fetcher).resolve(self.did)
        self.assertEqual(ctx.exception.code, "NOT_FOUND")
        fetcher = FakeFetcher({self.url: HttpResponse(301, b"", {"location": "https://x"})})
        with self.assertRaises(DidWebError) as ctx:
            DidWebResolver(fetcher).resolve(self.did)
        self.assertEqual(ctx.exception.code, "REDIRECT_NOT_ALLOWED")
        fetcher = FakeFetcher({self.url: HttpResponse(503, b"{}")})
        with self.assertRaises(DidWebError) as ctx:
            DidWebResolver(fetcher).resolve(self.did)
        self.assertEqual(ctx.exception.code, "HTTP_ERROR")
        fetcher = FakeFetcher({self.url: TimeoutError("timeout")})
        with self.assertRaises(DidWebError) as ctx:
            DidWebResolver(fetcher).resolve(self.did)
        self.assertEqual(ctx.exception.code, "NETWORK_ERROR")

    def test_document_validation_failures(self) -> None:
        cases = [
            (b"{bad", "INVALID_JSON"),
            (json.dumps({"id": "did:web:other.example",
                         "verificationMethod": self._doc()["verificationMethod"]}).encode(), "DID_MISMATCH"),
            (json.dumps({"id": self.did}).encode(), "INVALID_DOCUMENT"),
            (json.dumps({"id": self.did, "verificationMethod": []}).encode(), "INVALID_DOCUMENT"),
            (json.dumps({"id": self.did, "verificationMethod": [{"id": "x", "type": "t"}]}).encode(),
             "INVALID_KEY"),
            (json.dumps({"id": self.did, "verificationMethod": [
                {"id": "x", "type": "t", "publicKeyMultibase": "notz"}
            ]}).encode(), "INVALID_KEY"),
            (json.dumps({"id": self.did, "verificationMethod": [
                {"id": "x", "type": "t", "publicKeyJwk": {"kty": "EC", "crv": "P-256", "x": "!!!"}}
            ]}).encode(), "INVALID_KEY"),
            (json.dumps({"id": self.did, "verificationMethod": [
                {"id": "x", "type": "t", "publicKeyHex": "zz"}
            ]}).encode(), "INVALID_KEY"),
            (json.dumps({"id": self.did, "verificationMethod": self._doc()["verificationMethod"],
                         "authentication": "not-a-list"}).encode(), "INVALID_DOCUMENT"),
        ]
        for body, code in cases:
            fetcher = FakeFetcher({self.url: HttpResponse(200, body)})
            with self.assertRaises(DidWebError) as ctx:
                DidWebResolver(fetcher).resolve(self.did)
            self.assertEqual(ctx.exception.code, code, body)

    def test_cache_and_ttl(self) -> None:
        clock = FakeClock()
        fetcher = FakeFetcher({self.url: json_resp(self._doc())})
        resolver = DidWebResolver(fetcher, cache_ttl=30.0, clock=clock)
        resolver.resolve(self.did)
        resolver.resolve(self.did)
        self.assertEqual(len(fetcher.calls), 1)
        clock.now += 31.0
        resolver.resolve(self.did)
        self.assertEqual(len(fetcher.calls), 2)
        resolver.resolve(self.did, use_cache=False)
        self.assertEqual(len(fetcher.calls), 3)


if __name__ == "__main__":
    unittest.main()
