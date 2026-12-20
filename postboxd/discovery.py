"""Identity discovery resolvers: NIP-05 and did:web (stdlib only).

Both resolvers are offline-testable via an injectable ``fetcher``. The default
fetcher performs HTTPS GETs with redirects disabled (NIP-05 forbids redirects)
and a bounded response size. Tests should pass a fake fetcher; no network is
used by the unit tests.

Honest limits:
  - NIP-05 is identification, not attestation: it proves control of the
    ``/.well-known/nostr.json`` endpoint, not the person/org behind a domain.
  - did:web resolution trusts the domain's TLS + HTTPS serving of ``did.json``.
  - Key-material validation checks structural encoding (hex/base58btc/
    multibase/JWK shape and plausible byte length), not curve arithmetic.
"""

from __future__ import annotations

import base64
import json
import re
import time as _time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping
from urllib.parse import quote, unquote, urlparse

from .crypto_hal import _b58decode

# ---------------------------------------------------------------------------
# Shared HTTP response / error / cache primitives
# ---------------------------------------------------------------------------

MAX_RESPONSE_BYTES = 65_536
DEFAULT_TIMEOUT = 5.0
DEFAULT_CACHE_TTL = 300.0


@dataclass(frozen=True)
class HttpResponse:
    """Minimal HTTP response used by injectable fetchers."""

    status: int
    body: bytes | str = b""
    headers: Mapping[str, str] = field(default_factory=dict)

    def body_bytes(self) -> bytes:
        if isinstance(self.body, bytes):
            return self.body
        if isinstance(self.body, str):
            return self.body.encode("utf-8")
        raise TypeError("response body must be bytes or str")


class DiscoveryError(Exception):
    """Typed discovery failure with a stable machine-readable ``code``."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


class Nip05Error(DiscoveryError):
    """NIP-05 resolution failure."""


class DidWebError(DiscoveryError):
    """did:web resolution failure."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise DiscoveryError(
            "REDIRECT_NOT_ALLOWED",
            f"redirects are not allowed (HTTP {code})",
        )


def default_https_fetcher(url: str, timeout: float = DEFAULT_TIMEOUT) -> HttpResponse:
    """Fetch an HTTPS JSON document with redirects disabled and bounded size."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise DiscoveryError("INVALID_URL", f"only https URLs may be fetched: {url!r}")
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "postboxd/0.5"},
        method="GET",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_RESPONSE_BYTES + 1)
            headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return HttpResponse(int(resp.status), body, headers)
    except DiscoveryError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_RESPONSE_BYTES + 1)
        except Exception:
            body = b""
        headers = {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()}
        return HttpResponse(int(exc.code), body, headers)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DiscoveryError("NETWORK_ERROR", f"request failed: {exc}") from exc


def _call_fetcher(
    fetcher: Callable[[str], Any],
    url: str,
    *,
    error_cls: type[DiscoveryError],
) -> HttpResponse:
    try:
        resp = fetcher(url)
    except DiscoveryError as exc:
        if isinstance(exc, error_cls):
            raise
        raise error_cls(exc.code, exc.message) from exc
    except Exception as exc:  # network/timeout/OSError from a custom fetcher
        raise error_cls("NETWORK_ERROR", f"fetcher failed: {exc}") from exc
    if isinstance(resp, HttpResponse):
        return resp
    if isinstance(resp, tuple) and len(resp) >= 2:
        return HttpResponse(int(resp[0]), resp[1], resp[2] if len(resp) > 2 else {})
    raise error_cls("INVALID_RESPONSE", "fetcher must return HttpResponse or (status, body[, headers])")


def _read_http_json(
    resp: HttpResponse,
    *,
    error_cls: type[DiscoveryError],
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Any:
    if 300 <= int(resp.status) < 400:
        raise error_cls("REDIRECT_NOT_ALLOWED", f"HTTP {resp.status} redirect is not allowed")
    if int(resp.status) == 404:
        raise error_cls("NOT_FOUND", "resource not found (HTTP 404)")
    if int(resp.status) != 200:
        raise error_cls("HTTP_ERROR", f"unexpected HTTP status {resp.status}")
    body = resp.body_bytes()
    if len(body) > max_bytes:
        raise error_cls("RESPONSE_TOO_LARGE", f"response exceeds {max_bytes} bytes")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise error_cls("INVALID_JSON", "response is not valid UTF-8") from exc
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise error_cls("INVALID_JSON", f"response is not valid JSON: {exc.msg}") from exc
    if not isinstance(doc, dict):
        raise error_cls("INVALID_DOCUMENT", "JSON document must be an object")
    return doc


class _TTLCache:
    def __init__(self, ttl: float, clock: Callable[[], float]) -> None:
        self.ttl = float(ttl)
        self.clock = clock
        self._store: dict[Any, tuple[float, Any]] = {}

    def get(self, key: Any) -> Any | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if self.clock() >= expires_at:
            self._store.pop(key, None)
            return None
        return value

    def set(self, key: Any, value: Any) -> None:
        if self.ttl <= 0:
            return
        self._store[key] = (self.clock() + self.ttl, value)

    def clear(self) -> None:
        self._store.clear()


def validate_relay_url(url: str, *, allow_tcp: bool = False) -> str:
    """Validate a relay URL and return it stripped/unchanged."""
    if not isinstance(url, str) or not url:
        raise ValueError("relay URL must be a non-empty string")
    if url != url.strip():
        raise ValueError("relay URL must not contain surrounding whitespace")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in url):
        raise ValueError("relay URL must be printable ASCII without whitespace")
    parsed = urlparse(url)
    schemes = ("ws", "wss", "tcp") if allow_tcp else ("ws", "wss")
    if parsed.scheme not in schemes:
        raise ValueError(f"relay URL scheme must be one of {schemes}")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("relay URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("relay URL must not embed credentials")
    if parsed.fragment:
        raise ValueError("relay URL must not include a fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid relay URL port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("relay URL port out of range")
    return url


# ---------------------------------------------------------------------------
# NIP-05
# ---------------------------------------------------------------------------

_NIP05_NAME_RE = re.compile(r"^[a-z0-9._-]+$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Nip05Result:
    identifier: str
    name: str
    domain: str
    pubkey: str
    relays: tuple[str, ...]
    url: str


def parse_nip05_identifier(identifier: str) -> tuple[str, str]:
    """Split and validate ``name@domain`` (including root ``_@domain``)."""
    if not isinstance(identifier, str):
        raise Nip05Error("INVALID_IDENTIFIER", "NIP-05 identifier must be a string")
    if identifier != identifier.strip() or any(ch.isspace() for ch in identifier):
        raise Nip05Error("INVALID_IDENTIFIER", "NIP-05 identifier must not contain whitespace")
    if identifier.count("@") != 1:
        raise Nip05Error("INVALID_IDENTIFIER", "NIP-05 identifier must be name@domain")
    name, domain = identifier.split("@", 1)
    if not name or len(name) > 255 or not _NIP05_NAME_RE.fullmatch(name):
        raise Nip05Error(
            "INVALID_IDENTIFIER",
            "NIP-05 local-part must use only a-z, 0-9, '-', '_' and '.'",
        )
    if not domain or len(domain) > 253:
        raise Nip05Error("INVALID_IDENTIFIER", "NIP-05 domain is empty or too long")
    domain = domain.lower()
    if any(ch in domain for ch in "/\\:?#[]@%"):
        raise Nip05Error("INVALID_IDENTIFIER", "NIP-05 domain must be a bare hostname")
    labels = domain.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise Nip05Error("INVALID_IDENTIFIER", "NIP-05 domain contains an invalid DNS label")
    return name, domain


def nip05_well_known_url(name: str, domain: str) -> str:
    return f"https://{domain}/.well-known/nostr.json?name={quote(name, safe='')}"


class Nip05Resolver:
    """Resolve ``name@domain`` via ``https://<domain>/.well-known/nostr.json``."""

    def __init__(
        self,
        fetcher: Callable[[str], Any] | None = None,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        cache_ttl: float = DEFAULT_CACHE_TTL,
        clock: Callable[[], float] | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._fetcher = fetcher or (lambda url: default_https_fetcher(url, timeout=timeout))
        self._cache = _TTLCache(cache_ttl, clock or _time.monotonic)
        self._max_response_bytes = int(max_response_bytes)

    def clear_cache(self) -> None:
        self._cache.clear()

    def resolve(
        self,
        identifier: str,
        *,
        expected_pubkey: str | None = None,
        use_cache: bool = True,
    ) -> Nip05Result:
        name, domain = parse_nip05_identifier(identifier)
        if expected_pubkey is not None and (
            not isinstance(expected_pubkey, str) or not _HEX64_RE.fullmatch(expected_pubkey)
        ):
            raise Nip05Error("INVALID_PUBKEY", "expected_pubkey must be 64-char lowercase hex")

        cache_key = (domain, name)
        result: Nip05Result | None = self._cache.get(cache_key) if use_cache else None
        if result is None:
            url = nip05_well_known_url(name, domain)
            resp = _call_fetcher(self._fetcher, url, error_cls=Nip05Error)
            doc = _read_http_json(
                resp, error_cls=Nip05Error, max_bytes=self._max_response_bytes
            )
            result = self._parse_document(doc, name, domain, url)
            self._cache.set(cache_key, result)

        if expected_pubkey is not None and result.pubkey != expected_pubkey:
            raise Nip05Error(
                "PUBKEY_MISMATCH",
                f"{result.identifier} resolves to {result.pubkey}, not {expected_pubkey}",
            )
        return result

    @staticmethod
    def _parse_document(doc: dict[str, Any], name: str, domain: str, url: str) -> Nip05Result:
        names = doc.get("names")
        if not isinstance(names, dict):
            raise Nip05Error("INVALID_DOCUMENT", "nostr.json must contain a 'names' object")
        if name not in names:
            raise Nip05Error("NAME_NOT_FOUND", f"name {name!r} is not present in 'names'")
        pubkey = names[name]
        if not isinstance(pubkey, str) or not _HEX64_RE.fullmatch(pubkey):
            raise Nip05Error(
                "INVALID_PUBKEY",
                "resolved pubkey must be 64-char lowercase hex (not npub/uppercase)",
            )

        relays: list[str] = []
        if "relays" in doc:
            relay_map = doc["relays"]
            if not isinstance(relay_map, dict):
                raise Nip05Error("INVALID_RELAYS", "'relays' must be an object when present")
            if pubkey in relay_map:
                raw_relays = relay_map[pubkey]
                if not isinstance(raw_relays, list):
                    raise Nip05Error("INVALID_RELAYS", "relay list for pubkey must be an array")
                for relay in raw_relays:
                    if not isinstance(relay, str):
                        raise Nip05Error("INVALID_RELAYS", "relay entries must be strings")
                    try:
                        validate_relay_url(relay)
                    except ValueError as exc:
                        raise Nip05Error("INVALID_RELAYS", str(exc)) from exc
                    if relay not in relays:
                        relays.append(relay)

        return Nip05Result(
            identifier=f"{name}@{domain}",
            name=name,
            domain=domain,
            pubkey=pubkey,
            relays=tuple(relays),
            url=url,
        )


# ---------------------------------------------------------------------------
# did:web
# ---------------------------------------------------------------------------

_DID_WEB_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")


@dataclass(frozen=True)
class DidWebKey:
    id: str
    type: str
    controller: str
    public_key_multibase: str | None = None
    public_key_jwk: dict[str, Any] | None = None
    public_key_base58: str | None = None
    public_key_hex: str | None = None
    key_bytes: bytes | None = None


@dataclass(frozen=True)
class DidWebDocument:
    did: str
    url: str
    keys: tuple[DidWebKey, ...]
    authentication: tuple[str, ...]


def did_web_url(did: str) -> str:
    """Map ``did:web:...`` to its HTTPS document URL."""
    if not isinstance(did, str) or not did.startswith("did:web:"):
        raise DidWebError("INVALID_DID", "DID must start with 'did:web:'")
    method_id = did[len("did:web:") :]
    if not method_id:
        raise DidWebError("INVALID_DID", "did:web method-specific-id is empty")
    if any(ch.isspace() or ord(ch) < 32 for ch in did):
        raise DidWebError("INVALID_DID", "DID must not contain whitespace/control characters")
    segments = method_id.split(":")
    if any(seg == "" for seg in segments):
        raise DidWebError("INVALID_DID", "did:web must not contain empty segments")

    host = unquote(segments[0]).lower()
    if any(ch in host for ch in "/\\@?#") or not _DID_WEB_HOST_RE.fullmatch(host):
        raise DidWebError("INVALID_DID", "did:web domain is invalid")
    if ":" in host:
        hostname, port_str = host.rsplit(":", 1)
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise DidWebError("INVALID_DID", "did:web port is out of range")
        if any(not _DNS_LABEL_RE.fullmatch(label) for label in hostname.split(".")):
            raise DidWebError("INVALID_DID", "did:web hostname is invalid")
    else:
        if any(not _DNS_LABEL_RE.fullmatch(label) for label in host.split(".")):
            raise DidWebError("INVALID_DID", "did:web hostname is invalid")

    path_segments: list[str] = []
    for raw_seg in segments[1:]:
        seg = unquote(raw_seg)
        if not seg or seg in (".", "..") or "/" in seg or "\\" in seg or "\x00" in seg:
            raise DidWebError("INVALID_DID", "did:web path segment is invalid")
        if any(ord(ch) < 32 for ch in seg):
            raise DidWebError("INVALID_DID", "did:web path segment contains control characters")
        path_segments.append(quote(seg, safe=""))

    if path_segments:
        return f"https://{host}/{'/'.join(path_segments)}/did.json"
    return f"https://{host}/.well-known/did.json"


def _decode_b64url(value: str, field_name: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise DidWebError("INVALID_KEY", f"JWK {field_name} must be base64url")
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise DidWebError("INVALID_KEY", f"JWK {field_name} is not valid base64url") from exc
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise DidWebError("INVALID_KEY", f"JWK {field_name} is not canonical base64url")
    return raw


def _validate_key_length(raw: bytes, label: str) -> bytes:
    if not (32 <= len(raw) <= 128):
        raise DidWebError("INVALID_KEY", f"{label} decoded length {len(raw)} is not a plausible public key")
    return raw


def _decode_jwk_key(jwk: Any) -> bytes:
    if not isinstance(jwk, dict):
        raise DidWebError("INVALID_KEY", "publicKeyJwk must be an object")
    kty = jwk.get("kty")
    if not isinstance(kty, str) or not kty:
        raise DidWebError("INVALID_KEY", "publicKeyJwk requires 'kty'")
    if kty == "EC":
        crv = jwk.get("crv")
        if not isinstance(crv, str) or not crv:
            raise DidWebError("INVALID_KEY", "EC JWK requires 'crv'")
        x = _decode_b64url(jwk.get("x"), "x")
        _validate_key_length(x, "JWK x")
        if "y" in jwk:
            y = _decode_b64url(jwk["y"], "y")
            if len(y) != len(x):
                raise DidWebError("INVALID_KEY", "JWK y length does not match x")
        return x
    if kty == "OKP":
        crv = jwk.get("crv")
        if not isinstance(crv, str) or not crv:
            raise DidWebError("INVALID_KEY", "OKP JWK requires 'crv'")
        return _validate_key_length(_decode_b64url(jwk.get("x"), "x"), "JWK x")
    if kty == "RSA":
        n = _decode_b64url(jwk.get("n"), "n")
        e = _decode_b64url(jwk.get("e"), "e")
        if len(n) < 128:
            raise DidWebError("INVALID_KEY", "RSA JWK modulus is too short")
        if not (1 <= len(e) <= 8):
            raise DidWebError("INVALID_KEY", "RSA JWK exponent is invalid")
        return n
    raise DidWebError("INVALID_KEY", f"unsupported JWK kty: {kty!r}")


def _parse_verification_method(entry: Any, default_controller: str) -> DidWebKey:
    if not isinstance(entry, dict):
        raise DidWebError("INVALID_DOCUMENT", "verificationMethod entry must be an object")
    key_id = entry.get("id")
    key_type = entry.get("type")
    if not isinstance(key_id, str) or not key_id:
        raise DidWebError("INVALID_DOCUMENT", "verificationMethod requires a non-empty 'id'")
    if not isinstance(key_type, str) or not key_type:
        raise DidWebError("INVALID_DOCUMENT", "verificationMethod requires a non-empty 'type'")
    controller = entry.get("controller", default_controller)
    if not isinstance(controller, str) or not controller:
        raise DidWebError("INVALID_DOCUMENT", "verificationMethod 'controller' must be a non-empty string")

    supported = ("publicKeyMultibase", "publicKeyBase58", "publicKeyHex", "publicKeyJwk")
    present = [name for name in supported if name in entry and entry[name] is not None]
    if not present:
        raise DidWebError("INVALID_KEY", f"verificationMethod {key_id!r} has no supported key material")

    multibase_val: str | None = None
    base58_val: str | None = None
    hex_val: str | None = None
    jwk_val: dict[str, Any] | None = None
    key_bytes: bytes | None = None

    for name in present:
        value = entry[name]
        if name == "publicKeyMultibase":
            if not isinstance(value, str) or not value.startswith("z") or len(value) < 2:
                raise DidWebError("INVALID_KEY", "publicKeyMultibase must be base58btc 'z...' multibase")
            try:
                raw = _b58decode(value[1:])
            except ValueError as exc:
                raise DidWebError("INVALID_KEY", "publicKeyMultibase is not valid base58btc") from exc
            raw = _validate_key_length(raw, "publicKeyMultibase")
            multibase_val = value
        elif name == "publicKeyBase58":
            if not isinstance(value, str) or not value:
                raise DidWebError("INVALID_KEY", "publicKeyBase58 must be a non-empty string")
            try:
                raw = _b58decode(value)
            except ValueError as exc:
                raise DidWebError("INVALID_KEY", "publicKeyBase58 is not valid base58btc") from exc
            raw = _validate_key_length(raw, "publicKeyBase58")
            base58_val = value
        elif name == "publicKeyHex":
            if not isinstance(value, str) or not _HEX_RE.fullmatch(value):
                raise DidWebError("INVALID_KEY", "publicKeyHex must be even-length hex")
            raw = _validate_key_length(bytes.fromhex(value), "publicKeyHex")
            hex_val = value.lower()
        else:  # publicKeyJwk
            raw = _decode_jwk_key(value)
            jwk_val = dict(value)  # type: ignore[arg-type]
        if key_bytes is None:
            key_bytes = raw

    return DidWebKey(
        id=key_id,
        type=key_type,
        controller=controller,
        public_key_multibase=multibase_val,
        public_key_jwk=jwk_val,
        public_key_base58=base58_val,
        public_key_hex=hex_val,
        key_bytes=key_bytes,
    )


class DidWebResolver:
    """Resolve ``did:web`` documents via HTTPS with caching and strict validation."""

    def __init__(
        self,
        fetcher: Callable[[str], Any] | None = None,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        cache_ttl: float = DEFAULT_CACHE_TTL,
        clock: Callable[[], float] | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._fetcher = fetcher or (lambda url: default_https_fetcher(url, timeout=timeout))
        self._cache = _TTLCache(cache_ttl, clock or _time.monotonic)
        self._max_response_bytes = int(max_response_bytes)

    def clear_cache(self) -> None:
        self._cache.clear()

    def resolve(self, did: str, *, use_cache: bool = True) -> DidWebDocument:
        url = did_web_url(did)
        doc: DidWebDocument | None = self._cache.get(did) if use_cache else None
        if doc is None:
            resp = _call_fetcher(self._fetcher, url, error_cls=DidWebError)
            raw = _read_http_json(
                resp, error_cls=DidWebError, max_bytes=self._max_response_bytes
            )
            doc = self._parse_document(raw, did, url)
            self._cache.set(did, doc)
        return doc

    @staticmethod
    def _parse_document(raw: dict[str, Any], did: str, url: str) -> DidWebDocument:
        doc_id = raw.get("id")
        if not isinstance(doc_id, str) or not doc_id:
            raise DidWebError("INVALID_DOCUMENT", "did.json requires a string 'id'")
        if doc_id != did:
            raise DidWebError("DID_MISMATCH", f"document id {doc_id!r} does not match {did!r}")
        methods = raw.get("verificationMethod")
        if not isinstance(methods, list) or not methods:
            raise DidWebError(
                "INVALID_DOCUMENT", "did.json requires a non-empty 'verificationMethod' array"
            )
        keys = tuple(_parse_verification_method(entry, did) for entry in methods)

        auth_refs: list[str] = []
        if "authentication" in raw:
            auth = raw["authentication"]
            if not isinstance(auth, list):
                raise DidWebError("INVALID_DOCUMENT", "'authentication' must be an array when present")
            for item in auth:
                if isinstance(item, str) and item:
                    auth_refs.append(item)
                elif isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]:
                    auth_refs.append(item["id"])
                else:
                    raise DidWebError("INVALID_DOCUMENT", "invalid 'authentication' entry")
        return DidWebDocument(did=did, url=url, keys=keys, authentication=tuple(auth_refs))
