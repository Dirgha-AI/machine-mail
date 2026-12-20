"""Ed25519-signed receipts for MCP / agent tool invocations.

A receipt attests what a tool was asked and what it returned:

    {
      "type": "mcp.tool.receipt", "version": 1, "tool": "inbox_list_threads",
      "caller": "did:key:z...", "arguments_hash": "<sha256>",
      "result_hash": "<sha256>", "issued_at": 1766..., "nonce": "...",
      "issuer": "<ed25519 public key hex>", "signature": "<hex>"
    }

The signature is Ed25519 over the canonical JSON (sorted keys, no whitespace,
UTF-8) of every field except `signature`. Verification therefore covers the
tool name, caller, argument/result digests, timestamp, nonce and issuer:
changing any byte -- or re-signing with another key -- fails.

This is an attestation, not a proof of correctness: it proves the holder of
the issuer key signed this statement about this call.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from typing import Any

from .ed25519 import ed25519_public_key, ed25519_sign, ed25519_verify

RECEIPT_TYPE = "mcp.tool.receipt"
RECEIPT_VERSION = 1


def canonical_json_bytes(value: Any) -> bytes:
    """Deterministic JSON: sorted keys, compact separators, UTF-8."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def _sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _is_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(char in "0123456789abcdef" for char in value.lower())
    )


def receipt_signing_payload(receipt: dict[str, Any]) -> bytes:
    """Canonical bytes covered by the signature (everything but `signature`)."""
    return canonical_json_bytes({key: value for key, value in receipt.items() if key != "signature"})


def receipt_digest(receipt: dict[str, Any]) -> str:
    """Content address of a receipt's unsigned body (a stable receipt id)."""
    return hashlib.sha256(receipt_signing_payload(receipt)).hexdigest()


class ReceiptIssuer:
    """Holds an Ed25519 key and issues signed tool-invocation receipts."""

    def __init__(self, seed_hex: str | None = None) -> None:
        self.seed_hex = seed_hex or secrets.token_hex(32)
        self.public_key_hex = ed25519_public_key(self.seed_hex)

    def issue(
        self,
        tool: str,
        arguments: Any,
        result: Any,
        *,
        caller_did: str,
        issued_at: int | None = None,
        nonce: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Sign one tool invocation. `caller_did` identifies the invoking agent."""
        if not isinstance(tool, str) or not tool:
            raise ValueError("tool must be a non-empty string")
        if not isinstance(caller_did, str) or not caller_did:
            raise ValueError("caller_did must be a non-empty string")
        body: dict[str, Any] = {
            "type": RECEIPT_TYPE,
            "version": RECEIPT_VERSION,
            "tool": tool,
            "caller": caller_did,
            "arguments_hash": _sha256_hex(arguments),
            "result_hash": _sha256_hex(result),
            "issued_at": int(time.time() if issued_at is None else issued_at),
            "nonce": nonce or secrets.token_hex(8),
            "issuer": self.public_key_hex,
        }
        if metadata is not None:
            body["metadata"] = metadata
        body["signature"] = ed25519_sign(self.seed_hex, canonical_json_bytes(body))
        return body


_REQUIRED_STRINGS = ("type", "tool", "caller", "nonce", "issuer", "signature")
_REQUIRED_HASHES = ("arguments_hash", "result_hash")


def verify_receipt(receipt: Any, public_key_hex: str | None = None) -> bool:
    """Verify a receipt's shape and Ed25519 signature. Never raises."""
    try:
        if not isinstance(receipt, dict):
            return False
        if receipt.get("type") != RECEIPT_TYPE:
            return False
        version = receipt.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version != RECEIPT_VERSION:
            return False
        for key in _REQUIRED_STRINGS:
            if not isinstance(receipt.get(key), str) or not receipt.get(key):
                return False
        for key in _REQUIRED_HASHES:
            if not _is_hex(receipt.get(key), 64):
                return False
        issued_at = receipt.get("issued_at")
        if not isinstance(issued_at, int) or isinstance(issued_at, bool) or issued_at < 0:
            return False
        issuer = receipt["issuer"].lower()
        if not _is_hex(issuer, 64):
            return False
        if public_key_hex is not None and issuer != str(public_key_hex).lower():
            return False
        signature = receipt["signature"]
        if not _is_hex(signature, 128):
            return False
        return ed25519_verify(issuer, receipt_signing_payload(receipt), signature)
    except Exception:
        return False


def _result_for_hash(result: Any) -> Any:
    """The tool result as signed: a receipt attached at `_meta.receipt` is transport.

    The receipt cannot cover itself, so when a caller verifies the result it
    received back from an MCP server, that one field is removed before hashing.
    Every other field (including the rest of `_meta`) stays covered.
    """
    if (
        isinstance(result, dict)
        and isinstance(result.get("_meta"), dict)
        and "receipt" in result["_meta"]
    ):
        meta = {key: value for key, value in result["_meta"].items() if key != "receipt"}
        stripped = {key: value for key, value in result.items() if key != "_meta"}
        if meta:
            stripped["_meta"] = meta
        return stripped
    return result


def verify_receipt_for_call(
    receipt: Any,
    arguments: Any,
    result: Any,
    public_key_hex: str | None = None,
) -> bool:
    """Verify a receipt and that it covers exactly this call's arguments/result."""
    if not verify_receipt(receipt, public_key_hex):
        return False
    try:
        return (
            receipt["arguments_hash"] == _sha256_hex(arguments)
            and receipt["result_hash"] == _sha256_hex(_result_for_hash(result))
        )
    except Exception:
        return False
