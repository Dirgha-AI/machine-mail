"""UCAN-style capability scopes for MCP / agent tool calls.

A tool scope is a signed, expiring, attenuable capability token that grants a
specific agent (the token audience) the right to invoke a named set of tools on
one MCP resource. It reuses the BIP-340 + did:key UCAN engine in
`postboxd.firewall`; this module adds the tool-call policy on top:

* every capability must name this MCP resource exactly (no ``*`` resource),
* every capability must be a ``tool:<name>`` intent (no ``*`` intent),
* the token must chain to a trusted root issuer,
* the caller (audience) is checked when known,
* expiry and proof-chain bounds are enforced by the UCAN engine.

Attenuation can only narrow: a child token is rejected unless its scope is a
subset of its parent's, and its expiry never exceeds the parent's. There is no
path from a narrow token to a wider one, by re-signing or by editing.

`ToolScopeEngine.authorize()` is deny-by-default: a missing, malformed,
expired, forged, widened or cross-resource token all return False.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from .firewall import UCANEngine

TOOL_RESOURCE = "mcp://inbox"
TOOL_INTENT_PREFIX = "tool:"
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _tool_intent(tool_name: str) -> str:
    if not isinstance(tool_name, str) or not _TOOL_NAME_RE.match(tool_name):
        raise ValueError(f"invalid tool name: {tool_name!r}")
    return TOOL_INTENT_PREFIX + tool_name


def _intent_tool(intent: str) -> str | None:
    if not isinstance(intent, str) or not intent.startswith(TOOL_INTENT_PREFIX):
        return None
    name = intent[len(TOOL_INTENT_PREFIX):]
    if not _TOOL_NAME_RE.match(name):
        return None
    return name


class ToolScopeEngine:
    """Issues, attenuates, verifies and enforces tool-call capability tokens."""

    def __init__(self, trusted_root_dids: Iterable[str], resource: str = TOOL_RESOURCE) -> None:
        self.trusted_root_dids = {d for d in trusted_root_dids if isinstance(d, str) and d}
        self.resource = resource

    # -- issuance ----------------------------------------------------------
    def issue(
        self,
        issuer_did: str,
        issuer_seckey_hex: str,
        audience_did: str,
        tools: list[str],
        ttl_seconds: int = 300,
    ) -> dict[str, Any]:
        """Issue a signed root tool scope. Fails closed on an empty tool list."""
        if not tools:
            raise ValueError("a tool scope must grant at least one tool")
        intents = [_tool_intent(t) for t in tools]
        if len(set(intents)) != len(intents):
            raise ValueError("duplicate tool in scope")
        return UCANEngine.issue(
            issuer_did=issuer_did,
            audience_did=audience_did,
            resource_did=self.resource,
            allowed_intents=intents,
            ttl_seconds=ttl_seconds,
            issuer_seckey_hex=issuer_seckey_hex,
        )

    def attenuate(
        self,
        parent_token: dict[str, Any],
        issuer_seckey_hex: str,
        audience_did: str,
        tools: list[str],
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        """Delegate a strict subset of `parent_token` to another audience.

        Raises ValueError when the parent is invalid/expired, when the signing
        key is not the parent's audience, or when `tools` would widen it.
        """
        if not tools:
            raise ValueError("a tool scope must grant at least one tool")
        intents = [_tool_intent(t) for t in tools]
        return UCANEngine.attenuate(
            parent_token=parent_token,
            issuer_seckey_hex=issuer_seckey_hex,
            audience_did=audience_did,
            resource_did=self.resource,
            allowed_intents=intents,
            ttl_seconds=ttl_seconds,
        )

    # -- verification ------------------------------------------------------
    def verify(self, token: Any, caller_did: str | None = None) -> bool:
        """True only for a valid, unexpired, trusted-root, tool-only token."""
        if not isinstance(token, dict) or not self.trusted_root_dids:
            return False
        if not UCANEngine.verify_signature(token, self.trusted_root_dids):
            return False
        payload = token.get("payload")
        if not isinstance(payload, dict):
            return False
        if caller_did is not None and payload.get("aud") != caller_did:
            return False
        att = payload.get("att")
        if not isinstance(att, list) or not att:
            return False
        for cap in att:
            if not isinstance(cap, dict):
                return False
            if cap.get("with") != self.resource:
                return False
            cans = cap.get("can")
            if not isinstance(cans, list) or not cans:
                return False
            for intent in cans:
                if _intent_tool(intent) is None:
                    return False
        return True

    def authorize(self, token: Any, tool_name: str, caller_did: str | None = None) -> bool:
        """Authorize one tool call. Deny by default."""
        if not isinstance(tool_name, str) or _intent_tool(TOOL_INTENT_PREFIX + tool_name) is None:
            return False
        if not self.verify(token, caller_did):
            return False
        wanted = TOOL_INTENT_PREFIX + tool_name
        for cap in token["payload"]["att"]:
            if cap.get("with") == self.resource and wanted in cap.get("can", []):
                return True
        return False

    def allowed_tools(self, token: Any, caller_did: str | None = None) -> list[str]:
        """Sorted tool names the token authorizes (empty when invalid)."""
        if not self.verify(token, caller_did):
            return []
        names: set[str] = set()
        for cap in token["payload"]["att"]:
            for intent in cap.get("can", []):
                name = _intent_tool(intent)
                if name is not None:
                    names.add(name)
        return sorted(names)
