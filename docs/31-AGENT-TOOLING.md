# Agent tooling: scoped capabilities, A2A card, ACP bridge, receipts, injection guard

**Date:** 2026-12-19 · Companion to `24-INBOX.md` and `25-INBOX-AGENTS-AVATARS.md`

This document covers the agent-tooling surface added around the Inbox MCP
server. Everything is stdlib-only and offline: no new runtime dependencies.

| Module | Responsibility |
|---|---|
| `postboxd/tool_scopes.py` | UCAN-style tool scopes: issue, attenuate, verify, authorize |
| `inbox/mcp.py` | MCP server that enforces a tool scope per call and can attach receipts |
| `postboxd/a2a_card.py` | A2A v1.0 Agent Card builder + conformance validator |
| `postboxd/bridges.py` | Serves the card at `/.well-known/agent-card.json` |
| `postboxd/acp_bridge.py` | ACP v1 session handshake over an injectable transport |
| `postboxd/tool_receipts.py` | Canonical-JSON + Ed25519 receipts for tool invocations |
| `postboxd/ed25519.py` | Pure-Python RFC 8032 Ed25519 (not constant-time) |
| `postboxd/injection_guard.py` | Prompt-injection detector/guard for untrusted text |

## 1. Tool scopes (`postboxd/tool_scopes.py`)

A tool scope is a signed, expiring, attenuable capability token in the shape
of the UCAN engine already used by the firewall (`postboxd/firewall.py`,
BIP-340 over secp256k1 `did:key`). The tool layer adds a strict policy:

- **Tool-only:** every capability must be `{"with": "mcp://inbox", "can":
  ["tool:<name>", ...]}`. A wildcard resource (`*`) or wildcard intent (`*`) is
  refused even when the token is correctly signed by a trusted root.
- **Trusted root:** the proof chain must terminate at a DID the verifier
  trusts. With no trusted roots, nothing verifies.
- **Expiring:** `exp` is mandatory and enforced by the UCAN engine.
- **Attenuable, narrow-only:** a child token embeds its parent as an inline
  proof and is refused unless its scope is a subset of the parent's, its
  issuer is the parent's audience, and its expiry is `<=` the parent's.
- **Deny by default:** `authorize(token, tool, caller_did)` returns `False`
  for a missing, malformed, expired, forged, widened or cross-resource token,
  and for a token whose audience is not `caller_did` when that is supplied.

The MCP server takes an optional engine:

```python
engine = ToolScopeEngine({root_did})
token = engine.issue(root_did, root_seckey, agent_did, ["inbox_list_threads"], ttl_seconds=300)
server = InboxMCPServer(store, tool_scope=engine)
server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "inbox_list_threads", "arguments": {},
                          "_meta": {"ucan": token, "caller_did": agent_did}}})
```

With a scope engine configured, `tools/list` advertises only the tools the
presented token authorizes (none without a token) and a refused `tools/call`
returns an `isError` result without executing the tool or mutating the inbox.

## 2. A2A Agent Card (`postboxd/a2a_card.py`)

An Agent2Agent v1.0 `AgentCard` is served at the registered well-known URI:

```
GET /.well-known/agent-card.json     Content-Type: application/a2a+json
```

The card is spec-shaped: `name`, `description`, `supportedInterfaces`
(`url`, `protocolBinding`, `protocolVersion`), `provider`, `version`,
`documentationUrl`, `capabilities`, `securitySchemes`, `securityRequirements`,
`defaultInputModes`, `defaultOutputModes` and `skills` (each with `id`,
`name`, `description`, `tags`, examples and modes). Security is advertised as
HTTP Bearer carrying a UCAN tool scope.

`validate_agent_card(card)` is a dependency-free conformance check used by
the tests: required fields, JSON field names, URL absolutism, interface
version shape, capability keys, unique skill ids, the security-scheme union
and security-requirement references. The pre-v0.3 `/.well-known/agent.json`
path is intentionally not served. The card is discovery metadata only; it
grants no permission.

## 3. ACP bridge (`postboxd/acp_bridge.py`)

The agent side of ACP v1 over JSON-RPC 2.0, with the transport injected:

```python
class ACPTransport(Protocol):
    def receive(self) -> bytes | None: ...
    def send(self, payload: bytes) -> None: ...
```

`ACPBridge` implements `initialize` (integer protocol version, capabilities,
agent info), `session/new` (absolute `cwd`, session id), `session/prompt`
(content-block validation, `stopReason`, `session/update` notifications) and
the `session/cancel` notification (an in-flight turn ends with
`stopReason: "cancelled"`). State is enforced: requests before
`initialize`, unknown sessions and malformed prompts are JSON-RPC errors.

Bounds: messages over `max_message_bytes` (default 1 MiB) are rejected before
parsing, prompts are capped at 64 content blocks, sessions at
`max_sessions` (default 64), and each request is measured against
`request_timeout` with an injectable clock. `MemoryTransport` is provided for
tests and demos.

## 4. Signed tool receipts (`postboxd/tool_receipts.py`)

Every receipt is canonical JSON (sorted keys, compact separators, UTF-8)
signed with Ed25519 over all fields except `signature`:

```json
{"type": "mcp.tool.receipt", "version": 1, "tool": "inbox_stats",
 "caller": "did:key:z...", "arguments_hash": "<sha256>", "result_hash": "<sha256>",
 "issued_at": 1766000000, "nonce": "…", "issuer": "<ed25519 pubkey>", "signature": "…"}
```

`verify_receipt(receipt, public_key_hex)` checks the shape, the issuer match
and the signature; `verify_receipt_for_call(receipt, arguments, result)` also
recomputes both digests. Changing the tool name, caller, digests, timestamp,
nonce, issuer or signature fails verification, as does adding an unsigned
field or re-signing with another key. When an `InboxMCPServer` has a
`ReceiptIssuer`, each executed call gets `result._meta.receipt`; the receipt
covers the result before that field is attached. A receipt is an attestation
that a key signed a statement about a call, not proof that the call's output
is correct.

## 5. Prompt-injection guard (`postboxd/injection_guard.py`)

`scan_text(value)` returns a `GuardResult(blocked, categories, evidence)`
and never raises; `guard_text` raises `PromptInjectionBlocked` instead.
Detection normalizes first -- NFKC, zero-width/bidi removal, homoglyph
folding, HTML unescaping -- then applies rules for instruction overrides,
role hijacks, system-prompt/secret exfiltration, injected tool calls,
markdown/HTML payloads, delimiter spoofing and authority spoofing. HTML
comments, CSS-hidden and `hidden`/`aria-hidden` regions are checked for
action words. Bounded base64, hex-escape, percent-encoded and data-URI
payloads are decoded and rescanned (depth 2, 20k chars). When obfuscation was
needed for a match, `unicode_obfuscation` is reported alongside it.

The corpus at `tests/fixtures/prompt_injection_corpus.json` has 114 cases
across email bodies, tool output, markdown/HTML, hidden text, unicode tricks
(zero-width, bidi, homoglyphs, tag characters), base64/hex/percent encodings
and nested payloads. All 114 must be blocked, benign controls must pass, and
the scanner is fuzzed with random unicode, mutated corpus entries and
structured junk.

## 6. Verification

```bash
python3 -m unittest discover -s tests -p "test_tool_scopes.py"
python3 -m unittest discover -s tests -p "test_a2a_card.py"
python3 -m unittest discover -s tests -p "test_acp_bridge.py"
python3 -m unittest discover -s tests -p "test_tool_receipts.py"
python3 -m unittest discover -s tests -p "test_injection_guard.py"
python3 -m unittest discover -s tests -p "test_ed25519.py"
```

## 7. Honest limits

- The Ed25519 and secp256k1 code is pure Python and **not constant-time**.
- The A2A card describes the agent; there is no A2A task server behind it.
- The ACP bridge is protocol plumbing only -- it does not run a model.
- Tool scopes are bearer capabilities: whoever holds the token can use it
  unless the transport also supplies and checks `caller_did`.
- The injection guard is a heuristic layer, not a sandbox. It raises the cost
  of prompt injection and feeds the firewall, but it cannot prove text safe;
  untrusted content still belongs in the fenced display plane.
- Receipts attest to a signed statement, not to the correctness of the tool
  output.
