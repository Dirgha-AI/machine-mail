"""UCAN-style tool scopes: attenuation, expiry, deny-by-default, escalation attempts.

Every test that expects a token to be refused asserts the same thing the
authorizer does: no execution. The MCP integration tests call the real
InboxMCPServer and check that a refused tool left the inbox unchanged.
"""
from __future__ import annotations

import copy
import json
import secrets
import unittest

from inbox.mcp import InboxMCPServer
from inbox.store import InboxStore
from postboxd.crypto_hal import secp256k1_did_key
from postboxd.firewall import UCANEngine
from postboxd.tool_receipts import ReceiptIssuer, verify_receipt, verify_receipt_for_call
from postboxd.tool_scopes import TOOL_RESOURCE, ToolScopeEngine


def _keypair() -> tuple[str, str]:
    seckey = secrets.token_hex(32)
    return seckey, secp256k1_did_key(seckey)


class TestToolScopes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root_sk, cls.root_did = _keypair()
        cls.agent_sk, cls.agent_did = _keypair()
        cls.device_sk, cls.device_did = _keypair()
        cls.stranger_sk, cls.stranger_did = _keypair()

    def setUp(self) -> None:
        self.engine = ToolScopeEngine({self.root_did})
        self.token = self.engine.issue(
            self.root_did,
            self.root_sk,
            self.agent_did,
            ["inbox_list_threads", "inbox_get_thread"],
        )

    # -- happy path --------------------------------------------------------
    def test_valid_scope_authorizes_only_granted_tools(self) -> None:
        self.assertTrue(self.engine.verify(self.token))
        self.assertTrue(self.engine.authorize(self.token, "inbox_list_threads"))
        self.assertTrue(self.engine.authorize(self.token, "inbox_get_thread", self.agent_did))
        self.assertFalse(self.engine.authorize(self.token, "inbox_act"))
        self.assertFalse(self.engine.authorize(self.token, "inbox_withdraw"))
        self.assertFalse(self.engine.authorize(self.token, ""))
        self.assertEqual(
            self.engine.allowed_tools(self.token), ["inbox_get_thread", "inbox_list_threads"]
        )

    # -- deny by default ---------------------------------------------------
    def test_deny_by_default(self) -> None:
        self.assertFalse(self.engine.authorize(None, "inbox_list_threads"))
        self.assertFalse(self.engine.authorize({}, "inbox_list_threads"))
        self.assertFalse(self.engine.authorize("not-a-token", "inbox_list_threads"))
        self.assertEqual(self.engine.allowed_tools(None), [])
        # No trusted root means nothing verifies, even a signature-valid token.
        self.assertFalse(ToolScopeEngine(set()).verify(self.token))
        # A token for another agent is refused when the caller is checked.
        self.assertFalse(self.engine.authorize(self.token, "inbox_list_threads", self.device_did))

    def test_expired_token_denied(self) -> None:
        expired = self.engine.issue(self.root_did, self.root_sk, self.agent_did, ["inbox_stats"], ttl_seconds=-5)
        self.assertFalse(self.engine.verify(expired))
        self.assertFalse(self.engine.authorize(expired, "inbox_stats"))

    def test_unsigned_token_denied(self) -> None:
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            unsigned = UCANEngine.issue(self.root_did, self.agent_did, TOOL_RESOURCE, ["tool:inbox_stats"])
        self.assertEqual(unsigned["sig_mode"], "unsigned")
        self.assertFalse(self.engine.verify(unsigned))
        self.assertFalse(self.engine.authorize(unsigned, "inbox_stats"))

    # -- escalation attempts ----------------------------------------------
    def test_tampered_scope_denied(self) -> None:
        widened = copy.deepcopy(self.token)
        widened["payload"]["att"][0]["can"].append("inbox_withdraw")
        self.assertFalse(self.engine.verify(widened))
        self.assertFalse(self.engine.authorize(widened, "inbox_withdraw"))

        wildcard = copy.deepcopy(self.token)
        wildcard["payload"]["att"][0]["can"] = ["*"]
        self.assertFalse(self.engine.verify(wildcard))

        cross_resource = copy.deepcopy(self.token)
        cross_resource["payload"]["att"][0]["with"] = "*"
        self.assertFalse(self.engine.verify(cross_resource))

        extended = copy.deepcopy(self.token)
        extended["payload"]["exp"] += 3600
        self.assertFalse(self.engine.verify(extended))

        reassigned = copy.deepcopy(self.token)
        reassigned["payload"]["aud"] = self.stranger_did
        self.assertFalse(self.engine.verify(reassigned))

    def test_signed_but_wildcard_or_cross_resource_token_denied(self) -> None:
        # Even a correctly signed token from the trusted root is refused when
        # it uses a wildcard intent or resource: tool scopes are always narrow.
        wildcard_intent = UCANEngine.issue(
            self.root_did, self.agent_did, TOOL_RESOURCE, ["*"], issuer_seckey_hex=self.root_sk
        )
        self.assertTrue(UCANEngine.verify_signature(wildcard_intent, {self.root_did}))
        self.assertFalse(self.engine.verify(wildcard_intent))

        wildcard_resource = UCANEngine.issue(
            self.root_did, self.agent_did, "*", ["tool:inbox_act"], issuer_seckey_hex=self.root_sk
        )
        self.assertTrue(UCANEngine.verify_signature(wildcard_resource, {self.root_did}))
        self.assertFalse(self.engine.verify(wildcard_resource))

        other_resource = UCANEngine.issue(
            self.root_did, self.agent_did, "mcp://other", ["tool:inbox_act"], issuer_seckey_hex=self.root_sk
        )
        self.assertFalse(self.engine.verify(other_resource))

    def test_forged_token_denied(self) -> None:
        forged = copy.deepcopy(self.token)
        forged["payload"]["iss"] = self.stranger_did
        self.assertFalse(self.engine.verify(forged))
        # A stranger-issued token chaining to a root the verifier does not trust.
        stranger_root = ToolScopeEngine({self.stranger_did}).issue(
            self.stranger_did, self.stranger_sk, self.agent_did, ["inbox_withdraw"]
        )
        self.assertFalse(self.engine.verify(stranger_root))

    # -- attenuation -------------------------------------------------------
    def test_attenuation_narrows_and_cannot_widen(self) -> None:
        child = self.engine.attenuate(self.token, self.agent_sk, self.device_did, ["inbox_list_threads"])
        self.assertTrue(self.engine.verify(child, self.device_did))
        self.assertTrue(self.engine.authorize(child, "inbox_list_threads", self.device_did))
        self.assertFalse(self.engine.authorize(child, "inbox_get_thread", self.device_did))
        # The child cannot be used by the parent's audience.
        self.assertFalse(self.engine.authorize(child, "inbox_list_threads", self.agent_did))

        with self.assertRaises(ValueError):
            self.engine.attenuate(
                self.token, self.agent_sk, self.device_did, ["inbox_list_threads", "inbox_withdraw"]
            )
        with self.assertRaises(ValueError):
            self.engine.attenuate(self.token, self.agent_sk, self.device_did, ["*"])
        # Only the parent's audience may attenuate it.
        with self.assertRaises(ValueError):
            self.engine.attenuate(self.token, self.root_sk, self.device_did, ["inbox_list_threads"])
        # Expiry never exceeds the parent's.
        long_child = self.engine.attenuate(
            self.token, self.agent_sk, self.device_did, ["inbox_list_threads"], ttl_seconds=10**6
        )
        self.assertLessEqual(long_child["payload"]["exp"], self.token["payload"]["exp"])

    def test_attenuated_child_tamper_denied(self) -> None:
        child = self.engine.attenuate(self.token, self.agent_sk, self.device_did, ["inbox_list_threads"])
        widened = copy.deepcopy(child)
        widened["payload"]["att"][0]["can"].append("inbox_withdraw")
        self.assertFalse(self.engine.verify(widened))
        orphan = copy.deepcopy(child)
        orphan.pop("proofs")
        self.assertFalse(self.engine.verify(orphan))
        swapped = copy.deepcopy(child)
        swapped["proofs"] = []
        self.assertFalse(self.engine.verify(swapped))
        # A grandchild stays within the child, never the root.
        grandchild = self.engine.attenuate(child, self.device_sk, self.stranger_did, ["inbox_list_threads"])
        self.assertTrue(self.engine.verify(grandchild, self.stranger_did))
        self.assertFalse(self.engine.authorize(grandchild, "inbox_get_thread", self.stranger_did))

    # -- MCP integration ---------------------------------------------------
    def _call(self, server: InboxMCPServer, name: str, args: dict | None = None, meta: dict | None = None) -> dict:
        params: dict = {"name": name, "arguments": args or {}}
        if meta is not None:
            params["_meta"] = meta
        response = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        result = response["result"]
        return {"isError": result["isError"], "payload": json.loads(result["content"][0]["text"]), "result": result}

    def test_mcp_deny_by_default_and_no_side_effect(self) -> None:
        store = InboxStore()
        server = InboxMCPServer(store, tool_scope=self.engine)
        before = {t["id"]: t["task_state"] for t in store.state()["threads"]}

        no_token = self._call(server, "inbox_act", {"thread_id": "th-002", "action": "approve"})
        self.assertTrue(no_token["isError"])
        self.assertEqual(no_token["payload"]["reason"], "missing-token")

        narrow = self.engine.issue(self.root_did, self.root_sk, self.agent_did, ["inbox_list_threads"])
        refused = self._call(
            server, "inbox_act", {"thread_id": "th-002", "action": "approve"},
            {"ucan": narrow, "caller_did": self.agent_did},
        )
        self.assertTrue(refused["isError"])
        self.assertEqual(refused["payload"]["reason"], "invalid-or-insufficient-scope")
        after = {t["id"]: t["task_state"] for t in store.state()["threads"]}
        self.assertEqual(before, after, "a refused tool call must not mutate the inbox")

        # The same token can still call what it does grant.
        allowed = self._call(server, "inbox_list_threads", {}, {"ucan": narrow, "caller_did": self.agent_did})
        self.assertFalse(allowed["isError"])

    def test_mcp_tools_list_is_filtered_by_scope(self) -> None:
        server = InboxMCPServer(InboxStore(), tool_scope=self.engine)
        empty = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(empty["result"]["tools"], [])
        listed = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/list",
            "params": {"_meta": {"ucan": self.token, "caller_did": self.agent_did}},
        })
        self.assertEqual(
            [t["name"] for t in listed["result"]["tools"]],
            ["inbox_list_threads", "inbox_get_thread"],
        )

    def test_mcp_tool_fuzz_never_crashes(self) -> None:
        """Hostile, wrong-typed tool arguments must return an error result, never raise."""
        import random

        from inbox.mcp import TOOLS

        rng = random.Random(99)
        issuer = ReceiptIssuer()
        server = InboxMCPServer(InboxStore(), tool_scope=self.engine, receipt_issuer=issuer)
        token = self.engine.issue(
            self.root_did, self.root_sk, self.agent_did, [t["name"] for t in TOOLS], ttl_seconds=600
        )
        keys = [
            "thread_id", "action", "limit", "filter", "query", "amount_sats", "avatar_id",
            "budget_sats", "sats", "data_b64", "filename", "hash", "rumor", "recipient",
            "sender", "rail", "base_price_sats", "thread_ids", "max_legs", "auction", "slots",
        ]
        values = [None, 0, -1, 2**70, "x", "", [], {}, True, False, "th-002", "approve",
                  ["th-002"], {"nested": [1]}]
        for _ in range(60):
            tool = rng.choice([t["name"] for t in TOOLS])
            arguments = {key: rng.choice(values) for key in rng.sample(keys, rng.randrange(0, 5))}
            response = server.handle({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": arguments,
                    "_meta": {"ucan": token, "caller_did": self.agent_did},
                },
            })
            self.assertIsInstance(response, dict)
            self.assertIn("result", response)

    def test_mcp_receipts_verify_and_tamper(self) -> None:
        issuer = ReceiptIssuer()
        server = InboxMCPServer(InboxStore(), tool_scope=self.engine, receipt_issuer=issuer)
        scope = self.engine.issue(self.root_did, self.root_sk, self.agent_did, ["inbox_stats"])
        response = self._call(server, "inbox_stats", {}, {"ucan": scope, "caller_did": self.agent_did})
        self.assertFalse(response["isError"])
        receipt = response["result"]["_meta"]["receipt"]
        self.assertEqual(receipt["tool"], "inbox_stats")
        self.assertEqual(receipt["caller"], self.agent_did)
        self.assertTrue(verify_receipt(receipt, issuer.public_key_hex))
        self.assertTrue(verify_receipt_for_call(receipt, {}, response["result"]))
        self.assertFalse(verify_receipt_for_call(receipt, {"other": 1}, response["result"]))
        tampered = copy.deepcopy(receipt)
        tampered["tool"] = "inbox_withdraw"
        self.assertFalse(verify_receipt(tampered, issuer.public_key_hex))


if __name__ == "__main__":
    unittest.main()
