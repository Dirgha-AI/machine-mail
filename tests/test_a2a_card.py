"""A2A Agent Card: v1.0 shape, conformance validation and the well-known endpoint."""
from __future__ import annotations

import copy
import json
import unittest
import urllib.error
import urllib.request

from postboxd.a2a_card import (
    AGENT_CARD_PATH,
    A2A_MEDIA_TYPE,
    build_inbox_agent_card,
    inbox_agent_skills,
    validate_agent_card,
)
from postboxd.bridges import LoopbackJMAPServer
from postboxd.teams import PostboxNode, ServerlessOrgMesh


class TestAgentCardConformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.card = build_inbox_agent_card("http://127.0.0.1:9999")

    def test_card_is_conformant(self) -> None:
        self.assertEqual(validate_agent_card(self.card), [])

    def test_required_fields_present(self) -> None:
        for key in ("name", "description", "version", "supportedInterfaces", "capabilities",
                    "defaultInputModes", "defaultOutputModes", "skills"):
            self.assertIn(key, self.card, key)
        self.assertIn("securitySchemes", self.card)
        self.assertIn("securityRequirements", self.card)
        interface = self.card["supportedInterfaces"][0]
        self.assertEqual(interface["url"], "http://127.0.0.1:9999/a2a/v1")
        self.assertEqual(interface["protocolBinding"], "JSONRPC")
        self.assertEqual(interface["protocolVersion"], "1.0")
        skill_ids = [s["id"] for s in self.card["skills"]]
        self.assertIn("mail-triage", skill_ids)
        self.assertIn("capability-gated-actions", skill_ids)
        self.assertEqual(len(skill_ids), len(set(skill_ids)))

    def test_validator_rejects_bad_cards(self) -> None:
        mutations = []
        for key in ("name", "description", "version", "supportedInterfaces", "capabilities",
                    "defaultInputModes", "defaultOutputModes", "skills"):
            broken = copy.deepcopy(self.card)
            broken.pop(key)
            mutations.append((f"missing {key}", broken))
        bad_cases = {
            "legacy url field": {"url": "https://old.example"},
            "legacy security field": {"security": []},
            "relative interface url": {"supportedInterfaces": [{"url": "/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]},
            "bad protocol version": {"supportedInterfaces": [{"url": "https://x.example", "protocolBinding": "JSONRPC", "protocolVersion": "one"}]},
            "capability not bool": {"capabilities": {"streaming": "yes"}},
            "unknown capability": {"capabilities": {"teleport": True}},
            "duplicate skill id": {"skills": [self.card["skills"][0], self.card["skills"][0]]},
            "skill without tags": {"skills": [{**self.card["skills"][0], "tags": []}]},
            "security scheme union": {"securitySchemes": {"ucan": {"httpAuthSecurityScheme": {}, "mtlsSecurityScheme": {}}}},
            "undeclared security scheme": {"securityRequirements": [{"schemes": {"nope": {"list": []}}}]},
            "bad provider": {"provider": {"organization": "X", "url": "not-a-url"}},
        }
        for label, patch in bad_cases.items():
            broken = copy.deepcopy(self.card)
            broken.update(patch)
            mutations.append((label, broken))
        for label, broken in mutations:
            self.assertTrue(validate_agent_card(broken), f"validator accepted {label}")
        for not_a_card in (None, [], "card", 42):
            self.assertTrue(validate_agent_card(not_a_card))

    def test_skills_are_descriptive(self) -> None:
        skills = inbox_agent_skills()
        self.assertGreaterEqual(len(skills), 3)
        for skill in skills:
            self.assertTrue(skill["id"])
            self.assertTrue(skill["name"])
            self.assertTrue(skill["description"])
            self.assertTrue(skill["tags"])


class TestAgentCardEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = ServerlessOrgMesh(org_domain="dirgha.mail")
        self.mesh.register_node(PostboxNode("salik-phone", "dirgha.mail", "AndroidStrongBox", role="admin"))
        self.server = LoopbackJMAPServer(self.mesh, "127.0.0.1", 0)
        self.host, self.port = self.server.start()
        self.base = f"http://{self.host}:{self.port}"

    def tearDown(self) -> None:
        self.server.stop()

    def test_served_at_well_known_path(self) -> None:
        with urllib.request.urlopen(self.base + AGENT_CARD_PATH, timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertTrue(response.headers["Content-Type"].startswith(A2A_MEDIA_TYPE))
            card = json.loads(response.read().decode("utf-8"))
        self.assertEqual(validate_agent_card(card), [])
        self.assertEqual(card["supportedInterfaces"][0]["url"], self.base + "/a2a/v1")
        self.assertEqual(card["name"], "Machine Mail Inbox")

    def test_legacy_agent_json_path_is_not_served(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.base + "/.well-known/agent.json", timeout=5)
        self.assertEqual(caught.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
