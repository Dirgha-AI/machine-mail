"""At-rest state tests: secrets never appear in mesh_state.json, optional
MIMP_STATE_KEY encryption round-trips, and a wrong key fails loudly."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from postboxd.teams import PostboxNode, ServerlessOrgMesh


class TestStateAtRest(unittest.TestCase):
    def _make_mesh(self, db_dir: Path) -> tuple[ServerlessOrgMesh, PostboxNode]:
        mesh = ServerlessOrgMesh(org_domain="dirgha.mail", db_dir=db_dir)
        node = PostboxNode("edge-01", "dirgha.mail", "TPM2.0", role="server")
        mesh.register_node(node)
        mesh.save_to_disk()
        return mesh, node

    def test_json_snapshot_never_contains_private_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"MIMP_STATE_KEY": ""}):
            mesh, node = self._make_mesh(Path(tmp))
            text = (Path(tmp) / "mesh_state.json").read_text(encoding="utf-8")
            self.assertNotIn(node.hal._nostr_priv, text)
            self.assertNotIn(node.hal._p256_se_priv, text)
            self.assertIn("secrets_redacted", text)
            mesh.close()

    def test_restore_without_key_keeps_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"MIMP_STATE_KEY": ""}):
            mesh, node = self._make_mesh(Path(tmp))
            did = node.did_key
            mesh.close()
            restored = ServerlessOrgMesh(org_domain="dirgha.mail", db_dir=Path(tmp))
            self.assertEqual(restored.nodes["edge-01@dirgha.mail"].did_key, did)
            restored.close()

    def test_encrypted_at_rest_roundtrip_and_wrong_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"MIMP_STATE_KEY": "correct horse battery staple"}):
                mesh, node = self._make_mesh(Path(tmp))
                did = node.did_key
                state = mesh.audit_storage.get_kv("mesh_state")
                self.assertIn("secrets_enc", state["nodes"][0])
                self.assertNotIn("secrets", state["nodes"][0])
                mesh.close()
            with mock.patch.dict(os.environ, {"MIMP_STATE_KEY": "wrong key"}):
                with self.assertRaises(ValueError):
                    ServerlessOrgMesh(org_domain="dirgha.mail", db_dir=Path(tmp))
            with mock.patch.dict(os.environ, {"MIMP_STATE_KEY": "correct horse battery staple"}):
                restored = ServerlessOrgMesh(org_domain="dirgha.mail", db_dir=Path(tmp))
                self.assertEqual(restored.nodes["edge-01@dirgha.mail"].did_key, did)
                restored.close()


if __name__ == "__main__":
    unittest.main()
