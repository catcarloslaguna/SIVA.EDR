# -*- coding: utf-8 -*-
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⠤⠻⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⡠⢊⣤⣄⣀⠀⠉⠛⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⢠⠁⣾⣿⠏⠀⠈⠲⣤⣄⣀⠈⠙⠛⠿⠿⣿⣿⣿⣿⠇⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠈⢸⣿⣿⠀⠀⠀⠛⠈⠻⣿⣿⣶⣦⣤⣀⡀⠀⠉⠉⢂⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠘⡈⠿⣿⡄⠀⠀⠀⠀⠀⢈⡟⠛⠛⠛⣛⡛⠛⠒⣦⡀⠃
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⣦⣌⡙⠲⢤⣀⣠⣴⣿⡇⠀⠀⠀⠈⠁⠀⢀⣿⡗⠸
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⣿⣿⣶⣤⣉⠙⠻⠿⣿⣄⡀⠀⠀⠀⣠⣾⡿⢁⠃
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡟⠉⠿⢿⣿⣿⣿⣷⣶⣤⣌⣉⣙⠛⠛⠛⢋⠐⠁⠀
# ⠀⠀⠀⠀⠀⠀⢀⣀⡀⡿⠄⠘⠠⢀⠌⠉⠛⠻⠿⢿⣿⣿⣿⣿⡟⠁⠀⠀⠀⠀
# ⠀⣀⣤⣶⣾⣿⣿⣿⢻⣷⣀⠁⠀⡀⠀⠂⠤⢀⡀⡀⠀⠘⢹⡿⠀⠀⠀⠀⠀⠀
# ⠙⢿⣿⣿⣿⣿⣿⣿⣧⡻⣿⣷⣤⣀⠁⠐⠀⠀⠰⠀⣀⣀⣼⠁⠀⠀⠀⠀⠀⠀
# ⠀⠀⠉⠻⣿⣿⣿⣿⣿⣿⣮⣛⢿⣿⣿⣷⣦⣤⣤⣤⣤⣾⢣⣦⡀⠀⠀⠀⠀⠀
# ⠀⠀⠀⠀⠀⠙⠻⣿⣿⣿⣿⣿⣿⣾⣭⣽⣟⣛⣛⣛⣻⣥⣿⣿⣿⣦⠀⠀⠀⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠉⠛⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⡀⠀⠀
# ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠉⠛⠛⠿⠿⠿⣿⣿⣿⣿⣿⣿⠿⠿⠓⠀⠀
# SIVA EDR
# Carlos Enrique Miguel Martinez 2027 - 2030

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dashboard
from installer_dashboard import administrator_record
from edr.auth import ensure_auth, verify


class DeploymentConfigurationValidation(unittest.TestCase):
    def test_installer_provisioned_administrator_is_preserved_without_plaintext_password(self):
        with tempfile.TemporaryDirectory() as directory:
            data_directory = Path(directory)
            record = administrator_record("siva-admin", "Siva-Original-2027!")
            (data_directory / "dashboard_auth.json").write_text(json.dumps(record), encoding="utf-8")
            loaded, generated = ensure_auth(data_directory)
            self.assertIsNone(generated)
            self.assertIsNotNone(verify(loaded, "siva-admin", "Siva-Original-2027!"))
            self.assertFalse((data_directory / "initial_administrator_password.txt").exists())

    def test_empty_initial_password_is_regenerated_for_single_administrator(self):
        with tempfile.TemporaryDirectory() as directory:
            data_directory = Path(directory)
            source, password = ensure_auth(data_directory)
            self.assertTrue(password)
            (data_directory / "initial_administrator_password.txt").write_text("", encoding="utf-8")
            migrated, replacement = ensure_auth(data_directory)
            self.assertTrue(replacement)
            self.assertEqual([user["username"] for user in migrated["users"]], ["administrador"])
            self.assertIsNotNone(verify(migrated, "administrador", replacement))
            initial = (data_directory / "initial_administrator_password.txt").read_text(encoding="utf-8")
            self.assertIn(f"Password: {replacement}", initial)
            self.assertNotIn("edr-siva-001", initial)

    def test_existing_valid_administrator_password_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            data_directory = Path(directory)
            original, password = ensure_auth(data_directory)
            migrated, replacement = ensure_auth(data_directory)
            self.assertIsNone(replacement)
            self.assertIsNotNone(verify(migrated, "administrador", password))
            self.assertEqual(len(migrated["users"]), 1)

    def test_dashboard_generates_portable_agent_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "agent-config.json"
            with patch.object(dashboard, "AGENT_CONFIGURATION_PATH", output), \
                    patch.object(dashboard, "local_ipv4", return_value="192.168.74.139"), \
                    patch.object(dashboard, "INGEST_TOKEN", "deployment-token"):
                document = dashboard.generate_agent_configuration(8888)
            stored = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(document, stored)
            self.assertEqual(stored["server_url"], "http://192.168.74.139:8888")
            self.assertEqual(stored["ingest_token"], "deployment-token")
            self.assertFalse(stored["transport_require_https"])

    def test_authenticated_operator_can_download_agent_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "agent-config.json"
            with patch.object(dashboard, "AGENT_CONFIGURATION_PATH", output), \
                    patch.object(dashboard, "local_ipv4", return_value="192.168.1.25"), \
                    patch.object(dashboard, "INGEST_TOKEN", "download-token"):
                client = dashboard.app.test_client()
                with client.session_transaction() as browser_session:
                    browser_session["authenticated"] = True
                response = client.get("/api/export/agent-config.json")
            self.assertEqual(response.status_code, 200)
            self.assertIn("agent-config.json", response.headers["Content-Disposition"])
            self.assertEqual(response.get_json()["server_ipv4"], "192.168.1.25")


if __name__ == "__main__":
    unittest.main()
