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

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dashboard
from edr.identity import endpoint_identity
from edr.storage import Storage


class PolicySyncTests(unittest.TestCase):
    def test_offline_endpoint_can_be_retired_but_online_endpoint_is_protected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edr.db"
            with patch.dict(dashboard.config, {"database_path": path}):
                database = Storage(path)
                database.update_endpoint("PC-RETIRED", "192.168.1.50", "Version Original SIVA", "policy", "active", {}, endpoint_id="endpoint-retired")
                database.close()
                client = dashboard.app.test_client()
                with client.session_transaction() as session:
                    session["authenticated"] = True
                online = client.delete("/api/endpoints/endpoint-retired")
                self.assertEqual(online.status_code, 409)
                database = Storage(path)
                database.connection.execute("UPDATE endpoints SET last_seen='2020-01-01T00:00:00+00:00' WHERE endpoint_id='endpoint-retired'")
                database.connection.commit()
                database.close()
                retired = client.delete("/api/endpoints/endpoint-retired")
                self.assertEqual(retired.status_code, 200, retired.get_json())
                database = Storage(path)
                self.assertEqual(database.list_endpoints(), [])
                database.close()

    def test_each_agent_installation_keeps_a_distinct_persistent_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "agent-one"
            second = Path(directory) / "agent-two"
            first_identity = endpoint_identity(first)
            second_identity = endpoint_identity(second)
            self.assertNotEqual(first_identity, second_identity)
            self.assertEqual(endpoint_identity(first), first_identity)

    def test_endpoint_source_prefers_reported_ip_for_local_transport(self):
        with dashboard.app.test_request_context(environ_base={"REMOTE_ADDR": "127.0.0.1"}):
            self.assertEqual(dashboard.endpoint_source_address("192.168.1.25"), "192.168.1.25")

    def test_endpoint_source_prefers_observed_remote_ip(self):
        with dashboard.app.test_request_context(environ_base={"REMOTE_ADDR": "192.168.1.80"}):
            self.assertEqual(dashboard.endpoint_source_address("192.168.1.25"), "192.168.1.80")

    def test_publish_changes_version_and_endpoint_acknowledges_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edr.db"
            with patch.dict(dashboard.config, {"database_path": path}):
                database = Storage(path)
                database.close()
                client = dashboard.app.test_client()
                with client.session_transaction() as session:
                    session["authenticated"] = True
                summary = client.get("/api/summary")
                self.assertEqual(summary.status_code, 200)
                self.assertTrue({"timeline", "top_endpoints", "top_users", "top_processes", "event_types"}.issubset(summary.get_json()))
                initial = client.get("/api/policy/status").get_json()
                self.assertEqual(initial["revision"], 0)
                database = Storage(path)
                database.update_endpoint("pc-1", "192.0.2.10", "1.3.0", initial["version"], "active", {})
                database.close()
                self.assertEqual(client.get("/api/policy/status").get_json()["counts"]["updated"], 1)
                published = client.post("/api/policy/publish").get_json()
                self.assertEqual(published["revision"], 1)
                self.assertNotEqual(published["version"], initial["version"])
                self.assertEqual(client.get("/api/policy/status").get_json()["counts"]["pending"], 1)
                database = Storage(path)
                database.update_endpoint("pc-1", "192.0.2.10", "1.3.0", published["version"], "active", {})
                database.close()
                self.assertEqual(client.get("/api/policy/status").get_json()["counts"]["updated"], 1)

    def test_same_hostname_agents_are_kept_by_unique_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edr.db"
            database = Storage(path)
            database.update_endpoint("CLONE-PC", "192.168.1.21", "Version Original SIVA", "p1", "active", {}, endpoint_id="siva-one")
            database.update_endpoint("CLONE-PC", "192.168.1.22", "Version Original SIVA", "p1", "active", {}, endpoint_id="siva-two")
            endpoints = database.list_endpoints()
            database.close()
            self.assertEqual(len(endpoints), 2)
            self.assertEqual({row["endpoint_id"] for row in endpoints}, {"siva-one", "siva-two"})

    def test_targeted_rule_is_delivered_only_to_selected_endpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edr.db"
            with patch.dict(dashboard.config, {"database_path": path}):
                database = Storage(path)
                database.create_rule({
                    "rule_id": "USR-TARGET-001", "title": "Targeted block", "severity": "high",
                    "description": "Endpoint-specific test policy.", "event_type": "process_start",
                    "process_pattern": "nmap.exe", "command_pattern": "", "executable_pattern": "",
                    "username_pattern": "", "remote_ip_pattern": "", "match_mode": "all",
                    "block_enabled": 1, "enabled": 1, "target_endpoint": "PC-ONE",
                })
                database.close()
                selected = dashboard.policy_payload("pc-one")
                other = dashboard.policy_payload("pc-two")
                self.assertIn("USR-TARGET-001", {rule["rule_id"] for rule in selected["rules"]})
                self.assertNotIn("USR-TARGET-001", {rule["rule_id"] for rule in other["rules"]})
                self.assertNotEqual(selected["version"], other["version"])

    def test_selected_endpoint_action_is_delivered_and_acknowledged(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edr.db"
            with patch.dict(dashboard.config, {"database_path": path}), patch.object(dashboard, "INGEST_TOKEN", "token"):
                database = Storage(path)
                database.update_endpoint("PC-ONE", "192.168.1.20", "Version Original SIVA", "old", "active", {}, endpoint_id="endpoint-one")
                database.update_endpoint("PC-TWO", "192.168.1.21", "Version Original SIVA", "old", "active", {}, endpoint_id="endpoint-two")
                database.close()
                client = dashboard.app.test_client()
                with client.session_transaction() as session:
                    session["authenticated"] = True
                requested = client.post("/api/endpoints/action", json={"action": "isolate", "endpoint_ids": ["endpoint-one"]})
                self.assertEqual(requested.status_code, 202, requested.get_json())
                headers = {"X-EDR-Ingest-Token": "token"}
                selected = client.get("/api/agent/policy?hostname=PC-ONE&endpoint_id=endpoint-one", headers=headers).get_json()
                other = client.get("/api/agent/policy?hostname=PC-TWO&endpoint_id=endpoint-two", headers=headers).get_json()
                self.assertEqual(selected["endpoint_action"]["action"], "isolate")
                self.assertIsNone(other["endpoint_action"])
                acknowledgement = client.post("/api/agent/heartbeat", headers=headers, json={
                    "endpoint_id": "endpoint-one", "hostname": "PC-ONE", "agent_version": "Version Original SIVA",
                    "policy_version": selected["version"], "status": "active",
                    "endpoint_action_ack": {"request_id": selected["endpoint_action"]["request_id"],
                                            "status": "applied", "message": "Equipo aislado."},
                })
                self.assertEqual(acknowledgement.status_code, 201)
                status = client.get("/api/policy/status").get_json()
                endpoint = next(item for item in status["endpoints"] if item["endpoint_id"] == "endpoint-one")
                self.assertEqual(endpoint["endpoint_action"]["status"], "applied")
                self.assertTrue(endpoint["isolated"])
                self.assertEqual(endpoint["sync_status"], "isolated")
                refresh = client.post("/api/endpoints/action", json={"action": "refresh", "endpoint_ids": ["endpoint-one"]})
                self.assertEqual(refresh.status_code, 409)
                self.assertIn("aislado", refresh.get_json()["error"].lower())


if __name__ == "__main__":
    unittest.main()
