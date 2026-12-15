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
import io
from pathlib import Path
from unittest.mock import patch

import dashboard
from edr.storage import Storage

__title__ = "SIVA Central Ingest Tests"


class IngestTests(unittest.TestCase):
    def setUp(self):
        self.remote_backup_patch = patch("dashboard.write_remote_log_backups", return_value=[])
        self.remote_backup_patch.start()

    def tearDown(self):
        self.remote_backup_patch.stop()

    def test_executive_report_contains_malware_hashes_and_quarantine(self):
        digest = "a" * 64

        def report_query(sql, parameters=()):
            if "SELECT (SELECT COUNT(*) FROM events)" in sql:
                return [{"events": 12, "alerts": 3, "endpoints": 1, "total_endpoints": 1, "blocked": 0}]
            return []

        with patch("dashboard.query", side_effect=report_query), \
                patch("dashboard.live_timeline", return_value=([], {"label": "60 minutos", "interval": "5 minutos"})), \
                patch("dashboard.hash_entries", return_value=[{
                    "sha256": digest, "comment": "Indicador de laboratorio", "source": "CDC",
                    "created_at": "2026-10-20T10:00:00+00:00", "updated_at": "2026-10-20T10:00:00+00:00",
                }]), \
                patch("dashboard.quarantine_rows", return_value=[{
                    "timestamp": "2026-10-20T10:01:00+00:00", "sha256": digest,
                    "original_path": r"C:\Users\demo\Downloads\sample.bin",
                    "quarantine_path": r"C:\EDR\quarantine\sample.bin.quarantine",
                    "exists": True, "size": 256, "endpoint_id": "endpoint-01",
                    "hostname": "LAB-01", "collector_address": "192.168.1.25", "last_seen": "",
                }]):
            client = dashboard.app.test_client()
            with client.session_transaction() as state:
                state["authenticated"] = True
            response = client.get("/api/export/executive-report.html")

        document = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Indicadores de malware SHA-256", document)
        self.assertIn(digest, document)
        self.assertIn("Archivos en cuarentena", document)
        self.assertIn("sample.bin", document)
        self.assertIn("LAB-01", document)

    def test_controlled_evtx_import_preserves_native_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            original_path = dashboard.config["database_path"]
            dashboard.config["database_path"] = Path(directory) / "central.db"
            imported = [{
                "event_id": "temporary", "observed_at": "2026-10-19T12:00:00+00:00",
                "event_type": "service_install", "hostname": "PC-EVTX", "provider": "Service Control Manager",
                "channel": "System", "windows_event_id": 7045, "event_record_id": 55,
                "computer": "PC-EVTX", "time_created": "2026-10-19T12:00:00+00:00",
                "level": "4", "user_sid": "S-1-5-18", "source": "evtx_import",
                "category": "Persistence", "severity": "high", "event_data": {"ServiceName": "SIVAValidation"},
            }]
            try:
                client = dashboard.app.test_client()
                with client.session_transaction() as state:
                    state["authenticated"] = True
                with patch("dashboard.NativeEventLog.query_evtx", return_value=imported):
                    response = client.post("/api/import/evtx", data={
                        "file": (io.BytesIO(b"ElfFile\x00" + b"0" * 64), "security.evtx"),
                        "event_id": "7045", "provider": "Service Control Manager", "limit": "50",
                    }, content_type="multipart/form-data")
                self.assertEqual(response.status_code, 201, response.get_json())
                self.assertEqual(response.get_json()["accepted"], 1)
                storage = Storage(dashboard.config["database_path"])
                saved = storage.connection.execute("SELECT channel,windows_event_id,user_sid FROM events").fetchone()
                self.assertEqual((saved["channel"], saved["windows_event_id"], saved["user_sid"]),
                                 ("System", 7045, "S-1-5-18"))
                storage.close()
            finally:
                dashboard.config["database_path"] = original_path

    def test_malware_hash_crud_and_policy_distribution(self):
        with tempfile.TemporaryDirectory() as directory:
            original_database = dashboard.config["database_path"]
            original_hash_file = dashboard.HASH_FILE
            dashboard.config["database_path"] = Path(directory) / "central.db"
            dashboard.HASH_FILE = Path(directory) / "malware_hashes.json"
            first_hash = "a" * 64
            second_hash = "b" * 64
            try:
                client = dashboard.app.test_client()
                with client.session_transaction() as state:
                    state["authenticated"] = True
                created = client.post("/api/malware-hashes", json={
                    "sha256": first_hash, "comment": "Confirmed sample", "source": "Lab",
                })
                self.assertEqual(created.status_code, 201, created.get_json())
                self.assertEqual(created.get_json()[0]["sha256"], first_hash)
                self.assertEqual(created.get_json()[0]["comment"], "Confirmed sample")
                self.assertIn(first_hash, dashboard.policy_payload()["malware_hashes"])
                updated = client.put(f"/api/malware-hashes/{first_hash}", json={
                    "sha256": second_hash, "comment": "Updated sample", "source": "SOC",
                })
                self.assertEqual(updated.status_code, 200, updated.get_json())
                self.assertEqual(updated.get_json()[0]["sha256"], second_hash)
                self.assertEqual(updated.get_json()[0]["comment"], "Updated sample")
                self.assertEqual(client.post("/api/malware-hashes", json={"sha256": "invalid"}).status_code, 400)
                deleted = client.delete(f"/api/malware-hashes/{second_hash}")
                self.assertEqual(deleted.status_code, 200)
                self.assertEqual(deleted.get_json(), [])
            finally:
                dashboard.config["database_path"] = original_database
                dashboard.HASH_FILE = original_hash_file

    def test_endpoint_risk_ranking_and_unfiltered_alert_priority(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "central.db"
            original_path = dashboard.config["database_path"]
            original_token = dashboard.INGEST_TOKEN
            dashboard.config["database_path"] = database_path
            dashboard.INGEST_TOKEN = "test-ingest-token"
            try:
                client = dashboard.app.test_client()
                headers = {"X-EDR-Ingest-Token": "test-ingest-token"}
                items = []
                for index, (hostname, severity) in enumerate((
                    ("endpoint-low", "low"),
                    ("endpoint-high", "high"),
                    ("endpoint-critical", "critical"),
                ), 1):
                    items.append({
                        "event": {"event_id": f"risk-{index}", "observed_at": f"2026-10-09T12:00:0{index}+00:00",
                                  "event_type": "process_start", "hostname": hostname, "process_name": "test.exe"},
                        "alerts": [{"rule_id": f"TEST-{index}", "severity": severity,
                                    "title": "Risk test", "reason": "Dashboard ordering test."}],
                    })
                self.assertEqual(client.post("/api/ingest", headers=headers, json={"items": items}).status_code, 201)
                with client.session_transaction() as state:
                    state["authenticated"] = True
                alerts = client.get("/api/alerts?limit=2").get_json()
                self.assertEqual([row["severity"] for row in alerts], ["critical", "high"])
                ranking = client.get("/api/endpoint-risk").get_json()
                self.assertEqual(ranking[0]["hostname"], "endpoint-critical")
                self.assertEqual(ranking[1]["hostname"], "endpoint-high")
                self.assertEqual(sum(row["total"] for row in ranking), 3)
            finally:
                dashboard.config["database_path"] = original_path
                dashboard.INGEST_TOKEN = original_token

    def test_installation_event_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            original_path = dashboard.config["database_path"]
            original_token = dashboard.INGEST_TOKEN
            dashboard.config["database_path"] = Path(directory) / "central.db"
            dashboard.INGEST_TOKEN = "test-ingest-token"
            try:
                client = dashboard.app.test_client()
                response = client.post("/api/ingest", headers={"X-EDR-Ingest-Token": "test-ingest-token"}, json={"items": [{
                    "event": {"event_id": "install-001", "observed_at": "2026-09-21T12:00:00+00:00",
                              "event_type": "software_install", "hostname": "endpoint-01", "process_name": "nmap.exe"},
                    "alerts": [{"rule_id": "PROC-023", "severity": "high", "title": "Nmap installation", "reason": "File appeared"}],
                }]})
                self.assertEqual(response.status_code, 201)
                self.assertEqual(response.get_json()["accepted"], 1)
            finally:
                dashboard.config["database_path"] = original_path
                dashboard.INGEST_TOKEN = original_token

    def test_security_log_summary_filters_and_json_export(self):
        with tempfile.TemporaryDirectory() as directory:
            original_path = dashboard.config["database_path"]
            original_token = dashboard.INGEST_TOKEN
            dashboard.config["database_path"] = Path(directory) / "central.db"
            dashboard.INGEST_TOKEN = "test-ingest-token"
            try:
                client = dashboard.app.test_client()
                response = client.post("/api/ingest", headers={"X-EDR-Ingest-Token": "test-ingest-token"}, json={"items": [{
                    "event": {"event_id": "auth-001", "observed_at": "2026-10-18T12:00:00+00:00",
                              "event_type": "authentication_failure", "hostname": "endpoint-01",
                              "username": r"SIVA\analyst", "source": "windows_event_log",
                              "provider": "Security", "category": "Authentication", "severity": "medium"},
                    "alerts": [],
                }]})
                self.assertEqual(response.status_code, 201, response.get_json())
                with client.session_transaction() as state:
                    state["authenticated"] = True
                summary = client.get("/api/log-summary?category=Authentication").get_json()
                self.assertEqual(summary["totals"]["total"], 1)
                self.assertEqual(summary["categories"][0]["label"], "Authentication")
                exported = client.get("/api/export/events.json?source=windows_event_log")
                self.assertEqual(exported.status_code, 200)
                self.assertEqual(exported.get_json()[0]["provider"], "Security")
            finally:
                dashboard.config["database_path"] = original_path
                dashboard.INGEST_TOKEN = original_token

    def test_context_menu_file_scan_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            original_path = dashboard.config["database_path"]
            original_token = dashboard.INGEST_TOKEN
            dashboard.config["database_path"] = Path(directory) / "central.db"
            dashboard.INGEST_TOKEN = "test-ingest-token"
            try:
                client = dashboard.app.test_client()
                response = client.post("/api/ingest", headers={"X-EDR-Ingest-Token": "test-ingest-token"}, json={"items": [{
                    "event": {"event_id": "scan-001", "observed_at": "2026-10-11T12:00:00+00:00",
                              "event_type": "file_scan", "hostname": "endpoint-01", "process_name": "sample.exe"},
                    "alerts": [],
                }]})
                self.assertEqual(response.status_code, 201)
                self.assertEqual(response.get_json()["accepted"], 1)
            finally:
                dashboard.config["database_path"] = original_path
                dashboard.INGEST_TOKEN = original_token

    def test_dashboard_lists_and_edits_builtin_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "central.db"
            original_path = dashboard.config["database_path"]
            dashboard.config["database_path"] = database_path
            try:
                client = dashboard.app.test_client()
                with client.session_transaction() as state:
                    state["authenticated"] = True
                listed = client.get("/api/rules")
                self.assertEqual(listed.status_code, 200)
                self.assertGreaterEqual(len(listed.get_json()), 50)
                builtin = next(rule for rule in listed.get_json() if rule["rule_id"] == "PROC-021")
                self.assertIsNone(builtin["id"])
                edited = {**builtin, "title": "Edited Nmap", "severity": "critical", "block_enabled": False}
                created = client.post("/api/rules", json=edited)
                self.assertEqual(created.status_code, 201, created.get_json())
                policy = dashboard.policy_payload()
                self.assertEqual(policy["rules"][0]["rule_id"], "PROC-021")
                self.assertEqual(policy["rules"][0]["title"], "Edited Nmap")
                edited["enabled"] = False
                updated = client.put(f"/api/rules/{created.get_json()['id']}", json=edited)
                self.assertEqual(updated.status_code, 200)
                self.assertEqual(dashboard.policy_payload()["rules"][0]["enabled"], 0)
            finally:
                dashboard.config["database_path"] = original_path

    def test_policy_distribution_and_heartbeat(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "central.db"
            original_path = dashboard.config["database_path"]
            original_token = dashboard.INGEST_TOKEN
            dashboard.config["database_path"] = database_path
            dashboard.INGEST_TOKEN = "test-ingest-token"
            storage = Storage(database_path)
            storage.create_rule({
                "rule_id": "USR-BLOCK", "title": "Block test", "severity": "high",
                "description": "Test", "event_type": "process_start", "process_pattern": "demo.exe",
                "command_pattern": "", "executable_pattern": "", "username_pattern": "",
                "remote_ip_pattern": "", "match_mode": "all", "block_enabled": 1, "enabled": 1,
            })
            storage.close()
            try:
                client = dashboard.app.test_client()
                headers = {"X-EDR-Ingest-Token": "test-ingest-token"}
                policy = client.get("/api/agent/policy", headers=headers)
                self.assertEqual(policy.status_code, 200)
                self.assertEqual(policy.get_json()["rules"][0]["block_enabled"], 1)
                heartbeat = client.post("/api/agent/heartbeat", headers=headers, json={
                    "hostname": "endpoint-01", "agent_version": "1.1.0", "policy_version": "test", "status": "active",
                    "endpoint_id": "endpoint-os-01", "os_name": "Windows 11 Pro", "os_edition": "Professional",
                    "os_version": "10.0.26100", "os_build": "26100", "os_architecture": "AMD64",
                    "domain_name": "SIVA", "active_user": "cmiguelm",
                    "quarantine_items": [{
                        "timestamp": "2026-10-11T12:30:00+00:00", "sha256": "a" * 64,
                        "original_path": r"C:\Users\demo\Downloads\sample.exe",
                        "quarantine_path": r"C:\EDR\quarantine\sample.exe.quarantine",
                        "exists": True, "size": 128,
                    }],
                })
                self.assertEqual(heartbeat.status_code, 201)
                storage = Storage(database_path)
                endpoint = storage.list_endpoints()[0]
                self.assertEqual(endpoint["hostname"], "endpoint-01")
                self.assertEqual(endpoint["os_name"], "Windows 11 Pro")
                self.assertEqual(endpoint["os_build"], "26100")
                self.assertEqual(endpoint["active_user"], "cmiguelm")
                self.assertEqual(len(storage.list_endpoint_os_history("endpoint-os-01")), 1)
                storage.close()
                with client.session_transaction() as state:
                    state["authenticated"] = True
                quarantine = client.get("/api/quarantine")
                self.assertEqual(quarantine.status_code, 200)
                self.assertEqual(quarantine.get_json()[0]["hostname"], "endpoint-01")
                self.assertEqual(quarantine.get_json()[0]["size"], 128)
                history = client.get("/api/endpoints/endpoint-os-01/os-history")
                self.assertEqual(history.status_code, 200)
                self.assertEqual(history.get_json()[0]["os_architecture"], "AMD64")
            finally:
                dashboard.config["database_path"] = original_path
                dashboard.INGEST_TOKEN = original_token

    def test_authenticated_ingest_and_deduplication(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "central.db"
            original_path = dashboard.config["database_path"]
            original_token = dashboard.INGEST_TOKEN
            dashboard.config["database_path"] = database_path
            dashboard.INGEST_TOKEN = "test-ingest-token"
            payload = {
                "items": [{
                    "event": {
                        "event_id": "remote-event-001",
                        "observed_at": "2026-09-15T12:00:00+00:00",
                        "event_type": "process_start",
                        "hostname": "endpoint-remote-01",
                        "pid": 200,
                        "process_name": "nmap.exe",
                        "command_line": "nmap -sV 192.0.2.10",
                    },
                    "alerts": [{
                        "rule_id": "PROC-021",
                        "severity": "high",
                        "title": "Nmap network scan activity",
                        "reason": "Remote test detection.",
                    }],
                }]
            }
            try:
                client = dashboard.app.test_client()
                self.assertEqual(client.post("/api/ingest", json=payload).status_code, 403)
                headers = {"X-EDR-Ingest-Token": "test-ingest-token"}
                first = client.post("/api/ingest", json=payload, headers=headers)
                second = client.post("/api/ingest", json=payload, headers=headers)
                self.assertEqual(first.status_code, 201)
                self.assertEqual(first.get_json()["accepted"], 1)
                self.assertEqual(second.get_json()["duplicates"], 1)
                storage = Storage(database_path)
                event = storage.connection.execute("SELECT * FROM events").fetchone()
                alert = storage.connection.execute("SELECT * FROM alerts").fetchone()
                self.assertEqual(event["hostname"], "endpoint-remote-01")
                self.assertEqual(event["collector_address"], "127.0.0.1")
                self.assertEqual(alert["rule_id"], "PROC-021")
                storage.close()
            finally:
                dashboard.config["database_path"] = original_path
                dashboard.INGEST_TOKEN = original_token


if __name__ == "__main__":
    unittest.main()
