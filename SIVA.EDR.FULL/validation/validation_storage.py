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

from edr.storage import Storage

__title__ = "SIVA Storage Tests"


class StorageTests(unittest.TestCase):
    def test_event_and_alert_identity_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = Storage(Path(directory) / "test.db")
            event = {
                "observed_at": "2026-09-13T00:00:00+00:00",
                "event_type": "process_start",
                "hostname": "endpoint-01",
                "pid": 100,
                "process_name": "demo.exe",
                "username": "domain\\analyst",
                "command_line": "demo.exe --test",
                "local_address": "10.0.0.10:50000",
                "remote_address": "10.0.0.20:443",
                "event_id": "event-001",
                "collector_address": "192.168.1.25",
            }
            alert = {
                "severity": "medium",
                "rule_id": "TEST-001",
                "title": "Test alert",
                "reason": "Test reason",
            }
            storage.add_event(event, [alert])
            saved_event = storage.connection.execute("SELECT * FROM events").fetchone()
            saved_alert = storage.connection.execute("SELECT * FROM alerts").fetchone()
            self.assertEqual(saved_event["username"], "domain\\analyst")
            self.assertEqual(saved_event["remote_address"], "10.0.0.20:443")
            self.assertEqual(saved_event["collector_address"], "192.168.1.25")
            self.assertEqual(saved_alert["command_line"], "demo.exe --test")
            self.assertFalse(storage.add_event(event, [alert]))
            storage.close()

    def test_outbound_queue_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = Storage(Path(directory) / "test.db")
            event = {
                "event_id": "queue-event-001",
                "observed_at": "2026-09-13T00:00:00+00:00",
                "event_type": "process_start",
                "hostname": "endpoint-02",
                "process_name": "demo.exe",
            }
            alerts = [{"severity": "high", "rule_id": "TEST-002", "title": "Queued", "reason": "Queue test"}]
            storage.enqueue_upload(event, alerts)
            queued = storage.pending_uploads(10)
            self.assertEqual(len(queued), 1)
            self.assertEqual(queued[0]["payload"]["event"]["event_id"], "queue-event-001")
            storage.mark_uploads_failed([queued[0]["id"]], "offline")
            row = storage.connection.execute("SELECT attempts,last_error FROM outbound_queue").fetchone()
            self.assertEqual(row["attempts"], 1)
            self.assertEqual(row["last_error"], "offline")
            storage.mark_uploads_sent([queued[0]["id"]])
            self.assertEqual(storage.pending_uploads(10), [])
            storage.close()

    def test_normalized_security_telemetry_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = Storage(Path(directory) / "test.db")
            event = {
                "event_id": "security-event-001",
                "observed_at": "2026-10-18T12:00:00+00:00",
                "event_type": "authentication_failure",
                "hostname": "endpoint-03",
                "pid": 700,
                "parent_pid": 4,
                "process_name": "lsass.exe",
                "executable": r"C:\Windows\System32\lsass.exe",
                "username": r"SIVA\analyst",
                "remote_address": "10.0.0.20:54421",
                "source": "windows_event_log",
                "provider": "Security",
                "category": "Authentication",
                "severity": "medium",
                "event_record_id": 44,
            }
            self.assertTrue(storage.add_event(event, []))
            saved = storage.connection.execute("SELECT * FROM events WHERE event_id=?", (event["event_id"],)).fetchone()
            self.assertEqual(saved["parent_pid"], 4)
            self.assertEqual(saved["category"], "Authentication")
            self.assertEqual(saved["provider"], "Security")
            self.assertEqual(saved["event_record_id"], "44")
            storage.close()

    def test_custom_rule_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = Storage(Path(directory) / "test.db")
            rule = {
                "rule_id": "USR-001",
                "title": "Custom rule",
                "severity": "medium",
                "description": "Test rule",
                "event_type": "process_start",
                "process_pattern": "demo.exe",
                "command_pattern": "",
                "executable_pattern": "",
                "username_pattern": "",
                "remote_ip_pattern": "",
                "match_mode": "all",
                "block_enabled": 1,
                "enabled": 1,
            }
            created = storage.create_rule(rule)
            self.assertEqual(len(storage.list_rules(enabled_only=True)), 1)
            self.assertEqual(created["block_enabled"], 1)
            rule["enabled"] = 0
            updated = storage.update_rule(created["id"], rule)
            self.assertEqual(updated["enabled"], 0)
            self.assertEqual(storage.list_rules(enabled_only=True), [])
            self.assertTrue(storage.delete_rule(created["id"]))
            storage.close()


if __name__ == "__main__":
    unittest.main()
