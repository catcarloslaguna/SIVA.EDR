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

import unittest
from datetime import datetime, timezone

from edr.correlation import EventCorrelator
from edr.eventlog import WindowsEventCollector
from edr.wevtapi import NativeEventLog


class EventLogTests(unittest.TestCase):
    def test_native_event_xml_preserves_required_fields(self):
        xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
        <Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID><Level>0</Level>
        <TimeCreated SystemTime="2026-10-19T12:00:00.0000000Z"/><EventRecordID>12345</EventRecordID>
        <Execution ProcessID="4" ThreadID="8"/><Channel>Security</Channel><Computer>PC-SIVA</Computer>
        <Security UserID="S-1-5-18"/></System><EventData><Data Name="NewProcessId">0x2bc</Data>
        <Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name="CommandLine">cmd.exe /c whoami</Data><Data Name="SubjectDomainName">SIVA</Data>
        <Data Name="SubjectUserName">analyst</Data></EventData></Event>"""
        collector = NativeEventLog(channels=[])
        event = collector.normalize_xml(xml)
        self.assertEqual(event["windows_event_id"], 4688)
        self.assertEqual(event["event_record_id"], 12345)
        self.assertEqual(event["provider"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual(event["channel"], "Security")
        self.assertEqual(event["computer"], "PC-SIVA")
        self.assertEqual(event["user_sid"], "S-1-5-18")
        self.assertEqual(event["pid"], 700)
        self.assertEqual(event["event_data"]["CommandLine"], "cmd.exe /c whoami")
        self.assertIn("<Event", event["event_xml"])

    def test_windows_event_is_normalized(self):
        collector = WindowsEventCollector()
        event = collector._normalize(
            "Security", 44, 4625, "2026-10-18T12:00:00+00:00",
            {"TargetUserName": "analyst", "TargetDomainName": "SIVA", "IpAddress": "10.0.0.20",
             "IpPort": "54421", "ProcessName": r"C:\Windows\System32\lsass.exe", "ProcessId": "0x2bc"},
            "authentication_failure", "Authentication", "medium",
        )
        self.assertEqual(event["username"], r"SIVA\analyst")
        self.assertEqual(event["remote_address"], "10.0.0.20:54421")
        self.assertEqual(event["pid"], 700)
        self.assertEqual(event["source"], "windows_event_log")

    def test_first_query_sets_checkpoint_without_replaying_history(self):
        collector = WindowsEventCollector()
        collector._query = lambda channel, ids: [(10, ids[0], "2026-10-18T12:00:00+00:00", {})]
        self.assertEqual(collector.collect(), [])
        collector._query = lambda channel, ids: [(11, ids[0], "2026-10-18T12:01:00+00:00", {})]
        self.assertTrue(collector.collect())

    def test_authentication_failures_are_correlated(self):
        correlator = EventCorrelator(failure_threshold=3, failure_window_seconds=300)
        event = {"event_type": "authentication_failure", "hostname": "PC-01",
                 "username": r"SIVA\analyst", "remote_address": "10.0.0.20",
                 "observed_at": datetime.now(timezone.utc).isoformat()}
        self.assertEqual(correlator.correlate(event), [])
        self.assertEqual(correlator.correlate(event), [])
        alerts = correlator.correlate(event)
        self.assertEqual(alerts[0]["rule_id"], "CORR-001")
        self.assertEqual(alerts[0]["mitre_technique"], "T1110")

    def test_psexec_is_correlated(self):
        alerts = EventCorrelator().correlate({"event_type": "process_start", "process_name": "PsExec64.exe"})
        self.assertEqual(alerts[0]["rule_id"], "CORR-002")


if __name__ == "__main__":
    unittest.main()
