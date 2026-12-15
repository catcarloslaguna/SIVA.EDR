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

from __future__ import annotations

import re
import socket
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import PureWindowsPath

__title__ = "SIVA Windows Event Log Collector"

EVENT_SPECS = {
    "Security": {
        4624: ("authentication_success", "Authentication", "informational"),
        4625: ("authentication_failure", "Authentication", "medium"),
        4672: ("privilege_assigned", "Privilege", "medium"),
        4740: ("account_lockout", "Authentication", "high"),
    },
    "Microsoft-Windows-PowerShell/Operational": {
        4103: ("powershell_activity", "Execution", "medium"),
        4104: ("powershell_activity", "Execution", "medium"),
    },
    "Microsoft-Windows-Sysmon/Operational": {
        3: ("network_connect", "Network", "informational"),
        5: ("process_end", "Execution", "informational"),
        11: ("file_activity", "File", "informational"),
        12: ("registry_activity", "Persistence", "medium"),
        13: ("registry_activity", "Persistence", "medium"),
        14: ("registry_activity", "Persistence", "medium"),
        22: ("dns_query", "Network", "informational"),
    },
}


class WindowsEventCollector:
    def __init__(self, maximum_events: int = 120):
        self.hostname = socket.gethostname()
        self.maximum_events = max(10, min(int(maximum_events), 500))
        self.checkpoints = {}
        self.capabilities = {f"{channel} {event_id}": "unknown" for channel, specs in EVENT_SPECS.items() for event_id in specs}

    def _query(self, channel: str, event_ids: list[int]) -> list[tuple[int, int, str, dict]]:
        selector = " or ".join(f"EventID={event_id}" for event_id in event_ids)
        try:
            result = subprocess.run(
                ["wevtutil", "qe", channel, f"/q:*[System[({selector})]]", "/rd:true",
                 f"/c:{self.maximum_events}", "/f:xml"], capture_output=True, timeout=6, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            for event_id in event_ids:
                self.capabilities[f"{channel} {event_id}"] = "unavailable"
            return []
        status = "query_accessible" if result.returncode == 0 else "unavailable_or_denied"
        for event_id in event_ids:
            self.capabilities[f"{channel} {event_id}"] = status
        if result.returncode:
            return []
        raw = re.sub(r"<\?xml[^>]*\?>", "", result.stdout.decode("utf-8-sig", errors="replace"))
        try:
            root = ET.fromstring("<Events>" + raw + "</Events>")
        except ET.ParseError:
            return []
        rows = []
        for item in root:
            system = item.find("{*}System")
            if system is None:
                continue
            try:
                record_id = int(system.findtext("{*}EventRecordID", "0"))
                event_id = int(system.findtext("{*}EventID", "0"))
            except ValueError:
                continue
            created = system.find("{*}TimeCreated")
            timestamp = created.get("SystemTime", "") if created is not None else ""
            fields = {node.get("Name", ""): node.text or "" for node in item.findall(".//{*}EventData/{*}Data")}
            if not fields:
                fields = {f"param{index}": node.text or "" for index, node in enumerate(item.findall(".//{*}UserData//*"), 1) if node.text}
            rows.append((record_id, event_id, timestamp, fields))
        return rows

    def collect(self) -> list[dict]:
        events = []
        for channel, specs in EVENT_SPECS.items():
            rows = self._query(channel, list(specs))
            if not rows:
                continue
            newest = max(row[0] for row in rows)
            previous = self.checkpoints.get(channel)
            self.checkpoints[channel] = newest
            if previous is None:
                continue
            for record_id, event_id, timestamp, fields in reversed(rows):
                if record_id <= previous or event_id not in specs:
                    continue
                event_type, category, severity = specs[event_id]
                events.append(self._normalize(channel, record_id, event_id, timestamp, fields, event_type, category, severity))
        return events

    def _normalize(self, channel, record_id, event_id, timestamp, fields, event_type, category, severity):
        executable = fields.get("Image") or fields.get("ProcessName") or fields.get("NewProcessName") or ""
        process_name = PureWindowsPath(executable).name if executable else fields.get("ProcessName", "")
        username = fields.get("User") or fields.get("TargetUserName") or fields.get("SubjectUserName") or ""
        domain = fields.get("TargetDomainName") or fields.get("SubjectDomainName") or ""
        if domain and username and "\\" not in username:
            username = f"{domain}\\{username}"
        command = fields.get("CommandLine") or fields.get("ScriptBlockText") or fields.get("Payload") or fields.get("ContextInfo") or ""
        source_ip = fields.get("IpAddress") or fields.get("SourceIp") or fields.get("SourceIpAddress") or ""
        source_port = fields.get("IpPort") or fields.get("SourcePort") or ""
        destination_ip = fields.get("DestinationIp") or fields.get("DestinationIpAddress") or ""
        destination_port = fields.get("DestinationPort") or ""
        local_address = f"{source_ip}:{source_port}".strip(":")
        remote_address = f"{destination_ip}:{destination_port}".strip(":")
        if event_type.startswith("authentication") and source_ip:
            remote_address = local_address
            local_address = ""
        target = fields.get("TargetFilename") or fields.get("TargetObject") or fields.get("QueryName") or ""
        try:
            pid = int(fields.get("ProcessId") or fields.get("NewProcessId") or "0", 0)
        except ValueError:
            pid = 0
        try:
            parent_pid = int(fields.get("ParentProcessId") or "0", 0)
        except ValueError:
            parent_pid = 0
        observed_at = timestamp or datetime.now(timezone.utc).isoformat()
        return {
            "observed_at": observed_at, "event_type": event_type, "hostname": self.hostname,
            "pid": pid, "parent_pid": parent_pid, "process_name": process_name,
            "username": username, "executable": executable, "command_line": command,
            "local_address": local_address, "remote_address": remote_address,
            "source": "windows_event_log", "provider": channel, "category": category,
            "severity": severity, "event_record_id": record_id, "windows_event_id": event_id,
            "target": target, "logon_type": fields.get("LogonType", ""),
            "failure_reason": fields.get("FailureReason", ""), "raw_fields": fields,
        }
