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

import hashlib
import os
import re
import socket
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

import psutil

from edr.wevtapi import DEFAULT_CHANNELS, NativeEventLog

__title__ = "SIVA Collector"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def local_ipv4() -> str:
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
        probe.close()
        if address and not address.startswith("127."):
            return address
    except OSError:
        pass
    try:
        addresses = socket.gethostbyname_ex(socket.gethostname())[2]
        return next((address for address in addresses if not address.startswith("127.")), "127.0.0.1")
    except OSError:
        return "127.0.0.1"


def sha256_file(path: str, max_bytes: int) -> str | None:
    try:
        target = Path(path)
        if not target.is_file() or target.stat().st_size > max_bytes:
            return None
        digest = hashlib.sha256()
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError):
        return None


class Collector:
    def __init__(self, hash_max_bytes: int, event_log_max_per_channel: int = 120,
                 event_log_channels=None, event_log_bookmark_path="data/eventlog-bookmarks.json",
                 event_log_max_xml_chars: int = 131072):
        self.hostname = socket.gethostname()
        self.agent_address = local_ipv4()
        self.hash_max_bytes = hash_max_bytes
        self.known_processes = set(psutil.pids())
        self.process_cache = {}
        self.known_connections = set()
        self.last_event_records = {}
        program_roots = [os.environ.get("ProgramFiles", r"C:\Program Files"),
                         os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        roaming_appdata = os.environ.get("APPDATA", "")
        profile_roots = [
            roaming_appdata,
            local_appdata,
            os.environ.get("TEMP", ""),
            os.environ.get("TMP", ""),
            os.environ.get("ALLUSERSPROFILE", ""),
            os.environ.get("PUBLIC", ""),
            os.environ.get("HOMESHARE", ""),
        ]
        profile_roots = list(dict.fromkeys(root for root in profile_roots if root))
        roots = program_roots + [local_appdata]
        self.install_artifacts = {
            "nmap.exe": [
                path for root in roots if root for path in (
                    Path(root) / "Nmap",
                    Path(root) / "Nmap" / "nmap.exe",
                    Path(root) / "Nmap" / "zenmap" / "bin" / "pythonw.exe",
                )
            ],
            "anydesk.exe": [
                path for root in program_roots + profile_roots if root for path in (
                    Path(root) / "AnyDesk" / "AnyDesk.exe",
                    Path(root) / "AnyDesk.exe",
                )
            ],
            "teamviewer.exe": [
                path for root in program_roots + profile_roots if root for path in (
                    Path(root) / "TeamViewer",
                    Path(root) / "TeamViewer" / "TeamViewer.exe",
                    Path(root) / "TeamViewer" / "TeamViewer_Service.exe",
                    Path(root) / "TeamViewer.exe",
                )
            ],
            "rustdesk.exe": [
                path for root in program_roots + profile_roots if root for path in (
                    Path(root) / "RustDesk",
                    Path(root) / "RustDesk" / "rustdesk.exe",
                    Path(root) / "rustdesk.exe",
                )
            ],
        }
        self.nmap_install_paths = self.install_artifacts["nmap.exe"]
        self.known_nmap_paths = {str(path) for path in self.nmap_install_paths if path.exists()}
        self.known_install_paths = {
            str(path) for paths in self.install_artifacts.values() for path in paths if path.exists()
        }
        self.event_sources = {channel: "not_validated" for channel in (event_log_channels or DEFAULT_CHANNELS)}
        self.windows_logs = NativeEventLog(
            event_log_channels or DEFAULT_CHANNELS,
            event_log_bookmark_path,
            event_log_max_per_channel,
            event_log_max_xml_chars,
        )

    def software_install_events(self) -> list[dict]:
        self.install_artifacts["nmap.exe"] = self.nmap_install_paths
        self.known_install_paths.update(self.known_nmap_paths)
        current = {
            str(path): process_name
            for process_name, paths in self.install_artifacts.items()
            for path in paths if path.exists()
        }
        installed = sorted(set(current) - self.known_install_paths)
        self.known_install_paths = set(current)
        self.known_nmap_paths = {path for path, process_name in current.items() if process_name == "nmap.exe"}
        return [{
            "observed_at": utc_now(), "event_type": "software_install",
            "hostname": self.hostname, "pid": 0, "process_name": current[path],
            "username": "", "executable": path,
            "command_line": f"{current[path]} installed at {path}",
            "source": "installation_artifact",
        } for path in installed]

    def windows_process_events(self) -> list[dict]:
        events = []
        for channel, event_id in (("Security", 4688), ("Microsoft-Windows-Sysmon/Operational", 1)):
            label = "Security 4688" if event_id == 4688 else "Sysmon 1"
            try:
                result = subprocess.run(
                    ["wevtutil", "qe", channel, "/q:*[System[(EventID=%d)]]" % event_id,
                     "/rd:true", "/c:100", "/f:xml"],
                    capture_output=True, timeout=4, check=False,
                )
            except (OSError, subprocess.SubprocessError):
                self.event_sources[label] = "unavailable"
                continue
            if result.returncode:
                self.event_sources[label] = "unavailable_or_denied"
                continue
            self.event_sources[label] = "query_accessible"
            raw = result.stdout.decode("utf-8-sig", errors="replace")
            raw = re.sub(r"<\?xml[^>]*\?>", "", raw)
            try:
                root = ET.fromstring("<Events>" + raw + "</Events>")
            except ET.ParseError:
                continue
            parsed = []
            for item in root:
                system = item.find("{*}System")
                if system is None:
                    continue
                record = system.find("{*}EventRecordID")
                if record is None or not record.text:
                    continue
                try:
                    record_id = int(record.text)
                except ValueError:
                    continue
                fields = {node.get("Name"): node.text or "" for node in item.findall(".//{*}EventData/{*}Data")}
                parsed.append((record_id, fields))
            if not parsed:
                continue
            newest = max(record_id for record_id, _ in parsed)
            previous = self.last_event_records.get(channel)
            self.last_event_records[channel] = newest
            if previous is None:
                continue
            for record_id, fields in reversed(parsed):
                if record_id <= previous:
                    continue
                executable = fields.get("NewProcessName") if event_id == 4688 else fields.get("Image")
                if not executable:
                    continue
                pid_text = fields.get("NewProcessId") if event_id == 4688 else fields.get("ProcessId")
                try:
                    pid = int(pid_text or "0", 0)
                except ValueError:
                    pid = 0
                username = (fields.get("SubjectDomainName", "") + "\\" + fields.get("SubjectUserName", "")).strip("\\") if event_id == 4688 else fields.get("User", "")
                events.append({
                    "observed_at": utc_now(), "event_type": "process_start", "hostname": self.hostname,
                    "pid": pid, "process_name": PureWindowsPath(executable).name,
                    "username": username, "executable": executable,
                    "command_line": fields.get("CommandLine", ""),
                    "source": "security_4688" if event_id == 4688 else "sysmon_1",
                    "event_record_id": record_id,
                })
        return events

    def process_events(self) -> list[dict]:
        current = set(psutil.pids())
        new_pids = current - self.known_processes
        ended_pids = self.known_processes - current
        self.known_processes = current
        events = []
        for pid in ended_pids:
            previous = self.process_cache.pop(pid, {})
            events.append({
                "observed_at": utc_now(), "event_type": "process_end", "hostname": self.hostname,
                "pid": pid, "parent_pid": previous.get("parent_pid", 0),
                "process_name": previous.get("process_name", ""), "username": previous.get("username", ""),
                "executable": previous.get("executable", ""), "command_line": previous.get("command_line", ""),
                "source": "process_polling", "provider": "psutil", "category": "Execution",
                "severity": "informational",
            })
        for pid in new_pids:
            try:
                process = psutil.Process(pid)
                with process.oneshot():
                    executable = process.exe()
                    command_line = " ".join(process.cmdline())
                    event = {
                        "observed_at": utc_now(), "event_type": "process_start",
                        "hostname": self.hostname, "pid": pid,
                        "parent_pid": process.ppid(), "process_name": process.name(),
                        "username": process.username(), "executable": executable,
                        "command_line": command_line,
                        "sha256": sha256_file(executable, self.hash_max_bytes),
                        "source": "process_polling", "provider": "psutil", "category": "Execution",
                        "severity": "informational",
                    }
                    self.process_cache[pid] = event
                    events.append(event)
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        return events

    def network_events(self) -> list[dict]:
        current = set()
        events = []
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return events
        for connection in connections:
            socket_type = "udp" if connection.type == socket.SOCK_DGRAM else "tcp"
            if (socket_type == "tcp" and connection.status != psutil.CONN_ESTABLISHED) or not connection.raddr:
                continue
            remote = f"{connection.raddr.ip}:{connection.raddr.port}"
            local = f"{connection.laddr.ip}:{connection.laddr.port}" if connection.laddr else ""
            key = (socket_type, connection.pid, local, remote)
            current.add(key)
            if key in self.known_connections:
                continue
            process_name = None
            username = None
            if connection.pid:
                try:
                    process = psutil.Process(connection.pid)
                    with process.oneshot():
                        process_name = process.name()
                        username = process.username()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            events.append({
                "observed_at": utc_now(), "event_type": "network_connect",
                "hostname": self.hostname, "pid": connection.pid,
                "process_name": process_name, "username": username, "local_address": local,
                "remote_address": remote, "protocol": socket_type, "source": "network_polling",
                "provider": "psutil", "category": "Network", "severity": "informational",
            })
        self.known_connections = current
        return events

    def collect(self) -> list[dict]:
        logged = []
        windows_events = self.windows_logs.collect()
        self.event_sources.update(self.windows_logs.capabilities)
        logged_pids = {event["pid"] for event in logged}
        polled = [event for event in self.process_events() if event["pid"] not in logged_pids]
        events = logged + windows_events + polled + self.network_events() + self.software_install_events()
        for event in events:
            event.setdefault("collector_address", self.agent_address)
            event.setdefault("agent_address", self.agent_address)
            event.setdefault("source", "endpoint_collector")
            event.setdefault("provider", event.get("source", "endpoint_collector"))
            event.setdefault("category", "Other")
            event.setdefault("severity", "informational")
        return events

    def close(self) -> None:
        self.windows_logs.close()
