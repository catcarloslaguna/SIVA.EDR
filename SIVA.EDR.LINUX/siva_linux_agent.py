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

import argparse
from fnmatch import fnmatchcase
import getpass
import hashlib
import json
import os
import platform
import pwd
import re
import shutil
import signal
import socket
import ssl
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

VERSION = "Version Original SIVA Linux 1.1.4"
DEFAULT_CONFIG = Path("/etc/siva-edr/config.json")
SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")

LINUX_RULE_PROFILES = (
    ("PROC-002", "medium", "Command-line transfer utility", r"^(?:curl|wget|ftp|scp|rsync)$", r"\b(?:curl|wget|ftp|scp|rsync)\b", r""),
    ("PROC-021", "high", "Nmap installation or execution", r"^(?:nmap|zenmap)$", r"\b(?:nmap|zenmap)\b", r"/(?:usr/)?(?:s?bin|local/bin)/(?:nmap|zenmap)$"),
    ("PROC-022", "high", "SMB discovery or enumeration", r"^(?:smbclient|rpcclient|enum4linux|enum4linux-ng|crackmapexec|netexec)$", r"\b(?:smbclient|rpcclient|enum4linux(?:-ng)?|crackmapexec|netexec)\b", r""),
    ("PROC-025", "high", "Ncat or Netcat execution", r"^(?:ncat|nc|netcat|socat)$", r"\b(?:ncat|nc|netcat|socat)\b", r""),
    ("PROC-026", "low", "System or network discovery", r"^(?:ip|ifconfig|ss|netstat|arp|route|hostnamectl|lscpu|lsblk)$", r"\b(?:ip|ifconfig|ss|netstat|arp|route|hostnamectl|lscpu|lsblk)\b", r""),
    ("PROC-028", "critical", "Credential extraction behavior", r"^(?:mimikatz|secretsdump\.py|lazagne|hashcat|john)$", r"\b(?:secretsdump|lazagne|hashcat|john)\b", r""),
    ("PROC-030", "high", "Linux log deletion or tampering", r"", r"\b(?:journalctl\s+--vacuum|rm\s+-[^\r\n]*\s+/var/log|truncate\s+[^\r\n]*/var/log)\b", r""),
    ("PROC-036", "high", "Executable download with Curl or Wget", r"", r"\b(?:curl|wget)\b[^\r\n]*(?:-o|--output|-O)\b", r""),
    ("PROC-053", "high", "Outbound file upload with Curl", r"", r"\bcurl\b[^\r\n]*(?:-T|--upload-file|-F|--form)\b", r""),
    ("PROC-069", "medium", "Password-protected archive creation", r"", r"\b(?:zip|7z|7za|rar)\b[^\r\n]*(?:-p|--password)", r""),
    ("PROC-070", "high", "Remote access software execution", r"^(?:teamviewer|anydesk|rustdesk)$", r"\b(?:teamviewer|anydesk|rustdesk)\b", r"/(?:opt|usr/bin|usr/local/bin)/[^\r\n]*(?:teamviewer|anydesk|rustdesk)"),
)

PROTECTED_LINUX_PROCESSES = {
    "systemd", "init", "kernel", "kthreadd", "sshd", "ssh", "sftp", "scp", "ftp", "ftpd", "vsftpd",
    "proftpd", "pure-ftpd", "xrdp", "xrdp-sesman", "gnome-shell", "gdm", "gdm3", "sddm", "lightdm",
    "xorg", "xwayland", "weston", "kwin_wayland", "plasmashell", "networkmanager", "systemd-networkd",
    "systemd-resolved", "systemd-logind", "dbus-daemon", "wpa_supplicant", "dhclient", "dhcpcd",
    "bash", "sh", "zsh", "fish", "sudo", "su", "login", "agetty", "cron", "crond",
}
SAFE_BLOCK_RULES = {"PROC-021", "PROC-022", "PROC-025", "PROC-028"}
PRIVILEGED_SESSION_LAUNCHERS = {"sudo", "sudoedit", "su", "doas", "pkexec"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return default


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def os_release() -> dict:
    values = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip('"')
    except OSError:
        pass
    return values


def local_ipv4() -> str:
    connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        connection.connect(("8.8.8.8", 53))
        return connection.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        connection.close()


def endpoint_identity(state_dir: Path) -> str:
    path = state_dir / "endpoint-id"
    metadata_path = state_dir / "endpoint-identity.json"
    machine_parts = [socket.gethostname().strip().lower()]
    for source in (Path("/etc/machine-id"), Path("/sys/class/dmi/id/product_uuid")):
        try:
            machine_parts.append(source.read_text(encoding="ascii", errors="ignore").strip().lower())
        except OSError:
            continue
    fingerprint = hashlib.sha256("|".join(machine_parts).encode("utf-8")).hexdigest()
    try:
        current = path.read_text(encoding="ascii").strip().lower()
        metadata = read_json(metadata_path, {})
        if current and metadata.get("fingerprint") == fingerprint:
            return current
    except OSError:
        pass
    identity = "linux-" + uuid.uuid4().hex
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(identity, encoding="ascii")
    write_json(metadata_path, {"fingerprint": fingerprint})
    return identity


def sha256_file(path: Path, maximum: int) -> str:
    try:
        if not path.is_file() or path.stat().st_size > maximum:
            return ""
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError):
        return ""


class ApiClient:
    def __init__(self, config: dict):
        self.base = str(config["server_url"]).rstrip("/")
        self.token = str(config["ingest_token"])
        self.timeout = int(config.get("send_timeout_seconds", 8))
        parsed = urlparse(self.base)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("server_url must use http or https")
        if config.get("transport_require_https", True) and parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost"}:
            raise ValueError("HTTPS is required for a remote SIVA server")

    def request(self, method: str, route: str, payload=None):
        data = json.dumps(payload, ensure_ascii=True).encode("utf-8") if payload is not None else None
        request = Request(self.base + route, data=data, method=method, headers={
            "X-EDR-Ingest-Token": self.token, "Content-Type": "application/json",
        })
        try:
            with urlopen(request, timeout=self.timeout, context=ssl.create_default_context()) as response:
                content = response.read()
                return (json.loads(content.decode("utf-8")) if content else {}), ""
        except HTTPError as error:
            return None, f"HTTP {error.code}"
        except (URLError, OSError, TimeoutError, ValueError) as error:
            return None, str(error)[:300]

    def policy(self, hostname: str, endpoint_id: str):
        route = "/api/agent/policy?" + urlencode({"hostname": hostname, "endpoint_id": endpoint_id})
        return self.request("GET", route)

    def heartbeat(self, payload: dict):
        return self.request("POST", "/api/agent/heartbeat", payload)

    def ingest(self, items: list[dict]):
        return self.request("POST", "/api/ingest", {"items": items})


class LinuxSensor:
    def __init__(self, config: dict):
        self.config = config
        self.state_dir = Path(config.get("state_directory", "/var/lib/siva-edr"))
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir = Path(config.get("quarantine_path", str(self.state_dir / "quarantine")))
        self.endpoint_id = endpoint_identity(self.state_dir)
        self.hostname = socket.gethostname()
        self.client = ApiClient(config)
        self.rules = []
        self.rule_overrides = {}
        self.hashes = set()
        self.policy_version = "local"
        self.seen_pids = set()
        self.file_snapshot = {}
        self.pending = read_json(self.state_dir / "pending.json", [])
        self.maximum = int(config.get("hash_max_bytes", 50 * 1024 * 1024))
        self.monitored_paths = tuple(Path(os.path.expandvars(os.path.expanduser(value))) for value in config.get(
            "monitored_paths", ["~/Downloads", "~/Desktop", "/tmp", "/var/tmp"]
        ))
        self.running = True

    def inventory(self) -> dict:
        release = os_release()
        return {
            "endpoint_id": self.endpoint_id, "hostname": self.hostname, "agent_version": VERSION,
            "policy_version": self.policy_version, "status": "active", "queue_size": len(self.pending),
            "agent_address": local_ipv4(), "collector_address": local_ipv4(),
            "process_event_sources": {"procfs": "active", "journald": "available" if shutil.which("journalctl") else "unavailable"},
            "antimalware_status": f"active:{len(self.hashes)} hashes", "antimalware_quarantine_enabled": True,
            "antimalware_defender_scan_enabled": False, "quarantine_items": self.quarantine_inventory(),
            "isolation_state": "connected", "endpoint_action_ack": {},
            "os_name": release.get("PRETTY_NAME", platform.system()), "os_edition": release.get("ID", "linux"),
            "os_version": release.get("VERSION_ID", platform.release()), "os_build": platform.release(),
            "os_architecture": platform.machine(), "domain_name": socket.getfqdn(), "active_user": getpass.getuser(),
        }

    def iter_files(self):
        for root in self.monitored_paths:
            if not root.is_dir():
                continue
            for current, directories, files in os.walk(root):
                directories[:] = [name for name in directories if name not in {".cache", ".git", "quarantine"}]
                try:
                    if len(Path(current).relative_to(root).parts) >= 4:
                        directories[:] = []
                except ValueError:
                    continue
                for name in files:
                    yield Path(current) / name

    def quarantine(self, path: Path, digest: str) -> tuple[bool, str]:
        try:
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
            destination = self.quarantine_dir / f"{uuid.uuid4().hex}_{path.name}.quarantine"
            shutil.move(str(path), str(destination))
            record = {"timestamp": utc_now(), "sha256": digest, "original_path": str(path), "quarantine_path": str(destination)}
            with (self.quarantine_dir / "manifest.jsonl").open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=True) + "\n")
            return True, str(destination)
        except (OSError, PermissionError):
            return False, ""

    def quarantine_inventory(self) -> list[dict]:
        manifest = self.quarantine_dir / "manifest.jsonl"
        if not manifest.is_file():
            return []
        items = []
        try:
            lines = manifest.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]
        except OSError:
            return []
        for line in reversed(lines):
            try:
                item = json.loads(line)
                target = Path(item["quarantine_path"])
                item.update(exists=target.is_file(), size=target.stat().st_size if target.is_file() else 0)
                items.append(item)
            except (OSError, ValueError, KeyError):
                continue
        return items

    def file_event(self, path: Path, digest: str, quarantined: bool, destination: str) -> tuple[dict, list[dict]]:
        event = {"event_id": str(uuid.uuid4()), "observed_at": utc_now(), "event_type": "file_activity",
                 "hostname": self.hostname, "pid": 0, "process_name": path.name, "username": getpass.getuser(),
                 "command_line": str(path), "executable": str(path), "sha256": digest, "source": "linux_antimalware",
                 "provider": "SIVA Linux", "category": "Malware", "severity": "critical", "quarantined": quarantined,
                 "quarantine_path": destination, "endpoint_id": self.endpoint_id, "agent_version": VERSION,
                 "policy_version": self.policy_version, "agent_address": local_ipv4()}
        alerts = [{"rule_id": "MAL-001", "severity": "critical", "title": "Known malicious file hash",
                   "reason": "The file SHA-256 matched the central malicious hash list.", "block": False}]
        return event, alerts

    def apply_hashes(self, values) -> list[tuple[dict, list[dict]]]:
        updated = {str(value).lower() for value in values if SHA256.fullmatch(str(value))}
        added = updated - self.hashes
        self.hashes = updated
        results = []
        if not added:
            return results
        for path in self.iter_files():
            digest = sha256_file(path, self.maximum)
            if digest not in added:
                continue
            quarantined, destination = self.quarantine(path, digest)
            results.append(self.file_event(path, digest, quarantined, destination))
        return results

    def process_snapshot(self) -> list[dict]:
        current = set()
        events = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            current.add(pid)
            if pid in self.seen_pids:
                continue
            try:
                command = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace").strip()
                executable = os.readlink(entry / "exe")
                status = (entry / "status").read_text(encoding="utf-8", errors="replace")
                uid_match = re.search(r"^Uid:\s+(\d+)", status, re.MULTILINE)
                ppid_match = re.search(r"^PPid:\s+(\d+)", status, re.MULTILINE)
                uid = int(uid_match.group(1)) if uid_match else -1
                username = pwd.getpwuid(uid).pw_name if uid >= 0 else ""
                digest = sha256_file(Path(executable), self.maximum)
                parent_pid = int(ppid_match.group(1)) if ppid_match else 0
                event = {"event_id": str(uuid.uuid4()), "observed_at": utc_now(), "event_type": "process_start",
                         "hostname": self.hostname, "pid": pid, "parent_pid": parent_pid,
                         "parent_processes": self.process_ancestry(parent_pid),
                         "process_name": Path(executable).name, "username": username, "command_line": command,
                         "executable": executable, "sha256": digest, "source": "procfs", "provider": "Linux procfs",
                         "category": "Execution", "severity": "informational", "endpoint_id": self.endpoint_id,
                         "agent_version": VERSION, "policy_version": self.policy_version, "agent_address": local_ipv4()}
                events.append(event)
            except (OSError, PermissionError, ProcessLookupError, KeyError, ValueError):
                continue
        self.seen_pids = current
        return events

    @staticmethod
    def process_ancestry(pid: int, maximum_depth: int = 8) -> list[str]:
        names = []
        current = int(pid or 0)
        visited = set()
        while current > 1 and current not in visited and len(names) < maximum_depth:
            visited.add(current)
            process = Path("/proc") / str(current)
            try:
                name = (process / "comm").read_text(encoding="utf-8", errors="replace").strip().lower()
                if name:
                    names.append(Path(name).stem)
                status = (process / "status").read_text(encoding="utf-8", errors="replace")
                match = re.search(r"^PPid:\s+(\d+)", status, re.MULTILINE)
                current = int(match.group(1)) if match else 0
            except (OSError, PermissionError, ProcessLookupError, ValueError):
                break
        return names

    @staticmethod
    def matches(pattern: str, value: str) -> bool:
        if not pattern:
            return True
        candidate = (value or "").lower()
        expected = pattern.lower()
        if "*" in expected or "?" in expected:
            return fnmatchcase(candidate, expected)
        return expected in candidate

    @staticmethod
    def regex_matches(pattern: str, value: str) -> bool:
        return bool(pattern and re.search(pattern, value or "", re.IGNORECASE))

    def terminate(self, event: dict, rule_id: str) -> tuple[bool, str]:
        if not self.config.get("blocking_enabled", True) or event.get("pid") in {0, os.getpid()}:
            return False, "Blocking disabled or protected process"
        process_name = str(event.get("process_name", "")).strip().lower()
        process_stem = Path(process_name).stem
        if process_name in PROTECTED_LINUX_PROCESSES or process_stem in PROTECTED_LINUX_PROCESSES:
            return False, "Alert only: protected Linux service or session process"
        ancestry = {Path(str(name).strip().lower()).stem for name in event.get("parent_processes", []) if name}
        privileged_parent = sorted(ancestry & PRIVILEGED_SESSION_LAUNCHERS)
        if privileged_parent:
            return False, "Alert only: privileged session protected (" + ", ".join(privileged_parent) + ")"
        mode = str(self.config.get("blocking_mode", "safe")).strip().lower()
        if mode != "advanced" and rule_id not in SAFE_BLOCK_RULES:
            return False, "Alert only: rule is outside the safe Linux blocking allowlist"
        if str(rule_id).startswith("USR-") and not self.config.get("allow_custom_process_blocking", False):
            return False, "Alert only: custom Linux process blocking is disabled"
        try:
            os.kill(int(event["pid"]), signal.SIGTERM)
            return True, "Process terminated with SIGTERM"
        except (OSError, PermissionError, ProcessLookupError) as error:
            return False, str(error)[:200]

    def detect(self, event: dict) -> list[dict]:
        alerts = []
        if event.get("sha256") in self.hashes:
            quarantined, destination = self.quarantine(Path(event["executable"]), event["sha256"])
            event.update(quarantined=quarantined, quarantine_path=destination)
            alerts.append({"rule_id": "MAL-001", "severity": "critical", "title": "Known malicious file hash",
                           "reason": "The executable SHA-256 matched the central malicious hash list.", "block": False})
        matched_ids = set()
        for rule_id, default_severity, default_title, process_pattern, command_pattern, executable_pattern in LINUX_RULE_PROFILES:
            override = self.rule_overrides.get(rule_id, {})
            if override and not override.get("enabled", True):
                continue
            matched = (self.regex_matches(process_pattern, event.get("process_name", "")) or
                       self.regex_matches(command_pattern, event.get("command_line", "")) or
                       self.regex_matches(executable_pattern, event.get("executable", "")))
            if not matched:
                continue
            blocked = False
            block_detail = ""
            if override.get("block_enabled", False):
                blocked, block_detail = self.terminate(event, rule_id)
            alerts.append({"rule_id": rule_id, "severity": override.get("severity", default_severity),
                           "title": override.get("title", default_title),
                           "reason": override.get("description") or "Linux activity matched an integrated SIVA rule.",
                           "block": bool(override.get("block_enabled", False)), "blocked": blocked})
            matched_ids.add(rule_id)
            if blocked:
                event.update(blocked=True, block_status="terminated", block_detail=block_detail)
                alerts.append({"rule_id": "RESP-001", "severity": "high", "title": "Process terminated by endpoint policy",
                               "reason": "The Linux process was terminated by SIVA endpoint policy.", "block": False, "blocked": True})
        for rule in self.rules:
            if rule.get("rule_id") in matched_ids or str(rule.get("rule_id", "")).startswith(("PROC-", "NET-")):
                continue
            if not rule.get("enabled", True) or rule.get("event_type") not in {"", event.get("event_type")}:
                continue
            conditions = [self.matches(rule.get(pattern_field, ""), event.get(event_field, "")) for pattern_field, event_field in (
                ("process_pattern", "process_name"), ("command_pattern", "command_line"),
                ("executable_pattern", "executable"), ("username_pattern", "username"),
            ) if rule.get(pattern_field)]
            if not conditions:
                continue
            matched = any(conditions) if rule.get("match_mode") == "any" else all(conditions)
            if not matched:
                continue
            blocked, block_detail = self.terminate(event, str(rule.get("rule_id", "LINUX-RULE"))) if rule.get("block_enabled") else (False, "")
            alerts.append({"rule_id": rule.get("rule_id", "LINUX-RULE"), "severity": rule.get("severity", "medium"),
                           "title": rule.get("title", "Linux rule match"), "reason": rule.get("description", "Linux activity matched a SIVA rule."),
                           "block": bool(rule.get("block_enabled")), "blocked": blocked})
            if blocked:
                event.update(blocked=True, block_status="terminated", block_detail=block_detail)
                alerts.append({"rule_id": "RESP-001", "severity": "high", "title": "Process terminated by endpoint policy",
                               "reason": "The Linux process was terminated by SIVA endpoint policy.", "block": False, "blocked": True})
        return alerts

    def queue(self, event: dict, alerts: list[dict]) -> None:
        if alerts:
            self.pending.append({"event": event, "alerts": alerts})

    def flush(self) -> None:
        if not self.pending:
            return
        batch = self.pending[:100]
        response, error = self.client.ingest(batch)
        if response is not None:
            del self.pending[:len(batch)]
        write_json(self.state_dir / "pending.json", self.pending)

    def refresh_policy(self) -> list[tuple[dict, list[dict]]]:
        policy, error = self.client.policy(self.hostname, self.endpoint_id)
        if not isinstance(policy, dict):
            return []
        self.rules = [rule for rule in policy.get("rules", []) if isinstance(rule, dict)]
        self.rule_overrides = {str(rule.get("rule_id", "")): rule for rule in self.rules
                               if str(rule.get("rule_id", "")).startswith(("PROC-", "NET-"))}
        self.policy_version = str(policy.get("version", "unknown"))
        write_json(self.state_dir / "policy.json", policy)
        return self.apply_hashes(policy.get("malware_hashes", []))

    def run(self, once: bool = False) -> None:
        policy_interval = max(1, int(self.config.get("policy_refresh_seconds", 5)))
        heartbeat_interval = max(5, int(self.config.get("heartbeat_seconds", 30)))
        poll_interval = max(0.1, float(self.config.get("poll_interval_seconds", 0.25)))
        last_policy = 0.0
        last_heartbeat = 0.0
        while self.running:
            now = time.monotonic()
            if now - last_policy >= policy_interval:
                for event, alerts in self.refresh_policy():
                    self.queue(event, alerts)
                last_policy = now
            if now - last_heartbeat >= heartbeat_interval:
                self.client.heartbeat(self.inventory())
                last_heartbeat = now
            for event in self.process_snapshot():
                self.queue(event, self.detect(event))
            self.flush()
            if once:
                break
            time.sleep(poll_interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="SIVA EDR Linux endpoint agent")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--once", action="store_true")
    arguments = parser.parse_args()
    config = read_json(Path(arguments.config), {})
    if not config.get("server_url") or not config.get("ingest_token"):
        print("ERROR: server_url and ingest_token are required", file=sys.stderr)
        return 2
    sensor = LinuxSensor(config)
    signal.signal(signal.SIGTERM, lambda *_: setattr(sensor, "running", False))
    signal.signal(signal.SIGINT, lambda *_: setattr(sensor, "running", False))
    sensor.run(arguments.once)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
