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

import ctypes
import hashlib
import json
import os
import subprocess
import threading
import xml.etree.ElementTree as ET
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

__title__ = "SIVA Native Windows Event Log"

DEFAULT_CHANNELS = (
    "Application", "Security", "System", "Setup", "ForwardedEvents",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-AppLocker/EXE and DLL",
    "Microsoft-Windows-AppLocker/MSI and Script",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-SMBClient/Security",
    "Microsoft-Windows-NTLM/Operational",
)

EVENT_MAP = {
    ("Security", 4624): ("authentication_success", "Authentication", "informational"),
    ("Security", 4625): ("authentication_failure", "Authentication", "medium"),
    ("Security", 4672): ("privilege_assigned", "Privilege", "medium"),
    ("Security", 4688): ("process_start", "Execution", "informational"),
    ("Security", 4697): ("service_install", "Persistence", "high"),
    ("Security", 4719): ("audit_policy_change", "Defense Evasion", "high"),
    ("Security", 4740): ("account_lockout", "Authentication", "high"),
    ("System", 7045): ("service_install", "Persistence", "high"),
    ("Microsoft-Windows-PowerShell/Operational", 4103): ("powershell_activity", "Execution", "medium"),
    ("Microsoft-Windows-PowerShell/Operational", 4104): ("powershell_activity", "Execution", "medium"),
    ("Microsoft-Windows-Sysmon/Operational", 1): ("process_start", "Execution", "informational"),
    ("Microsoft-Windows-Sysmon/Operational", 3): ("network_connect", "Network", "informational"),
    ("Microsoft-Windows-Sysmon/Operational", 5): ("process_end", "Execution", "informational"),
    ("Microsoft-Windows-Sysmon/Operational", 11): ("file_activity", "File", "informational"),
    ("Microsoft-Windows-Sysmon/Operational", 12): ("registry_activity", "Persistence", "medium"),
    ("Microsoft-Windows-Sysmon/Operational", 13): ("registry_activity", "Persistence", "medium"),
    ("Microsoft-Windows-Sysmon/Operational", 14): ("registry_activity", "Persistence", "medium"),
    ("Microsoft-Windows-Sysmon/Operational", 22): ("dns_query", "Network", "informational"),
    ("Microsoft-Windows-TaskScheduler/Operational", 106): ("scheduled_task", "Persistence", "medium"),
    ("Microsoft-Windows-TaskScheduler/Operational", 140): ("scheduled_task", "Persistence", "medium"),
    ("Microsoft-Windows-Windows Defender/Operational", 1116): ("defender_detection", "Malware", "high"),
    ("Microsoft-Windows-Windows Defender/Operational", 1117): ("defender_action", "Malware", "high"),
    ("Microsoft-Windows-Windows Defender/Operational", 5007): ("security_configuration_change", "Defense Evasion", "medium"),
    ("Microsoft-Windows-WMI-Activity/Operational", 5857): ("windows_event", "Execution", "medium"),
    ("Microsoft-Windows-WMI-Activity/Operational", 5858): ("windows_event", "Execution", "medium"),
    ("Microsoft-Windows-WinRM/Operational", 91): ("windows_event", "Lateral Movement", "medium"),
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", 21): ("authentication_success", "Authentication", "informational"),
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", 25): ("authentication_success", "Authentication", "informational"),
}

ERROR_NO_MORE_ITEMS = 259
ERROR_INSUFFICIENT_BUFFER = 122
WAIT_OBJECT_0 = 0
EVT_RENDER_EVENT_XML = 1
EVT_RENDER_BOOKMARK = 2
EVT_QUERY_CHANNEL_PATH = 0x1
EVT_QUERY_FILE_PATH = 0x2
EVT_QUERY_FORWARD_DIRECTION = 0x100
EVT_SUBSCRIBE_TO_FUTURE_EVENTS = 1
EVT_SUBSCRIBE_START_AFTER_BOOKMARK = 3


class NativeEventLogError(RuntimeError):
    def __init__(self, operation: str, code: int | None = None):
        self.code = int(code if code is not None else ctypes.get_last_error())
        super().__init__(f"{operation} failed with Windows error {self.code}")


class NativeEventLog:
    def __init__(self, channels=None, bookmark_path=None, maximum_events=120, max_xml_chars=131072):
        self.channels = tuple(dict.fromkeys(channels or DEFAULT_CHANNELS))
        self.bookmark_path = Path(bookmark_path or "data/eventlog-bookmarks.json")
        self.maximum_events = max(1, min(int(maximum_events), 1000))
        self.max_xml_chars = max(4096, int(max_xml_chars))
        self.hostname = os.environ.get("COMPUTERNAME", "")
        self.capabilities = {channel: "not_validated" for channel in self.channels}
        self.diagnostics = []
        self.subscriptions = {}
        self.bookmarks = self._load_bookmarks()
        self._lock = threading.RLock()
        self.available = os.name == "nt"
        if self.available:
            self._bind()
            self.capabilities["audit_policy"] = self.audit_policy_status()
            try:
                available_channels = set(self.enumerate_channels())
                self.capabilities["channel_inventory"] = f"enumerated_{len(available_channels)}"
                for channel in self.channels:
                    if channel not in available_channels:
                        self.capabilities[channel] = "not_available"
            except NativeEventLogError as error:
                self.capabilities["channel_inventory"] = f"enumeration_error_{error.code}"

    @staticmethod
    def audit_policy_status():
        try:
            result = subprocess.run(["auditpol.exe", "/get", "/category:*", "/r"], capture_output=True,
                                    timeout=8, check=False)
        except (OSError, subprocess.SubprocessError):
            return "check_unavailable"
        if result.returncode:
            return f"check_failed_{result.returncode}"
        text = result.stdout.decode("utf-8-sig", errors="replace")
        enabled_rows = [line for line in text.splitlines()[1:] if line.strip() and not line.rstrip().endswith(",")]
        return f"checked_read_only_rows_{len(enabled_rows)}"

    def _bind(self):
        self.wevtapi = ctypes.WinDLL("wevtapi", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = wintypes.HANDLE
        self.wevtapi.EvtClose.argtypes = [handle]
        self.wevtapi.EvtClose.restype = wintypes.BOOL
        self.wevtapi.EvtQuery.argtypes = [handle, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        self.wevtapi.EvtQuery.restype = handle
        self.wevtapi.EvtNext.argtypes = [handle, wintypes.DWORD, ctypes.POINTER(handle), wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        self.wevtapi.EvtNext.restype = wintypes.BOOL
        self.wevtapi.EvtRender.argtypes = [handle, handle, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
        self.wevtapi.EvtRender.restype = wintypes.BOOL
        self.wevtapi.EvtCreateBookmark.argtypes = [wintypes.LPCWSTR]
        self.wevtapi.EvtCreateBookmark.restype = handle
        self.wevtapi.EvtUpdateBookmark.argtypes = [handle, handle]
        self.wevtapi.EvtUpdateBookmark.restype = wintypes.BOOL
        self.wevtapi.EvtSubscribe.argtypes = [handle, handle, wintypes.LPCWSTR, wintypes.LPCWSTR, handle, wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD]
        self.wevtapi.EvtSubscribe.restype = handle
        self.wevtapi.EvtOpenChannelEnum.argtypes = [handle, wintypes.DWORD]
        self.wevtapi.EvtOpenChannelEnum.restype = handle
        self.wevtapi.EvtNextChannelPath.argtypes = [handle, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        self.wevtapi.EvtNextChannelPath.restype = wintypes.BOOL
        self.kernel32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        self.kernel32.CreateEventW.restype = handle
        self.kernel32.WaitForSingleObject.argtypes = [handle, wintypes.DWORD]
        self.kernel32.WaitForSingleObject.restype = wintypes.DWORD
        self.kernel32.CloseHandle.argtypes = [handle]
        self.kernel32.CloseHandle.restype = wintypes.BOOL

    def _load_bookmarks(self):
        try:
            value = json.loads(self.bookmark_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError, UnicodeError):
            return {}

    def _save_bookmarks(self):
        self.bookmark_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.bookmark_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.bookmarks, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(self.bookmark_path)

    def close(self):
        for item in self.subscriptions.values():
            for key in ("subscription", "bookmark"):
                if item.get(key):
                    self.wevtapi.EvtClose(item[key])
            if item.get("signal"):
                self.kernel32.CloseHandle(item["signal"])
        self.subscriptions.clear()

    def enumerate_channels(self):
        if not self.available:
            return []
        enumeration = self.wevtapi.EvtOpenChannelEnum(None, 0)
        if not enumeration:
            raise NativeEventLogError("EvtOpenChannelEnum")
        channels = []
        try:
            while True:
                used = wintypes.DWORD()
                self.wevtapi.EvtNextChannelPath(enumeration, 0, None, ctypes.byref(used))
                error = ctypes.get_last_error()
                if error == ERROR_NO_MORE_ITEMS:
                    break
                if error != ERROR_INSUFFICIENT_BUFFER:
                    raise NativeEventLogError("EvtNextChannelPath", error)
                buffer = ctypes.create_unicode_buffer(used.value)
                if self.wevtapi.EvtNextChannelPath(enumeration, used.value, buffer, ctypes.byref(used)):
                    channels.append(buffer.value)
        finally:
            self.wevtapi.EvtClose(enumeration)
        return channels

    def _render(self, handle, flag=EVT_RENDER_EVENT_XML):
        used, properties = wintypes.DWORD(), wintypes.DWORD()
        self.wevtapi.EvtRender(None, handle, flag, 0, None, ctypes.byref(used), ctypes.byref(properties))
        error = ctypes.get_last_error()
        if error != ERROR_INSUFFICIENT_BUFFER:
            raise NativeEventLogError("EvtRender", error)
        buffer = ctypes.create_unicode_buffer((used.value // ctypes.sizeof(ctypes.c_wchar)) + 1)
        if not self.wevtapi.EvtRender(None, handle, flag, ctypes.sizeof(buffer), buffer, ctypes.byref(used), ctypes.byref(properties)):
            raise NativeEventLogError("EvtRender")
        return buffer.value

    def _subscribe(self, channel):
        signal = self.kernel32.CreateEventW(None, False, False, None)
        if not signal:
            raise NativeEventLogError("CreateEventW")
        bookmark_xml = self.bookmarks.get(channel, {}).get("xml", "")
        bookmark = self.wevtapi.EvtCreateBookmark(bookmark_xml) if bookmark_xml else None
        if bookmark_xml and not bookmark:
            self.kernel32.CloseHandle(signal)
            raise NativeEventLogError("EvtCreateBookmark")
        flags = EVT_SUBSCRIBE_START_AFTER_BOOKMARK if bookmark_xml else EVT_SUBSCRIBE_TO_FUTURE_EVENTS
        subscription = self.wevtapi.EvtSubscribe(None, signal, channel, "*", bookmark, None, None, flags)
        if not subscription and bookmark_xml:
            stale_error = ctypes.get_last_error()
            self.wevtapi.EvtClose(bookmark)
            bookmark = None
            subscription = self.wevtapi.EvtSubscribe(None, signal, channel, "*", None, None, None,
                                                      EVT_SUBSCRIBE_TO_FUTURE_EVENTS)
            if subscription:
                self.bookmarks.pop(channel, None)
                self._save_bookmarks()
                self._diagnostic(channel, "bookmark_reset", stale_error,
                                 "El marcador no pudo reutilizarse; la lectura continua desde eventos futuros y puede existir una brecha.")
        if not subscription:
            error = ctypes.get_last_error()
            if bookmark:
                self.wevtapi.EvtClose(bookmark)
            self.kernel32.CloseHandle(signal)
            raise NativeEventLogError("EvtSubscribe", error)
        if not bookmark:
            bookmark = self.wevtapi.EvtCreateBookmark(None)
            if not bookmark:
                self.wevtapi.EvtClose(subscription)
                self.kernel32.CloseHandle(signal)
                raise NativeEventLogError("EvtCreateBookmark")
        self.subscriptions[channel] = {"signal": signal, "bookmark": bookmark, "subscription": subscription}
        self.capabilities[channel] = "subscribed_waiting_validation"

    def collect(self):
        if not self.available:
            self.capabilities = {channel: "unsupported_platform" for channel in self.channels}
            return []
        events = self.diagnostics[:]
        self.diagnostics.clear()
        with self._lock:
            for channel in self.channels:
                if self.capabilities.get(channel) == "not_available":
                    continue
                if channel not in self.subscriptions:
                    try:
                        self._subscribe(channel)
                    except NativeEventLogError as error:
                        self.capabilities[channel] = f"inaccessible_error_{error.code}"
                        self._diagnostic(channel, "subscription_error", error.code,
                                         "No fue posible suscribirse al canal; revise existencia y permisos.")
                        continue
                item = self.subscriptions[channel]
                if self.kernel32.WaitForSingleObject(item["signal"], 0) != WAIT_OBJECT_0:
                    continue
                handles = (wintypes.HANDLE * self.maximum_events)()
                returned = wintypes.DWORD()
                if not self.wevtapi.EvtNext(item["subscription"], self.maximum_events, handles, 0, 0, ctypes.byref(returned)):
                    error = ctypes.get_last_error()
                    if error != ERROR_NO_MORE_ITEMS:
                        self.capabilities[channel] = f"read_error_{error}"
                        self._diagnostic(channel, "read_error", error,
                                         "La suscripcion reporto un error; puede existir perdida de eventos.")
                    continue
                for index in range(returned.value):
                    event_handle = handles[index]
                    try:
                        xml = self._render(event_handle)
                        event = self.normalize_xml(xml, channel)
                        events.append(event)
                        if not self.wevtapi.EvtUpdateBookmark(item["bookmark"], event_handle):
                            raise NativeEventLogError("EvtUpdateBookmark")
                    finally:
                        self.wevtapi.EvtClose(event_handle)
                self.bookmarks[channel] = {"xml": self._render(item["bookmark"], EVT_RENDER_BOOKMARK),
                                           "updated_at": datetime.now(timezone.utc).isoformat()}
                self._save_bookmarks()
                self.capabilities[channel] = "validated_receiving_events"
        return events

    def _diagnostic(self, channel, condition, code, message):
        observed = datetime.now(timezone.utc).isoformat()
        identity = hashlib.sha256(f"{self.hostname}|{channel}|{condition}|{code}|{observed[:16]}".encode("utf-8")).hexdigest()
        self.diagnostics.append({
            "event_id": "wevt-health:" + identity, "observed_at": observed,
            "event_type": "collector_health", "hostname": self.hostname,
            "source": "windows_event_log_native", "provider": "wevtapi", "channel": channel,
            "category": "Other", "severity": "high", "health_condition": condition,
            "windows_error": int(code or 0), "health_message": message,
        })

    def query_history(self, channel, query="*", limit=500):
        return self._query_path(channel, query, limit, EVT_QUERY_CHANNEL_PATH)

    def query_evtx(self, path, query="*", limit=5000):
        target = Path(path)
        if target.suffix.lower() != ".evtx" or not target.is_file():
            raise ValueError("A valid EVTX file is required")
        return self._query_path(str(target), query, limit, EVT_QUERY_FILE_PATH, imported_from=str(target.name))

    def _query_path(self, path, query, limit, path_flag, imported_from=""):
        if not self.available:
            raise NativeEventLogError("Windows Event Log API unavailable", 50)
        result = self.wevtapi.EvtQuery(None, path, query or "*", path_flag | EVT_QUERY_FORWARD_DIRECTION)
        if not result:
            raise NativeEventLogError("EvtQuery")
        events = []
        try:
            while len(events) < max(1, min(int(limit), 10000)):
                handles = (wintypes.HANDLE * min(64, limit - len(events)))()
                returned = wintypes.DWORD()
                if not self.wevtapi.EvtNext(result, len(handles), handles, 0, 0, ctypes.byref(returned)):
                    error = ctypes.get_last_error()
                    if error == ERROR_NO_MORE_ITEMS:
                        break
                    raise NativeEventLogError("EvtNext", error)
                for index in range(returned.value):
                    try:
                        xml = self._render(handles[index])
                        event = self.normalize_xml(xml, "")
                        if imported_from:
                            event["imported_from"] = imported_from
                            event["source"] = "evtx_import"
                        events.append(event)
                    finally:
                        self.wevtapi.EvtClose(handles[index])
        finally:
            self.wevtapi.EvtClose(result)
        return events

    def normalize_xml(self, xml, fallback_channel=""):
        root = ET.fromstring(xml)
        system = root.find("{*}System")
        if system is None:
            raise ValueError("Event XML has no System section")
        provider_node = system.find("{*}Provider")
        time_node = system.find("{*}TimeCreated")
        execution = system.find("{*}Execution")
        security = system.find("{*}Security")
        event_id = int(system.findtext("{*}EventID", "0") or 0)
        record_id = int(system.findtext("{*}EventRecordID", "0") or 0)
        channel = system.findtext("{*}Channel", fallback_channel) or fallback_channel
        provider = provider_node.get("Name", "") if provider_node is not None else ""
        event_data = {}
        for index, node in enumerate(root.findall(".//{*}EventData/{*}Data"), 1):
            name = node.get("Name") or f"param{index}"
            value = node.text or ""
            if name in event_data:
                current = event_data[name]
                event_data[name] = current + [value] if isinstance(current, list) else [current, value]
            else:
                event_data[name] = value
        if not event_data:
            for index, node in enumerate(root.findall(".//{*}UserData//*"), 1):
                if node.text and node.text.strip():
                    event_data[node.tag.rsplit("}", 1)[-1] or f"param{index}"] = node.text
        event_type, category, severity = EVENT_MAP.get((channel, event_id), ("windows_event", "Other", self._level_severity(system.findtext("{*}Level", ""))))
        executable = self._first(event_data, "Image", "ProcessName", "NewProcessName", "ApplicationName")
        process_name = PureWindowsPath(executable).name if executable else ""
        username = self._first(event_data, "User", "TargetUserName", "SubjectUserName")
        domain = self._first(event_data, "TargetDomainName", "SubjectDomainName")
        if domain and username and "\\" not in username:
            username = f"{domain}\\{username}"
        command = self._first(event_data, "CommandLine", "ScriptBlockText", "Payload", "ContextInfo", "ServiceFileName")
        source_ip = self._first(event_data, "IpAddress", "SourceIp", "SourceIpAddress", "SourceAddress")
        source_port = self._first(event_data, "IpPort", "SourcePort")
        destination_ip = self._first(event_data, "DestinationIp", "DestinationIpAddress", "DestinationAddress")
        destination_port = self._first(event_data, "DestinationPort")
        local_address = self._address(source_ip, source_port)
        remote_address = self._address(destination_ip, destination_port)
        if event_type.startswith("authentication") and source_ip:
            remote_address, local_address = local_address, ""
        pid = self._integer(self._first(event_data, "ProcessId", "NewProcessId") or (execution.get("ProcessID", "0") if execution is not None else "0"))
        parent_pid = self._integer(self._first(event_data, "ParentProcessId", "CreatorProcessId"))
        computer = system.findtext("{*}Computer", self.hostname) or self.hostname
        created = time_node.get("SystemTime", "") if time_node is not None else ""
        level = system.findtext("{*}Level", "")
        user_sid = security.get("UserID", "") if security is not None else self._first(event_data, "SubjectUserSid", "TargetUserSid", "UserSid")
        raw_xml = xml[:self.max_xml_chars]
        channel_hash = hashlib.sha256(channel.encode("utf-8", errors="replace")).hexdigest()[:12]
        return {
            "event_id": f"wevt:{computer.lower()}:{channel_hash}:{record_id}",
            "observed_at": created or datetime.now(timezone.utc).isoformat(),
            "event_type": event_type, "hostname": computer, "pid": pid, "parent_pid": parent_pid,
            "process_name": process_name, "username": username, "executable": executable,
            "command_line": command, "local_address": local_address, "remote_address": remote_address,
            "source": "windows_event_log_native", "provider": provider, "channel": channel,
            "category": category, "severity": severity, "windows_event_id": event_id,
            "event_record_id": record_id, "computer": computer, "time_created": created,
            "level": level, "user_sid": user_sid, "event_data": event_data,
            "event_xml": raw_xml, "event_xml_truncated": len(xml) > len(raw_xml),
        }

    @staticmethod
    def _first(data, *names):
        for name in names:
            value = data.get(name, "")
            if isinstance(value, list):
                value = value[0] if value else ""
            if value not in (None, ""):
                return str(value)
        return ""

    @staticmethod
    def _integer(value):
        try:
            return int(str(value or "0"), 0)
        except ValueError:
            return 0

    @staticmethod
    def _address(host, port):
        return f"{host}:{port}".strip(":") if host else ""

    @staticmethod
    def _level_severity(level):
        return {1: "critical", 2: "high", 3: "medium", 4: "informational", 5: "informational"}.get(NativeEventLog._integer(level), "informational")
