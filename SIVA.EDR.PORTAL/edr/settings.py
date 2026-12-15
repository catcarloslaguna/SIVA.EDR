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
import os
import sys
from pathlib import Path

__title__ = "SIVA Settings"


if getattr(sys, "frozen", False):
    executable_dir = Path(sys.executable).resolve().parent
    BASE_DIR = executable_dir.parent if executable_dir.name.lower() == "bin" and (executable_dir.parent / "config.json").exists() else executable_dir
else:
    BASE_DIR = Path(__file__).resolve().parent.parent
RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", BASE_DIR))


def load_config() -> dict:
    defaults = {
        "application_name": "SIVA",
        "internal_name": "SIVA",
        "release_channel": "Version Original SIVA",
        "poll_interval_seconds": 1,
        "hash_max_bytes": 50 * 1024 * 1024,
        "database": "data/edr.db",
        "dashboard_host": "127.0.0.1",
        "dashboard_port": 8888,
        "event_retention_days": 30,
        "server_url": "",
        "ingest_token": "",
        "send_timeout_seconds": 5,
        "transport_require_https": True,
        "upload_batch_size": 100,
        "policy_refresh_seconds": 15,
        "heartbeat_seconds": 30,
        "event_log_max_per_channel": 120,
        "event_log_channels": [
            "Application", "Security", "System", "Setup", "ForwardedEvents",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-TaskScheduler/Operational",
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-WMI-Activity/Operational", "Microsoft-Windows-WinRM/Operational",
            "Microsoft-Windows-Bits-Client/Operational", "Microsoft-Windows-CodeIntegrity/Operational",
            "Microsoft-Windows-AppLocker/EXE and DLL", "Microsoft-Windows-AppLocker/MSI and Script",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
            "Microsoft-Windows-SMBClient/Security", "Microsoft-Windows-NTLM/Operational",
        ],
        "event_log_bookmark_path": "data/eventlog-bookmarks.json",
        "event_log_max_xml_chars": 131072,
        "remote_log_backup_path": "Bakup-Logs",
        "correlation_failure_threshold": 5,
        "correlation_window_seconds": 300,
        "blocking_enabled": True,
        "antimalware_enabled": True,
        "antimalware_monitored_paths": [
            r"%USERPROFILE%\Downloads", r"%USERPROFILE%\Desktop", r"%TEMP%",
            r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
        ],
        "antimalware_max_files_per_cycle": 25,
        "antimalware_hashes_file": "malware_hashes.json",
        "antimalware_defender_scan_enabled": False,
        "antimalware_quarantine_enabled": True,
        "antimalware_quarantine_path": "data/quarantine",
    }
    path = BASE_DIR / "config.json"
    if path.exists():
        defaults.update(json.loads(path.read_text(encoding="utf-8")))
    defaults["server_url"] = os.environ.get("SIVA_EDR_SERVER_URL", defaults["server_url"]).strip().rstrip("/")
    defaults["ingest_token"] = os.environ.get("SIVA_EDR_INGEST_TOKEN", defaults["ingest_token"]).strip()
    database = Path(defaults["database"])
    defaults["database_path"] = database if database.is_absolute() else BASE_DIR / database
    bookmark = Path(defaults["event_log_bookmark_path"])
    defaults["event_log_bookmark_path"] = bookmark if bookmark.is_absolute() else BASE_DIR / bookmark
    remote_backup = Path(defaults["remote_log_backup_path"])
    defaults["remote_log_backup_path"] = remote_backup if remote_backup.is_absolute() else BASE_DIR / remote_backup
    return defaults
