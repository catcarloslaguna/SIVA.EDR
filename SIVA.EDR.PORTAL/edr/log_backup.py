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

import csv
import io
import json
import os
import re
import sqlite3
import threading
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


REMOTE_LOG_BACKUP_LOCK = threading.RLock()


def remote_log_type(event_type: str) -> str:
    value = str(event_type or "eventlog").strip().lower()
    if value in {"windows_event", "service_install", "audit_policy_change", "scheduled_task",
                 "defender_detection", "defender_action", "security_configuration_change",
                 "collector_health"}:
        return "eventlog"
    if value in {"process_start", "process_end", "powershell_activity", "software_install"}:
        return "process"
    if value in {"network_connect", "dns_query"}:
        return "network"
    if value in {"authentication_success", "authentication_failure", "account_lockout", "privilege_assigned"}:
        return "security"
    if value in {"file_activity", "file_scan"}:
        return "file"
    return re.sub(r"[^a-z0-9_-]+", "-", value).strip("-") or "eventlog"


def write_remote_log_backups(backup_directory: Path, records: list[dict], received_at: datetime | None = None) -> list[Path]:
    if not records:
        return []
    current = received_at or datetime.now().astimezone()
    date_key = current.strftime("%Y%m%d")
    grouped: dict[tuple[str, str], list[dict]] = {}
    for record in records:
        event = record.get("event", {}) if isinstance(record, dict) else {}
        address = str(event.get("collector_address") or event.get("agent_address") or "sin-ip").strip()
        safe_address = re.sub(r"[^A-Za-z0-9._-]+", "-", address).strip("-") or "sin-ip"
        log_type = remote_log_type(event.get("event_type", ""))
        grouped.setdefault((safe_address, log_type), []).append(record)
    destination = Path(backup_directory)
    destination.mkdir(parents=True, exist_ok=True)
    outputs = []
    with REMOTE_LOG_BACKUP_LOCK:
        for (address, log_type), values in grouped.items():
            path = destination / f"{date_key}_{address}_{log_type}.jsonl"
            with path.open("a", encoding="utf-8", newline="\n") as output:
                for value in values:
                    document = {"received_at": current.isoformat(), **value}
                    output.write(json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n")
                output.flush()
                os.fsync(output.fileno())
            outputs.append(path)
    return outputs


def create_monthly_alert_backup(database_path: Path, backup_directory: Path, now: datetime | None = None) -> Path | None:
    current = now or datetime.now(timezone.utc)
    if current.day != 1:
        return None
    previous_month = current.replace(day=1) - timedelta(days=1)
    month_key = previous_month.strftime("%Y_%m")
    destination = Path(backup_directory) / f"backup_{month_key}.zip"
    if destination.exists() or not Path(database_path).exists():
        return destination if destination.exists() else None
    start = previous_month.replace(day=1).strftime("%Y-%m-%d")
    end = current.replace(day=1).strftime("%Y-%m-%d")
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            "SELECT * FROM alerts WHERE date(observed_at) >= date(?) AND date(observed_at) < date(?) ORDER BY observed_at",
            (start, end),
        ).fetchall()
    finally:
        connection.close()
    output = io.StringIO()
    fields = list(rows[0].keys()) if rows else ["observed_at", "severity", "rule_id", "title", "reason"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows(dict(row) for row in rows)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"alerts_{month_key}.csv", "\ufeff" + output.getvalue())
    return destination


def start_monthly_backup_scheduler(database_path: Path, backup_directory: Path) -> threading.Event:
    stop_event = threading.Event()

    def worker() -> None:
        while not stop_event.is_set():
            current = datetime.now(timezone.utc)
            create_monthly_alert_backup(database_path, backup_directory, current)
            if current.month == 12:
                next_run = current.replace(year=current.year + 1, month=1, day=1, hour=0, minute=5, second=0, microsecond=0)
            else:
                next_run = current.replace(month=current.month + 1, day=1, hour=0, minute=5, second=0, microsecond=0)
            stop_event.wait(max(60.0, (next_run - current).total_seconds()))

    threading.Thread(target=worker, name="siva-monthly-log-backup", daemon=True).start()
    return stop_event
