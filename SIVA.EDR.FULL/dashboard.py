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
import base64
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import re
import secrets
import socket
import sqlite3
import threading
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, Response, abort, jsonify, render_template, request, send_from_directory, session
from waitress import serve

from edr.detections import builtin_catalog, detect
from edr.collector import local_ipv4
from edr.categories import CATEGORIES, category_for
from edr.auth import ensure_auth, load_or_create_secret, verify
from edr.log_backup import start_monthly_backup_scheduler, write_remote_log_backups
from edr.settings import BASE_DIR, RESOURCE_DIR, load_config
from edr.storage import Storage
from edr.wevtapi import NativeEventLog, NativeEventLogError

__title__ = "SIVA Dashboard"
__author__ = "Carlos Enrique Miguel Martinez"

config = load_config()
storage = Storage(config["database_path"])
storage.close()
app = Flask(__name__, template_folder=str(RESOURCE_DIR / "templates"))
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")

DATA_DIRECTORY = Path(config["database_path"]).parent
AUTH_RECORD, INITIAL_PASSWORD = ensure_auth(DATA_DIRECTORY)
app.secret_key = load_or_create_secret(DATA_DIRECTORY)

TOKEN_PATH = Path(config["database_path"]).parent / "management.token"
if TOKEN_PATH.exists():
    MANAGEMENT_TOKEN = TOKEN_PATH.read_text(encoding="utf-8").strip()
else:
    MANAGEMENT_TOKEN = secrets.token_urlsafe(32)
    TOKEN_PATH.write_text(MANAGEMENT_TOKEN, encoding="utf-8")

FILTER_COLUMNS = {
    "severity": "severity",
    "category": "category",
    "event_type": "event_type",
    "process": "process_name",
    "username": "username",
    "command": "command_line",
    "endpoint": "hostname",
    "agent_ip": "collector_address",
    "source": "source",
    "provider": "provider",
    "channel": "channel",
    "windows_event_id": "windows_event_id",
}

INGEST_TOKEN_PATH = Path(config["database_path"]).parent / "ingest.token"
if config["ingest_token"]:
    INGEST_TOKEN = config["ingest_token"]
elif INGEST_TOKEN_PATH.exists():
    INGEST_TOKEN = INGEST_TOKEN_PATH.read_text(encoding="utf-8").strip()
else:
    INGEST_TOKEN = secrets.token_urlsafe(32)
    INGEST_TOKEN_PATH.write_text(INGEST_TOKEN, encoding="utf-8")

AGENT_CONFIGURATION_PATH = BASE_DIR / "agent-config.json"


def generate_agent_configuration(port=None) -> dict:
    """Crea el archivo portatil que vincula agentes con este servidor SIVA."""
    server_address = local_ipv4()
    server_port = int(port or config["dashboard_port"])
    configured_url = str(config.get("server_url", "")).strip().lower()
    use_https = configured_url.startswith("https://")
    scheme = "https" if use_https else "http"
    document = {
        "application_name": "SIVA EDR",
        "configuration_type": "agent_connection",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "server_ipv4": server_address,
        "server_url": f"{scheme}://{server_address}:{server_port}",
        "dashboard_port": server_port,
        "ingest_token": INGEST_TOKEN,
        "transport_require_https": use_https,
    }
    temporary = AGENT_CONFIGURATION_PATH.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(AGENT_CONFIGURATION_PATH)
    return document

HASH_FILE = Path(config.get("antimalware_hashes_file", "malware_hashes.json"))
if not HASH_FILE.is_absolute():
    HASH_FILE = BASE_DIR / HASH_FILE
HASH_FILE_LOCK = threading.RLock()
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


def load_hash_document() -> dict:
    with HASH_FILE_LOCK:
        try:
            raw = json.loads(HASH_FILE.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raw = {}
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError(f"No fue posible leer malware_hashes.json: {error}") from error
        if isinstance(raw, list):
            raw = {"sha256": raw}
        if not isinstance(raw, dict) or not isinstance(raw.get("sha256", []), list):
            raise ValueError("malware_hashes.json no contiene una lista SHA-256 valida.")
        hashes = sorted({str(value).strip().lower() for value in raw.get("sha256", [])
                         if SHA256_PATTERN.fullmatch(str(value).strip())})
        metadata = raw.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}
        return {
            "_comment": "SIVA - Carlos Enrique Miguel Martinez. Indicadores SHA-256 validados.",
            "sha256": hashes,
            "metadata": {str(key).lower(): value for key, value in metadata.items()
                         if SHA256_PATTERN.fullmatch(str(key)) and isinstance(value, dict)},
        }


def save_hash_document(document: dict) -> None:
    HASH_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = HASH_FILE.with_suffix(HASH_FILE.suffix + ".tmp")
    with HASH_FILE_LOCK:
        temporary.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        temporary.replace(HASH_FILE)


def hash_entries() -> list[dict]:
    document = load_hash_document()
    rows = []
    for digest in document["sha256"]:
        details = document["metadata"].get(digest, {})
        rows.append({
            "sha256": digest,
            "comment": str(details.get("comment", details.get("description", ""))),
            "description": str(details.get("comment", details.get("description", ""))),
            "source": str(details.get("source", "")),
            "created_at": str(details.get("created_at", "")),
            "updated_at": str(details.get("updated_at", "")),
        })
    return rows


def normalize_hash_payload(payload: dict) -> dict:
    digest = str(payload.get("sha256", "")).strip().lower()
    if not SHA256_PATTERN.fullmatch(digest):
        raise ValueError("El indicador debe ser un hash SHA-256 de 64 caracteres hexadecimales.")
    return {
        "sha256": digest,
        "comment": str(payload.get("comment", payload.get("description", ""))).strip()[:500],
        "source": str(payload.get("source", "")).strip()[:160],
    }


def publish_hash_change() -> None:
    database = Storage(config["database_path"])
    try:
        database.publish_policy()
    finally:
        database.close()


def query(sql: str, parameters: tuple = ()) -> list[dict]:
    connection = sqlite3.connect(config["database_path"])
    connection.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in connection.execute(sql, parameters).fetchall()]
    finally:
        connection.close()


def live_timeline(window: str) -> tuple[list[dict], dict]:
    options = {
        "60m": {"points": 60, "minutes": 1, "label": "Ultimos 60 minutos", "interval": "1 minuto"},
        "6h": {"points": 24, "minutes": 15, "label": "Ultimas 6 horas", "interval": "15 minutos"},
        "12h": {"points": 24, "minutes": 30, "label": "Ultimas 12 horas", "interval": "30 minutos"},
        "24h": {"points": 24, "minutes": 60, "label": "Ultimas 24 horas", "interval": "1 hora"},
    }
    selected = window if window in options else "60m"
    setting = options[selected]
    step = timedelta(minutes=setting["minutes"])
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    current = now.replace(minute=now.minute - now.minute % setting["minutes"])
    start = current - step * (setting["points"] - 1)
    timeline = []
    buckets = {}
    for index in range(setting["points"]):
        slot = start + step * index
        item = {"slot": slot.isoformat(), "hour": slot.strftime("%Y-%m-%dT%H"), "critical": 0, "high": 0, "medium": 0, "low": 0}
        timeline.append(item)
        buckets[slot] = item
    rows = query("SELECT observed_at,severity FROM alerts WHERE observed_at >= ? ORDER BY observed_at", (start.isoformat(),))
    for row in rows:
        try:
            observed = datetime.fromisoformat(str(row["observed_at"]).replace("Z", "+00:00")).astimezone(timezone.utc)
        except (TypeError, ValueError):
            continue
        observed = observed.replace(second=0, microsecond=0)
        elapsed_minutes = int((observed - start).total_seconds() // 60)
        if elapsed_minutes < 0:
            continue
        slot = start + step * (elapsed_minutes // setting["minutes"])
        severity = str(row["severity"] or "").lower()
        if slot in buckets and severity in {"critical", "high", "medium", "low"}:
            buckets[slot][severity] += 1
    return timeline, {"window": selected, "label": setting["label"], "interval": setting["interval"], "refresh_seconds": 5}


def require_management_token() -> None:
    if session.get("authenticated"):
        return
    supplied = request.headers.get("X-EDR-Token", "")
    if not supplied or not hmac.compare_digest(supplied, MANAGEMENT_TOKEN):
        abort(403)


def require_ingest_token() -> None:
    supplied = request.headers.get("X-EDR-Ingest-Token", "")
    if not supplied or not hmac.compare_digest(supplied, INGEST_TOKEN):
        abort(403)


def normalized_rule(source: dict) -> dict:
    rule_id = str(source.get("rule_id", "")).strip().upper()
    title = str(source.get("title", "")).strip()
    severity = str(source.get("severity", "medium")).strip().lower()
    category = str(source.get("category", "Other")).strip()
    event_type = str(source.get("event_type", "process_start")).strip().lower()
    match_mode = str(source.get("match_mode", "all")).strip().lower()
    builtin_ids = {rule["rule_id"] for rule in builtin_catalog()}
    if not re.fullmatch(r"USR-[A-Z0-9_-]{1,40}", rule_id) and rule_id not in builtin_ids:
        raise ValueError("Utilice un identificador USR- para una regla nueva o edite una regla integrada existente.")
    if not title or len(title) > 120:
        raise ValueError("El titulo es obligatorio y no debe superar 120 caracteres.")
    if severity not in {"low", "medium", "high", "critical"}:
        raise ValueError("La severidad seleccionada no es valida.")
    if category not in CATEGORIES:
        raise ValueError("La categoria seleccionada no es valida.")
    supported_rule_event_types = {
        "any", "process_start", "process_end", "network_connect", "dns_query",
        "software_install", "file_activity", "file_scan", "registry_activity",
        "authentication_success", "authentication_failure", "account_lockout",
        "privilege_assigned", "powershell_activity", "windows_event", "service_install",
        "audit_policy_change", "scheduled_task", "defender_detection", "defender_action",
        "security_configuration_change", "collector_health",
    }
    if event_type not in supported_rule_event_types:
        raise ValueError("El tipo de evento seleccionado no es valido.")
    if match_mode not in {"all", "any"}:
        raise ValueError("El modo de coincidencia seleccionado no es valido.")
    rule = {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "category": category,
        "description": str(source.get("description", "")).strip()[:500],
        "event_type": event_type,
        "process_pattern": str(source.get("process_pattern", "")).strip()[:500],
        "command_pattern": str(source.get("command_pattern", "")).strip()[:500],
        "executable_pattern": str(source.get("executable_pattern", "")).strip()[:500],
        "username_pattern": str(source.get("username_pattern", "")).strip()[:500],
        "remote_ip_pattern": str(source.get("remote_ip_pattern", "")).strip()[:500],
        "match_mode": match_mode,
        "block_enabled": 1 if source.get("block_enabled", False) else 0,
        "enabled": 1 if source.get("enabled", True) else 0,
        "target_endpoint": str(source.get("target_endpoint", "")).strip()[:255],
    }
    pattern_fields = ("process_pattern", "command_pattern", "executable_pattern", "username_pattern", "remote_ip_pattern")
    if rule_id.startswith("USR-") and not any(rule[field] for field in pattern_fields):
        raise ValueError("Debe proporcionar al menos un patron de deteccion.")
    return rule


def build_filters(table: str) -> tuple[str, tuple]:
    conditions = []
    parameters = []
    for argument, column in FILTER_COLUMNS.items():
        value = request.args.get(argument, "").strip()
        if not value:
            continue
        if argument in {"severity", "category", "event_type"}:
            conditions.append(f"{column} = ? COLLATE NOCASE")
            parameters.append(value)
        else:
            conditions.append(f"COALESCE({column}, '') LIKE ? COLLATE NOCASE")
            parameters.append(f"%{value}%")
    ip_value = request.args.get("ip", "").strip()
    if ip_value:
        conditions.append("(COALESCE(local_address, '') LIKE ? OR COALESCE(remote_address, '') LIKE ?)")
        parameters.extend((f"%{ip_value}%", f"%{ip_value}%"))
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()
    if date_from:
        conditions.append("date(observed_at) >= date(?)")
        parameters.append(date_from)
    if date_to:
        conditions.append("date(observed_at) <= date(?)")
        parameters.append(date_to)
    return (" WHERE " + " AND ".join(conditions) if conditions else "", tuple(parameters))


def select_rows(table: str, limit: int) -> list[dict]:
    where, parameters = build_filters(table)
    if table == "alerts" and not request.args.get("severity", "").strip():
        order = "CASE lower(severity) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, id DESC"
    else:
        order = "id DESC"
    return query(f"SELECT * FROM {table}{where} ORDER BY {order} LIMIT ?", parameters + (limit,))


def enrich_source_addresses(rows: list[dict]) -> list[dict]:
    endpoint_addresses = {row["hostname"]: row["collector_address"] for row in query("SELECT hostname,collector_address FROM endpoints")}
    local_hostname = socket.gethostname().lower()
    for row in rows:
        try:
            payload = row.get("payload") if isinstance(row.get("payload"), dict) else json.loads(row.get("payload") or "{}")
        except (TypeError, json.JSONDecodeError):
            payload = {}
        source = str(row.get("collector_address") or payload.get("agent_address") or
                     payload.get("collector_address") or endpoint_addresses.get(row.get("hostname"), "")).strip()
        if not source and str(row.get("hostname", "")).lower() == local_hostname:
            source = local_ipv4()
        row["collector_address"] = source
    return rows


def json_rows(table: str, limit: int) -> list[dict]:
    rows = enrich_source_addresses(select_rows(table, limit))
    for row in rows:
        row["payload"] = json.loads(row["payload"])
    return rows


def safe_csv_value(value) -> str:
    result = "" if value is None else str(value)
    if result.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + result
    return result


def export_csv(table: str) -> Response:
    rows = enrich_source_addresses(select_rows(table, 10000))
    fields = [
        "id", "observed_at", "severity", "category", "rule_id", "title", "reason",
        "event_type", "hostname", "pid", "process_name", "username",
        "command_line", "local_address", "remote_address", "collector_address",
    ] if table == "alerts" else [
        "id", "observed_at", "severity", "category", "event_type", "source", "provider",
        "hostname", "pid", "parent_pid", "process_name", "username", "executable", "sha256",
        "windows_event_id", "event_record_id", "channel", "computer", "time_created", "level", "user_sid",
        "command_line", "local_address", "remote_address", "collector_address",
    ]
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({field: safe_csv_value(row.get(field)) for field in fields})
    filename = f"siva_edr_{table}.csv"
    return Response(
        "\ufeff" + output.getvalue(),
        content_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/")
def index():
    return render_template(
        "index.html",
        application_name=config["application_name"],
        internal_name=config["internal_name"],
    )


@app.get("/favicon.ico")
def favicon():
    return send_from_directory(
        str(RESOURCE_DIR / "assets"),
        "favicon-blue.ico",
        mimetype="image/vnd.microsoft.icon",
    )


@app.get("/assets/<path:filename>")
def product_asset(filename: str):
    return send_from_directory(str(RESOURCE_DIR / "assets"), filename)


@app.post("/api/login")
def login():
    payload = request.get_json(silent=True) or {}
    authenticated_user = verify(AUTH_RECORD, str(payload.get("username", "")), str(payload.get("password", "")))
    if not authenticated_user:
        return jsonify({"error": "Usuario o contrasena incorrectos."}), 401
    session.clear()
    session["authenticated"] = True
    session["username"] = authenticated_user["username"]
    session["role"] = authenticated_user.get("role", "administrador")
    return jsonify({"authenticated": True, "username": session["username"], "role": session["role"]})


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify({"authenticated": False})


@app.get("/api/session")
def session_status():
    return jsonify({"authenticated": bool(session.get("authenticated")), "username": session.get("username", "")})


@app.before_request
def protect_dashboard_api():
    public = {"index", "login", "logout", "session_status", "ingest", "agent_policy", "agent_heartbeat"}
    if request.endpoint and request.endpoint not in public and request.path.startswith("/api/") and not session.get("authenticated"):
        abort(401)


def endpoint_source_address(reported: object = "") -> str:
    observed = str(request.remote_addr or "").strip()
    candidate = str(reported or "").strip()
    try:
        observed_ip = ipaddress.ip_address(observed)
    except ValueError:
        observed_ip = None
    try:
        reported_ip = ipaddress.ip_address(candidate)
    except ValueError:
        reported_ip = None
    if observed_ip and not observed_ip.is_loopback:
        return observed
    if reported_ip and not reported_ip.is_loopback:
        return candidate
    return observed or candidate


@app.get("/api/summary")
def summary():
    timeline, timeline_meta = live_timeline(request.args.get("timeline_window", "60m"))
    totals = query("""SELECT (SELECT COUNT(*) FROM events) events,
        (SELECT COUNT(*) FROM alerts) alerts,
        (SELECT COUNT(*) FROM endpoints WHERE datetime(last_seen) >= datetime('now','-2 minutes')) endpoints,
        (SELECT COUNT(*) FROM endpoints) total_endpoints,
        (SELECT COUNT(*) FROM alerts WHERE rule_id='RESP-001') blocked""")
    severities = query("SELECT severity, COUNT(*) count FROM alerts GROUP BY severity")
    top_rules = query("SELECT rule_id,title,COUNT(*) count FROM alerts GROUP BY rule_id,title ORDER BY count DESC LIMIT 10")
    top_endpoints = query("SELECT hostname label,COUNT(*) count FROM alerts GROUP BY hostname ORDER BY count DESC LIMIT 10")
    top_users = query("SELECT CASE WHEN username IS NULL OR username='' THEN 'Sin usuario' ELSE username END label,COUNT(*) count FROM alerts GROUP BY label ORDER BY count DESC LIMIT 10")
    top_processes = query("SELECT CASE WHEN process_name IS NULL OR process_name='' THEN 'Desconocido' ELSE process_name END label,COUNT(*) count FROM alerts GROUP BY label ORDER BY count DESC LIMIT 10")
    event_types = query("SELECT event_type label,COUNT(*) count FROM alerts GROUP BY event_type ORDER BY count DESC")
    database = Storage(config["database_path"])
    try:
        saved = database.list_rules()
    finally:
        database.close()
    custom_count = sum(1 for rule in saved if rule["rule_id"].startswith("USR-"))
    totals[0]["rules"] = len(builtin_catalog()) + custom_count
    return jsonify({"totals": totals[0], "severities": severities, "top_rules": top_rules,
                    "timeline": timeline, "timeline_meta": timeline_meta, "top_endpoints": top_endpoints, "top_users": top_users,
                    "top_processes": top_processes, "event_types": event_types})


@app.get("/api/export/executive-report.html")
def export_executive_report():
    timeline, timeline_meta = live_timeline(request.args.get("timeline_window", "60m"))
    totals = query("""SELECT (SELECT COUNT(*) FROM events) events,
        (SELECT COUNT(*) FROM alerts) alerts,
        (SELECT COUNT(*) FROM endpoints WHERE datetime(last_seen) >= datetime('now','-2 minutes')) endpoints,
        (SELECT COUNT(*) FROM endpoints) total_endpoints,
        (SELECT COUNT(*) FROM alerts WHERE rule_id='RESP-001') blocked""")[0]
    severities = {row["severity"]: row["count"] for row in query("SELECT severity,COUNT(*) count FROM alerts GROUP BY severity")}
    top_rules = query("SELECT rule_id,title,COUNT(*) count FROM alerts GROUP BY rule_id,title ORDER BY count DESC LIMIT 10")
    event_types = query("SELECT event_type label,COUNT(*) count FROM alerts GROUP BY event_type ORDER BY count DESC")
    top_processes = query("SELECT CASE WHEN process_name IS NULL OR process_name='' THEN 'Desconocido' ELSE process_name END label,COUNT(*) count FROM alerts GROUP BY label ORDER BY count DESC LIMIT 10")
    top_endpoints = query("SELECT hostname label,COUNT(*) count FROM alerts GROUP BY hostname ORDER BY count DESC LIMIT 10")
    top_users = query("SELECT CASE WHEN username IS NULL OR username='' THEN 'Sin usuario' ELSE username END label,COUNT(*) count FROM alerts GROUP BY label ORDER BY count DESC LIMIT 10")
    endpoint_risk = query("""SELECT hostname,collector_address,COUNT(*) total,
        SUM(CASE WHEN lower(severity)='critical' THEN 1 ELSE 0 END) critical,
        SUM(CASE WHEN lower(severity)='high' THEN 1 ELSE 0 END) high,
        SUM(CASE WHEN lower(severity)='medium' THEN 1 ELSE 0 END) medium,
        SUM(CASE WHEN lower(severity)='low' THEN 1 ELSE 0 END) low,
        MAX(observed_at) last_alert FROM alerts GROUP BY hostname,collector_address
        ORDER BY critical DESC,high DESC,total DESC LIMIT 10""")
    malware_hashes = hash_entries()
    quarantine_items = quarantine_rows()
    malware_activity = query("""SELECT a.observed_at,a.severity,a.rule_id,a.title,a.hostname,
        a.process_name,COALESCE(e.executable,'') executable,COALESCE(e.sha256,'') sha256
        FROM alerts a LEFT JOIN events e ON e.event_id=a.event_id
        WHERE a.rule_id LIKE 'MAL-%'
        ORDER BY a.observed_at DESC LIMIT 500""")
    malware_metrics = {
        "hashes": len(malware_hashes),
        "quarantined": len(quarantine_items),
        "available": sum(1 for item in quarantine_items if item.get("exists")),
        "alerts": len(malware_activity),
        "endpoints": len({item.get("hostname") for item in malware_activity if item.get("hostname")}),
    }
    generated_at = datetime.now(timezone(timedelta(hours=-6))).strftime("%Y-%m-%d %H:%M:%S")
    filename = f"SIVA_EDR_Reporte_Ejecutivo_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    logo_path = RESOURCE_DIR / "assets" / "siva-report-logo.png"
    logo_data = "data:image/png;base64," + base64.b64encode(logo_path.read_bytes()).decode("ascii")
    report = render_template("executive_report.html", generated_at=generated_at, totals=totals,
                             severities=severities, timeline=timeline, timeline_meta=timeline_meta,
                             top_rules=top_rules, event_types=event_types, top_processes=top_processes,
                             top_endpoints=top_endpoints, top_users=top_users, endpoint_risk=endpoint_risk,
                             malware_hashes=malware_hashes, quarantine_items=quarantine_items,
                             malware_activity=malware_activity, malware_metrics=malware_metrics,
                             logo_data=logo_data)
    return Response(report, mimetype="text/html", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/endpoint-risk")
def endpoint_risk():
    rows = query("""SELECT
        CASE WHEN a.hostname IS NULL OR a.hostname='' THEN 'Sin nombre' ELSE a.hostname END hostname,
        COALESCE(NULLIF(MAX(a.collector_address),''),NULLIF(MAX(e.collector_address),''),'Sin IP') collector_address,
        COUNT(*) total,
        SUM(CASE WHEN lower(a.severity)='critical' THEN 1 ELSE 0 END) critical,
        SUM(CASE WHEN lower(a.severity)='high' THEN 1 ELSE 0 END) high,
        SUM(CASE WHEN lower(a.severity)='medium' THEN 1 ELSE 0 END) medium,
        SUM(CASE WHEN lower(a.severity)='low' THEN 1 ELSE 0 END) low,
        MAX(a.observed_at) last_alert
        FROM alerts a
        LEFT JOIN endpoints e ON lower(e.hostname)=lower(a.hostname)
        GROUP BY CASE WHEN a.hostname IS NULL OR a.hostname='' THEN 'Sin nombre' ELSE a.hostname END
        ORDER BY critical DESC, high DESC, total DESC, hostname
        LIMIT 250""")
    return jsonify(rows)


def policy_payload(hostname: str = "", endpoint_id: str = "") -> dict:
    database = Storage(config["database_path"])
    try:
        all_rules = database.list_rules()
        state = database.policy_state()
        endpoint_action = database.endpoint_action(endpoint_id) if endpoint_id else None
    finally:
        database.close()
    endpoint_key = hostname.strip().casefold()
    rules = [row for row in all_rules if not row.get("target_endpoint") or row.get("target_endpoint", "").casefold() == endpoint_key]
    clean = []
    for row in rules:
        clean.append({key: row[key] for key in (
            "rule_id", "title", "severity", "description", "event_type", "process_pattern",
            "command_pattern", "executable_pattern", "username_pattern", "remote_ip_pattern",
            "match_mode", "block_enabled", "enabled", "target_endpoint",
        )})
    malware_hashes = load_hash_document()["sha256"]
    action_payload = ({key: endpoint_action[key] for key in ("action", "request_id", "status", "requested_at")}
                      if endpoint_action else None)
    encoded = json.dumps({"revision": state["revision"], "rules": clean, "malware_hashes": malware_hashes,
                          "endpoint_action": action_payload}, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return {"version": hashlib.sha256(encoded).hexdigest()[:16], "revision": state["revision"],
            "published_at": state["published_at"], "rules": clean, "malware_hashes": malware_hashes,
            "endpoint_action": action_payload}


def endpoint_is_isolated(endpoint: dict, action: dict = None) -> bool:
    try:
        details = json.loads(endpoint.get("details") or "{}")
    except (TypeError, json.JSONDecodeError):
        details = {}
    if str(details.get("isolation_state", "")).lower() == "isolated":
        return True
    current = action or {}
    return (str(current.get("action", "")).lower() == "isolate" and
            str(current.get("status", "")).lower() == "applied")


def endpoint_is_online(endpoint: dict, now=None) -> bool:
    reference = now or datetime.now(timezone.utc)
    try:
        seen = datetime.fromisoformat(str(endpoint.get("last_seen", "")).replace("Z", "+00:00"))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        return ((reference - seen.astimezone(timezone.utc)).total_seconds() <= 120 and
                endpoint.get("status") == "active")
    except (TypeError, ValueError):
        return False


@app.get("/api/policy/status")
def policy_status():
    policy = policy_payload()
    database = Storage(config["database_path"])
    try:
        endpoints = database.list_endpoints()
        endpoint_actions = database.endpoint_actions()
    finally:
        database.close()
    now = datetime.now(timezone.utc)
    counts = {"updated": 0, "pending": 0, "offline": 0, "isolated": 0}
    for endpoint in endpoints:
        try:
            current_ip = ipaddress.ip_address(str(endpoint.get("collector_address", "")))
        except ValueError:
            current_ip = None
        try:
            details = json.loads(endpoint.get("details") or "{}")
            reported = ipaddress.ip_address(str(details.get("agent_address", "")))
        except (TypeError, ValueError, json.JSONDecodeError):
            reported = None
        if (not current_ip or current_ip.is_loopback) and reported and not reported.is_loopback:
            endpoint["collector_address"] = str(reported)
        elif (not current_ip or current_ip.is_loopback) and endpoint.get("hostname", "").lower() == socket.gethostname().lower():
            endpoint["collector_address"] = local_ipv4()
        online = endpoint_is_online(endpoint, now)
        endpoint_action = endpoint_actions.get(endpoint.get("endpoint_id", ""), {})
        isolated = endpoint_is_isolated(endpoint, endpoint_action)
        endpoint["isolated"] = isolated
        if isolated:
            state = "isolated"
        elif not online or endpoint["status"] != "active":
            state = "offline"
        elif endpoint["policy_version"] == policy_payload(endpoint.get("hostname", ""), endpoint.get("endpoint_id", ""))["version"]:
            state = "updated"
        else:
            state = "pending"
        endpoint["sync_status"] = state
        endpoint["endpoint_action"] = endpoint_action
        counts[state] += 1
    return jsonify({"version": policy["version"], "revision": policy["revision"],
                    "published_at": policy["published_at"], "rule_count": len(policy["rules"]),
                    "counts": counts, "endpoints": endpoints})


@app.post("/api/policy/publish")
def publish_policy():
    database = Storage(config["database_path"])
    try:
        database.publish_policy()
    finally:
        database.close()
    return jsonify(policy_payload())


@app.get("/api/agent/policy")
def agent_policy():
    require_ingest_token()
    return jsonify(policy_payload(request.args.get("hostname", ""), request.args.get("endpoint_id", "")))


@app.post("/api/endpoints/action")
def endpoint_action_request():
    payload = request.get_json(silent=True) or {}
    action = str(payload.get("action", "")).strip().lower()
    endpoint_ids = payload.get("endpoint_ids", [])
    if action not in {"refresh", "isolate", "recover"}:
        return jsonify({"error": "La accion debe ser refresh, isolate o recover."}), 400
    if not isinstance(endpoint_ids, list) or not 1 <= len(endpoint_ids) <= 200:
        return jsonify({"error": "Seleccione entre 1 y 200 equipos."}), 400
    request_id = secrets.token_hex(16)
    database = Storage(config["database_path"])
    try:
        registered = {row.get("endpoint_id", ""): row for row in database.list_endpoints()}
        actions = database.endpoint_actions()
        rejected = []
        eligible = []
        for endpoint_id in endpoint_ids:
            identity = str(endpoint_id).strip().lower()
            endpoint = registered.get(identity)
            if not endpoint:
                rejected.append({"endpoint_id": identity, "reason": "Equipo no registrado."})
                continue
            isolated = endpoint_is_isolated(endpoint, actions.get(identity, {}))
            if action == "refresh" and isolated:
                rejected.append({"endpoint_id": identity, "reason": "El equipo esta aislado y no puede sincronizar politicas."})
                continue
            if action == "isolate" and isolated:
                rejected.append({"endpoint_id": identity, "reason": "El equipo ya esta aislado."})
                continue
            if action == "recover" and not isolated:
                rejected.append({"endpoint_id": identity, "reason": "El equipo no esta aislado."})
                continue
            eligible.append(identity)
        accepted = database.set_endpoint_actions(eligible, action, request_id) if eligible else 0
    finally:
        database.close()
    if not accepted:
        reason = rejected[0]["reason"] if rejected else "Ningun equipo seleccionado esta registrado."
        return jsonify({"error": reason, "rejected": rejected}), 409
    return jsonify({"accepted": accepted, "rejected": rejected, "action": action, "request_id": request_id}), 202


@app.post("/api/agent/heartbeat")
def agent_heartbeat():
    require_ingest_token()
    payload = request.get_json(silent=True) or {}
    hostname = str(payload.get("hostname", "")).strip()
    if not hostname:
        return jsonify({"error": "El nombre del equipo es obligatorio."}), 400
    database = Storage(config["database_path"])
    try:
        database.update_endpoint(
            hostname, endpoint_source_address(payload.get("agent_address")), str(payload.get("agent_version", "")),
            str(payload.get("policy_version", "")), str(payload.get("status", "active")), payload,
            endpoint_id=str(payload.get("endpoint_id", "")),
        )
        acknowledgement = payload.get("endpoint_action_ack", {})
        if isinstance(acknowledgement, dict) and acknowledgement.get("request_id"):
            database.acknowledge_endpoint_action(
                str(payload.get("endpoint_id", "")), str(acknowledgement.get("request_id", "")),
                str(acknowledgement.get("status", "failed")), str(acknowledgement.get("message", "")),
            )
    finally:
        database.close()
    return jsonify({"accepted": True, "policy": policy_payload(hostname, str(payload.get("endpoint_id", "")))["version"]}), 201


@app.get("/api/endpoints")
def endpoints():
    database = Storage(config["database_path"])
    try:
        rows = database.list_endpoints()
    finally:
        database.close()
    return jsonify(rows)


@app.delete("/api/endpoints/<endpoint_id>")
def retire_endpoint(endpoint_id: str):
    require_management_token()
    database = Storage(config["database_path"])
    try:
        endpoint = next((row for row in database.list_endpoints()
                         if row.get("endpoint_id") == endpoint_id.strip().lower()), None)
        if not endpoint:
            return jsonify({"error": "No se encontro el equipo."}), 404
        if endpoint_is_online(endpoint):
            return jsonify({"error": "El equipo sigue conectado. Detenga el agente antes de darlo de baja."}), 409
        retired = database.retire_endpoint(endpoint_id)
    finally:
        database.close()
    if not retired:
        return jsonify({"error": "No se pudo dar de baja el equipo."}), 409
    return jsonify({"retired": True, "endpoint_id": endpoint_id,
                    "message": "Equipo dado de baja. Sus eventos y alertas fueron conservados."})


@app.get("/api/endpoints/<endpoint_id>/os-history")
def endpoint_os_history(endpoint_id):
    database = Storage(config["database_path"])
    try:
        rows = database.list_endpoint_os_history(endpoint_id)
    finally:
        database.close()
    return jsonify(rows)


@app.get("/api/quarantine")
def quarantine_inventory():
    return jsonify(quarantine_rows())


def quarantine_rows() -> list[dict]:
    database = Storage(config["database_path"])
    try:
        endpoints = database.list_endpoints()
    finally:
        database.close()
    items = []
    for endpoint in endpoints:
        try:
            details = json.loads(endpoint.get("details") or "{}")
        except (json.JSONDecodeError, TypeError):
            details = {}
        for source in details.get("quarantine_items", [])[:200]:
            if not isinstance(source, dict):
                continue
            items.append({
                "timestamp": str(source.get("timestamp", "")),
                "sha256": str(source.get("sha256", "")),
                "original_path": str(source.get("original_path", "")),
                "quarantine_path": str(source.get("quarantine_path", "")),
                "exists": bool(source.get("exists", False)),
                "size": int(source.get("size", 0) or 0),
                "endpoint_id": endpoint.get("endpoint_id", ""),
                "hostname": endpoint.get("hostname", ""),
                "collector_address": endpoint.get("collector_address", ""),
                "last_seen": endpoint.get("last_seen", ""),
            })
    items.sort(key=lambda item: item["timestamp"], reverse=True)
    return items[:2000]


@app.post("/api/ingest")
def ingest():
    require_ingest_token()
    payload = request.get_json(force=True)
    items = payload.get("items", []) if isinstance(payload, dict) else []
    if not isinstance(items, list) or not 1 <= len(items) <= 200:
        return jsonify({"error": "La solicitud debe contener entre 1 y 200 elementos de telemetria."}), 400
    database = Storage(config["database_path"])
    accepted = 0
    duplicates = 0
    backup_records = []
    try:
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("event"), dict) or not isinstance(item.get("alerts", []), list):
                return jsonify({"error": "El elemento de telemetria no es valido."}), 400
            event = dict(item["event"])
            required = ("event_id", "observed_at", "event_type", "hostname")
            if any(not str(event.get(field, "")).strip() for field in required):
                return jsonify({"error": "Falta un campo obligatorio en el evento de telemetria."}), 400
            supported_types = {"process_start", "process_end", "network_connect", "dns_query", "software_install",
                               "file_activity", "file_scan", "registry_activity", "authentication_success",
                               "authentication_failure", "account_lockout", "privilege_assigned", "powershell_activity",
                               "windows_event", "service_install", "audit_policy_change", "scheduled_task",
                               "defender_detection", "defender_action", "security_configuration_change", "collector_health"}
            if event["event_type"] not in supported_types:
                return jsonify({"error": "El tipo de evento no es compatible."}), 400
            event["hostname"] = str(event["hostname"])[:255]
            event["category"] = str(event.get("category", "Other"))[:64]
            event["severity"] = str(event.get("severity", "informational")).lower()[:32]
            event["source"] = str(event.get("source", "endpoint_collector"))[:128]
            event["provider"] = str(event.get("provider", event["source"]))[:255]
            event["collector_address"] = endpoint_source_address(event.get("agent_address") or event.get("collector_address"))
            database.update_endpoint(
                event["hostname"], event["collector_address"], str(event.get("agent_version", "Version Original SIVA")),
                str(event.get("policy_version", "unknown")), "active", event,
                endpoint_id=str(event.get("endpoint_id", "")),
            )
            alerts = []
            for source in item.get("alerts", [])[:50]:
                if not isinstance(source, dict):
                    continue
                severity = str(source.get("severity", "medium")).lower()
                if severity not in {"low", "medium", "high", "critical"}:
                    severity = "medium"
                alerts.append({
                    "rule_id": str(source.get("rule_id", "REMOTE"))[:64],
                    "severity": severity,
                    "category": str(source.get("category") or category_for(source.get("rule_id", "REMOTE"), source.get("title", "")))[:64],
                    "title": str(source.get("title", "Deteccion remota"))[:160],
                    "reason": str(source.get("reason", "Deteccion remota de SIVA."))[:1000],
                    "mitre_technique": str(source.get("mitre_technique", ""))[:64],
                })
            if database.add_event(event, alerts):
                accepted += 1
                backup_records.append({"event": event, "alerts": alerts})
            else:
                duplicates += 1
    finally:
        database.close()
    backup_error = ""
    backup_files = []
    try:
        backup_files = [path.name for path in write_remote_log_backups(config["remote_log_backup_path"], backup_records)]
    except OSError as error:
        backup_error = str(error)[:300]
    return jsonify({"accepted": accepted, "duplicates": duplicates, "backup_files": backup_files,
                    "backup_error": backup_error}), 201


@app.get("/api/events")
def events():
    limit = min(max(request.args.get("limit", 100, type=int), 1), 500)
    return jsonify(json_rows("events", limit))


@app.get("/api/windows-event-channels")
def windows_event_channels():
    reader = NativeEventLog(channels=[])
    try:
        channels = reader.enumerate_channels()
        return jsonify({"channels": channels, "count": len(channels)})
    except NativeEventLogError as error:
        return jsonify({"error": str(error), "code": error.code}), 503
    finally:
        reader.close()


def evtx_xpath(event_id: str, provider: str, date_from: str, date_to: str) -> str:
    conditions = []
    if event_id:
        if not event_id.isdigit():
            raise ValueError("El Event ID debe ser numerico.")
        conditions.append(f"EventID={int(event_id)}")
    if provider:
        if not re.fullmatch(r"[A-Za-z0-9_. /-]{1,255}", provider):
            raise ValueError("El proveedor contiene caracteres no permitidos.")
        conditions.append(f"Provider[@Name='{provider}']")
    for value, operator in ((date_from, ">="), (date_to, "<=")):
        if value:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            timestamp = parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            conditions.append(f"TimeCreated[@SystemTime{operator}'{timestamp}']")
    return "*[System[(" + " and ".join(conditions) + ")]]" if conditions else "*"


@app.post("/api/import/evtx")
def import_evtx():
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename or not uploaded.filename.lower().endswith(".evtx"):
        return jsonify({"error": "Seleccione un archivo EVTX valido."}), 400
    try:
        query_filter = evtx_xpath(
            request.form.get("event_id", "").strip(), request.form.get("provider", "").strip(),
            request.form.get("date_from", "").strip(), request.form.get("date_to", "").strip(),
        )
    except (ValueError, TypeError) as error:
        return jsonify({"error": str(error)}), 400
    with tempfile.TemporaryDirectory(prefix="siva-evtx-", dir=str(DATA_DIRECTORY)) as directory:
        target = Path(directory) / "investigation.evtx"
        uploaded.save(target)
        with target.open("rb") as evtx_file:
            evtx_header = evtx_file.read(8)
        if target.stat().st_size < 8 or evtx_header != b"ElfFile\x00":
            return jsonify({"error": "El archivo no contiene una cabecera EVTX valida."}), 400
        file_digest = hashlib.sha256(target.read_bytes()).hexdigest()
        reader = NativeEventLog(channels=[])
        try:
            imported = reader.query_evtx(target, query_filter, request.form.get("limit", 5000, type=int))
        except (NativeEventLogError, ValueError) as error:
            return jsonify({"error": str(error)}), 422
        finally:
            reader.close()
        database = Storage(config["database_path"])
        accepted = duplicates = 0
        try:
            for event in imported:
                identity = "|".join((file_digest, str(event.get("channel", "")),
                                     str(event.get("event_record_id", "")), str(event.get("time_created", ""))))
                event["event_id"] = "evtx:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()
                event["collector_address"] = "EVTX"
                event["import_digest"] = file_digest
                if database.add_event(event, []):
                    accepted += 1
                else:
                    duplicates += 1
        finally:
            database.close()
    return jsonify({"accepted": accepted, "duplicates": duplicates, "sha256": file_digest,
                    "query": query_filter, "source": uploaded.filename}), 201


@app.get("/api/log-summary")
def log_summary():
    where, parameters = build_filters("events")
    totals = query(f"""SELECT COUNT(*) total,
        SUM(CASE WHEN datetime(observed_at)>=datetime('now','-5 minutes') THEN 1 ELSE 0 END) recent,
        COUNT(DISTINCT hostname) endpoints,
        COUNT(DISTINCT source) sources FROM events{where}""", parameters)[0]
    categories = query(f"SELECT category label,COUNT(*) count FROM events{where} GROUP BY category ORDER BY count DESC LIMIT 10", parameters)
    sources = query(f"SELECT source label,COUNT(*) count FROM events{where} GROUP BY source ORDER BY count DESC LIMIT 10", parameters)
    return jsonify({"totals": totals, "categories": categories, "sources": sources})


@app.get("/api/alerts")
def alerts():
    limit = min(max(request.args.get("limit", 500, type=int), 1), 2000)
    return jsonify(json_rows("alerts", limit))


@app.get("/api/export/events.csv")
def export_events():
    return export_csv("events")


@app.get("/api/export/events.json")
def export_events_json():
    content = json.dumps(json_rows("events", 10000), ensure_ascii=False, indent=2)
    return Response(content, content_type="application/json; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="siva_edr_events.json"'})


@app.get("/api/export/alerts.csv")
def export_alerts():
    return export_csv("alerts")


@app.get("/api/rules")
def rules():
    database = Storage(config["database_path"])
    try:
        saved = database.list_rules()
    finally:
        database.close()
    overrides = {rule["rule_id"]: rule for rule in saved if rule["rule_id"].startswith(("PROC-", "NET-"))}
    catalog = []
    for original in builtin_catalog():
        override = overrides.get(original["rule_id"], {})
        catalog.append({
            **original, **override, "source": "builtin", "id": override.get("id"),
            "category": override.get("category", original.get("category") or category_for(original["rule_id"], original["title"])),
            "process_pattern": override.get("process_pattern", ""),
            "command_pattern": override.get("command_pattern", ""),
            "executable_pattern": override.get("executable_pattern", ""),
            "username_pattern": override.get("username_pattern", ""),
            "remote_ip_pattern": override.get("remote_ip_pattern", ""),
            "match_mode": override.get("match_mode", "all"),
            "block_enabled": override.get("block_enabled", 0),
            "enabled": override.get("enabled", 1),
        })
    return jsonify(catalog + [{**rule, "source": "custom"} for rule in saved if rule["rule_id"].startswith("USR-")])


@app.get("/api/malware-hashes")
def malware_hashes():
    try:
        return jsonify(hash_entries())
    except ValueError as error:
        return jsonify({"error": str(error)}), 500


@app.post("/api/malware-hashes")
def create_malware_hash():
    require_management_token()
    try:
        item = normalize_hash_payload(request.get_json(silent=True) or {})
        document = load_hash_document()
        if item["sha256"] in document["sha256"]:
            return jsonify({"error": "El hash SHA-256 ya esta registrado."}), 409
        now = datetime.now(timezone.utc).isoformat()
        document["sha256"].append(item["sha256"])
        document["sha256"].sort()
        document["metadata"][item["sha256"]] = {
            "comment": item["comment"], "source": item["source"],
            "created_at": now, "updated_at": now,
        }
        save_hash_document(document)
        publish_hash_change()
        return jsonify(hash_entries()), 201
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.put("/api/malware-hashes/<string:current_hash>")
def update_malware_hash(current_hash: str):
    require_management_token()
    current = current_hash.strip().lower()
    if not SHA256_PATTERN.fullmatch(current):
        return jsonify({"error": "El hash actual no es valido."}), 400
    try:
        item = normalize_hash_payload(request.get_json(silent=True) or {})
        document = load_hash_document()
        if current not in document["sha256"]:
            return jsonify({"error": "El hash solicitado no existe."}), 404
        if item["sha256"] != current and item["sha256"] in document["sha256"]:
            return jsonify({"error": "El nuevo hash ya esta registrado."}), 409
        previous = document["metadata"].pop(current, {})
        document["sha256"] = sorted(item["sha256"] if value == current else value for value in document["sha256"])
        document["metadata"][item["sha256"]] = {
            "comment": item["comment"], "source": item["source"],
            "created_at": previous.get("created_at") or datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        save_hash_document(document)
        publish_hash_change()
        return jsonify(hash_entries())
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.delete("/api/malware-hashes/<string:digest>")
def delete_malware_hash(digest: str):
    require_management_token()
    normalized = digest.strip().lower()
    if not SHA256_PATTERN.fullmatch(normalized):
        return jsonify({"error": "El hash solicitado no es valido."}), 400
    try:
        document = load_hash_document()
        if normalized not in document["sha256"]:
            return jsonify({"error": "El hash solicitado no existe."}), 404
        document["sha256"].remove(normalized)
        document["metadata"].pop(normalized, None)
        save_hash_document(document)
        publish_hash_change()
        return jsonify(hash_entries())
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.post("/api/rules")
def create_rule():
    require_management_token()
    try:
        rule = normalized_rule(request.get_json(force=True))
        database = Storage(config["database_path"])
        try:
            created = database.create_rule(rule)
        finally:
            database.close()
        return jsonify(created), 201
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except sqlite3.IntegrityError:
        return jsonify({"error": "El identificador de la regla ya existe."}), 409


@app.put("/api/rules/<int:rule_id>")
def update_rule(rule_id: int):
    require_management_token()
    try:
        rule = normalized_rule(request.get_json(force=True))
        database = Storage(config["database_path"])
        try:
            updated = database.update_rule(rule_id, rule)
        finally:
            database.close()
        if not updated:
            return jsonify({"error": "No se encontro la regla."}), 404
        return jsonify(updated)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except sqlite3.IntegrityError:
        return jsonify({"error": "El identificador de la regla ya existe."}), 409


@app.delete("/api/rules/<int:rule_id>")
def delete_rule(rule_id: int):
    require_management_token()
    database = Storage(config["database_path"])
    try:
        deleted = database.delete_rule(rule_id)
    finally:
        database.close()
    if not deleted:
        return jsonify({"error": "No se encontro la regla."}), 404
    return jsonify({"deleted": True})


@app.post("/api/rules/test")
def test_rule():
    require_management_token()
    try:
        rule = normalized_rule(request.get_json(force=True).get("rule", {}))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    event = request.get_json(force=True).get("event", {})
    event.setdefault("event_type", rule["event_type"] if rule["event_type"] != "any" else "process_start")
    return jsonify({"alerts": detect(event, [rule]), "event": event})


@app.get("/api/export/rules.json")
def export_rules():
    database = Storage(config["database_path"])
    try:
        rows = database.list_rules()
    finally:
        database.close()
    for row in rows:
        for field in ("id", "created_at", "updated_at"):
            row.pop(field, None)
    return Response(
        json.dumps(rows, indent=2, ensure_ascii=False),
        content_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="siva_edr_rules.json"'},
    )


@app.get("/api/export/agent-config.json")
def export_agent_configuration():
    require_management_token()
    document = generate_agent_configuration()
    return Response(
        json.dumps(document, indent=2, ensure_ascii=False),
        content_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="agent-config.json"'},
    )


@app.post("/api/import/rules")
def import_rules():
    require_management_token()
    payload = request.get_json(force=True)
    if not isinstance(payload, list) or len(payload) > 200:
        return jsonify({"error": "La importacion debe contener una lista de hasta 200 reglas."}), 400
    database = Storage(config["database_path"])
    created = 0
    errors = []
    try:
        for index, source in enumerate(payload):
            try:
                database.create_rule(normalized_rule(source))
                created += 1
            except (ValueError, sqlite3.IntegrityError) as error:
                errors.append({"index": index, "error": str(error)})
    finally:
        database.close()
    return jsonify({"created": created, "errors": errors})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog=__title__, description="Dashboard local de SIVA")
    parser.add_argument("--host", default=config["dashboard_host"])
    parser.add_argument("--port", type=int, default=config["dashboard_port"])
    arguments = parser.parse_args()
    agent_configuration = generate_agent_configuration(arguments.port)
    print(f"Ingest token file: {INGEST_TOKEN_PATH}")
    print(f"Agent configuration: {AGENT_CONFIGURATION_PATH}")
    print(f"Agent server URL: {agent_configuration['server_url']}")
    print(f"Management token file: {TOKEN_PATH}")
    if INITIAL_PASSWORD:
        print(f"Initial dashboard password: {DATA_DIRECTORY / 'initial_administrator_password.txt'}")
    start_monthly_backup_scheduler(config["database_path"], Path(__file__).resolve().parent.parent / "SIVA.BAKUPS" / "SIVA.EDR" / "log_backups")
    serve(app, host=arguments.host, port=arguments.port, threads=8)
