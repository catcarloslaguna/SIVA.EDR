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

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from edr.categories import category_for

__title__ = "SIVA Storage"


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    hostname TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    username TEXT,
    command_line TEXT,
    local_address TEXT,
    remote_address TEXT,
    event_id TEXT,
    collector_address TEXT,
    parent_pid INTEGER,
    executable TEXT,
    sha256 TEXT,
    category TEXT NOT NULL DEFAULT 'Other',
    severity TEXT NOT NULL DEFAULT 'informational',
    source TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    event_record_id TEXT,
    windows_event_id INTEGER,
    channel TEXT NOT NULL DEFAULT '',
    computer TEXT NOT NULL DEFAULT '',
    time_created TEXT NOT NULL DEFAULT '',
    level TEXT NOT NULL DEFAULT '',
    user_sid TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_observed ON events(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Other',
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    reason TEXT NOT NULL,
    event_type TEXT NOT NULL,
    hostname TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    username TEXT,
    command_line TEXT,
    local_address TEXT,
    remote_address TEXT,
    event_id TEXT,
    collector_address TEXT,
    source TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    mitre_technique TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_observed ON alerts(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE TABLE IF NOT EXISTS custom_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Other',
    description TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL DEFAULT 'process_start',
    process_pattern TEXT NOT NULL DEFAULT '',
    command_pattern TEXT NOT NULL DEFAULT '',
    executable_pattern TEXT NOT NULL DEFAULT '',
    username_pattern TEXT NOT NULL DEFAULT '',
    remote_ip_pattern TEXT NOT NULL DEFAULT '',
    match_mode TEXT NOT NULL DEFAULT 'all',
    block_enabled INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    target_endpoint TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_rules_enabled ON custom_rules(enabled);
CREATE TABLE IF NOT EXISTS outbound_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_outbound_queue_created ON outbound_queue(created_at);
CREATE TABLE IF NOT EXISTS endpoints (
    endpoint_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    collector_address TEXT,
    agent_version TEXT,
    policy_version TEXT,
    status TEXT,
    last_seen TEXT NOT NULL,
    os_name TEXT NOT NULL DEFAULT '',
    os_edition TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    os_build TEXT NOT NULL DEFAULT '',
    os_architecture TEXT NOT NULL DEFAULT '',
    domain_name TEXT NOT NULL DEFAULT '',
    active_user TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_endpoints_last_seen ON endpoints(last_seen DESC);
CREATE TABLE IF NOT EXISTS endpoint_os_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    os_name TEXT NOT NULL DEFAULT '',
    os_edition TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    os_build TEXT NOT NULL DEFAULT '',
    os_architecture TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_endpoint_os_history ON endpoint_os_history(endpoint_id, observed_at DESC);
CREATE TABLE IF NOT EXISTS endpoint_actions (
    endpoint_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    request_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_at TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS policy_state (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    revision INTEGER NOT NULL DEFAULT 0,
    published_at TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO policy_state(id, revision, published_at) VALUES(1, 0, '');
"""


class Storage:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        endpoint_columns = {row[1]: row for row in self.connection.execute("PRAGMA table_info(endpoints)")}
        if "endpoint_id" not in endpoint_columns:
            self.connection.execute("DROP INDEX IF EXISTS idx_endpoints_last_seen")
            self.connection.execute("ALTER TABLE endpoints RENAME TO endpoints_legacy")
            self.connection.execute("""CREATE TABLE endpoints (
                endpoint_id TEXT PRIMARY KEY, hostname TEXT NOT NULL, collector_address TEXT,
                agent_version TEXT, policy_version TEXT, status TEXT, last_seen TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '{}')""")
            self.connection.execute("""INSERT INTO endpoints(endpoint_id,hostname,collector_address,agent_version,
                policy_version,status,last_seen,details) SELECT lower(hostname),hostname,collector_address,
                agent_version,policy_version,status,last_seen,details FROM endpoints_legacy""")
            self.connection.execute("DROP TABLE endpoints_legacy")
            self.connection.execute("CREATE INDEX IF NOT EXISTS idx_endpoints_last_seen ON endpoints(last_seen DESC)")
        endpoint_columns = {row[1] for row in self.connection.execute("PRAGMA table_info(endpoints)")}
        endpoint_additions = {
            "os_name": "TEXT NOT NULL DEFAULT ''", "os_edition": "TEXT NOT NULL DEFAULT ''",
            "os_version": "TEXT NOT NULL DEFAULT ''", "os_build": "TEXT NOT NULL DEFAULT ''",
            "os_architecture": "TEXT NOT NULL DEFAULT ''", "domain_name": "TEXT NOT NULL DEFAULT ''",
            "active_user": "TEXT NOT NULL DEFAULT ''",
        }
        for column, definition in endpoint_additions.items():
            if column not in endpoint_columns:
                self.connection.execute(f"ALTER TABLE endpoints ADD COLUMN {column} {definition}")
        additions = {
            "events": {
                "username": "TEXT", "command_line": "TEXT", "local_address": "TEXT", "remote_address": "TEXT",
                "event_id": "TEXT", "collector_address": "TEXT", "parent_pid": "INTEGER", "executable": "TEXT",
                "sha256": "TEXT", "category": "TEXT NOT NULL DEFAULT 'Other'",
                "severity": "TEXT NOT NULL DEFAULT 'informational'", "source": "TEXT NOT NULL DEFAULT ''",
                "provider": "TEXT NOT NULL DEFAULT ''", "event_record_id": "TEXT",
                "windows_event_id": "INTEGER", "channel": "TEXT NOT NULL DEFAULT ''",
                "computer": "TEXT NOT NULL DEFAULT ''", "time_created": "TEXT NOT NULL DEFAULT ''",
                "level": "TEXT NOT NULL DEFAULT ''", "user_sid": "TEXT NOT NULL DEFAULT ''",
            },
            "alerts": {
                "username": "TEXT", "command_line": "TEXT", "local_address": "TEXT", "remote_address": "TEXT",
                "event_id": "TEXT", "collector_address": "TEXT", "source": "TEXT NOT NULL DEFAULT ''",
                "provider": "TEXT NOT NULL DEFAULT ''", "mitre_technique": "TEXT NOT NULL DEFAULT ''",
            },
        }
        rule_columns = {row[1] for row in self.connection.execute("PRAGMA table_info(custom_rules)")}
        if "category" not in rule_columns:
            self.connection.execute("ALTER TABLE custom_rules ADD COLUMN category TEXT NOT NULL DEFAULT 'Other'")
        if "block_enabled" not in rule_columns:
            self.connection.execute("ALTER TABLE custom_rules ADD COLUMN block_enabled INTEGER NOT NULL DEFAULT 0")
        if "target_endpoint" not in rule_columns:
            self.connection.execute("ALTER TABLE custom_rules ADD COLUMN target_endpoint TEXT NOT NULL DEFAULT ''")
        for table, columns in additions.items():
            existing = {row[1] for row in self.connection.execute(f"PRAGMA table_info({table})")}
            for column, definition in columns.items():
                if column not in existing:
                    self.connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            rows = self.connection.execute(
                f"SELECT id, payload FROM {table} WHERE username IS NULL AND command_line IS NULL AND local_address IS NULL AND remote_address IS NULL"
            ).fetchall()
            for row in rows:
                try:
                    payload = json.loads(row["payload"])
                except (TypeError, json.JSONDecodeError):
                    continue
                self.connection.execute(
                    f"UPDATE {table} SET username=?, command_line=?, local_address=?, remote_address=? WHERE id=?",
                    (payload.get("username"), payload.get("command_line"), payload.get("local_address"), payload.get("remote_address"), row["id"]),
                )
        alert_columns = {row[1] for row in self.connection.execute("PRAGMA table_info(alerts)")}
        if "category" not in alert_columns:
            self.connection.execute("ALTER TABLE alerts ADD COLUMN category TEXT NOT NULL DEFAULT 'Other'")
        self.connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id) WHERE event_id IS NOT NULL")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_events_hostname ON events(hostname)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_events_category ON events(category)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON events(source)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_events_channel_record ON events(hostname,channel,event_record_id)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_events_windows_event_id ON events(windows_event_id)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_alerts_hostname ON alerts(hostname)")
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def add_event(self, event: dict, alerts: list[dict]) -> bool:
        payload = json.dumps(event, ensure_ascii=False, default=str)
        common = (
            event["observed_at"], event["event_type"], event["hostname"],
            event.get("pid"), event.get("process_name"), event.get("username"),
            event.get("command_line"), event.get("local_address"),
            event.get("remote_address"), event.get("event_id"),
            event.get("collector_address"), event.get("parent_pid"), event.get("executable"),
            event.get("sha256"), event.get("category", "Other"), event.get("severity", "informational"),
            event.get("source", ""), event.get("provider", ""), event.get("event_record_id"),
            event.get("windows_event_id"), event.get("channel", ""), event.get("computer", ""),
            event.get("time_created", ""), str(event.get("level", "")), event.get("user_sid", ""), payload,
        )
        cursor = self.connection.execute(
            """INSERT OR IGNORE INTO events(observed_at,event_type,hostname,pid,process_name,username,
               command_line,local_address,remote_address,event_id,collector_address,parent_pid,executable,
               sha256,category,severity,source,provider,event_record_id,windows_event_id,channel,
               computer,time_created,level,user_sid,payload)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            common,
        )
        if cursor.rowcount == 0:
            self.connection.commit()
            return False
        for alert in alerts:
            self.connection.execute(
                """INSERT INTO alerts(observed_at,severity,category,rule_id,title,reason,event_type,
                   hostname,pid,process_name,username,command_line,local_address,
                   remote_address,event_id,collector_address,source,provider,mitre_technique,payload)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (event["observed_at"], alert["severity"], alert.get("category") or category_for(alert["rule_id"], alert["title"]), alert["rule_id"],
                 alert["title"], alert["reason"], event["event_type"],
                 event["hostname"], event.get("pid"), event.get("process_name"),
                 event.get("username"), event.get("command_line"),
                 event.get("local_address"), event.get("remote_address"),
                 event.get("event_id"), event.get("collector_address"), event.get("source", ""),
                 event.get("provider", ""), alert.get("mitre_technique", ""), payload),
            )
        self.connection.commit()
        return True

    def enqueue_upload(self, event: dict, alerts: list[dict]) -> None:
        event_id = event.get("event_id")
        if not event_id:
            return
        payload = json.dumps({"event": event, "alerts": alerts}, ensure_ascii=False, default=str)
        self.connection.execute(
            "INSERT OR IGNORE INTO outbound_queue(event_id,payload,created_at) VALUES(?,?,?)",
            (event_id, payload, datetime.now(timezone.utc).isoformat()),
        )
        self.connection.commit()

    def pending_uploads(self, limit: int = 100) -> list[dict]:
        rows = self.connection.execute(
            "SELECT id,payload FROM outbound_queue ORDER BY id LIMIT ?", (max(1, min(limit, 500)),)
        ).fetchall()
        return [{"id": row["id"], "payload": json.loads(row["payload"])} for row in rows]

    def mark_uploads_sent(self, upload_ids: list[int]) -> None:
        if not upload_ids:
            return
        placeholders = ",".join("?" for _ in upload_ids)
        self.connection.execute(f"DELETE FROM outbound_queue WHERE id IN ({placeholders})", tuple(upload_ids))
        self.connection.commit()

    def mark_uploads_failed(self, upload_ids: list[int], error: str) -> None:
        if not upload_ids:
            return
        placeholders = ",".join("?" for _ in upload_ids)
        self.connection.execute(
            f"UPDATE outbound_queue SET attempts=attempts+1,last_error=? WHERE id IN ({placeholders})",
            (error[:300], *upload_ids),
        )
        self.connection.commit()

    def prune(self, retention_days: int) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        self.connection.execute("DELETE FROM events WHERE observed_at < ?", (cutoff,))
        self.connection.execute("DELETE FROM alerts WHERE observed_at < ?", (cutoff,))
        self.connection.commit()

    def list_rules(self, enabled_only: bool = False) -> list[dict]:
        sql = "SELECT * FROM custom_rules"
        if enabled_only:
            sql += " WHERE enabled=1"
        sql += " ORDER BY rule_id"
        return [dict(row) for row in self.connection.execute(sql).fetchall()]

    def get_rule(self, rule_id: int) -> dict | None:
        row = self.connection.execute("SELECT * FROM custom_rules WHERE id=?", (rule_id,)).fetchone()
        return dict(row) if row else None

    def create_rule(self, rule: dict) -> dict:
        now = datetime.now(timezone.utc).isoformat()
        cursor = self.connection.execute(
            """INSERT INTO custom_rules(rule_id,title,severity,category,description,event_type,
               process_pattern,command_pattern,executable_pattern,username_pattern,
               remote_ip_pattern,match_mode,block_enabled,enabled,target_endpoint,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (rule["rule_id"], rule["title"], rule["severity"], rule.get("category", "Other"), rule["description"],
             rule["event_type"], rule["process_pattern"], rule["command_pattern"],
             rule["executable_pattern"], rule["username_pattern"],
             rule["remote_ip_pattern"], rule["match_mode"], rule.get("block_enabled", 0), rule["enabled"],
             rule.get("target_endpoint", ""), now, now),
        )
        self.connection.commit()
        return self.get_rule(cursor.lastrowid)

    def update_rule(self, rule_id: int, rule: dict) -> dict | None:
        now = datetime.now(timezone.utc).isoformat()
        self.connection.execute(
            """UPDATE custom_rules SET rule_id=?,title=?,severity=?,category=?,description=?,
               event_type=?,process_pattern=?,command_pattern=?,executable_pattern=?,
               username_pattern=?,remote_ip_pattern=?,match_mode=?,block_enabled=?,enabled=?,target_endpoint=?,updated_at=?
               WHERE id=?""",
            (rule["rule_id"], rule["title"], rule["severity"], rule.get("category", "Other"), rule["description"],
             rule["event_type"], rule["process_pattern"], rule["command_pattern"],
             rule["executable_pattern"], rule["username_pattern"],
             rule["remote_ip_pattern"], rule["match_mode"], rule.get("block_enabled", 0), rule["enabled"],
             rule.get("target_endpoint", ""), now, rule_id),
        )
        self.connection.commit()
        return self.get_rule(rule_id)

    def delete_rule(self, rule_id: int) -> bool:
        cursor = self.connection.execute("DELETE FROM custom_rules WHERE id=?", (rule_id,))
        self.connection.commit()
        return cursor.rowcount > 0

    def update_endpoint(self, hostname: str, collector_address: str, agent_version: str, policy_version: str, status: str, details: dict, endpoint_id: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        identity = (endpoint_id or hostname).strip().lower()[:64]
        current = self.connection.execute("SELECT * FROM endpoints WHERE endpoint_id=?", (identity,)).fetchone()
        merged_details = {}
        if current:
            try:
                merged_details = json.loads(current["details"] or "{}")
            except (json.JSONDecodeError, TypeError):
                merged_details = {}
        merged_details.update(details)
        inventory_fields = ("os_name", "os_edition", "os_version", "os_build", "os_architecture", "domain_name", "active_user")
        inventory = {field: str(details.get(field, "") or "")[:255] for field in inventory_fields}
        if current:
            for field in inventory_fields:
                if not inventory[field]:
                    inventory[field] = str(current[field] or "")
        current_signature = tuple(str(current[field] or "") for field in inventory_fields[:5]) if current else None
        new_signature = tuple(inventory[field] for field in inventory_fields[:5])
        if any(new_signature) and new_signature != current_signature:
            self.connection.execute(
                """INSERT INTO endpoint_os_history(endpoint_id,observed_at,os_name,os_edition,os_version,os_build,os_architecture)
                   VALUES(?,?,?,?,?,?,?)""",
                (identity, now, *new_signature),
            )
        self.connection.execute(
            """INSERT INTO endpoints(endpoint_id,hostname,collector_address,agent_version,policy_version,status,last_seen,
               os_name,os_edition,os_version,os_build,os_architecture,domain_name,active_user,details)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(endpoint_id) DO UPDATE SET hostname=excluded.hostname,collector_address=excluded.collector_address,
               agent_version=excluded.agent_version,policy_version=excluded.policy_version,
               status=excluded.status,last_seen=excluded.last_seen,os_name=excluded.os_name,os_edition=excluded.os_edition,
               os_version=excluded.os_version,os_build=excluded.os_build,os_architecture=excluded.os_architecture,
               domain_name=excluded.domain_name,active_user=excluded.active_user,details=excluded.details""",
            (identity, hostname[:255], collector_address[:100], agent_version[:40], policy_version[:128], status[:40], now,
             inventory["os_name"], inventory["os_edition"], inventory["os_version"], inventory["os_build"],
             inventory["os_architecture"], inventory["domain_name"], inventory["active_user"],
             json.dumps(merged_details, ensure_ascii=False)),
        )
        self.connection.commit()

    def list_endpoints(self) -> list[dict]:
        return [dict(row) for row in self.connection.execute("SELECT * FROM endpoints ORDER BY last_seen DESC").fetchall()]

    def retire_endpoint(self, endpoint_id: str) -> bool:
        identity = str(endpoint_id).strip().lower()[:64]
        if not identity:
            return False
        try:
            self.connection.execute("BEGIN")
            self.connection.execute("DELETE FROM endpoint_actions WHERE endpoint_id=?", (identity,))
            self.connection.execute("DELETE FROM endpoint_os_history WHERE endpoint_id=?", (identity,))
            cursor = self.connection.execute("DELETE FROM endpoints WHERE endpoint_id=?", (identity,))
            self.connection.commit()
            return cursor.rowcount > 0
        except Exception:
            self.connection.rollback()
            raise

    def list_endpoint_os_history(self, endpoint_id: str) -> list[dict]:
        return [dict(row) for row in self.connection.execute(
            "SELECT * FROM endpoint_os_history WHERE endpoint_id=? ORDER BY observed_at DESC", (endpoint_id.strip().lower(),)
        ).fetchall()]

    def set_endpoint_actions(self, endpoint_ids: list[str], action: str, request_id: str) -> int:
        now = datetime.now(timezone.utc).isoformat()
        count = 0
        for endpoint_id in endpoint_ids:
            identity = str(endpoint_id).strip().lower()[:64]
            if not identity or not self.connection.execute("SELECT 1 FROM endpoints WHERE endpoint_id=?", (identity,)).fetchone():
                continue
            self.connection.execute(
                """INSERT INTO endpoint_actions(endpoint_id,action,request_id,status,requested_at,acknowledged_at,message)
                   VALUES(?,?,?,'pending',?,'','')
                   ON CONFLICT(endpoint_id) DO UPDATE SET action=excluded.action,request_id=excluded.request_id,
                   status='pending',requested_at=excluded.requested_at,acknowledged_at='',message=''""",
                (identity, action, request_id, now),
            )
            count += 1
        self.connection.commit()
        return count

    def endpoint_action(self, endpoint_id: str) -> dict | None:
        identity = str(endpoint_id).strip().lower()[:64]
        row = self.connection.execute("SELECT * FROM endpoint_actions WHERE endpoint_id=?", (identity,)).fetchone()
        return dict(row) if row else None

    def endpoint_actions(self) -> dict[str, dict]:
        return {row["endpoint_id"]: dict(row) for row in self.connection.execute("SELECT * FROM endpoint_actions").fetchall()}

    def acknowledge_endpoint_action(self, endpoint_id: str, request_id: str, status: str, message: str = "") -> bool:
        identity = str(endpoint_id).strip().lower()[:64]
        cursor = self.connection.execute(
            """UPDATE endpoint_actions SET status=?,acknowledged_at=?,message=?
               WHERE endpoint_id=? AND request_id=?""",
            (status[:24], datetime.now(timezone.utc).isoformat(), message[:500], identity, str(request_id)[:64]),
        )
        self.connection.commit()
        return cursor.rowcount > 0

    def policy_state(self) -> dict:
        return dict(self.connection.execute("SELECT revision, published_at FROM policy_state WHERE id=1").fetchone())

    def publish_policy(self) -> dict:
        published_at = datetime.now(timezone.utc).isoformat()
        self.connection.execute("UPDATE policy_state SET revision=revision+1, published_at=? WHERE id=1", (published_at,))
        self.connection.commit()
        return self.policy_state()
