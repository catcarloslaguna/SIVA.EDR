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

import argparse
import getpass
import json
import os
import platform
import signal
import socket
import sys
import time
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path

from edr.antimalware import FileAntimalware
from edr.collector import Collector
from edr.detections import detect
from edr.settings import load_config
from edr.storage import Storage
from edr.transport import RemoteSender
from edr.response import BLOCK_MESSAGE, block_process
from edr.correlation import EventCorrelator
from edr.identity import endpoint_identity
from edr.isolation import EndpointIsolation
from edr.context_menu import register_context_menu
from edr.settings import BASE_DIR

__title__ = "SIVA Agent"
__version__ = "Version Original SIVA"


def operating_system_inventory() -> dict:
    system = platform.system() or "Desconocido"
    release = platform.release() or ""
    version = platform.version() or ""
    architecture = platform.machine() or platform.architecture()[0]
    edition = ""
    build = ""
    display_name = " ".join(part for part in (system, release) if part).strip()
    if system.lower() == "windows":
        try:
            edition = platform.win32_edition()
        except (AttributeError, OSError):
            edition = ""
        try:
            build = str(sys.getwindowsversion().build)
        except (AttributeError, OSError):
            build = version.rsplit(".", 1)[-1] if version else ""
        try:
            import winreg
            registry_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, registry_path) as key:
                product_name = str(winreg.QueryValueEx(key, "ProductName")[0] or "")
                display_version = str(winreg.QueryValueEx(key, "DisplayVersion")[0] or "")
                current_build = str(winreg.QueryValueEx(key, "CurrentBuildNumber")[0] or build)
                try:
                    update_build = str(winreg.QueryValueEx(key, "UBR")[0])
                except OSError:
                    update_build = ""
                if current_build.isdigit() and int(current_build) >= 22000 and product_name.startswith("Windows 10"):
                    product_name = product_name.replace("Windows 10", "Windows 11", 1)
                display_name = product_name or display_name
                version = display_version or version
                build = ".".join(part for part in (current_build, update_build) if part)
        except (ImportError, OSError):
            display_name = " ".join(part for part in (system, release, edition) if part).strip()
    return {
        "os_name": display_name or system,
        "os_edition": edition,
        "os_version": version,
        "os_build": build,
        "os_architecture": architecture,
        "domain_name": str(os.environ.get("USERDOMAIN", "")),
        "active_user": getpass.getuser(),
    }


def ascii_alert_text(value: object) -> str:
    return unicodedata.normalize("NFKD", str(value or "")).encode("ascii", "ignore").decode("ascii")


def main() -> None:
    parser = argparse.ArgumentParser(prog=__title__, description="SIVA endpoint security sensor")
    parser.add_argument("--once", action="store_true", help="Collect one telemetry cycle and exit")
    args = parser.parse_args()
    config = load_config()
    storage = Storage(config["database_path"])
    endpoint_id = endpoint_identity(Path(config["database_path"]).parent)
    collector = Collector(
        config["hash_max_bytes"], config["event_log_max_per_channel"],
        config["event_log_channels"], config["event_log_bookmark_path"],
        config["event_log_max_xml_chars"],
    )
    correlator = EventCorrelator(config["correlation_failure_threshold"], config["correlation_window_seconds"])
    antimalware = FileAntimalware(config)
    scanner_path = Path(sys.executable).with_name("SIVA-File-Scanner.exe") if getattr(sys, "frozen", False) else BASE_DIR / "bin" / "SIVA-File-Scanner.exe"
    menu_registered, menu_detail = register_context_menu(scanner_path)
    sender = RemoteSender(config["server_url"], config["ingest_token"], config["send_timeout_seconds"],
                          config["transport_require_https"]) if config["server_url"] and config["ingest_token"] else None
    policy_path = Path(config["database_path"]).parent / "remote_rules.json"
    notification_path = Path(config["database_path"]).parent / "last_block_message.txt"
    connection_status_path = Path(config["database_path"]).parent / "agent-status.json"
    isolation = EndpointIsolation(Path(config["database_path"]).parent / "isolation-state.json")
    endpoint_action_ack = isolation.state
    remote_rules = []
    pending_antimalware_results = []
    policy_version = "local"
    last_policy_refresh = 0.0
    last_heartbeat = 0.0
    os_inventory = operating_system_inventory()
    if policy_path.exists():
        try:
            cached_policy = json.loads(policy_path.read_text(encoding="utf-8"))
            remote_rules = cached_policy.get("rules", [])
            pending_antimalware_results.extend(
                antimalware.apply_hash_policy(cached_policy.get("malware_hashes", antimalware.known_hashes))
            )
            policy_version = cached_policy.get("version", "cached")
        except (OSError, json.JSONDecodeError):
            pass
    running = True

    def record_connection_status(connected: bool, operation: str, error: str = "") -> None:
        payload = {
            "application": __title__, "version": __version__, "endpoint_id": endpoint_id,
            "hostname": socket.gethostname(), "server_url": config.get("server_url", ""),
            "connected": connected, "operation": operation, "error": error,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            connection_status_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    def flush_uploads() -> None:
        if not sender:
            return
        queued = storage.pending_uploads(config["upload_batch_size"])
        if not queued:
            return
        success, error = sender.send([item["payload"] for item in queued])
        if success:
            storage.mark_uploads_sent([item["id"] for item in queued])
        else:
            storage.mark_uploads_failed([item["id"] for item in queued], error)

    def refresh_policy(force: bool = False) -> None:
        nonlocal remote_rules, policy_version, last_policy_refresh, endpoint_action_ack
        if not sender or not force and time.monotonic() - last_policy_refresh < config["policy_refresh_seconds"]:
            return
        last_policy_refresh = time.monotonic()
        policy, error = sender.fetch_policy(collector.hostname, endpoint_id)
        if policy is None:
            record_connection_status(False, "policy", error)
            if error:
                print(f"Policy update failed: {error}")
            return
        record_connection_status(True, "policy")
        requested_action = policy.get("endpoint_action")
        if isinstance(requested_action, dict) and requested_action.get("request_id"):
            action_name = str(requested_action.get("action", "")).lower()
            currently_isolated = (isolation.state.get("action") == "isolate" and
                                  isolation.state.get("status") == "applied")
            if action_name == "refresh" and currently_isolated:
                endpoint_action_ack = {
                    "request_id": requested_action.get("request_id", ""), "action": "refresh", "status": "failed",
                    "message": "El equipo esta aislado; la politica no fue sincronizada.",
                }
            else:
                endpoint_action_ack = isolation.apply(
                    action_name, requested_action.get("request_id", ""), config.get("server_url", ""),
                )
        currently_isolated = (isolation.state.get("action") == "isolate" and
                              isolation.state.get("status") == "applied")
        if currently_isolated:
            send_heartbeat(force=True)
            return
        updated = policy.get("version", "unknown") != policy_version
        remote_rules = policy.get("rules", [])
        pending_antimalware_results.extend(antimalware.apply_hash_policy(policy.get("malware_hashes", [])))
        policy_version = policy.get("version", "unknown")
        policy_path.write_text(json.dumps(policy, indent=2, ensure_ascii=False), encoding="utf-8")
        if updated:
            send_heartbeat(force=True)

    def send_heartbeat(force: bool = False) -> None:
        nonlocal last_heartbeat
        if not sender or not force and time.monotonic() - last_heartbeat < config["heartbeat_seconds"]:
            return
        last_heartbeat = time.monotonic()
        success, error = sender.heartbeat({
            "endpoint_id": endpoint_id,
            "hostname": socket.gethostname(),
            "agent_version": __version__,
            "policy_version": policy_version,
            "status": "active",
            "queue_size": len(storage.pending_uploads(500)),
            "agent_address": collector.agent_address,
            "process_event_sources": collector.event_sources,
            "antimalware_status": antimalware.last_status,
            "antimalware_quarantine_enabled": antimalware.quarantine_enabled,
            "antimalware_defender_scan_enabled": antimalware.defender_enabled,
            "quarantine_items": antimalware.quarantine_inventory(),
            "isolation_state": "isolated" if isolation.state.get("action") == "isolate" and isolation.state.get("status") == "applied" else "connected",
            "endpoint_action_ack": endpoint_action_ack,
            **os_inventory,
        })
        record_connection_status(success, "heartbeat", error)
        if not success:
            print(f"Heartbeat failed: {error}")

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    print(__title__)
    print(f"Sensor started. Database: {config['database_path']}")
    print(f"Endpoint identity: {endpoint_id}")
    print(f"Central server: {config['server_url'] or 'not configured'}")
    print("Context menu active." if menu_registered else f"Context menu unavailable: {menu_detail}")
    try:
        refresh_policy(force=True)
        send_heartbeat(force=True)
        while running:
            flush_uploads()
            refresh_policy()
            send_heartbeat()
            events = [(event, None) for event in collector.collect()]
            events.extend(pending_antimalware_results)
            pending_antimalware_results.clear()
            events.extend(antimalware.scan())
            combined_rules = storage.list_rules() + remote_rules
            custom_rules = list({str(rule.get("rule_id", index)): rule for index, rule in enumerate(combined_rules)}.values())
            for event, antimalware_alerts in events:
                native_identity = event.get("event_id", "")
                if native_identity.startswith("wevt:"):
                    identity_source = "|".join((endpoint_id, str(event.get("channel", "")),
                                                str(event.get("event_record_id", "")),
                                                str(event.get("time_created", event.get("observed_at", "")))))
                    event["event_id"] = "wevt:" + uuid.uuid5(uuid.NAMESPACE_URL, identity_source).hex
                else:
                    event["event_id"] = native_identity or str(uuid.uuid4())
                event["endpoint_id"] = endpoint_id
                event["agent_version"] = __version__
                event["policy_version"] = policy_version
                event["agent_address"] = collector.agent_address
                alerts = list(antimalware_alerts or ()) + detect(event, custom_rules) + correlator.correlate(event)
                for alert in alerts:
                    alert["title"] = ascii_alert_text(alert.get("title"))
                    alert["reason"] = ascii_alert_text(alert.get("reason"))
                blocking_alerts = [alert for alert in alerts if alert.get("block")]
                if config["blocking_enabled"] and blocking_alerts:
                    blocked, detail = block_process(event, notification_path, blocking_alerts[0])
                    event["blocked"] = blocked
                    event["block_status"] = detail
                    if blocked:
                        event["block_message"] = BLOCK_MESSAGE
                        alerts.append({
                            "rule_id": "RESP-001", "severity": "high",
                            "title": "Proceso terminado por la politica del endpoint",
                            "reason": BLOCK_MESSAGE, "block": False,
                        })
                    else:
                        alerts.append({
                            "rule_id": "RESP-002", "severity": "critical",
                            "title": "No fue posible terminar el proceso bloqueado",
                            "reason": detail, "block": False,
                        })
                storage.add_event(event, alerts)
                if sender:
                    storage.enqueue_upload(event, alerts)
                for alert in alerts:
                    print(f"[{alert['severity'].upper()}] {alert['rule_id']} {alert['title']}")
            storage.prune(config["event_retention_days"])
            flush_uploads()
            if args.once:
                break
            time.sleep(config["poll_interval_seconds"])
    finally:
        collector.close()
        storage.close()
        print("Sensor stopped.")


if __name__ == "__main__":
    main()
