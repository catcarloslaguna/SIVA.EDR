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
import socket
import sys
import uuid
from pathlib import Path
from tkinter import Tk, messagebox

from edr.antimalware import FileAntimalware
from edr.settings import load_config
from edr.storage import Storage
from edr.transport import RemoteSender
from edr.identity import endpoint_identity

__title__ = "SIVA File Scanner"
__version__ = "Version Original SIVA"


def local_address() -> str:
    connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        connection.connect(("8.8.8.8", 80))
        return connection.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        connection.close()


def show_result(title: str, detail: str, error: bool = False) -> None:
    root = Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    (messagebox.showerror if error else messagebox.showinfo)(title, detail, parent=root)
    root.destroy()


def scan_file(raw_path: str) -> tuple[int, str]:
    path = Path(raw_path).expanduser().resolve()
    if not path.is_file():
        return 2, f"No se encontro un archivo valido:\n{path}"
    config = load_config()
    storage = Storage(config["database_path"])
    endpoint_id = endpoint_identity(Path(config["database_path"]).parent)
    try:
        engine = FileAntimalware(config)
        engine.reload_hashes_if_changed()
        event, alerts = engine.analyze(path)
        event.update({
            "event_id": str(uuid.uuid4()),
            "event_type": "file_scan",
            "scan_source": "windows_context_menu",
            "local_address": local_address(),
            "collector_address": local_address(),
            "siva_version": __version__,
            "endpoint_id": endpoint_id,
            "agent_version": __version__,
        })
        storage.add_event(event, alerts)
        sender = None
        if config["server_url"] and config["ingest_token"]:
            sender = RemoteSender(config["server_url"], config["ingest_token"], config["send_timeout_seconds"])
            success, error = sender.send([{"event": event, "alerts": alerts}])
            if not success:
                storage.enqueue_upload(event, alerts)
                event["upload_status"] = error
        digest = event.get("sha256") or "No calculado"
        if alerts:
            findings = "\n".join(f"- {item['rule_id']}: {item['title']}" for item in alerts)
            quarantine = "Si" if event.get("quarantined") else "No"
            return 1, f"Se detectaron {len(alerts)} indicador(es).\n\n{findings}\n\nSHA-256: {digest}\nCuarentena: {quarantine}\nEvento: {event['event_id']}"
        return 0, f"No se detectaron indicadores de malware.\n\nArchivo: {path.name}\nSHA-256: {digest}\nEvento: {event['event_id']}"
    finally:
        storage.close()


def main() -> int:
    parser = argparse.ArgumentParser(prog=__title__, description="Analiza un archivo con EDR INTELIGENCIA SIVA")
    parser.add_argument("--scan", required=True, help="Ruta completa del archivo")
    parser.add_argument("--no-ui", action="store_true", help="Muestra el resultado solamente en consola")
    arguments = parser.parse_args()
    try:
        code, detail = scan_file(arguments.scan)
    except Exception as error:
        code, detail = 3, f"No fue posible completar el analisis:\n{error}"
    if arguments.no_ui:
        print(detail)
    else:
        show_result("SIVA | Analisis de archivo", detail, code >= 2)
    return code


if __name__ == "__main__":
    sys.exit(main())
