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

import subprocess
import json
import sys
from pathlib import Path

import psutil

__title__ = "SIVA Response"

PROTECTED_PROCESSES = {"csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "smss.exe", "system", "registry"}
BLOCK_MESSAGE = (
    "Actividad bloqueada por EDR INTELIGENCIA SIVA.\n"
    "Si considera que esta actividad esta autorizada, comuniquese con el CDC y proporcione el numero de evento para su validacion."
)


def block_process(event: dict, notification_path: Path | None = None, alert: dict | None = None) -> tuple[bool, str]:
    pid = int(event.get("pid") or 0)
    name = str(event.get("process_name") or "").lower()
    if pid <= 4 or name in PROTECTED_PROCESSES:
        return False, "El proceso esta protegido o no tiene un PID valido."
    try:
        process = psutil.Process(pid)
        actual_name = process.name().lower()
        if name and actual_name != name:
            return False, f"El PID {pid} ahora pertenece a {actual_name}; se evito cerrar un proceso diferente."
        children = process.children(recursive=True)
        for child in children:
            try:
                child.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        process.terminate()
        _, alive = psutil.wait_procs(children + [process], timeout=2)
        for remaining in alive:
            try:
                remaining.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        _, alive = psutil.wait_procs(alive, timeout=2)
        if alive:
            try:
                subprocess.run(
                    ["taskkill.exe", "/PID", str(pid), "/T", "/F"], check=False,
                    capture_output=True, timeout=4,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except (OSError, subprocess.SubprocessError):
                pass
        try:
            if process.is_running() and process.status() != psutil.STATUS_ZOMBIE:
                return False, f"No fue posible confirmar el cierre del proceso {name} con PID {pid}. Ejecute el agente como administrador."
        except psutil.NoSuchProcess:
            pass
        if notification_path:
            notification_path.parent.mkdir(parents=True, exist_ok=True)
            notification_path.write_text(BLOCK_MESSAGE, encoding="utf-8")
        payload = dict(event)
        payload["rule_id"] = (alert or {}).get("rule_id", "")
        payload["rule_title"] = (alert or {}).get("title", "")
        payload["severity"] = (alert or {}).get("severity", "high")
        if getattr(sys, "frozen", False):
            notifier = Path(sys.executable).with_name("SIVA-Notifier.exe")
            command = [str(notifier)] if notifier.is_file() else None
        else:
            notifier = Path(__file__).resolve().parent.parent / "block_notification.py"
            command = [sys.executable, str(notifier)] if notifier.is_file() else None
        if command:
            try:
                child = subprocess.Popen(command, stdin=subprocess.PIPE,
                                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                child.stdin.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
                child.stdin.close()
            except (OSError, subprocess.SubprocessError, BrokenPipeError):
                command = None
        if not command:
            try:
                subprocess.run(["msg.exe", "*", BLOCK_MESSAGE], check=False, timeout=3,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except (OSError, subprocess.SubprocessError):
                pass
        return True, BLOCK_MESSAGE
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as error:
        return False, f"No fue posible cerrar {name or 'el proceso'} con PID {pid}: {error}. Ejecute el agente como administrador."[:500]
