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

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

__title__ = "SIVA Event Correlation"


class EventCorrelator:
    def __init__(self, failure_threshold: int = 5, failure_window_seconds: int = 300):
        self.failure_threshold = max(3, int(failure_threshold))
        self.failure_window = timedelta(seconds=max(60, int(failure_window_seconds)))
        self.authentication_failures = defaultdict(deque)
        self.last_brute_force_alert = {}

    def correlate(self, event: dict) -> list[dict]:
        alerts = []
        event_type = str(event.get("event_type", ""))
        if event_type == "authentication_failure":
            key = (str(event.get("hostname", "")), str(event.get("username", "")), str(event.get("remote_address", "")))
            now = self._timestamp(event.get("observed_at"))
            history = self.authentication_failures[key]
            history.append(now)
            while history and now - history[0] > self.failure_window:
                history.popleft()
            previous = self.last_brute_force_alert.get(key)
            if len(history) >= self.failure_threshold and (previous is None or now - previous > self.failure_window):
                self.last_brute_force_alert[key] = now
                alerts.append(self._alert("CORR-001", "high", "Posible ataque de fuerza bruta",
                                          f"Se observaron {len(history)} fallos de autenticacion relacionados dentro de la ventana de correlacion.", "Credential Access", "T1110"))
        target = str(event.get("target", "")).lower()
        command = str(event.get("command_line", "")).lower()
        process = str(event.get("process_name", "")).lower()
        if "psexesvc" in target or "psexesvc" in command or process in {"psexec.exe", "psexec64.exe"}:
            alerts.append(self._alert("CORR-002", "high", "Actividad remota compatible con PsExec",
                                      "Se identifico ejecucion o creacion del servicio PSEXESVC.", "Lateral Movement", "T1021.002"))
        if event_type == "registry_activity" and any(value in target for value in ("\\run", "\\runonce", "\\services\\", "winlogon", "image file execution options")):
            alerts.append(self._alert("CORR-003", "high", "Modificacion de persistencia en el Registro",
                                      "Una clave asociada con inicio automatico, servicios o ejecucion persistente fue modificada.", "Persistence", "T1060"))
        return alerts

    @staticmethod
    def _timestamp(value) -> datetime:
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)
        except (TypeError, ValueError):
            return datetime.now(timezone.utc)

    @staticmethod
    def _alert(rule_id, severity, title, reason, category, technique):
        return {"rule_id": rule_id, "severity": severity, "title": title, "reason": reason,
                "category": category, "mitre_technique": technique, "block": False}
