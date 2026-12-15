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
import ipaddress
import json
import subprocess
import unicodedata
from pathlib import Path
from urllib.parse import urlparse


RULE_NAMES = (
    "SIVA EDR Isolation Inbound", "SIVA EDR Isolation Outbound Low",
    "SIVA EDR Isolation Outbound High", "SIVA EDR Isolation IPv6",
)


class EndpointIsolation:
    def __init__(self, state_path: Path):
        self.state_path = Path(state_path)
        self.state = self._load()

    def _load(self) -> dict:
        try:
            value = json.loads(self.state_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, value: dict) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(self.state_path)
        self.state = value

    @staticmethod
    def _admin() -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    @staticmethod
    def _run(arguments: list[str]) -> tuple[bool, str]:
        result = subprocess.run(arguments, capture_output=True, text=False, timeout=20, check=False,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        raw_detail = result.stdout or result.stderr or b""
        detail = ""
        for encoding in ("utf-8", "cp850", "cp1252"):
            try:
                detail = raw_detail.decode(encoding).strip()
                break
            except UnicodeDecodeError:
                continue
        if not detail and raw_detail:
            detail = raw_detail.decode("utf-8", errors="replace").strip()
        detail = "".join(
            character for character in unicodedata.normalize("NFKD", detail)
            if not unicodedata.combining(character) and ord(character) < 128
        )
        return result.returncode == 0, detail[:500]

    @staticmethod
    def _cidr_exclusion_ranges(central: ipaddress.IPv4Address) -> list[tuple[str, str]]:
        ranges = []
        number = int(central)
        minimum = int(ipaddress.IPv4Address("0.0.0.1"))
        maximum = int(ipaddress.IPv4Address("255.255.255.254"))
        if number > minimum:
            networks = ipaddress.summarize_address_range(
                ipaddress.IPv4Address(minimum), ipaddress.IPv4Address(number - 1)
            )
            ranges.append((RULE_NAMES[1], ",".join(str(network) for network in networks)))
        if number < maximum:
            networks = ipaddress.summarize_address_range(
                ipaddress.IPv4Address(number + 1), ipaddress.IPv4Address(maximum)
            )
            ranges.append((RULE_NAMES[2], ",".join(str(network) for network in networks)))
        return ranges

    def _remove_rules(self) -> tuple[bool, str]:
        errors = []
        for name in RULE_NAMES:
            success, detail = self._run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
            normalized = detail.casefold()
            missing_rule = any(message in normalized for message in (
                "no rules match", "ninguna regla coincide", "no hay reglas que coincidan",
            ))
            if not success and not missing_rule:
                errors.append(detail or name)
        return not errors, "; ".join(errors)

    def apply(self, action: str, request_id: str, server_url: str) -> dict:
        action = str(action or "").lower()
        request_id = str(request_id or "")
        if self.state.get("request_id") == request_id and request_id:
            return self.state
        if action == "refresh":
            result = {"request_id": request_id, "action": action, "status": "applied", "message": "Politica actualizada."}
            self._save(result)
            return result
        if action not in {"isolate", "recover"}:
            return {}
        if not self._admin():
            result = {"request_id": request_id, "action": action, "status": "failed", "message": "Se requieren privilegios administrativos."}
            self._save(result)
            return result
        if action == "recover":
            removed, detail = self._remove_rules()
            result = {"request_id": request_id, "action": action, "status": "applied" if removed else "failed",
                      "message": "Aislamiento retirado." if removed else detail}
            self._save(result)
            return result
        host = urlparse(server_url).hostname or ""
        try:
            central = ipaddress.ip_address(host)
        except ValueError:
            result = {"request_id": request_id, "action": action, "status": "failed",
                      "message": "El aislamiento requiere que server_url use una direccion IPv4 explicita."}
            self._save(result)
            return result
        if central.version != 4 or central.is_loopback or central.is_unspecified or central.is_multicast:
            result = {"request_id": request_id, "action": action, "status": "failed",
                      "message": "El servidor central debe usar una IPv4 remota para conservar la comunicacion."}
            self._save(result)
            return result
        self._remove_rules()
        ranges = self._cidr_exclusion_ranges(central)
        commands = [["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=out", "action=block",
                     f"remoteip={address_range}", "enable=yes", "profile=any"] for name, address_range in ranges]
        commands.extend((
            ["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_NAMES[0]}", "dir=in", "action=block", "enable=yes", "profile=any"],
            ["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_NAMES[3]}", "dir=out", "action=block", "remoteip=::/1,8000::/1", "enable=yes", "profile=any"],
        ))
        errors = []
        for command in commands:
            success, output = self._run(command)
            if not success:
                errors.append(output or "Error de Firewall")
        if errors:
            self._remove_rules()
        result = {"request_id": request_id, "action": action, "status": "failed" if errors else "applied",
                  "message": "; ".join(errors)[:500] if errors else f"Equipo aislado; comunicacion SIVA preservada con {central}."}
        self._save(result)
        return result
