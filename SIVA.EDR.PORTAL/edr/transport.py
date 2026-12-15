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
import ipaddress
from urllib.parse import urlencode
from urllib.parse import urlparse
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

__title__ = "SIVA Transport"


class RemoteSender:
    def __init__(self, server_url: str, token: str, timeout: int = 5, require_https: bool = True):
        parsed = urlparse(server_url)
        host = (parsed.hostname or "").lower()
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if require_https and parsed.scheme.lower() != "https" and not loopback:
            raise ValueError("Remote SIVA transport requires HTTPS; HTTP is allowed only for loopback")
        self.endpoint = server_url.rstrip("/") + "/api/ingest"
        self.token = token
        self.timeout = timeout

    def send(self, items: list[dict]) -> tuple[bool, str]:
        if not items:
            return True, ""
        request = Request(
            self.endpoint,
            data=json.dumps({"items": items}, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-EDR-Ingest-Token": self.token},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                if response.status not in {200, 201}:
                    return False, f"HTTP {response.status}"
                return True, ""
        except HTTPError as error:
            return False, f"HTTP {error.code}"
        except (URLError, OSError, TimeoutError) as error:
            return False, str(error)[:300]

    def fetch_policy(self, hostname: str, endpoint_id: str = "") -> tuple[dict | None, str]:
        url = self.endpoint.rsplit("/api/ingest", 1)[0] + "/api/agent/policy?" + urlencode({"hostname": hostname, "endpoint_id": endpoint_id})
        request = Request(url, headers={"X-EDR-Ingest-Token": self.token}, method="GET")
        try:
            with urlopen(request, timeout=self.timeout) as response:
                policy = json.loads(response.read().decode("utf-8"))
                if not isinstance(policy, dict) or not isinstance(policy.get("rules", []), list):
                    return None, "Invalid policy structure"
                if any(not isinstance(rule, dict) for rule in policy.get("rules", [])):
                    return None, "Invalid policy rule"
                hashes = policy.get("malware_hashes", [])
                if not isinstance(hashes, list) or any(not isinstance(value, str) for value in hashes):
                    return None, "Invalid malware hash policy"
                if not isinstance(policy.get("version", "unknown"), str):
                    return None, "Invalid policy version"
                return policy, ""
        except HTTPError as error:
            return None, f"HTTP {error.code}"
        except (URLError, OSError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as error:
            return None, str(error)[:300]

    def heartbeat(self, payload: dict) -> tuple[bool, str]:
        url = self.endpoint.rsplit("/api/ingest", 1)[0] + "/api/agent/heartbeat"
        request = Request(
            url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-EDR-Ingest-Token": self.token},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                return response.status in {200, 201}, ""
        except HTTPError as error:
            return False, f"HTTP {error.code}"
        except (URLError, OSError, TimeoutError) as error:
            return False, str(error)[:300]
