#!/usr/bin/env bash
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
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run this installer as root with sudo."
  exit 1
fi

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_URL=""
INGEST_TOKEN=""
ALLOW_HTTP="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_URL="${2:-}"; shift 2 ;;
    --token) INGEST_TOKEN="${2:-}"; shift 2 ;;
    --allow-http) ALLOW_HTTP="true"; shift ;;
    *) echo "ERROR: Unknown option: $1"; exit 2 ;;
  esac
done

if [[ -r /etc/os-release ]]; then
  . /etc/os-release
else
  echo "ERROR: /etc/os-release was not found."
  exit 3
fi

case "${ID,,}" in
  ubuntu|debian|kali|linuxmint|pop)
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3 ca-certificates libnotify-bin
    ;;
  fedora|rhel|rocky|almalinux|centos)
    if command -v dnf >/dev/null 2>&1; then dnf install -y python3 ca-certificates libnotify; else yum install -y python3 ca-certificates libnotify; fi
    ;;
  arch|manjaro|endeavouros)
    pacman -Sy --noconfirm python ca-certificates libnotify
    ;;
  opensuse-leap|opensuse-tumbleweed|sles)
    zypper --non-interactive install python3 ca-certificates libnotify-tools
    ;;
  *)
    echo "ERROR: Unsupported distribution ID=${ID}."
    exit 4
    ;;
esac

if [[ -z "${SERVER_URL}" ]]; then read -r -p "SIVA server URL: " SERVER_URL; fi
if [[ -z "${INGEST_TOKEN}" ]]; then read -r -s -p "SIVA ingest token: " INGEST_TOKEN; echo; fi
if [[ -z "${SERVER_URL}" || -z "${INGEST_TOKEN}" ]]; then
  echo "ERROR: Server URL and token are required."
  exit 5
fi
if [[ "${SERVER_URL}" == http://* && "${SERVER_URL}" != http://127.0.0.1* && "${SERVER_URL}" != http://localhost* && "${ALLOW_HTTP}" != "true" ]]; then
  echo "ERROR: Remote HTTP requires the explicit --allow-http laboratory option."
  exit 6
fi

install -d -m 0755 /opt/siva-edr /etc/siva-edr /etc/xdg/autostart
install -d -m 0700 /var/lib/siva-edr /var/lib/siva-edr/quarantine
install -m 0755 "${SOURCE_DIR}/siva_linux_agent.py" /opt/siva-edr/siva_linux_agent.py
install -m 0644 "${SOURCE_DIR}/siva-edr.service" /etc/systemd/system/siva-edr.service
install -m 0644 "${SOURCE_DIR}/siva-edr-session-banner.sh" /etc/profile.d/siva-edr-banner.sh
install -m 0755 "${SOURCE_DIR}/siva-edr-desktop-banner.sh" /usr/local/bin/siva-edr-desktop-banner
install -m 0644 "${SOURCE_DIR}/siva-edr-banner.desktop" /etc/xdg/autostart/siva-edr-banner.desktop
if [[ -f /etc/bash.bashrc ]] && ! grep -q '^# SIVA EDR SESSION BANNER$' /etc/bash.bashrc; then
  printf '\n# SIVA EDR SESSION BANNER\n[ -r /etc/profile.d/siva-edr-banner.sh ] && . /etc/profile.d/siva-edr-banner.sh\n# END SIVA EDR SESSION BANNER\n' >> /etc/bash.bashrc
fi
for shell_rc in /etc/bashrc /etc/zsh/zshrc /etc/zshrc; do
  if [[ -f "${shell_rc}" ]] && ! grep -q '^# SIVA EDR SESSION BANNER$' "${shell_rc}"; then
    printf '\n# SIVA EDR SESSION BANNER\n[ -r /etc/profile.d/siva-edr-banner.sh ] && . /etc/profile.d/siva-edr-banner.sh\n# END SIVA EDR SESSION BANNER\n' >> "${shell_rc}"
  fi
done

SERVER_URL="${SERVER_URL}" INGEST_TOKEN="${INGEST_TOKEN}" ALLOW_HTTP="${ALLOW_HTTP}" python3 - <<'PY'
import json
import os
from pathlib import Path
document = {
    "application_name": "SIVA EDR Linux",
    "server_url": os.environ["SERVER_URL"].rstrip("/"),
    "ingest_token": os.environ["INGEST_TOKEN"],
    "transport_require_https": os.environ["ALLOW_HTTP"] != "true" and not os.environ["SERVER_URL"].startswith(("http://127.0.0.1", "http://localhost")),
    "send_timeout_seconds": 8,
    "poll_interval_seconds": 0.25,
    "policy_refresh_seconds": 5,
    "heartbeat_seconds": 30,
    "hash_max_bytes": 52428800,
    "blocking_enabled": True,
    "blocking_mode": "safe",
    "allow_custom_process_blocking": False,
    "state_directory": "/var/lib/siva-edr",
    "quarantine_path": "/var/lib/siva-edr/quarantine",
    "monitored_paths": ["/home", "/tmp", "/var/tmp", "/opt"],
}
Path("/etc/siva-edr/config.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
PY

chmod 0600 /etc/siva-edr/config.json
systemctl daemon-reload
systemctl enable --now siva-edr.service
echo "SIVA EDR Linux installed for ${PRETTY_NAME}."
systemctl --no-pager --full status siva-edr.service || true
