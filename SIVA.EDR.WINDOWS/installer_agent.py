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
import ctypes
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from pathlib import Path
from tkinter import BooleanVar, Frame, Label, PhotoImage, StringVar, Tk, messagebox
from tkinter import ttk

__title__ = "SIVA Installer"
FIREWALL_RULE_NAME = "SIVA EDR"


def valid_server(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value.strip()), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_administrator() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def run_system(command: list[str], check: bool = True) -> subprocess.CompletedProcess:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(command, check=check, capture_output=True, text=True, creationflags=flags)


def configure_firewall(executable: Path, server: str, port: int) -> None:
    run_system(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE_NAME}"], check=False)
    result = run_system([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={FIREWALL_RULE_NAME}", "dir=out", "action=allow", "enable=yes", "profile=any",
        "protocol=TCP", f"remoteip={server}", f"remoteport={port}", f"program={executable}",
        "description=SIVA EDR outbound communication with the configured Portal",
    ], check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "Firewall configuration failed.").strip()
        raise ValueError("No fue posible crear la regla de firewall de salida. " + detail[:240])


def configure_autostart(executable: Path) -> None:
    executable_value = str(executable).replace("'", "''")
    working_directory = str(executable.parent).replace("'", "''")
    script = (
        "$ErrorActionPreference='Stop';"
        f"$action=New-ScheduledTaskAction -Execute '{executable_value}' -WorkingDirectory '{working_directory}';"
        "$trigger=New-ScheduledTaskTrigger -AtStartup;"
        "$principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;"
        "$settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 "
        "-RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0) "
        "-MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries;"
        "Register-ScheduledTask -TaskName 'SIVA EDR' -Action $action -Trigger $trigger "
        "-Principal $principal -Settings $settings -Description 'SIVA EDR endpoint protection service' -Force | Out-Null;"
        "Enable-ScheduledTask -TaskName 'SIVA EDR' | Out-Null;"
        "Start-ScheduledTask -TaskName 'SIVA EDR'"
    )
    run_system(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])


def stop_agent(remove_task: bool = False) -> None:
    run_system(["schtasks", "/End", "/TN", "SIVA EDR"], check=False)
    if remove_task:
        run_system(["schtasks", "/Delete", "/TN", "SIVA EDR", "/F"], check=False)
    for process in ("SIVA-Agent.exe", "SIVA-Notifier.exe", "SIVA-File-Scanner.exe"):
        run_system(["taskkill", "/F", "/IM", process, "/T"], check=False)


def uninstall(preserve_data: bool) -> None:
    if not is_administrator():
        raise ValueError("La desinstalacion requiere privilegios elevados de administrador.")
    destination = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "SIVA EDR" / "Agent"
    data_directory = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SIVA EDR" / "Agent"
    stop_agent(remove_task=True)
    run_system(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE_NAME}"], check=False)
    context_menu = destination / "Uninstall-SIVA-ContextMenu.ps1"
    if context_menu.exists():
        run_system(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(context_menu)], check=False)
    if destination.exists():
        shutil.rmtree(destination, ignore_errors=False)
    if not preserve_data and data_directory.exists():
        run_system(["attrib", "-H", "-S", str(data_directory)], check=False)
        shutil.rmtree(data_directory, ignore_errors=False)


def protect_installation(destination: Path, data_directory: Path, configuration_path: Path) -> None:
    run_system([
        "icacls", str(destination), "/inheritance:r",
        "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX",
        "/T", "/C",
    ])
    run_system([
        "icacls", str(data_directory), "/inheritance:r",
        "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
        "/T", "/C",
    ])
    run_system([
        "icacls", str(configuration_path), "/inheritance:r",
        "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F",
    ])
    run_system(["attrib", "+H", "+S", str(data_directory)], check=False)


def resource(name: str) -> Path:
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    return root / "payload" / name


def validate_server_connection(server_url: str, token: str) -> None:
    request = Request(
        server_url.rstrip("/") + "/api/agent/policy?hostname=installer-validation",
        headers={"X-EDR-Ingest-Token": token.strip()}, method="GET",
    )
    try:
        with urlopen(request, timeout=6) as response:
            if response.status != 200:
                raise ValueError(f"El servidor central respondio HTTP {response.status}.")
    except HTTPError as error:
        if error.code == 403:
            raise ValueError("El token de comunicacion no coincide con el servidor central.") from error
        raise ValueError(f"El servidor central respondio HTTP {error.code}.") from error
    except (URLError, OSError, TimeoutError) as error:
        raise ValueError("No fue posible conectar con el servidor central. Revise IP, puerto y firewall.") from error


def install(server: str, port: int, token: str, use_https: bool, mode: str, enable_audit: bool) -> Path:
    if not is_administrator():
        raise ValueError("La instalacion requiere privilegios elevados de administrador.")
    if not valid_server(server):
        raise ValueError("Capture una direccion IPv4 valida para el Portal.")
    if not 1 <= port <= 65535:
        raise ValueError("El puerto debe estar entre 1 y 65535.")
    if len(token.strip()) < 16:
        raise ValueError("El token de comunicacion debe contener al menos 16 caracteres.")
    server = server.strip()
    server_url = f"{'https' if use_https else 'http'}://{server}:{port}"
    validate_server_connection(server_url, token)
    if mode == "repair":
        stop_agent(remove_task=False)
    destination = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "SIVA EDR" / "Agent"
    data_directory = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SIVA EDR" / "Agent"
    data_directory.mkdir(parents=True, exist_ok=True)
    executable = destination / "SIVA-Agent.exe"
    shutil.copy2(resource("SIVA-Agent.exe"), executable)
    shutil.copy2(resource("SIVA-Notifier.exe"), destination / "SIVA-Notifier.exe")
    shutil.copy2(resource("SIVA-File-Scanner.exe"), destination / "SIVA-File-Scanner.exe")
    shutil.copy2(resource("Enable-SIVA-ProcessAudit.ps1"), destination / "Enable-SIVA-ProcessAudit.ps1")
    shutil.copy2(resource("Validate-SIVA-EventLogs.ps1"), destination / "Validate-SIVA-EventLogs.ps1")
    shutil.copy2(resource("Install-SIVA-ContextMenu.ps1"), destination / "Install-SIVA-ContextMenu.ps1")
    shutil.copy2(resource("Uninstall-SIVA-ContextMenu.ps1"), destination / "Uninstall-SIVA-ContextMenu.ps1")
    configuration = {
        "application_name": "SIVA", "internal_name": "SIVA", "release_channel": "Version Original SIVA",
        "poll_interval_seconds": 1, "hash_max_bytes": 52428800,
        "database": str(data_directory / "edr.db"), "dashboard_host": "127.0.0.1", "dashboard_port": 8888,
        "event_retention_days": 30, "server_url": server_url,
        "ingest_token": token.strip(), "send_timeout_seconds": 5, "transport_require_https": use_https,
        "upload_batch_size": 100,
        "policy_refresh_seconds": 15, "heartbeat_seconds": 30, "blocking_enabled": True,
        "event_log_max_per_channel": 120,
        "event_log_channels": [
            "Application", "Security", "System", "Setup", "ForwardedEvents",
            "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-WMI-Activity/Operational", "Microsoft-Windows-WinRM/Operational",
            "Microsoft-Windows-Bits-Client/Operational", "Microsoft-Windows-CodeIntegrity/Operational",
            "Microsoft-Windows-AppLocker/EXE and DLL", "Microsoft-Windows-AppLocker/MSI and Script",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
            "Microsoft-Windows-SMBClient/Security", "Microsoft-Windows-NTLM/Operational",
        ],
        "event_log_bookmark_path": str(data_directory / "eventlog-bookmarks.json"),
        "event_log_max_xml_chars": 131072,
        "correlation_failure_threshold": 5, "correlation_window_seconds": 300,
        "antimalware_enabled": True,
        "antimalware_monitored_paths": [
            r"%USERPROFILE%\Downloads", r"%USERPROFILE%\Desktop", r"%TEMP%",
            r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
        ],
        "antimalware_max_files_per_cycle": 25,
        "antimalware_hashes_file": str(destination / "malware_hashes.json"),
        "antimalware_defender_scan_enabled": False,
        "antimalware_quarantine_enabled": False,
        "antimalware_quarantine_path": str(data_directory / "quarantine"),
    }
    (destination / "config.json").write_text(json.dumps(configuration, indent=2), encoding="utf-8")
    identity_path = data_directory / "endpoint.id"
    if not identity_path.exists():
        identity_path.write_text("siva-" + uuid.uuid4().hex, encoding="ascii")
    hash_configuration = {
        "_comment": "SIVA - Carlos Enrique Miguel Martinez. Agregue solamente hashes SHA-256 validados.",
        "sha256": [],
    }
    (destination / "malware_hashes.json").write_text(
        json.dumps(hash_configuration, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    if enable_audit:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
             str(destination / "Enable-SIVA-ProcessAudit.ps1")],
            check=True, capture_output=True, timeout=30,
        )
    configure_autostart(executable)
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         str(destination / "Install-SIVA-ContextMenu.ps1"), "-ScannerPath", str(destination / "SIVA-File-Scanner.exe")],
        check=True, capture_output=True, timeout=30,
    )
    configure_firewall(executable, server, port)
    protect_installation(destination, data_directory, destination / "config.json")
    return destination


class InstallerWizard:
    WINDOW_WIDTH = 700
    WINDOW_HEIGHT = 450
    BACKGROUND = "#070707"
    PANEL = "#111111"
    FIELD = "#191919"
    BLUE = "#149cff"
    BLUE_DARK = "#0874c9"
    TEXT = "#f5f5f5"
    MUTED = "#b8b8b8"

    def __init__(self) -> None:
        self.root = Tk()
        self.root.title("SIVA EDR | Instalacion del agente Windows")
        screen_x = max(0, (self.root.winfo_screenwidth() - self.WINDOW_WIDTH) // 2)
        screen_y = max(0, (self.root.winfo_screenheight() - self.WINDOW_HEIGHT) // 2)
        self.root.geometry(f"{self.WINDOW_WIDTH}x{self.WINDOW_HEIGHT}+{screen_x}+{screen_y}")
        self.root.minsize(self.WINDOW_WIDTH, self.WINDOW_HEIGHT)
        self.root.resizable(False, False)
        self.root.configure(background=self.BACKGROUND)
        self.root.protocol("WM_DELETE_WINDOW", self.cancel)
        self.server = StringVar()
        self.port = StringVar(value="8888")
        self.token = StringVar()
        self.mode = StringVar(value="install")
        self.preserve_data = BooleanVar(value=True)
        self.use_https = BooleanVar(value=False)
        self.autostart = BooleanVar(value=True)
        self.audit = BooleanVar(value=False)
        self.show_token = BooleanVar(value=False)
        self.status = StringVar(value="Capture los datos y valide la conexion con el Portal.")
        self.validated_signature = ""
        self.page = 0
        self.completed = False
        self.install_destination = ""
        self.cover_image = None
        self._configure_style()
        self._load_images()
        self._build_layout()
        for variable in (self.server, self.port, self.token, self.use_https):
            variable.trace_add("write", self.invalidate_connection)
        self.show_page(0)

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Siva.TFrame", background=self.PANEL)
        style.configure("Siva.TLabel", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 9))
        style.configure("Title.Siva.TLabel", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 17, "bold"))
        style.configure("Subtitle.Siva.TLabel", background=self.PANEL, foreground=self.BLUE, font=("Segoe UI", 9, "bold"))
        style.configure("Muted.Siva.TLabel", background=self.PANEL, foreground=self.MUTED, font=("Segoe UI", 8))
        style.configure("Siva.TEntry", fieldbackground=self.FIELD, foreground=self.TEXT, insertcolor=self.TEXT, bordercolor="#4a4a4a", padding=5)
        style.configure("Siva.TCheckbutton", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 9))
        style.map("Siva.TCheckbutton", background=[("active", self.PANEL)], indicatorcolor=[("selected", self.BLUE)])
        style.configure("Siva.TRadiobutton", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 9))
        style.map("Siva.TRadiobutton", background=[("active", self.PANEL)], indicatorcolor=[("selected", self.BLUE)])
        style.configure("Siva.TButton", background="#242424", foreground=self.TEXT, padding=(11, 6), borderwidth=1)
        style.map("Siva.TButton", background=[("active", "#353535"), ("disabled", "#161616")])
        style.configure("Primary.Siva.TButton", background=self.BLUE, foreground="#ffffff", padding=(12, 6), borderwidth=0)
        style.map("Primary.Siva.TButton", background=[("active", self.BLUE_DARK), ("disabled", "#17435f")])
        style.configure("Siva.Horizontal.TProgressbar", troughcolor="#222222", background=self.BLUE, bordercolor="#222222")

    def _load_images(self) -> None:
        try:
            self.cover_image = PhotoImage(file=str(resource("siva-blue-logo.png"))).subsample(9, 9)
        except Exception:
            self.cover_image = None
        try:
            self.root.iconbitmap(str(resource("siva-blue.ico")))
        except Exception:
            pass

    def _build_layout(self) -> None:
        sidebar = Frame(self.root, width=190, background="#050505")
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        if self.cover_image:
            Label(sidebar, image=self.cover_image, background="#050505").pack(pady=(12, 8))
        Label(sidebar, text="SIVA EDR", background="#050505", foreground="#ffffff", font=("Segoe UI", 15, "bold")).pack()
        Label(sidebar, text="EDR INTELIGENCIA SIVA", background="#050505", foreground=self.BLUE, font=("Segoe UI", 8, "bold")).pack(pady=(2, 3))
        Label(sidebar, text="Version Original SIVA", background="#050505", foreground="#a8a8a8", font=("Segoe UI", 7)).pack()
        self.right = Frame(self.root, background=self.PANEL)
        self.right.pack(side="right", fill="both", expand=True)
        self.page_host = Frame(self.right, background=self.PANEL)
        self.page_host.pack(fill="both", expand=True, padx=24, pady=(18, 8))
        separator = Frame(self.right, height=1, background="#3a3a3a")
        separator.pack(fill="x")
        navigation = Frame(self.right, height=52, background=self.PANEL)
        navigation.pack(fill="x", padx=20, pady=9)
        self.cancel_button = ttk.Button(navigation, text="Cancelar", style="Siva.TButton", command=self.cancel)
        self.cancel_button.pack(side="left")
        self.next_button = ttk.Button(navigation, text="Siguiente >", style="Primary.Siva.TButton", command=self.next_page)
        self.next_button.pack(side="right")
        self.back_button = ttk.Button(navigation, text="< Atras", style="Siva.TButton", command=self.previous_page)
        self.back_button.pack(side="right", padx=(0, 10))

    def clear_page(self) -> None:
        for child in self.page_host.winfo_children():
            child.destroy()

    def heading(self, title: str, subtitle: str) -> None:
        ttk.Label(self.page_host, text=title, style="Title.Siva.TLabel").pack(anchor="w")
        ttk.Label(self.page_host, text=subtitle, style="Subtitle.Siva.TLabel").pack(anchor="w", pady=(2, 12))

    def show_page(self, number: int) -> None:
        self.page = number
        self.clear_page()
        self.back_button.configure(state="normal" if number not in (0, 4) else "disabled")
        self.cancel_button.configure(state="normal" if number != 4 or not self.completed else "disabled")
        if number == 0:
            self.welcome_page()
        elif number == 1:
            self.connection_page()
        elif number == 2:
            self.options_page()
        elif number == 3:
            self.summary_page()
        else:
            self.progress_page()

    def welcome_page(self) -> None:
        self.heading("Mantenimiento del agente Windows", "Seleccione la operacion que desea realizar")
        for value, label in (
            ("install", "Instalar un nuevo agente"),
            ("repair", "Reparar o actualizar el agente"),
            ("uninstall", "Desinstalar el agente"),
        ):
            ttk.Radiobutton(
                self.page_host, text=label, value=value, variable=self.mode,
                style="Siva.TRadiobutton", command=lambda: self.show_page(0),
            ).pack(anchor="w", pady=4)
        if self.mode.get() == "uninstall":
            ttk.Checkbutton(
                self.page_host, text="Conservar identidad, telemetria local y cuarentena",
                variable=self.preserve_data, style="Siva.TCheckbutton",
            ).pack(anchor="w", pady=(14, 4))
        else:
            ttk.Label(
                self.page_host,
                text="El agente se ejecutara al encender Windows como SYSTEM y sin inicio de sesion.",
                style="Muted.Siva.TLabel", wraplength=430,
            ).pack(anchor="w", pady=(14, 4))
        self.next_button.configure(text="Comenzar >", state="normal")

    def connection_page(self) -> None:
        self.heading("Conexion con el Portal", "Los tres datos son obligatorios antes de instalar")
        for label, variable, secret in (("IPv4 del Portal", self.server, False), ("Puerto TCP", self.port, False), ("Token de ingesta", self.token, True)):
            ttk.Label(self.page_host, text=label, style="Siva.TLabel").pack(anchor="w")
            entry = ttk.Entry(self.page_host, textvariable=variable, show="*" if secret and not self.show_token.get() else "", style="Siva.TEntry", width=58)
            entry.pack(anchor="w", fill="x", pady=(4, 12))
        ttk.Checkbutton(self.page_host, text="Mostrar token", variable=self.show_token, style="Siva.TCheckbutton", command=lambda: self.show_page(1)).pack(anchor="w")
        ttk.Checkbutton(self.page_host, text="Usar HTTPS", variable=self.use_https, style="Siva.TCheckbutton").pack(anchor="w", pady=(4, 12))
        row = Frame(self.page_host, background=self.PANEL)
        row.pack(fill="x", pady=8)
        self.validate_button = ttk.Button(row, text="Probar conexion", style="Primary.Siva.TButton", command=self.validate_connection_async)
        self.validate_button.pack(side="left")
        ttk.Label(row, textvariable=self.status, style="Muted.Siva.TLabel", wraplength=390).pack(side="left", padx=14)
        self.next_button.configure(text="Siguiente >", state="normal" if self.is_connection_validated() else "disabled")

    def options_page(self) -> None:
        self.heading("Proteccion del endpoint", "Configuracion local que aplicara el instalador")
        ttk.Label(self.page_host, text="Inicio automatico obligatorio: tarea SIVA EDR al encender Windows.", style="Subtitle.Siva.TLabel").pack(anchor="w", pady=8)
        ttk.Label(self.page_host, text="Se ejecuta como SYSTEM, sin inicio de sesion, y se reinicia si el proceso se detiene.", style="Muted.Siva.TLabel", wraplength=430).pack(anchor="w", pady=(0, 8))
        ttk.Checkbutton(self.page_host, text="Activar auditoria avanzada de procesos", variable=self.audit, style="Siva.TCheckbutton").pack(anchor="w", pady=8)
        ttk.Label(self.page_host, text="La regla de salida se creara automaticamente con estos limites:", style="Siva.TLabel").pack(anchor="w", pady=(24, 8))
        details = f"Nombre: SIVA EDR\nDireccion: salida\nProtocolo: TCP\nIP remota: {self.server.get()}\nPuerto remoto: {self.port.get()}\nPrograma: SIVA-Agent.exe"
        ttk.Label(self.page_host, text=details, style="Muted.Siva.TLabel", justify="left").pack(anchor="w")
        ttk.Label(self.page_host, text="No se abrira ningun puerto de entrada.", style="Subtitle.Siva.TLabel").pack(anchor="w", pady=18)
        self.next_button.configure(text="Siguiente >", state="normal")

    def summary_page(self) -> None:
        action = {"install": "Instalar", "repair": "Reparar", "uninstall": "Desinstalar"}[self.mode.get()]
        self.heading(f"Confirmar: {action}", "Revise la operacion antes de continuar")
        if self.mode.get() == "uninstall":
            rows = (
                ("Operacion", action),
                ("Datos", "Conservar" if self.preserve_data.get() else "Eliminar definitivamente"),
                ("Tarea", "Eliminar SIVA EDR"),
                ("Firewall", "Eliminar SIVA EDR"),
            )
        else:
            scheme = "https" if self.use_https.get() else "http"
            rows = (
                ("Operacion", action),
                ("Portal", f"{scheme}://{self.server.get()}:{self.port.get()}"),
                ("Token", "Configurado y validado"),
                ("Firewall", f"SIVA EDR | TCP salida | {self.server.get()}:{self.port.get()}"),
                ("Inicio", "Tarea SIVA EDR | Al arrancar | SYSTEM"),
            )
        for label, value in rows:
            line = Frame(self.page_host, background=self.PANEL)
            line.pack(fill="x", pady=7)
            Label(line, text=label, width=15, anchor="w", background=self.PANEL, foreground=self.BLUE, font=("Segoe UI", 10, "bold")).pack(side="left")
            Label(line, text=value, anchor="w", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 10)).pack(side="left")
        self.next_button.configure(text=action.upper(), state="normal")

    def progress_page(self) -> None:
        action = {"install": "Instalando", "repair": "Reparando", "uninstall": "Desinstalando"}[self.mode.get()]
        self.heading(f"{action} SIVA EDR", "Aplicando la operacion seleccionada")
        self.progress = ttk.Progressbar(self.page_host, mode="indeterminate", style="Siva.Horizontal.TProgressbar", length=420)
        self.progress.pack(anchor="w", fill="x", pady=(30, 16))
        self.progress.start(10)
        self.progress_text = StringVar(value="Copiando componentes y aplicando controles...")
        ttk.Label(self.page_host, textvariable=self.progress_text, style="Siva.TLabel").pack(anchor="w")
        self.next_button.configure(text="Instalando...", state="disabled")
        self.back_button.configure(state="disabled")
        self.cancel_button.configure(state="disabled")

    def connection_signature(self) -> str:
        return f"{self.server.get().strip()}|{self.port.get().strip()}|{self.token.get().strip()}|{self.use_https.get()}"

    def is_connection_validated(self) -> bool:
        return bool(self.validated_signature) and self.validated_signature == self.connection_signature()

    def invalidate_connection(self, *_args) -> None:
        if self.validated_signature != self.connection_signature():
            self.validated_signature = ""
            self.status.set("La configuracion requiere una nueva validacion.")
            if self.page == 1:
                self.next_button.configure(state="disabled")

    def validated_values(self) -> tuple[str, int, str, bool]:
        server = self.server.get().strip()
        if not valid_server(server):
            raise ValueError("Capture una direccion IPv4 valida para el Portal.")
        try:
            port = int(self.port.get().strip())
        except ValueError as error:
            raise ValueError("El puerto debe ser un numero entre 1 y 65535.") from error
        if not 1 <= port <= 65535:
            raise ValueError("El puerto debe estar entre 1 y 65535.")
        token = self.token.get().strip()
        if len(token) < 16:
            raise ValueError("El token debe contener al menos 16 caracteres.")
        return server, port, token, self.use_https.get()

    def validate_connection_async(self) -> None:
        try:
            server, port, token, use_https = self.validated_values()
        except ValueError as error:
            messagebox.showerror("Datos incompletos", str(error), parent=self.root)
            return
        self.validate_button.configure(state="disabled")
        self.status.set("Validando Portal y token...")
        signature = self.connection_signature()
        def worker() -> None:
            try:
                url = f"{'https' if use_https else 'http'}://{server}:{port}"
                validate_server_connection(url, token)
                self.root.after(0, self.connection_valid, signature)
            except Exception as error:
                self.root.after(0, self.connection_failed, str(error))
        threading.Thread(target=worker, daemon=True).start()

    def connection_valid(self, signature: str) -> None:
        self.validated_signature = signature
        self.status.set("Portal y token validados correctamente.")
        self.validate_button.configure(state="normal")
        self.next_button.configure(state="normal")

    def connection_failed(self, detail: str) -> None:
        self.validated_signature = ""
        self.status.set("Conexion rechazada.")
        self.validate_button.configure(state="normal")
        self.next_button.configure(state="disabled")
        messagebox.showerror("No fue posible validar el Portal", detail, parent=self.root)

    def next_page(self) -> None:
        if self.page == 0 and self.mode.get() == "uninstall":
            self.show_page(3)
            return
        if self.page == 1 and not self.is_connection_validated():
            messagebox.showwarning("Validacion requerida", "Pruebe y valide la conexion antes de continuar.", parent=self.root)
            return
        if self.page < 3:
            self.show_page(self.page + 1)
        elif self.page == 3:
            self.begin_installation()
        elif self.completed:
            self.root.destroy()

    def previous_page(self) -> None:
        if self.page == 3 and self.mode.get() == "uninstall":
            self.show_page(0)
            return
        if self.page > 0 and self.page < 4:
            self.show_page(self.page - 1)

    def begin_installation(self) -> None:
        mode = self.mode.get()
        if mode == "uninstall":
            server, port, token, use_https = "", 0, "", False
        else:
            server, port, token, use_https = self.validated_values()
        audit = self.audit.get()
        preserve_data = self.preserve_data.get()
        self.show_page(4)
        def worker() -> None:
            try:
                if mode == "uninstall":
                    uninstall(preserve_data)
                    self.root.after(0, self.installation_complete, "Agente desinstalado")
                else:
                    destination = install(server, port, token, use_https, mode, audit)
                    self.root.after(0, self.installation_complete, str(destination))
            except Exception as error:
                self.root.after(0, self.installation_failed, str(error))
        threading.Thread(target=worker, daemon=True).start()

    def installation_complete(self, destination: str) -> None:
        self.completed = True
        self.install_destination = destination
        self.progress.stop()
        self.progress.configure(mode="determinate", value=100)
        if self.mode.get() == "uninstall":
            self.progress_text.set("El agente fue desinstalado correctamente.")
        else:
            self.progress_text.set(f"Operacion completada. Agente disponible en {destination}")
        self.next_button.configure(text="FINALIZAR", state="normal")
        messagebox.showinfo("SIVA EDR", self.progress_text.get(), parent=self.root)

    def installation_failed(self, detail: str) -> None:
        self.progress.stop()
        self.progress_text.set("La instalacion no pudo completarse.")
        self.cancel_button.configure(state="normal")
        self.next_button.configure(text="Reintentar", state="normal")
        self.page = 3
        messagebox.showerror("No fue posible instalar SIVA EDR", detail, parent=self.root)

    def cancel(self) -> None:
        if messagebox.askyesno("Cancelar instalacion", "¿Desea cerrar el instalador de SIVA EDR?", parent=self.root):
            self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def gui() -> None:
    InstallerWizard().run()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog=__title__)
    parser.add_argument("--validate", action="store_true")
    arguments = parser.parse_args()
    if arguments.validate:
        print(resource("SIVA-Agent.exe"))
    else:
        gui()
