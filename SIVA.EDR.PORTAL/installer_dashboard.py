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
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from tkinter import BooleanVar, Frame, Label, PhotoImage, StringVar, Tk, messagebox
from tkinter import ttk

__title__ = "SIVA EDR Dashboard Installer"
FIREWALL_RULE_NAME = "SIVA EDR Portal"


def resource(name: str) -> Path:
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    return root / "payload" / name


def is_administrator() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def run_system(command: list[str], check: bool = True) -> subprocess.CompletedProcess:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(command, check=check, capture_output=True, text=True, creationflags=flags)


def local_ipv4() -> str:
    connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        connection.connect(("8.8.8.8", 53))
        return connection.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        connection.close()


def port_available(port: int) -> bool:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        listener.close()


def configure_firewall(executable: Path, port: int) -> None:
    run_system(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE_NAME}"], check=False)
    result = run_system([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={FIREWALL_RULE_NAME}", "dir=in", "action=allow", "enable=yes", "profile=private",
        "protocol=TCP", f"localport={port}", "remoteip=localsubnet", f"program={executable}",
        "description=SIVA EDR Portal access from the local network",
    ], check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "Firewall configuration failed.").strip()
        raise ValueError("No fue posible crear la regla de firewall del Portal. " + detail[:240])


def write_portal_launcher(destination: Path, data_directory: Path, port: int) -> Path:
    launcher = destination / "Start-SIVA-Portal.ps1"
    log_directory = str(data_directory / "logs").replace("'", "''")
    content = f'''# -*- coding: utf-8 -*-
# SIVA EDR
# Carlos Enrique Miguel Martinez 2027 - 2030

$ErrorActionPreference = "Continue"
$Port = {port}
$LogDirectory = '{log_directory}'
$LogPath = Join-Path $LogDirectory "portal.log"
$Executable = Join-Path $PSScriptRoot "SIVA-Dashboard.exe"
New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
Add-Content -LiteralPath $LogPath -Value "[$([DateTime]::Now.ToString('s'))] Starting SIVA EDR Portal on TCP/$Port"
& $Executable --host 0.0.0.0 --port $Port >> $LogPath 2>&1
$Result = $LASTEXITCODE
Add-Content -LiteralPath $LogPath -Value "[$([DateTime]::Now.ToString('s'))] Portal stopped with exit code $Result"
exit $Result
'''
    launcher.write_text(content, encoding="utf-8-sig")
    return launcher


def configure_autostart(launcher: Path, port: int) -> None:
    powershell_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    executable_value = str(powershell_path).replace("'", "''")
    launcher_value = str(launcher).replace("'", "''")
    working_directory = str(launcher.parent).replace("'", "''")
    arguments = f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{launcher_value}"'
    script = (
        "$ErrorActionPreference='Stop';"
        f"$action=New-ScheduledTaskAction -Execute '{executable_value}' -Argument '{arguments}' "
        f"-WorkingDirectory '{working_directory}';"
        "$trigger=New-ScheduledTaskTrigger -AtStartup;"
        "$principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;"
        "$settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 "
        "-RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0) "
        "-MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries;"
        "Register-ScheduledTask -TaskName 'SIVA EDR Portal' -Action $action -Trigger $trigger "
        "-Principal $principal -Settings $settings -Description 'SIVA EDR central Portal' -Force | Out-Null;"
        "Enable-ScheduledTask -TaskName 'SIVA EDR Portal' | Out-Null;"
        "Start-ScheduledTask -TaskName 'SIVA EDR Portal'"
    )
    run_system(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])


def wait_for_port(port: int, log_path: Path, timeout_seconds: int = 75) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(1)
    task = run_system(["schtasks", "/Query", "/TN", "SIVA EDR Portal", "/V", "/FO", "LIST"], check=False)
    detail = (task.stdout or task.stderr or "La tarea no devolvio informacion.").strip()
    log_detail = "El archivo de registro aun no existe."
    if log_path.exists():
        log_detail = log_path.read_text(encoding="utf-8", errors="replace")[-1200:]
    raise ValueError(
        f"La tarea SIVA EDR Portal fue creada, pero el puerto {port} no respondio en {timeout_seconds} segundos. "
        f"Estado de la tarea: {detail[:500]} Registro: {log_detail}"
    )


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


def stop_portal(remove_task: bool = False) -> None:
    run_system(["schtasks", "/End", "/TN", "SIVA EDR Portal"], check=False)
    if remove_task:
        run_system(["schtasks", "/Delete", "/TN", "SIVA EDR Portal", "/F"], check=False)
    run_system(["taskkill", "/F", "/IM", "SIVA-Dashboard.exe", "/T"], check=False)


def administrator_record(username: str, password: str) -> dict:
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return {"provisioned_by_installer": True, "users": [{
        "username": username,
        "salt": base64.b64encode(salt).decode("ascii"),
        "password_hash": base64.b64encode(derived).decode("ascii"),
        "role": "administrador",
        "permissions": ["*"],
    }]}


def uninstall(preserve_data: bool) -> None:
    if not is_administrator():
        raise ValueError("La desinstalacion requiere privilegios elevados de administrador.")
    destination = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "SIVA EDR" / "Portal"
    data_directory = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SIVA EDR" / "Portal"
    stop_portal(remove_task=True)
    run_system(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE_NAME}"], check=False)
    if destination.exists():
        shutil.rmtree(destination, ignore_errors=False)
    if not preserve_data and data_directory.exists():
        run_system(["attrib", "-H", "-S", str(data_directory)], check=False)
        shutil.rmtree(data_directory, ignore_errors=False)


def install(port: int, retention_days: int, username: str, password: str, mode: str) -> tuple[Path, str]:
    if not is_administrator():
        raise ValueError("La instalacion requiere privilegios elevados de administrador.")
    if not 1 <= port <= 65535:
        raise ValueError("El puerto debe estar entre 1 y 65535.")
    if not 1 <= retention_days <= 3650:
        raise ValueError("La retencion debe estar entre 1 y 3650 dias.")
    if mode == "repair":
        stop_portal(remove_task=False)
    if not port_available(port):
        raise ValueError(f"El puerto TCP {port} ya se encuentra ocupado.")
    destination = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "SIVA EDR" / "Portal"
    data_directory = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SIVA EDR" / "Portal"
    backup_directory = data_directory / "Bakup-Logs"
    destination.mkdir(parents=True, exist_ok=True)
    backup_directory.mkdir(parents=True, exist_ok=True)
    executable = destination / "SIVA-Dashboard.exe"
    shutil.copy2(resource("SIVA-Dashboard.exe"), executable)
    token = secrets.token_urlsafe(32)
    configuration = {
        "application_name": "SIVA",
        "internal_name": "SIVA",
        "release_channel": "Version Original SIVA",
        "database": str(data_directory / "edr.db"),
        "dashboard_host": "0.0.0.0",
        "dashboard_port": port,
        "event_retention_days": retention_days,
        "server_url": "",
        "ingest_token": token,
        "transport_require_https": False,
        "remote_log_backup_path": str(backup_directory),
        "antimalware_hashes_file": str(destination / "malware_hashes.json"),
    }
    (destination / "config.json").write_text(json.dumps(configuration, indent=2), encoding="utf-8")
    (destination / "malware_hashes.json").write_text(json.dumps({"sha256": [], "metadata": {}}, indent=2), encoding="utf-8")
    (data_directory / "ingest.token").write_text(token, encoding="ascii")
    (data_directory / "dashboard_auth.json").write_text(
        json.dumps(administrator_record(username, password), indent=2), encoding="utf-8"
    )
    initial_password = data_directory / "initial_administrator_password.txt"
    if initial_password.exists():
        initial_password.unlink()
    launcher = write_portal_launcher(destination, data_directory, port)
    configure_firewall(executable, port)
    configure_autostart(launcher, port)
    protect_installation(destination, data_directory, destination / "config.json")
    wait_for_port(port, data_directory / "logs" / "portal.log")
    return destination, f"http://{local_ipv4()}:{port}"


class DashboardInstallerWizard:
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
        self.root.title("SIVA EDR | Instalacion del Dashboard Windows")
        screen_x = max(0, (self.root.winfo_screenwidth() - self.WINDOW_WIDTH) // 2)
        screen_y = max(0, (self.root.winfo_screenheight() - self.WINDOW_HEIGHT) // 2)
        self.root.geometry(f"{self.WINDOW_WIDTH}x{self.WINDOW_HEIGHT}+{screen_x}+{screen_y}")
        self.root.minsize(self.WINDOW_WIDTH, self.WINDOW_HEIGHT)
        self.root.resizable(False, False)
        self.root.configure(background=self.BACKGROUND)
        self.root.protocol("WM_DELETE_WINDOW", self.cancel)
        self.port = StringVar(value="8888")
        self.retention = StringVar(value="30")
        self.mode = StringVar(value="install")
        self.username = StringVar(value="administrador")
        self.password = StringVar()
        self.password_confirmation = StringVar()
        self.preserve_data = BooleanVar(value=True)
        self.page = 0
        self.completed = False
        self.cover_image = None
        self._configure_style()
        self._load_images()
        self._build_layout()
        self.show_page(0)

    def _configure_style(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Siva.TLabel", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 9))
        style.configure("Title.Siva.TLabel", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 17, "bold"))
        style.configure("Subtitle.Siva.TLabel", background=self.PANEL, foreground=self.BLUE, font=("Segoe UI", 9, "bold"))
        style.configure("Muted.Siva.TLabel", background=self.PANEL, foreground=self.MUTED, font=("Segoe UI", 8))
        style.configure("Siva.TEntry", fieldbackground=self.FIELD, foreground=self.TEXT, insertcolor=self.TEXT, padding=5)
        style.configure("Siva.TCheckbutton", background=self.PANEL, foreground=self.TEXT)
        style.map("Siva.TCheckbutton", background=[("active", self.PANEL)], indicatorcolor=[("selected", self.BLUE)])
        style.configure("Siva.TRadiobutton", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 9))
        style.map("Siva.TRadiobutton", background=[("active", self.PANEL)], indicatorcolor=[("selected", self.BLUE)])
        style.configure("Siva.TButton", background="#242424", foreground=self.TEXT, padding=(11, 6))
        style.configure("Primary.Siva.TButton", background=self.BLUE, foreground="#ffffff", padding=(12, 6))
        style.map("Primary.Siva.TButton", background=[("active", self.BLUE_DARK), ("disabled", "#17435f")])
        style.configure("Siva.Horizontal.TProgressbar", troughcolor="#222222", background=self.BLUE)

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
            Label(sidebar, image=self.cover_image, background="#050505").pack(pady=(18, 10))
        Label(sidebar, text="SIVA EDR", background="#050505", foreground="#ffffff", font=("Segoe UI", 15, "bold")).pack()
        Label(sidebar, text="PORTAL CENTRAL", background="#050505", foreground=self.BLUE, font=("Segoe UI", 8, "bold")).pack(pady=3)
        self.right = Frame(self.root, background=self.PANEL)
        self.right.pack(side="right", fill="both", expand=True)
        self.page_host = Frame(self.right, background=self.PANEL)
        self.page_host.pack(fill="both", expand=True, padx=24, pady=(18, 8))
        Frame(self.right, height=1, background="#3a3a3a").pack(fill="x")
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

    def show_page(self, page: int) -> None:
        self.page = page
        self.clear_page()
        self.back_button.configure(state="normal" if page in (1, 2) else "disabled")
        if page == 0:
            self.welcome_page()
        elif page == 1:
            self.configuration_page()
        elif page == 2:
            self.summary_page()
        else:
            self.progress_page()

    def welcome_page(self) -> None:
        self.heading("Mantenimiento del Portal Windows", "Seleccione la operacion que desea realizar")
        for value, label in (
            ("install", "Instalar una nueva instancia"),
            ("repair", "Reparar o actualizar la instalacion"),
            ("uninstall", "Desinstalar el Portal"),
        ):
            ttk.Radiobutton(
                self.page_host, text=label, value=value, variable=self.mode,
                style="Siva.TRadiobutton", command=lambda: self.show_page(0),
            ).pack(anchor="w", pady=4)
        if self.mode.get() == "uninstall":
            ttk.Checkbutton(
                self.page_host, text="Conservar base de datos, credenciales, indicadores y respaldos",
                variable=self.preserve_data, style="Siva.TCheckbutton",
            ).pack(anchor="w", pady=(14, 4))
        else:
            ttk.Label(
                self.page_host,
                text="La instancia se ejecutara siempre al iniciar Windows mediante la tarea SIVA EDR Portal.",
                style="Muted.Siva.TLabel", wraplength=430,
            ).pack(anchor="w", pady=(14, 4))
        self.next_button.configure(text="Comenzar >", state="normal")

    def configuration_page(self) -> None:
        self.heading("Configuracion y acceso", "Defina el Portal y su cuenta administradora")
        for label, variable, secret in (
            ("Puerto TCP del Portal", self.port, False),
            ("Retencion de eventos en dias", self.retention, False),
            ("Usuario administrador", self.username, False),
            ("Contrasena administrativa", self.password, True),
            ("Confirmar contrasena", self.password_confirmation, True),
        ):
            ttk.Label(self.page_host, text=label, style="Siva.TLabel").pack(anchor="w")
            ttk.Entry(self.page_host, textvariable=variable, show="*" if secret else "", style="Siva.TEntry", width=34).pack(anchor="w", fill="x", pady=(2, 5))
        ttk.Label(self.page_host, text="Minimo 12 caracteres con mayuscula, minuscula, numero y simbolo.", style="Muted.Siva.TLabel").pack(anchor="w", pady=(2, 0))
        self.next_button.configure(text="Siguiente >", state="normal")

    def values(self) -> tuple[int, int, str, str]:
        try:
            port = int(self.port.get().strip())
            retention = int(self.retention.get().strip())
        except ValueError as error:
            raise ValueError("Puerto y retencion deben ser valores numericos.") from error
        if not 1 <= port <= 65535:
            raise ValueError("El puerto debe estar entre 1 y 65535.")
        if not 1 <= retention <= 3650:
            raise ValueError("La retencion debe estar entre 1 y 3650 dias.")
        username = self.username.get().strip()
        password = self.password.get()
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,64}", username):
            raise ValueError("El usuario debe tener entre 3 y 64 caracteres: letras, numeros, punto, guion o guion bajo.")
        if len(password) < 12 or not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password) or not re.search(r"\d", password) or not re.search(r"[^A-Za-z0-9]", password):
            raise ValueError("La contrasena debe tener al menos 12 caracteres, mayuscula, minuscula, numero y simbolo.")
        if password != self.password_confirmation.get():
            raise ValueError("La confirmacion de la contrasena no coincide.")
        return port, retention, username, password

    def summary_page(self) -> None:
        try:
            if self.mode.get() == "uninstall":
                port, retention, username = 0, 0, "No aplica"
            else:
                port, retention, username, _password = self.values()
        except ValueError as error:
            messagebox.showerror("Configuracion invalida", str(error), parent=self.root)
            self.show_page(1)
            return
        action = {"install": "Instalar", "repair": "Reparar", "uninstall": "Desinstalar"}[self.mode.get()]
        self.heading(f"Confirmar: {action}", "Revise la operacion antes de continuar")
        if self.mode.get() == "uninstall":
            details = (
                ("Operacion", action),
                ("Datos", "Conservar" if self.preserve_data.get() else "Eliminar definitivamente"),
                ("Tarea", "Eliminar SIVA EDR Portal"),
                ("Firewall", "Eliminar SIVA EDR Portal"),
            )
        else:
            details = (
                ("Operacion", action),
                ("URL local", f"http://127.0.0.1:{port}"),
                ("URL de red", f"http://{local_ipv4()}:{port}"),
                ("Administrador", username),
                ("Retencion", f"{retention} dias"),
                ("Inicio", "SIVA EDR Portal | SYSTEM | AtStartup"),
            )
        for label, value in details:
            row = Frame(self.page_host, background=self.PANEL)
            row.pack(fill="x", pady=8)
            Label(row, text=label, width=15, anchor="w", background=self.PANEL, foreground=self.BLUE, font=("Segoe UI", 10, "bold")).pack(side="left")
            Label(row, text=value, anchor="w", background=self.PANEL, foreground=self.TEXT, font=("Segoe UI", 10)).pack(side="left")
        self.next_button.configure(text=action.upper(), state="normal")

    def progress_page(self) -> None:
        action = {"install": "Instalando", "repair": "Reparando", "uninstall": "Desinstalando"}[self.mode.get()]
        self.heading(f"{action} el Portal", "Aplicando la operacion seleccionada")
        self.progress = ttk.Progressbar(self.page_host, mode="indeterminate", style="Siva.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(35, 16))
        self.progress.start(10)
        self.progress_text = StringVar(value="Copiando el Dashboard y configurando Windows...")
        ttk.Label(self.page_host, textvariable=self.progress_text, style="Siva.TLabel").pack(anchor="w")
        self.next_button.configure(text="Instalando...", state="disabled")
        self.back_button.configure(state="disabled")
        self.cancel_button.configure(state="disabled")

    def next_page(self) -> None:
        if self.page == 0:
            self.show_page(2 if self.mode.get() == "uninstall" else 1)
        elif self.page == 1:
            self.show_page(2)
        elif self.page == 2:
            self.begin_installation()
        elif self.completed:
            self.root.destroy()

    def previous_page(self) -> None:
        if self.page == 1:
            self.show_page(0)
        elif self.page == 2:
            self.show_page(0 if self.mode.get() == "uninstall" else 1)

    def begin_installation(self) -> None:
        mode = self.mode.get()
        if mode == "uninstall":
            port, retention, username, password = 0, 0, "", ""
        else:
            port, retention, username, password = self.values()
        preserve_data = self.preserve_data.get()
        self.show_page(3)
        def worker() -> None:
            try:
                if mode == "uninstall":
                    uninstall(preserve_data)
                    self.root.after(0, self.installation_complete, "Portal desinstalado", "")
                else:
                    destination, url = install(port, retention, username, password, mode)
                    self.root.after(0, self.installation_complete, str(destination), url)
            except Exception as error:
                self.root.after(0, self.installation_failed, str(error))
        threading.Thread(target=worker, daemon=True).start()

    def installation_complete(self, destination: str, url: str) -> None:
        self.completed = True
        self.progress.stop()
        self.progress.configure(mode="determinate", value=100)
        if self.mode.get() == "uninstall":
            self.progress_text.set("El Portal fue desinstalado correctamente.")
        else:
            self.progress_text.set(f"Portal disponible en {destination}\nAcceso de red: {url}")
            webbrowser.open(f"http://127.0.0.1:{self.port.get().strip()}")
        self.next_button.configure(text="FINALIZAR", state="normal")
        messagebox.showinfo("SIVA EDR", self.progress_text.get(), parent=self.root)

    def installation_failed(self, detail: str) -> None:
        self.progress.stop()
        self.progress_text.set("La instalacion no pudo completarse.")
        self.cancel_button.configure(state="normal")
        self.next_button.configure(text="Reintentar", state="normal")
        self.page = 2
        messagebox.showerror("No fue posible instalar el Portal", detail, parent=self.root)

    def cancel(self) -> None:
        if messagebox.askyesno("Cancelar instalacion", "¿Desea cerrar el instalador del Portal SIVA EDR?", parent=self.root):
            self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    DashboardInstallerWizard().run()
