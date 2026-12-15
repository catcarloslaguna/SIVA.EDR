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
import json
import socket
import sys
import threading
import time
import unicodedata
import winsound
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tkinter import BOTH, DISABLED, END, LEFT, RIGHT, X, Button, Frame, Label, PhotoImage, Scrollbar, Text, Tk


__title__ = "SIVA Block Notification"
MESSAGE = (
    "Actividad sospechosa bloqueada\n"
    "Si reconoces esta actividad, contacta al CDC y proporciona el numero de evento para su revision."
)
MESSAGE_LINES = MESSAGE.splitlines()
CDMX_TIMEZONE = timezone(timedelta(hours=-6), "CDMX")


def ascii_text(value: object) -> str:
    text = "" if value is None else str(value)
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")


def resource(name: str) -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / "assets" / name


def preview_event() -> dict:
    return {
        "event_id": "EVT-20260924-000184",
        "process_name": "powershell.exe",
        "pid": 10788,
        "executable": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "command_line": "powershell -EncodedCommand ZQB4AGE=",
        "username": r"SIVA\analista",
        "hostname": socket.gethostname(),
        "observed_at": "2026-09-21T23:05:46+00:00",
        "rule_id": "PROC-001",
        "rule_title": "PowerShell encoded or hidden execution",
    }


def readable_times(value: object) -> tuple[str, str]:
    if not value:
        return "No disponible", "No disponible"
    try:
        timestamp = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        utc = timestamp.astimezone(timezone.utc)
        cdmx = utc.astimezone(CDMX_TIMEZONE)
        return cdmx.strftime("%Y-%m-%d  %H:%M:%S"), utc.strftime("%Y-%m-%d  %H:%M:%S (UTC)")
    except ValueError:
        return str(value), "No disponible"


def play_alert_sound(stop_event: threading.Event, duration_seconds: float = 5.0) -> None:
    deadline = time.monotonic() + duration_seconds
    frequencies = (880, 660)
    index = 0
    while time.monotonic() < deadline and not stop_event.is_set():
        try:
            winsound.Beep(frequencies[index % len(frequencies)], 260)
        except RuntimeError:
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        index += 1
        stop_event.wait(0.14)


def show(event: dict) -> None:
    local_time, utc_time = readable_times(event.get("observed_at"))
    event_reference = ascii_text(event.get("event_id") or f"EVT-{datetime.now().strftime('%Y%m%d')}-{int(event.get('pid') or 0):06d}")
    severity = {
        "critical": "Critica",
        "high": "Alta",
        "medium": "Media",
        "low": "Baja",
    }.get(str(event.get("severity") or "high").lower(), ascii_text(event.get("severity") or "Alta"))
    root = Tk()
    root.withdraw()
    sound_stop = threading.Event()
    root.title("SIVA EDR | Alerta de deteccion")
    screen_width = root.winfo_screenwidth()
    screen_height = root.winfo_screenheight()
    usable_width = max(280, screen_width - 32)
    usable_height = max(280, screen_height - 80)
    window_width = min(520, max(360, int(screen_width * 0.44)), usable_width)
    scale = max(0.78, min(1.05, min(screen_width / 1366, screen_height / 768)))
    body_size = max(8, round(8 * scale))
    message_size = max(7, body_size - 1)
    title_size = max(10, round(12 * scale))
    horizontal_padding = max(8, round(12 * scale))
    content_wrap = max(220, window_width - (horizontal_padding * 2) - 15)
    title_wrap = max(180, window_width - 105)
    root.resizable(True, True)
    root.minsize(min(350, usable_width), min(270, usable_height))
    root.maxsize(usable_width, usable_height)

    def center_window(height: int) -> None:
        adjusted_height = min(max(260, height), usable_height)
        adjusted_width = min(max(350, root.winfo_reqwidth(), window_width), usable_width)
        x = max(0, (screen_width - adjusted_width) // 2)
        y = max(0, (screen_height - adjusted_height) // 2)
        root.geometry(f"{adjusted_width}x{adjusted_height}+{x}+{y}")

    def fit_window() -> None:
        root.update_idletasks()
        center_window(root.winfo_reqheight())

    root.configure(bg="#ffffff")
    icon = resource("autorun.ico")
    if icon.exists():
        try:
            root.iconbitmap(str(icon))
        except Exception:
            pass

    Frame(root, bg="#d92539", height=3).pack(fill=X)
    top = Frame(root, bg="#fff0f2", padx=horizontal_padding, pady=max(7, round(9 * scale)))
    top.pack(fill=X)
    logo = resource("autorun.png")
    if logo.exists():
        try:
            image = PhotoImage(file=str(logo))
            logo_limit = max(32, round(44 * scale))
            reduction = max(1, (max(image.width(), image.height()) + logo_limit - 1) // logo_limit)
            if reduction > 1:
                image = image.subsample(reduction, reduction)
            Label(top, image=image, bg="#fff0f2").pack(side=LEFT, padx=(0, 9))
            root.logo_image = image
        except Exception:
            pass
    title = Frame(top, bg="#fff0f2")
    title.pack(side=LEFT, fill=X, expand=True)
    Label(title, text="SIVA EDR | INTELIGENCIA CDC", bg="#fff0f2", fg="#252126",
          font=("Segoe UI", title_size, "bold"), anchor="w", justify=LEFT,
          wraplength=title_wrap).pack(fill=X)
    Label(title, text=MESSAGE_LINES[0],
          bg="#fff0f2", fg="#6c5e66", font=("Segoe UI", body_size), anchor="w",
          justify=LEFT, wraplength=title_wrap).pack(fill=X, pady=(3, 0))

    summary = Frame(root, bg="#ffffff", padx=horizontal_padding, pady=max(6, round(8 * scale)))
    summary.pack(fill=X)
    for label, value in (
        ("Aplicacion", event.get("process_name") or "Desconocida"),
        ("Equipo", event.get("hostname") or "No disponible"),
        ("Usuario", event.get("username") or "No disponible"),
        ("Resultado", "Proceso terminado"),
        ("Severidad", severity),
        ("Regla", event.get("rule_id") or "N/D"),
        ("Fecha y hora", local_time),
        ("Evento", event_reference),
    ):
        line = Frame(summary, bg="#ffffff")
        line.pack(fill=X, pady=1)
        Label(line, text=f"{label}:", width=11, anchor="w", bg="#ffffff",
              fg="#75656e", font=("Segoe UI", body_size)).pack(side=LEFT)
        value_color = "#23633a" if label == "Resultado" else "#ad192e" if label == "Severidad" else "#252126"
        Label(line, text=str(value), anchor="w", bg="#ffffff", fg=value_color,
              justify=LEFT, font=("Segoe UI", body_size, "bold"),
               wraplength=max(150, content_wrap - 88)).pack(side=LEFT, fill=X, expand=True)

    bar = Frame(root, bg="#f9f4f6", padx=max(7, round(10 * scale)), pady=max(5, round(6 * scale)))
    bar.pack(fill=X)
    for column in range(3):
        bar.columnconfigure(column, weight=1, uniform="alert_actions")
    details_frame = Frame(root, bg="#ffffff", padx=10, pady=6)
    details = Text(details_frame, height=max(5, round(8 * scale)), wrap="word", bg="#ffffff", fg="#252126",
                   font=("Consolas", body_size), relief="flat", padx=6, pady=6)
    scrollbar = Scrollbar(details_frame, command=details.yview)
    details.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side=RIGHT, fill="y")
    details.pack(side=LEFT, fill=BOTH, expand=True)
    fields = (
        ("Aplicacion", event.get("process_name")),
        ("ID de proceso", event.get("pid")),
        ("Ruta", event.get("executable")),
        ("Linea de comando", event.get("command_line")),
        ("Usuario", event.get("username")),
        ("Equipo", event.get("hostname")),
        ("Fecha y hora", local_time),
        ("Fecha y hora UTC", utc_time),
        ("Regla", event.get("rule_id")),
        ("Titulo de regla", event.get("rule_title")),
        ("Evento", event_reference),
    )
    details.insert(END, "INFORMACION DE LA APLICACION\n\n")
    for label, value in fields:
        details.insert(END, f"{label}: {str(value) if value not in (None, '') else 'No disponible'}\n")
    details.configure(state=DISABLED)

    def toggle_details() -> None:
        if details_frame.winfo_manager():
            details_frame.pack_forget()
            toggle.configure(text="Mostrar detalles")
            fit_window()
        else:
            details_frame.pack(fill=BOTH, expand=True, before=footer)
            toggle.configure(text="Ocultar detalles")
            fit_window()

    toggle = Button(bar, text="Mostrar detalles", command=toggle_details, bg="#ffffff",
                    fg="#923047", relief="solid", bd=1, padx=5, pady=3,
                    font=("Segoe UI", body_size))
    toggle.grid(row=0, column=0, sticky="ew", padx=(0, 4))

    def copy_event() -> None:
        root.clipboard_clear()
        root.clipboard_append(event_reference)
        copy_button.configure(text="Evento copiado")
        root.after(1800, lambda: copy_button.configure(text="Copiar evento"))

    copy_button = Button(bar, text="Copiar evento", command=copy_event, bg="#ffffff",
                         fg="#923047", relief="solid", bd=1, padx=5, pady=3,
                         font=("Segoe UI", body_size))
    copy_button.grid(row=0, column=1, sticky="ew", padx=4)
    def close_alert() -> None:
        sound_stop.set()
        root.destroy()

    Button(bar, text="Entendido", command=close_alert, bg="#d92539", fg="white",
           relief="flat", padx=5, pady=3, font=("Segoe UI", body_size)).grid(
               row=0, column=2, sticky="ew", padx=(4, 0))
    footer = Frame(root, bg="#ffffff", padx=horizontal_padding, pady=max(5, round(6 * scale)))
    footer.pack(fill=X)
    Label(footer, text=MESSAGE_LINES[1], bg="#ffffff", fg="#6c5e66", anchor="w", justify=LEFT,
          font=("Segoe UI", message_size), wraplength=content_wrap).pack(fill=X)
    Label(footer, text="~Analizar Mejorar Replicar~. ~SIVA.MEM.AK0625", bg="#ffffff", fg="#805965",
          font=("Consolas", message_size), wraplength=content_wrap).pack(fill=X, pady=(5, 0))
    fit_window()
    root.deiconify()
    root.lift()
    root.attributes("-topmost", True)
    root.after(200, lambda: root.attributes("-topmost", False))
    root.protocol("WM_DELETE_WINDOW", close_alert)
    threading.Thread(target=play_alert_sound, args=(sound_stop,), daemon=True).start()
    root.mainloop()


def main() -> None:
    parser = argparse.ArgumentParser(prog=__title__)
    parser.add_argument("--preview", action="store_true")
    args = parser.parse_args()
    if args.preview or sys.stdin is None:
        show(preview_event())
    else:
        show(json.load(sys.stdin))


if __name__ == "__main__":
    main()
