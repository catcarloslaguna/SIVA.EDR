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

import base64
import hashlib
import hmac
import json
import secrets
from pathlib import Path

__title__ = "SIVA Authentication"


def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)


def _administrator_record(source: dict) -> dict:
    if "users" in source:
        records = {str(item.get("username", "")): item for item in source.get("users", [])}
        seed = records.get("administrador") or records.get("edr-siva-001") or next(iter(records.values()), {})
    else:
        seed = source
    current = dict(seed)
    current.update(username="administrador", role="administrador", permissions=["*"])
    return {"users": [current]}


def _new_administrator(password: str, username: str = "administrador") -> dict:
    salt = secrets.token_bytes(16)
    return {
        "users": [{
            "username": username,
            "salt": base64.b64encode(salt).decode("ascii"),
            "password_hash": base64.b64encode(_derive(password, salt)).decode("ascii"),
            "role": "administrador",
            "permissions": ["*"],
        }]
    }


def _usable_record(source: dict) -> bool:
    users = source.get("users", []) if isinstance(source, dict) else []
    if not isinstance(users, list) or not users:
        return False
    for user in users:
        if not isinstance(user, dict) or not user.get("username"):
            return False
        try:
            base64.b64decode(user["salt"], validate=True)
            base64.b64decode(user["password_hash"], validate=True)
        except (KeyError, ValueError, TypeError):
            return False
    return True


def _initial_password(path: Path) -> str:
    if not path.exists():
        return ""
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("Password:"):
            return line.partition(":")[2].strip()
    return ""


def _write_initial_password(path: Path, password: str) -> None:
    path.write_text(
        f"User: administrador\nPassword: {password}\nRole: administrador\n",
        encoding="utf-8",
    )


def ensure_auth(data_directory: Path) -> tuple[dict, str | None]:
    data_directory.mkdir(parents=True, exist_ok=True)
    auth_path = data_directory / "dashboard_auth.json"
    initial_path = data_directory / "initial_administrator_password.txt"
    if auth_path.exists():
        source = json.loads(auth_path.read_text(encoding="utf-8"))
        if _usable_record(source):
            if source.get("provisioned_by_installer") is True:
                return source, None
            password = _initial_password(initial_path)
            usernames = [str(user.get("username", "")) for user in source.get("users", [])]
            if password and any(verify(source, username, password) is not None for username in usernames):
                return source, None
        migrated = _administrator_record(source)
        password = _initial_password(initial_path)
        generated_password = None
        if not password or verify(migrated, "administrador", password) is None:
            password = secrets.token_urlsafe(14)
            migrated = _new_administrator(password)
            generated_password = password
        auth_path.write_text(json.dumps(migrated, indent=2), encoding="utf-8")
        _write_initial_password(initial_path, password)
        return migrated, generated_password
    password = secrets.token_urlsafe(14)
    record = _new_administrator(password)
    auth_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    _write_initial_password(initial_path, password)
    return record, password


def verify(record: dict, username: str, password: str) -> dict | None:
    for user in record.get("users", [record]):
        try:
            salt = base64.b64decode(user["salt"])
            expected = base64.b64decode(user["password_hash"])
        except (KeyError, ValueError):
            continue
        supplied = _derive(password, salt)
        if hmac.compare_digest(str(username), str(user.get("username", ""))) and hmac.compare_digest(supplied, expected):
            return user
    return None


def load_or_create_secret(data_directory: Path) -> bytes:
    path = data_directory / "session.key"
    if path.exists():
        return path.read_bytes()
    secret = secrets.token_bytes(32)
    path.write_bytes(secret)
    return secret
