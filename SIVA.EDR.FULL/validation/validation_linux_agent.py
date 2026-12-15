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

import ast
import importlib.util
import json
import sys
import types
import unittest
from unittest.mock import patch
from pathlib import Path


class LinuxAgentValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parent.parent / "linux-agent"

    def test_linux_agent_source_is_valid_python(self):
        ast.parse((self.root / "siva_linux_agent.py").read_text(encoding="utf-8"))

    def test_supported_distribution_families_are_documented_by_installer(self):
        installer = (self.root / "install.sh").read_text(encoding="utf-8")
        for distribution in ("ubuntu", "debian", "kali", "fedora", "rhel", "rocky", "almalinux", "arch", "manjaro", "opensuse"):
            self.assertIn(distribution, installer)
        for manager in ("apt-get", "dnf", "yum", "pacman", "zypper"):
            self.assertIn(manager, installer)

    def test_service_and_configuration_are_ready_for_systemd(self):
        service = (self.root / "siva-edr.service").read_text(encoding="utf-8")
        config = json.loads((self.root / "config.example.json").read_text(encoding="utf-8"))
        self.assertIn("ExecStart=/usr/bin/python3", service)
        self.assertIn("WantedBy=multi-user.target", service)
        self.assertEqual(config["quarantine_path"], "/var/lib/siva-edr/quarantine")
        self.assertTrue(config["transport_require_https"])

    def test_linux_detection_profiles_cover_network_and_remote_tools(self):
        source = (self.root / "siva_linux_agent.py").read_text(encoding="utf-8")
        for identifier in ("PROC-021", "PROC-022", "PROC-025", "PROC-036", "PROC-053", "PROC-070", "RESP-001"):
            self.assertIn(identifier, source)
        for command in ("nmap", "smbclient", "ncat", "curl", "teamviewer", "anydesk", "rustdesk"):
            self.assertIn(command, source.lower())
        self.assertIn('poll_interval_seconds", 0.25', source)

    def test_packages_do_not_distribute_endpoint_identity(self):
        package_script = (self.root.parent / "Package-SIVA.ps1").read_text(encoding="utf-8")
        self.assertIn('"endpoint.id"', package_script)
        self.assertIn('"endpoint.identity.json"', package_script)

    def test_nmap_alert_and_confirmed_block_response(self):
        original_pwd = sys.modules.get("pwd")
        sys.modules["pwd"] = types.SimpleNamespace(getpwuid=lambda value: types.SimpleNamespace(pw_name="root"))
        try:
            spec = importlib.util.spec_from_file_location("siva_linux_agent_validation", self.root / "siva_linux_agent.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        finally:
            if original_pwd is None:
                sys.modules.pop("pwd", None)
            else:
                sys.modules["pwd"] = original_pwd
        sensor = module.LinuxSensor.__new__(module.LinuxSensor)
        sensor.config = {"blocking_enabled": True}
        sensor.hashes = set()
        sensor.rules = []
        sensor.rule_overrides = {"PROC-021": {"enabled": True, "block_enabled": True, "severity": "high"}}
        sensor.terminate = lambda event, rule_id: (True, "Process terminated with SIGTERM")
        event = {"event_type": "process_start", "process_name": "nmap", "command_line": "nmap -sV 192.0.2.10",
                 "executable": "/usr/bin/nmap", "username": "analyst", "sha256": "", "pid": 1234}
        alerts = sensor.detect(event)
        self.assertIn("PROC-021", {item["rule_id"] for item in alerts})
        self.assertIn("RESP-001", {item["rule_id"] for item in alerts})
        self.assertEqual(event["block_status"], "terminated")

    def test_linux_safe_mode_protects_connectivity_and_desktop_processes(self):
        source = (self.root / "siva_linux_agent.py").read_text(encoding="utf-8").lower()
        for process in ("sshd", "ssh", "sftp", "scp", "ftp", "vsftpd", "xrdp", "xrdp-sesman",
                        "networkmanager", "systemd-networkd", "gnome-shell", "gdm3", "xorg", "xwayland"):
            self.assertIn(f'"{process}"', source)
        self.assertIn('safe_block_rules = {"proc-021", "proc-022", "proc-025", "proc-028"}', source)
        config = json.loads((self.root / "config.example.json").read_text(encoding="utf-8"))
        self.assertEqual(config["blocking_mode"], "safe")
        self.assertFalse(config["allow_custom_process_blocking"])

    def test_sudo_and_privileged_sessions_are_alert_only(self):
        original_pwd = sys.modules.get("pwd")
        sys.modules["pwd"] = types.SimpleNamespace(getpwuid=lambda value: types.SimpleNamespace(pw_name="root"))
        try:
            spec = importlib.util.spec_from_file_location("siva_linux_privileged_session_validation", self.root / "siva_linux_agent.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        finally:
            if original_pwd is None:
                sys.modules.pop("pwd", None)
            else:
                sys.modules["pwd"] = original_pwd
        sensor = module.LinuxSensor.__new__(module.LinuxSensor)
        sensor.config = {"blocking_enabled": True, "blocking_mode": "safe"}
        event = {"pid": 4242, "process_name": "nmap", "parent_processes": ["sudo", "bash", "sshd"]}
        with patch.object(module.os, "kill") as kill:
            blocked, reason = sensor.terminate(event, "PROC-021")
        self.assertFalse(blocked)
        self.assertIn("privileged session protected", reason)
        kill.assert_not_called()
        for launcher in ("sudo", "sudoedit", "su", "doas", "pkexec"):
            self.assertIn(launcher, module.PRIVILEGED_SESSION_LAUNCHERS)

    def test_linux_session_and_desktop_banners_are_packaged(self):
        session_banner = (self.root / "siva-edr-session-banner.sh").read_text(encoding="utf-8")
        desktop_banner = (self.root / "siva-edr-desktop-banner.sh").read_text(encoding="utf-8")
        autostart = (self.root / "siva-edr-banner.desktop").read_text(encoding="utf-8")
        installer = (self.root / "install.sh").read_text(encoding="utf-8")
        self.assertIn("Endpoint Linux protegido", session_banner)
        self.assertIn("SSH, FTP, RDP, red y escritorio protegidos", session_banner)
        self.assertIn("notify-send", desktop_banner)
        self.assertIn("SIVA EDR | CDC", session_banner)
        self.assertIn("DBUS_SESSION_BUS_ADDRESS", desktop_banner)
        self.assertIn("zenity", desktop_banner)
        self.assertNotIn("\n+# -*- coding", "\n" + session_banner)
        self.assertNotIn("\n+# -*- coding", "\n" + desktop_banner)
        self.assertIn("X-GNOME-Autostart-enabled=true", autostart)
        self.assertIn("TryExec=/usr/local/bin/siva-edr-desktop-banner", autostart)
        for target in ("/etc/profile.d/siva-edr-banner.sh", "/etc/xdg/autostart/siva-edr-banner.desktop"):
            self.assertIn(target, installer)


if __name__ == "__main__":
    unittest.main()
