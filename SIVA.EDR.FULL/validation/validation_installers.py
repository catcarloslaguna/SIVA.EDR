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
import unittest
from pathlib import Path


class InstallerValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parent.parent

    def test_installers_are_valid_python(self):
        for name in ("installer_agent.py", "installer_dashboard.py"):
            ast.parse((self.root / name).read_text(encoding="utf-8"))

    def test_agent_requires_portal_credentials_and_scoped_firewall(self):
        source = (self.root / "installer_agent.py").read_text(encoding="utf-8")
        self.assertIn('FIREWALL_RULE_NAME = "SIVA EDR"', source)
        self.assertIn('"dir=out"', source)
        self.assertIn('f"remoteip={server}"', source)
        self.assertIn('f"remoteport={port}"', source)
        self.assertIn("validate_server_connection", source)
        self.assertIn("IsUserAnAdmin", source)
        self.assertIn("Token de ingesta", source)
        self.assertIn("New-ScheduledTaskTrigger -AtStartup", source)
        self.assertIn("New-ScheduledTaskPrincipal -UserId 'SYSTEM'", source)
        self.assertIn("Register-ScheduledTask -TaskName 'SIVA EDR'", source)
        self.assertIn("RestartCount 999", source)
        self.assertIn("AllowStartIfOnBatteries", source)
        self.assertNotIn('"ONLOGON"', source)

    def test_dashboard_firewall_is_limited_to_local_network(self):
        source = (self.root / "installer_dashboard.py").read_text(encoding="utf-8")
        self.assertIn('FIREWALL_RULE_NAME = "SIVA EDR Portal"', source)
        self.assertIn('"dir=in"', source)
        self.assertIn('"remoteip=localsubnet"', source)
        self.assertIn('"profile=private"', source)
        self.assertIn("IsUserAnAdmin", source)
        self.assertIn("administrator_record", source)
        self.assertIn("hashlib.pbkdf2_hmac", source)
        self.assertIn("provisioned_by_installer", source)
        self.assertIn("wait_for_port", source)
        self.assertIn("AllowStartIfOnBatteries", source)
        self.assertIn("Start-SIVA-Portal.ps1", source)
        self.assertIn("portal.log", source)
        self.assertIn("-NonInteractive", source)

    def test_both_installers_use_interactive_windows_wizards(self):
        for name in ("installer_agent.py", "installer_dashboard.py"):
            source = (self.root / name).read_text(encoding="utf-8")
            for label in ("Cancelar", "< Atras", "Siguiente >"):
                self.assertIn(label, source)
            self.assertIn("PhotoImage", source)
            self.assertIn("siva-blue-logo.png", source)
            self.assertIn("siva-blue.ico", source)
            self.assertNotIn("agent-banner.png", source)
            for mode in ('"install"', '"repair"', '"uninstall"'):
                self.assertIn(mode, source)
            self.assertIn("def uninstall", source)


if __name__ == "__main__":
    unittest.main()
