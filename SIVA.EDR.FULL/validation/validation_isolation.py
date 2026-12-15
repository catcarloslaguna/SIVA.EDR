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

import ipaddress
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from edr.isolation import EndpointIsolation


class EndpointIsolationTests(unittest.TestCase):
    def test_recovery_treats_localized_missing_firewall_rules_as_success(self):
        with tempfile.TemporaryDirectory() as directory:
            isolation = EndpointIsolation(Path(directory) / "isolation-state.json")
            with patch.object(isolation, "_admin", return_value=True), \
                    patch.object(isolation, "_run", return_value=(False, "Ninguna regla coincide con los criterios especificados.")):
                result = isolation.apply("recover", "request-localized", "http://192.168.1.10:8888")
            self.assertEqual(result["status"], "applied")
            self.assertEqual(result["message"], "Aislamiento retirado.")

    def test_isolation_preserves_the_explicit_central_ipv4(self):
        with tempfile.TemporaryDirectory() as directory:
            isolation = EndpointIsolation(Path(directory) / "state.json")
            commands = []

            def successful(command):
                commands.append(command)
                return True, "OK"

            with patch.object(isolation, "_admin", return_value=True), patch.object(isolation, "_run", side_effect=successful):
                result = isolation.apply("isolate", "request-1", "https://192.168.1.10:8888")
            self.assertEqual(result["status"], "applied")
            remote_arguments = [
                item.split("=", 1)[1]
                for command in commands for item in command
                if item.startswith("remoteip=") and ":" not in item
            ]
            networks = [ipaddress.ip_network(value) for item in remote_arguments for value in item.split(",")]
            self.assertTrue(any(ipaddress.ip_address("192.168.1.9") in network for network in networks))
            self.assertTrue(any(ipaddress.ip_address("192.168.1.11") in network for network in networks))
            self.assertFalse(any(ipaddress.ip_address("192.168.1.10") in network for network in networks))
            self.assertFalse(any(ipaddress.ip_address("0.0.0.0") in network for network in networks))
            self.assertFalse(any(ipaddress.ip_address("255.255.255.255") in network for network in networks))
            self.assertTrue(any("remoteip=::/1,8000::/1" in command for command in commands))

    def test_netsh_output_is_decoded_without_mojibake(self):
        result = SimpleNamespace(
            returncode=1,
            stdout="Uno o mas de los prefijos de direccion no son validos.".encode("utf-8"),
            stderr=b"",
        )
        with patch("edr.isolation.subprocess.run", return_value=result):
            success, detail = EndpointIsolation._run(["netsh"])
        self.assertFalse(success)
        self.assertEqual(detail, "Uno o mas de los prefijos de direccion no son validos.")

    def test_isolation_fails_closed_without_administrator_rights(self):
        with tempfile.TemporaryDirectory() as directory:
            isolation = EndpointIsolation(Path(directory) / "state.json")
            with patch.object(isolation, "_admin", return_value=False):
                result = isolation.apply("isolate", "request-2", "https://192.168.1.10:8888")
            self.assertEqual(result["status"], "failed")
            self.assertIn("privilegios", result["message"])


if __name__ == "__main__":
    unittest.main()
