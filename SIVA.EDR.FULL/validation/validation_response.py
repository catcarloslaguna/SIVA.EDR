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

import unittest
from unittest.mock import MagicMock, patch

import psutil

from edr.response import BLOCK_MESSAGE, block_process


class ResponseTests(unittest.TestCase):
    def test_block_message_uses_ascii_characters(self):
        BLOCK_MESSAGE.encode("ascii")
        self.assertEqual(
            BLOCK_MESSAGE,
            "Actividad bloqueada por EDR INTELIGENCIA SIVA.\n"
            "Si considera que esta actividad esta autorizada, comuniquese con el CDC y proporcione el numero de evento para su validacion.",
        )

    @patch("edr.response.psutil.wait_procs", return_value=([], []))
    @patch("edr.response.psutil.Process")
    @patch("edr.response.subprocess.run")
    @patch("edr.response.subprocess.Popen")
    def test_block_process_terminates_matching_process(self, _popen, _run, process_factory, _wait_procs):
        process = MagicMock()
        process.name.return_value = "nmap.exe"
        process.children.return_value = []
        process.is_running.return_value = False
        process_factory.return_value = process

        blocked, detail = block_process({"pid": 4242, "process_name": "nmap.exe"})

        self.assertTrue(blocked)
        self.assertEqual(BLOCK_MESSAGE, detail)
        process.terminate.assert_called_once()

    @patch("edr.response.psutil.Process")
    def test_block_process_rejects_reused_pid(self, process_factory):
        process = MagicMock()
        process.name.return_value = "notepad.exe"
        process_factory.return_value = process

        blocked, detail = block_process({"pid": 4242, "process_name": "nmap.exe"})

        self.assertFalse(blocked)
        self.assertIn("proceso diferente", detail)
        process.terminate.assert_not_called()

    @patch("edr.response.psutil.Process", side_effect=psutil.AccessDenied(pid=4242))
    def test_block_process_reports_permission_failure(self, _process_factory):
        blocked, detail = block_process({"pid": 4242, "process_name": "nmap.exe"})

        self.assertFalse(blocked)
        self.assertIn("administrador", detail)


if __name__ == "__main__":
    unittest.main()
