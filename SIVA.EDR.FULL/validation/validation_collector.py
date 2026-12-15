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
import tempfile
from pathlib import Path
from unittest.mock import patch

from edr.collector import Collector

__title__ = "SIVA Collector Tests"


class CollectorTests(unittest.TestCase):
    def test_nmap_installation_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "Nmap" / "nmap.exe"
            collector = Collector(1024)
            collector.nmap_install_paths = [target]
            collector.known_nmap_paths = set()
            self.assertEqual(collector.software_install_events(), [])
            target.parent.mkdir(parents=True)
            target.write_bytes(b"test")
            events = collector.software_install_events()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event_type"], "software_install")
            self.assertEqual(collector.software_install_events(), [])

    def test_security_process_event_survives_short_process_lifetime(self):
        first = b'<Event><System><EventRecordID>10</EventRecordID></System><EventData><Data Name="NewProcessName">C:\\Tools\\nmap.exe</Data><Data Name="NewProcessId">0x120</Data><Data Name="CommandLine">nmap -sV 192.0.2.10</Data><Data Name="SubjectUserName">analyst</Data><Data Name="SubjectDomainName">LAB</Data></EventData></Event>'
        second = first.replace(b'>10<', b'>11<').replace(b'nmap -sV', b'nmap -sT')
        class Result:
            returncode = 0
            def __init__(self, stdout):
                self.stdout = stdout
        results = [Result(first), Result(b""), Result(first + second), Result(b"")]
        collector = Collector(1024)
        with patch("edr.collector.subprocess.run", side_effect=results):
            self.assertEqual(collector.windows_process_events(), [])
            events = collector.windows_process_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["process_name"], "nmap.exe")
        self.assertEqual(events[0]["pid"], 288)
        self.assertEqual(events[0]["command_line"], "nmap -sT 192.0.2.10")


if __name__ == "__main__":
    unittest.main()
