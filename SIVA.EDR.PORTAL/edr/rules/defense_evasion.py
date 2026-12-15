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

DEFENSE_EVASION_RULES = (
    ("PROC-030", "high", "Windows event log clearing", "A command attempted to clear or remove Windows event logs.", r"^(?:cmd|powershell|pwsh|wevtutil)(?:\.exe)?$", r"\b(?:wevtutil(?:\.exe)?\s+(?:cl|clear-log)|clear-eventlog|remove-eventlog)\b"),
    ("PROC-031", "critical", "Microsoft Defender configuration tampering", "A PowerShell or Defender command attempted to disable protection or add an exclusion.", r"^(?:cmd|powershell|pwsh|mpcmdrun)(?:\.exe)?$", r"\b(?:(?:set|add)-mppreference\b.*(?:disable[a-z]*|exclusion[a-z]*)|mpcmdrun(?:\.exe)?\b.*-removedefinitions)\b"),
    ("PROC-032", "high", "Windows Firewall weakening", "A command attempted to disable a firewall profile or broadly permit inbound traffic.", r"^(?:cmd|powershell|pwsh|netsh)(?:\.exe)?$", r"\b(?:netsh(?:\.exe)?\s+advfirewall\s+set\s+(?:allprofiles|currentprofile|domainprofile|privateprofile|publicprofile)\s+state\s+off|set-netfirewallprofile\b.*-enabled\s+(?:false|0))\b"),
    ("PROC-035", "high", "PowerShell execution policy bypass", "PowerShell was launched with execution-policy bypass or an unrestricted policy.", r"^(?:powershell|pwsh)(?:\.exe)?$", r"(?:-|/)executionpolicy\s+(?:bypass|unrestricted)\b|(?:-|/)ep\s+(?:bypass|unrestricted)\b"),
    # Detecta intentos de desactivar la auditoria de Windows o limpiar su politica.
    ("PROC-077", "critical", "Windows audit policy tampering", "A command attempted to disable or clear Windows security auditing.", r"^(?:auditpol|cmd|powershell|pwsh)(?:\.exe)?$", r"\bauditpol(?:\.exe)?\b[^\r\n]*(?:/clear\b|/set\b[^\r\n]*(?:/success:disable|/failure:disable))"),
    # Detecta el borrado del diario USN utilizado para dificultar el analisis forense.
    ("PROC-078", "high", "USN journal deletion", "Fsutil attempted to delete the NTFS USN change journal.", r"^(?:fsutil|cmd|powershell|pwsh)(?:\.exe)?$", r"\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b"),
)
