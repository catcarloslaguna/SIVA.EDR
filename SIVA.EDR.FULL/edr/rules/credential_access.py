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

CREDENTIAL_ACCESS_RULES = (
    # Detecta herramientas y comandos orientados a extraer credenciales de LSASS.
    ("PROC-028", "critical", "Credential dumping behavior", "A process or command matched credential-dumping behavior targeting LSASS, SAM, SECURITY, or known credential material.", r"^(?:cmd|powershell|pwsh|mimikatz|procdump|procdump64|rundll32|comsvcs|nanodump|dumpert)(?:\.exe)?$", r"\b(?:mimikatz|sekurlsa::|lsadump::|procdump(?:64)?(?:\.exe)?\b.*\s-ma\s+lsass|comsvcs(?:\.dll)?\b.*\bminidump\b|nanodump|dumpert)\b"),
    # Detecta la exportacion de secciones del Registro que contienen material de credenciales.
    ("PROC-034", "critical", "Registry credential hive export", "A command attempted to save or copy the SAM, SECURITY, or SYSTEM registry hive.", r"^(?:cmd|powershell|pwsh|reg)(?:\.exe)?$", r"\breg(?:\.exe)?\s+(?:save|copy)\s+(?:hklm\\|hkey_local_machine\\)?(?:sam|security|system)\b"),
    # Detecta la consulta o creacion de credenciales persistentes mediante Cmdkey.
    ("PROC-071", "high", "Windows credential store access", "Cmdkey listed stored credentials or attempted to create a persistent credential entry.", r"^(?:cmdkey|cmd|powershell|pwsh)(?:\.exe)?$", r"\bcmdkey(?:\.exe)?\b[^\r\n]*(?:/list\b|/(?:generic|add):)"),
    # Detecta copias o instantaneas orientadas a extraer la base de Active Directory.
    ("PROC-081", "critical", "Active Directory database extraction", "A command attempted to copy or expose NTDS.dit through Ntdsutil, Esentutl, Diskshadow, or VSS.", r"^(?:ntdsutil|esentutl|diskshadow|vssadmin|cmd|powershell|pwsh)(?:\.exe)?$", r"(?:\bntdsutil(?:\.exe)?\b[^\r\n]*(?:ifm|create\s+full)|\besentutl(?:\.exe)?\b[^\r\n]*(?:ntds\.dit|\\windows\\ntds\\)|\b(?:diskshadow|vssadmin)(?:\.exe)?\b[^\r\n]*(?:ntds|shadow))"),
    # Detecta indicadores de replicacion de credenciales de dominio mediante DCSync.
    ("PROC-082", "critical", "DCSync credential replication", "A command matched known DCSync or domain replication credential extraction syntax.", r"^(?:mimikatz|powershell|pwsh|cmd|secretsdump|netexec|nxc)(?:\.exe|\.py)?$", r"(?:lsadump::dcsync|drsuapi|secretsdump(?:\.py)?[^\r\n]*(?:-just-dc|-just-dc-user)|(?:netexec|nxc)(?:\.exe)?\s+smb[^\r\n]*--ntds)"),
)
