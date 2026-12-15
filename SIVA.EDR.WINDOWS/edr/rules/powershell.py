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

POWERSHELL_RULES = (
    # Detecta expresiones que descargan y ejecutan contenido remoto.
    ("PROC-037", "high", "PowerShell remote expression execution", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\b(?:iex|invoke-expression)\b.*(?:invoke-webrequest|iwr|downloadstring|https?://)"),
    ("PROC-043", "medium", "Account enumeration", r"^(?:net|cmd|powershell|pwsh)(?:\.exe)?$", r"\bnet(?:\.exe)?\s+(?:user|localgroup|group)\b"),
    ("PROC-044", "medium", "Remote share mapping", r"^(?:net|cmd|powershell|pwsh)(?:\.exe)?$", r"\bnet(?:\.exe)?\s+use\b.*\\\\"),
    ("PROC-045", "low", "Network connection inventory", r"^(?:netstat|cmd|powershell|pwsh)(?:\.exe)?$", r"\bnetstat(?:\.exe)?\s+-[a-z]*[an][a-z]*\b"),
    ("PROC-046", "low", "PowerShell TCP connection inventory", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\bget-nettcpconnection\b"),
    ("PROC-047", "high", "PowerShell dynamic code compilation", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\badd-type\b.*(?:-typedefinition|-memberdefinition|dllimport)"),
    ("PROC-048", "high", "In-memory assembly loading", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\b(?:reflection\.assembly|assembly)\]?(?:::|\.)load(?:file|from)?\b"),
    ("PROC-049", "high", "PowerShell shortened encoded command", r"^(?:powershell|pwsh)(?:\.exe)?$", r"(?:^|\s)(?:-|/)(?:e|ec|enco)\s+[a-z0-9+/=]{12,}"),
    ("PROC-050", "high", "PowerShell hidden execution", r"^(?:powershell|pwsh)(?:\.exe)?$", r"(?:-|/)(?:w|windowstyle)\s+hidden\b"),
    ("PROC-051", "critical", "PowerShell logging tampering", r"^(?:powershell|pwsh|reg|cmd)(?:\.exe)?$", r"(?:scriptblocklogging|modulelogging|enabletranscripting).*?(?:disable|/d\s+0|false)"),
    ("PROC-052", "critical", "AMSI bypass indicator", r"^(?:powershell|pwsh)(?:\.exe)?$", r"(?:amsiutils|amsiinitfailed|amsiscanbuffer)"),
    ("PROC-055", "high", "PowerShell scheduled task creation", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\bregister-scheduledtask\b|\bnew-scheduledtaskaction\b"),
    # Detecta la combinacion de parametros que elimina el perfil y la interaccion visible.
    ("PROC-058", "high", "PowerShell restricted-profile bypass combination", r"^(?:powershell|pwsh)(?:\.exe)?$", r"(?=.*(?:-|/)(?:nop|noprofile)\b)(?=.*(?:-|/)(?:noni|noninteractive)\b)"),
    # Detecta la decodificacion de contenido Base64 dentro de PowerShell.
    ("PROC-059", "high", "PowerShell Base64 content decoding", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\bfrombase64string\s*\("),
)
