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

TRANSFER_RULES = (
    # Detecta descargas directas de ejecutables o scripts mediante Curl.
    ("PROC-036", "high", "Curl executable download", r"^curl(?:\.exe)?$", r"https?://[^\s]+\.(?:exe|dll|ps1|bat|cmd|msi)(?:\b|\?)"),
    # Detecta descargas de PowerShell que guardan el contenido en un archivo local.
    ("PROC-038", "medium", "PowerShell web download to file", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\b(?:invoke-webrequest|iwr)\b.*(?:-outfile\s+|-o\s+)[^\s]+"),
    # Detecta solicitudes REST iniciadas desde PowerShell.
    ("PROC-039", "medium", "PowerShell REST request", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\b(?:invoke-restmethod|irm)\b.*https?://"),
    # Detecta transferencias realizadas mediante BITS desde una consola.
    ("PROC-040", "medium", "BITS transfer from command line", r"^(?:powershell|pwsh|bitsadmin)(?:\.exe)?$", r"\b(?:start-bitstransfer|bitsadmin(?:\.exe)?\s+/transfer)\b"),
    # Detecta el uso de Certutil para obtener contenido remoto.
    ("PROC-041", "high", "Certutil remote retrieval", r"^(?:certutil|cmd|powershell|pwsh)(?:\.exe)?$", r"\bcertutil(?:\.exe)?\b.*-urlcache\b"),
    # Detecta la instalacion de un paquete MSI directamente desde una URL.
    ("PROC-042", "high", "Remote MSI installation", r"^(?:msiexec|cmd|powershell|pwsh)(?:\.exe)?$", r"\bmsiexec(?:\.exe)?\b.*(?:/i|/package)\s+https?://"),
    # Detecta cargas de archivos hacia un destino remoto mediante Curl.
    ("PROC-053", "high", "Curl outbound file upload", r"^curl(?:\.exe)?$", r"(?:^|\s)(?:-t|--upload-file|-f|--form)\s+[^\s]+.*https?://"),
    # Detecta la preparacion de informacion en archivos comprimidos mediante PowerShell.
    ("PROC-054", "medium", "PowerShell archive staging", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\bcompress-archive\b.*-path\b"),
    # Detecta metodos WebClient usados para descargar contenido desde PowerShell.
    ("PROC-056", "high", "PowerShell WebClient download", r"^(?:powershell|pwsh)(?:\.exe)?$", r"(?:new-object\s+(?:-typename\s+)?net\.webclient|\[net\.webclient\])[^\r\n]*(?:downloadstring|downloadfile|openread)\b"),
    # Detecta contenido web enviado directamente a Invoke-Expression para su ejecucion.
    ("PROC-057", "critical", "PowerShell piped remote content execution", r"^(?:powershell|pwsh)(?:\.exe)?$", r"(?:invoke-webrequest|iwr|curl(?:\.exe)?)[^\r\n|]*https?://[^\r\n|]*\|\s*(?:iex|invoke-expression)\b"),
    # Detecta credenciales o tokens incluidos en encabezados Authorization de Curl.
    ("PROC-067", "high", "Curl authorization header exposure", r"^curl(?:\.exe)?$", r"(?:^|\s)(?:-h|--header)\s+[\"']?authorization\s*:"),
    # Detecta descargas de Curl que especifican un archivo de salida.
    ("PROC-068", "medium", "Curl explicit file download", r"^curl(?:\.exe)?$", r"(?:(?:^|\s)(?:-o|--output)\s+[^\s]+[^\r\n]*https?://|https?://[^\r\n]*(?:^|\s)(?:-o|--output)\s+[^\s]+)"),
    # Detecta transferencias salientes mediante Rclone hacia un destino remoto configurado.
    ("PROC-085", "high", "Rclone remote data transfer", r"^(?:rclone|cmd|powershell|pwsh)(?:\.exe)?$", r"\brclone(?:\.exe)?\b\s+(?:copy|copyto|move|moveto|sync)\b[^\r\n]*\s[a-z0-9_.-]+:[^\s]*"),
)
