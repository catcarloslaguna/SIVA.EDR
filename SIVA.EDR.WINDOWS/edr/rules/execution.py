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

EXECUTION_RULES = (
    # Detecta CMD iniciando scripts o binarios desde rutas modificables con ventana oculta o minimizada.
    ("PROC-086", "high", "Hidden CMD execution from a user-writable path", "Cmd.exe used START with a hidden or minimized mode for content in a user-writable directory.", r"^cmd(?:\.exe)?$", r"\bstart\b[^\r\n]*(?:/b|/min)\b[^\r\n]*(?:\\temp\\|\\appdata\\|\\downloads\\|\\users\\public\\)[^\r\n]*(?:\.bat|\.cmd|\.ps1|\.js|\.vbs|\.hta|\.exe)\b"),
    # Detecta scripts JScript o VBScript ejecutados desde carpetas modificables por el usuario.
    (
        "PROC-060", "high", "Script host execution from a user-writable directory",
        "Windows Script Host executed JavaScript or VBScript from Temp, AppData, or Downloads.",
        r"^(?:cscript|wscript)(?:\.exe)?$",
        r"(?:\\temp\\|\\appdata\\|\\downloads\\)[^\r\n]*\.(?:js|jse|vbs|vbe|wsf)\b",
    ),
    # Detecta codigo JavaScript o VBScript insertado directamente en Mshta.
    (
        "PROC-061", "high", "Mshta inline script execution",
        "Mshta executed an inline JavaScript, VBScript, or about protocol payload.",
        r"^mshta(?:\.exe)?$",
        r"\b(?:javascript|vbscript|about):",
    ),
    # Detecta el uso de Rundll32 para ejecutar contenido mediante el motor MSHTML.
    (
        "PROC-062", "critical", "Rundll32 HTML application script execution",
        "Rundll32 invoked a JavaScript protocol or the MSHTML RunHTMLApplication export.",
        r"^rundll32(?:\.exe)?$",
        r"(?:javascript:|mshtml(?:\.dll)?\s*,?\s*runhtmlapplication)",
    ),
    # Detecta contenido reconstruido localmente mediante las opciones de decodificacion de Certutil.
    (
        "PROC-063", "medium", "Certutil file decoding",
        "Certutil decoded local content, a behavior commonly used to reconstruct staged payloads.",
        r"^(?:certutil|cmd|powershell|pwsh)(?:\.exe)?$",
        r"\bcertutil(?:\.exe)?\b[^\r\n]*-(?:decode|decodehex)\b",
    ),
    # Detecta InstallUtil con opciones utilizadas para ocultar o desviar la ejecucion.
    (
        "PROC-064", "high", "InstallUtil proxy execution",
        "InstallUtil was launched with logging suppression, uninstall execution, or a user-writable payload path.",
        r"^installutil(?:\.exe)?$",
        r"(?=.*(?:/logfile=|/logtoconsole=false))(?=.*(?:/u\b|\\appdata\\|\\temp\\|\\downloads\\))",
    ),
    # Detecta perfiles INF instalados silenciosamente con CMSTP.
    (
        "PROC-065", "high", "CMSTP silent profile execution",
        "CMSTP silently installed a connection profile, a known application-control bypass technique.",
        r"^cmstp(?:\.exe)?$",
        r"(?=.*(?:^|\s)/s\b)(?=.*(?:^|\s)/ni\b)(?=.*\.inf\b)",
    ),
    # Detecta proyectos de MSBuild ejecutados desde carpetas modificables por el usuario.
    (
        "PROC-066", "medium", "MSBuild project from a user-writable directory",
        "MSBuild executed a project file from Temp, AppData, or Downloads.",
        r"^msbuild(?:\.exe)?$",
        r"(?:\\temp\\|\\appdata\\|\\downloads\\)[^\r\n]*\.(?:proj|csproj|vbproj|xml)\b",
    ),
    # Detecta archivos comprimidos protegidos con una contrasena proporcionada en la consola.
    (
        "PROC-069", "high", "Password-protected archive creation",
        "An archive utility created or updated an archive with a command-line password.",
        r"^(?:7z|7za|7zr|rar|winrar)(?:\.exe)?$",
        r"(?:^|\s)(?:a|u)\s+[^\r\n]*(?:-p|-hp)[^\s]*",
    ),
    # Detecta scriptlets SCT locales cargados por medio de Regsvr32 y scrobj.dll.
    (
        "PROC-073", "critical", "Regsvr32 local scriptlet execution",
        "Regsvr32 invoked the scriptlet protocol handler with a local SCT payload.",
        r"^regsvr32(?:\.exe)?$",
        r"(?:/i:|/i\s+)[^\r\n]*\.sct\b[^\r\n]*\bscrobj\.dll\b",
    ),
)
