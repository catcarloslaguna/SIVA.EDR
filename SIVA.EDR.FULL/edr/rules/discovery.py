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

NMAP_COMMAND = r"(?:^|[\s;&|])(?:\"[^\"]*\\)?nmap(?:\.exe)?\"?(?=\s|$)"
NCAT_COMMAND = r"(?:^|[\s;&|])(?:\"[^\"]*\\)?ncat(?:\.exe)?\"?(?=\s|$)"
NMAP_INSTALL_COMMAND = (
    r"\b(?:winget(?:\.exe)?\s+install\b[^\r\n]*(?:insecure\.nmap|\bnmap\b)|"
    r"choco(?:\.exe)?\s+install\s+nmap\b|scoop(?:\.cmd)?\s+install\s+nmap\b|"
    r"msiexec(?:\.exe)?\b[^\r\n]*\bnmap[^\s\"]*\.msi\b|nmap(?:-[\d.]+)?-setup\.exe\b)"
)
NMAP_ZENMAP_COMMAND = (
    r"(?:[a-z]:\\[^\r\n\"]*\\nmap\\zenmap\\bin\\pythonw\.exe|"
    r"\bfrom\s+zenmapgui\.app\s+import\s+run\b|\bzenmapgui\.app\b)"
)
ADVANCED_IP_SCANNER_COMMAND = (
    r"\b(?:advanced[_ -]?ip[_ -]?scanner(?:[_ -]?[\d.]+)?(?:\.exe)?|"
    r"winget(?:\.exe)?\s+install\b[^\r\n]*famatech\.advancedipscanner|"
    r"choco(?:\.exe)?\s+install\s+advanced-ip-scanner\b)"
)
SMB_DISCOVERY_COMMAND = (
    r"\b(?:net(?:\.exe)?\s+(?:view|share|use)|get-smb(?:share|connection|mapping|session|openfile)|"
    r"smbclient(?:\.exe)?\s+.*(?:-[lL]|--list)|(?:netexec|nxc|crackmapexec)(?:\.exe)?\s+smb\b|"
    r"enum4linux(?:-ng)?(?:\.py)?\b|rpcclient(?:\.exe)?\s+.*\b(?:enumdomusers|enumdomgroups|netshareenum|srvinfo)\b|"
    r"test-netconnection\s+.*(?:-port\s+445|-commonTCPport\s+SMB)|"
    r"(?:dir|get-childitem)\s+(?:-[^\s]+\s+)*\\\\[^\\\s]+(?:\\|\s|$)|"
    r"nmap(?:\.exe)?\b.*(?:--script(?:=|\s+)[^\s]*smb|\s-p\s*(?:139|445|139,445|445,139)\b))"
)

DISCOVERY_RULES = (
    # Detecta comandos que recopilan informacion general del sistema o la red.
    ("PROC-026", "medium", "System and network discovery", "A command collected local system, user, process, session, route, or network configuration information.", r"^(?:cmd|powershell|pwsh|whoami|systeminfo|tasklist|quser|qwinsta|arp|route|ipconfig|net)(?:\.exe)?$", r"\b(?:whoami|systeminfo|tasklist|quser|qwinsta|arp\s+-a|route\s+print|ipconfig(?:\.exe)?\s+/(?:all|displaydns)|net(?:\.exe)?\s+(?:accounts|computer|config|group|localgroup|session|statistics|user|view))\b"),
    # Detecta la enumeracion de objetos y relaciones de Active Directory.
    ("PROC-027", "high", "Active Directory discovery", "A command attempted to enumerate domain controllers, trusts, users, groups, computers, or directory objects.", r"^(?:cmd|powershell|pwsh|nltest|dsquery|csvde|ldifde|adfind)(?:\.exe)?$", r"\b(?:nltest(?:\.exe)?\s+/(?:dclist|domain_trusts|dsgetdc)|dsquery(?:\.exe)?\s+(?:user|group|computer|server)|adfind(?:\.exe)?\b|(?:get-ad|search-adaccount|get-domain|get-forest|get-netdomain|get-netcomputer|get-netuser)[a-z-]*)"),
    # Detecta consultas amplias de registros DNS y servicios de dominio.
    ("PROC-072", "medium", "DNS record discovery", "A command enumerated broad DNS record sets or Active Directory service records.", r"^(?:nslookup|dnscmd|powershell|pwsh|cmd)(?:\.exe)?$", r"\b(?:nslookup(?:\.exe)?\s+-(?:type|querytype)=(?:all|any|srv|txt)|dnscmd(?:\.exe)?\b[^\r\n]*/enumrecords\b|resolve-dnsname\b[^\r\n]*-type\s+(?:any|srv|txt))"),
)
