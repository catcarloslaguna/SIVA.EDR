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

SHELL_PROCESSES = {"cmd.exe", "powershell.exe", "pwsh.exe"}

SHELL_INVOKED_TOOLS = {
    "adfind.exe", "advanced_ip_scanner.exe", "arp.exe", "bcdedit.exe", "bitsadmin.exe",
    "cacls.exe", "certutil.exe", "choco.exe", "cmd.exe", "cscript.exe", "curl.exe",
    "dsquery.exe", "enum4linux.exe", "icacls.exe", "ldifde.exe", "mshta.exe",
    "msiexec.exe", "net.exe", "netexec.exe", "netsh.exe", "netstat.exe", "ncat.exe",
    "nmap.exe", "nltest.exe", "nxc.exe", "powershell.exe", "procdump.exe", "pwsh.exe",
    "reg.exe", "regsvr32.exe", "route.exe", "rpcclient.exe", "rundll32.exe", "sc.exe",
    "schtasks.exe", "scoop.exe", "smbclient.exe", "systeminfo.exe", "takeown.exe",
    "taskkill.exe", "tasklist.exe", "vssadmin.exe", "wbadmin.exe", "wevtutil.exe",
    "wget.exe", "winget.exe", "winrs.exe", "wmic.exe", "wscript.exe",
    "7z.exe", "7za.exe", "7zr.exe", "aeroadmin.exe", "anydesk.exe", "cmstp.exe",
    "cmdkey.exe", "dnscmd.exe", "dwagent.exe", "installutil.exe", "meshagent.exe",
    "msbuild.exe", "nslookup.exe", "rar.exe", "rustdesk.exe", "teamviewer.exe",
    "teamviewer_service.exe", "winrar.exe",
}

CMD_RULES = (
    (r"\b(?:del|erase|rd|rmdir)\b.*\/[sq]\b", "high", "CMD recursive deletion", "cmd.exe was used to recursively delete files or directories."),
    (r"\b(?:copy|move|xcopy|robocopy)\b.*\\\\[^\\\s]+\\[a-z]\$", "high", "CMD copy to administrative share", "cmd.exe attempted to copy files to an administrative share."),
    (r"\bnet\s+(?:user|localgroup|group)\b.*\/add\b", "critical", "CMD user or group creation", "cmd.exe attempted to create a user or change group membership."),
    (r"\bnet\s+(?:share|use)\b", "medium", "CMD network share activity", "cmd.exe enumerated or mapped network shares."),
    (r"\bsc(?:\.exe)?\s+(?:create|config|start|delete)\b", "high", "CMD service manipulation", "cmd.exe attempted to create, modify, start, or delete a Windows service."),
    (r"\b(?:schtasks(?:\.exe)?\s+\/create|at\s+\d+)\b", "high", "CMD scheduled task creation", "cmd.exe attempted to create a scheduled task or AT job."),
    (r"\breg(?:\.exe)?\s+(?:add|delete|copy|save)\b", "medium", "CMD registry manipulation", "cmd.exe attempted to modify or export the Windows registry."),
    (r"\bwmic(?:\.exe)?\b.*(?:process\s+call\s+create|\/node:)", "high", "CMD WMI execution", "cmd.exe used WMIC to create a process or operate remotely."),
    (r"\b(?:powershell|pwsh|mshta|regsvr32|rundll32|certutil|bitsadmin)(?:\.exe)?\b", "high", "CMD spawning a LOLBin", "cmd.exe spawned a living-off-the-land binary frequently observed in attacks."),
    (r"\b(?:vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+\/set)\b", "critical", "CMD recovery tampering", "cmd.exe attempted to alter backups, shadow copies, or boot recovery settings."),
    (r"\b(?:icacls\b.*\/grant|takeown\s+\/f|cacls\b.*\/g)\b", "medium", "CMD permission modification", "cmd.exe attempted to change file or directory permissions."),
    (r"\b(?:tasklist|taskkill|query\s+user|quser|whoami|systeminfo|ipconfig\s+\/all|net\s+view)\b", "low", "CMD reconnaissance", "cmd.exe performed local or network reconnaissance."),
    (r"\becho\b.*>{1,2}", "medium", "CMD file write via echo", "cmd.exe wrote data to a file using output redirection."),
    (r"\b(?:for\s+\/f|forfiles|dir\s+\/s\s+\/b)\b", "low", "CMD file enumeration", "cmd.exe enumerated files or directories in bulk."),
)
