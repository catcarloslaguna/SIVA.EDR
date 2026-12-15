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

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from pathlib import PureWindowsPath
from edr.categories import category_for

__title__ = "SIVA Detection Engine"
__author__ = "Carlos Enrique Miguel Martinez"

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

BEHAVIOR_RULES = (
    (
        "PROC-026", "medium", "System and network discovery",
        "A command collected local system, user, process, session, route, or network configuration information.",
        r"^(?:cmd|powershell|pwsh|whoami|systeminfo|tasklist|quser|qwinsta|arp|route|ipconfig|net)(?:\.exe)?$",
        r"\b(?:whoami|systeminfo|tasklist|quser|qwinsta|arp\s+-a|route\s+print|ipconfig(?:\.exe)?\s+/(?:all|displaydns)|net(?:\.exe)?\s+(?:accounts|computer|config|group|localgroup|session|statistics|user|view))\b",
    ),
    (
        "PROC-027", "high", "Active Directory discovery",
        "A command attempted to enumerate domain controllers, trusts, users, groups, computers, or directory objects.",
        r"^(?:cmd|powershell|pwsh|nltest|dsquery|csvde|ldifde|adfind)(?:\.exe)?$",
        r"\b(?:nltest(?:\.exe)?\s+/(?:dclist|domain_trusts|dsgetdc)|dsquery(?:\.exe)?\s+(?:user|group|computer|server)|adfind(?:\.exe)?\b|(?:get-ad|search-adaccount|get-domain|get-forest|get-netdomain|get-netcomputer|get-netuser)[a-z-]*)",
    ),
    (
        "PROC-028", "critical", "Credential dumping behavior",
        "A process or command matched credential-dumping behavior targeting LSASS, SAM, SECURITY, or known credential material.",
        r"^(?:cmd|powershell|pwsh|mimikatz|procdump|procdump64|rundll32|comsvcs|nanodump|dumpert)(?:\.exe)?$",
        r"\b(?:mimikatz|sekurlsa::|lsadump::|procdump(?:64)?(?:\.exe)?\b.*\s-ma\s+lsass|comsvcs(?:\.dll)?\b.*\bminidump\b|nanodump|dumpert)\b",
    ),
    (
        "PROC-029", "high", "Remote command execution",
        "A command attempted remote execution through PsExec, WinRS, WMI, or PowerShell remoting.",
        r"^(?:cmd|powershell|pwsh|psexec|psexec64|paexec|winrs|wmic)(?:\.exe)?$",
        r"\b(?:psexec(?:64)?|paexec|winrs(?:\.exe)?\s+-r:|wmic(?:\.exe)?\s+/node:.*process\s+call\s+create|invoke-command|new-pssession|enter-pssession)\b",
    ),
    (
        "PROC-030", "high", "Windows event log clearing",
        "A command attempted to clear or remove Windows event logs.",
        r"^(?:cmd|powershell|pwsh|wevtutil)(?:\.exe)?$",
        r"\b(?:wevtutil(?:\.exe)?\s+(?:cl|clear-log)|clear-eventlog|remove-eventlog)\b",
    ),
    (
        "PROC-031", "critical", "Microsoft Defender configuration tampering",
        "A PowerShell or Defender command attempted to disable protection or add an exclusion.",
        r"^(?:cmd|powershell|pwsh|mpcmdrun)(?:\.exe)?$",
        r"\b(?:(?:set|add)-mppreference\b.*(?:disable[a-z]*|exclusion[a-z]*)|mpcmdrun(?:\.exe)?\b.*-removedefinitions)\b",
    ),
    (
        "PROC-032", "high", "Windows Firewall weakening",
        "A command attempted to disable a firewall profile or broadly permit inbound traffic.",
        r"^(?:cmd|powershell|pwsh|netsh)(?:\.exe)?$",
        r"\b(?:netsh(?:\.exe)?\s+advfirewall\s+set\s+(?:allprofiles|currentprofile|domainprofile|privateprofile|publicprofile)\s+state\s+off|set-netfirewallprofile\b.*-enabled\s+(?:false|0))\b",
    ),
    (
        "PROC-033", "high", "Registry or Startup persistence",
        "A command attempted persistence through Run, RunOnce, or a Windows Startup directory.",
        r"^(?:cmd|powershell|pwsh|reg)(?:\.exe)?$",
        r"(?:\breg(?:\.exe)?\s+add\s+[^\r\n]*(?:\\run(?:once)?\b|\\policies\\explorer\\run\b)|\b(?:new|set)-itemproperty\b[^\r\n]*(?:\\run(?:once)?\b|\\policies\\explorer\\run\b)|\\start menu\\programs\\startup\\)",
    ),
    (
        "PROC-034", "critical", "Registry credential hive export",
        "A command attempted to save or copy the SAM, SECURITY, or SYSTEM registry hive.",
        r"^(?:cmd|powershell|pwsh|reg)(?:\.exe)?$",
        r"\breg(?:\.exe)?\s+(?:save|copy)\s+(?:hklm\\|hkey_local_machine\\)?(?:sam|security|system)\b",
    ),
    (
        "PROC-035", "high", "PowerShell execution policy bypass",
        "PowerShell was launched with execution-policy bypass or an unrestricted policy.",
        r"^(?:powershell|pwsh)(?:\.exe)?$",
        r"(?:-|/)executionpolicy\s+(?:bypass|unrestricted)\b|(?:-|/)ep\s+(?:bypass|unrestricted)\b",
    ),
)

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

COMMAND_RISK_RULES = (
    ("PROC-036", "high", "Curl executable download", r"^curl(?:\.exe)?$", r"https?://[^\s]+\.(?:exe|dll|ps1|bat|cmd|msi)(?:\b|\?)"),
    ("PROC-037", "high", "PowerShell remote expression execution", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\b(?:iex|invoke-expression)\b.*(?:invoke-webrequest|iwr|downloadstring|https?://)"),
    ("PROC-038", "medium", "PowerShell web download to file", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\b(?:invoke-webrequest|iwr)\b.*(?:-outfile\s+|-o\s+)[^\s]+"),
    ("PROC-039", "medium", "PowerShell REST request", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\b(?:invoke-restmethod|irm)\b.*https?://"),
    ("PROC-040", "medium", "BITS transfer from command line", r"^(?:powershell|pwsh|bitsadmin)(?:\.exe)?$", r"\b(?:start-bitstransfer|bitsadmin(?:\.exe)?\s+/transfer)\b"),
    ("PROC-041", "high", "Certutil remote retrieval", r"^(?:certutil|cmd|powershell|pwsh)(?:\.exe)?$", r"\bcertutil(?:\.exe)?\b.*-urlcache\b"),
    ("PROC-042", "high", "Remote MSI installation", r"^(?:msiexec|cmd|powershell|pwsh)(?:\.exe)?$", r"\bmsiexec(?:\.exe)?\b.*(?:/i|/package)\s+https?://"),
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
    ("PROC-053", "high", "Curl outbound file upload", r"^curl(?:\.exe)?$", r"(?:^|\s)(?:-t|--upload-file|-f|--form)\s+[^\s]+.*https?://"),
    ("PROC-054", "medium", "PowerShell archive staging", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\bcompress-archive\b.*-path\b"),
    ("PROC-055", "high", "PowerShell scheduled task creation", r"^(?:powershell|pwsh)(?:\.exe)?$", r"\bregister-scheduledtask\b|\bnew-scheduledtaskaction\b"),
)

BUILTIN_EXAMPLES = (
    ("PROC-001", "powershell.exe", "powershell -EncodedCommand ZQB4AGE=", ""),
    ("PROC-002", "curl.exe", "curl https://example.invalid/file", ""),
    ("PROC-003", "wscript.exe", "wscript https://example.invalid/a.js", ""),
    ("PROC-004", "sample.exe", "sample.exe", r"C:\Users\analyst\Downloads\sample.exe"),
    ("PROC-005", "cmd.exe", "cmd /c sc create Demo binPath= demo.exe", ""),
    ("PROC-006", "cmd.exe", "cmd /c echo %payload:~0,4%", ""),
    ("PROC-007", "rundll32.exe", r"rundll32 C:\Users\analyst\AppData\Local\Temp\demo.dll,Run", ""),
    ("PROC-008", "regsvr32.exe", "regsvr32 /s /n /u /i:https://example.invalid/a.sct scrobj.dll", ""),
    ("PROC-009", "mshta.exe", "mshta https://example.invalid/a.hta", ""),
    ("PROC-010", "wmic.exe", "wmic process call create calc.exe", ""),
    ("PROC-011", "schtasks.exe", "schtasks /create /tn Demo /tr demo.exe", ""),
    ("PROC-012", "sc.exe", "sc create Demo binPath= demo.exe", ""),
    ("PROC-013", "net.exe", "net user Demo Password /add", ""),
    ("PROC-014", "vssadmin.exe", "vssadmin delete shadows /all", ""),
    ("PROC-015", "bcdedit.exe", "bcdedit /set recoveryenabled no", ""),
    ("PROC-016", "icacls.exe", "icacls C:\\Data /grant Users:F", ""),
    ("PROC-017", "taskkill.exe", "taskkill /f /im MsMpEng.exe", ""),
    ("PROC-018", "sc.exe", "sc stop WinDefend", ""),
    ("PROC-019", "reg.exe", r"reg add HKLM\Software\Policy /v DisableAntiSpyware /d 1", ""),
    ("PROC-020", "cmd.exe", r"cmd /c echo data > C:\Windows\System32\demo.txt", ""),
    ("PROC-021", "nmap.exe", "nmap -sV 192.0.2.10", ""),
    ("PROC-022", "powershell.exe", "Get-SmbShare", ""),
    ("PROC-023", "winget.exe", "winget install --id Insecure.Nmap", ""),
    ("PROC-024", "advanced_ip_scanner.exe", "advanced_ip_scanner.exe", ""),
    ("PROC-025", "ncat.exe", "ncat.exe 192.0.2.10 443", ""),
    ("NET-001", "sample.exe", "192.0.2.10:4444", ""),
    ("NET-002", "powershell.exe", "192.0.2.10:5985", ""),
)

from edr.rules import (
    ADVANCED_IP_SCANNER_COMMAND,
    BEHAVIOR_RULES,
    BUILTIN_EXAMPLES,
    CMD_RULES,
    COMMAND_RISK_RULES,
    NCAT_COMMAND,
    NMAP_COMMAND,
    NMAP_INSTALL_COMMAND,
    NMAP_ZENMAP_COMMAND,
    SHELL_INVOKED_TOOLS,
    SHELL_PROCESSES,
    SMB_DISCOVERY_COMMAND,
)


def builtin_catalog() -> list[dict]:
    result = []
    for rule_id, process_name, sample, executable in BUILTIN_EXAMPLES:
        event_type = "network_connect" if rule_id.startswith("NET-") else "process_start"
        event = {"event_type": event_type, "process_name": process_name, "executable": executable,
                 "command_line": sample if event_type == "process_start" else "",
                 "remote_address": sample if event_type == "network_connect" else ""}
        alert = next((item for item in detect(event) if item["rule_id"] == rule_id), None)
        if alert:
            result.append({"rule_id": rule_id, "title": alert["title"], "severity": alert["severity"], "category": category_for(rule_id, alert["title"]),
                           "description": alert["reason"], "event_type": event_type,
                           "example_process": process_name, "example_command": sample})
    for rule_id, severity, title, _, _ in COMMAND_RISK_RULES:
        result.append({"rule_id": rule_id, "title": title, "severity": severity, "category": category_for(rule_id, title),
                       "description": "Integrated command-risk detection.", "event_type": "process_start",
                       "example_process": "", "example_command": ""})
    for rule_id, severity, title, reason, _, _ in BEHAVIOR_RULES:
        result.append({"rule_id": rule_id, "title": title, "severity": severity, "category": category_for(rule_id, title),
                       "description": reason, "event_type": "process_start",
                       "example_process": "", "example_command": ""})
    unique = {item["rule_id"]: item for item in result}
    return sorted(unique.values(), key=lambda item: item["rule_id"])


def _alert(rule_id: str, severity: str, title: str, reason: str, block: bool = False) -> dict:
    return {"rule_id": rule_id, "severity": severity, "category": category_for(rule_id, title), "title": title, "reason": reason, "block": block}


def _matches(pattern: str, command: str) -> bool:
    return re.search(pattern, command, re.IGNORECASE) is not None


def _shell_invoked_processes(command: str) -> list[str]:
    invoked = []
    for executable in sorted(SHELL_INVOKED_TOOLS):
        stem = re.escape(executable[:-4])
        pattern = rf"(?:^|[\s;&|('])(?:[a-z]:\\[^\r\n\"']*\\)?{stem}(?:\.exe)?(?=[\s;&|)\"']|$)"
        if re.search(pattern, command, re.IGNORECASE):
            invoked.append(executable)
    return invoked


def _scanner_activity_matches(name: str, command: str, executable_pattern: str, command_pattern: str) -> bool:
    scanner_process = _matches(executable_pattern, name)
    supported_launchers = SHELL_PROCESSES | {"winget.exe", "choco.exe", "scoop.exe", "scoop.cmd", "msiexec.exe"}
    return scanner_process or (name in supported_launchers and _matches(command_pattern, command))


def _remote_tool_activity_matches(
    name: str, command: str, executable: str,
    process_pattern: str, command_pattern: str, path_pattern: str,
) -> bool:
    # Aplica el mismo modelo de deteccion a ejecucion, instalacion, ruta y consola.
    supported_launchers = SHELL_PROCESSES | {
        "winget.exe", "choco.exe", "scoop.exe", "scoop.cmd", "msiexec.exe",
        "explorer.exe", "services.exe",
    }
    direct_process = _matches(process_pattern, name)
    known_path = bool(executable) and _matches(path_pattern, executable)
    shell_or_installer = name in supported_launchers and _matches(command_pattern, command)
    return direct_process or known_path or shell_or_installer


CUSTOM_FIELDS = {
    "process_pattern": "process_name",
    "command_pattern": "command_line",
    "executable_pattern": "executable",
    "username_pattern": "username",
    "remote_ip_pattern": "remote_address",
}


def _custom_match(value: str, pattern: str) -> bool:
    value = (value or "").lower()
    pattern = (pattern or "").lower()
    if "*" in pattern or "?" in pattern:
        return fnmatchcase(value, pattern)
    return pattern in value


def detect_custom(event: dict, rules) -> list[dict]:
    alerts = []
    for source in rules or ():
        rule = dict(source)
        if not str(rule.get("rule_id", "")).startswith("USR-"):
            continue
        if not rule.get("enabled", 1):
            continue
        event_type = rule.get("event_type") or "process_start"
        if event_type != "any" and event.get("event_type") != event_type:
            continue
        results = []
        for pattern_field, event_field in CUSTOM_FIELDS.items():
            pattern = (rule.get(pattern_field) or "").strip()
            if pattern:
                results.append(_custom_match(str(event.get(event_field) or ""), pattern))
        if not results:
            continue
        matched = any(results) if rule.get("match_mode") == "any" else all(results)
        if matched:
            alerts.append(_alert(
                rule["rule_id"], rule["severity"], rule["title"],
                rule.get("description") or "A user-defined SIVA rule matched the event.",
                bool(rule.get("block_enabled", 0)),
            ))
    return alerts


def apply_builtin_overrides(event: dict, alerts: list[dict], rules) -> list[dict]:
    overrides = {rule["rule_id"]: dict(rule) for rule in rules or () if str(rule.get("rule_id", "")).startswith(("PROC-", "NET-"))}
    if not overrides:
        return alerts
    result = [alert for alert in alerts if alert["rule_id"] not in overrides]
    native = {alert["rule_id"]: alert for alert in alerts}
    for rule_id, rule in overrides.items():
        if not rule.get("enabled", 1):
            continue
        fields = [(rule.get(pattern) or "").strip() for pattern in CUSTOM_FIELDS]
        if any(fields):
            event_type = rule.get("event_type", "process_start")
            if event_type not in {"any", event.get("event_type")}:
                continue
            checks = [_custom_match(str(event.get(target) or ""), pattern) for (field, target), pattern in zip(CUSTOM_FIELDS.items(), fields) if pattern]
            if not (any(checks) if rule.get("match_mode") == "any" else all(checks)):
                continue
            reason = rule.get("description") or "An edited built-in rule matched the event."
            result.append(_alert(rule_id, rule["severity"], rule["title"], reason, bool(rule.get("block_enabled", 0))))
        elif rule_id in native:
            alert = dict(native[rule_id])
            alert.update(severity=rule["severity"], title=rule["title"], block=bool(rule.get("block_enabled", 0)))
            if rule.get("description"):
                alert["reason"] = rule["description"]
            result.append(alert)
    return result


def detect(event: dict, custom_rules=None, expand_shell: bool = True) -> list[dict]:
    if event.get("event_type") == "software_install":
        alerts = []
        installed_name = str(event.get("process_name", "")).lower()
        if installed_name == "nmap.exe":
            alerts.append(_alert(
                "PROC-021", "high", "Nmap installation or execution",
                "Nmap was installed or launched for network discovery.",
            ))
        if installed_name == "anydesk.exe":
            alerts.append(_alert(
                "PROC-075", "high", "AnyDesk installation activity",
                "The AnyDesk executable appeared in a monitored installation directory.",
            ))
        if installed_name == "teamviewer.exe":
            alerts.append(_alert(
                "PROC-087", "high", "TeamViewer installation or execution",
                "TeamViewer appeared in a monitored installation or user profile directory.",
            ))
        if installed_name == "rustdesk.exe":
            alerts.append(_alert(
                "PROC-088", "high", "RustDesk installation or execution",
                "RustDesk appeared in a monitored installation or user profile directory.",
            ))
        alerts.extend(detect_custom(event, custom_rules))
        return sorted(apply_builtin_overrides(event, alerts, custom_rules),
                      key=lambda item: SEVERITY_ORDER[item["severity"]], reverse=True)
    if event.get("event_type") != "process_start":
        alerts = []
        if event.get("event_type") == "network_connect":
            network_process = (event.get("process_name") or "").lower()
            remote_address = (event.get("remote_address") or "").lower()
            if _matches(r":(?:1337|4444|5555|6666|9001|31337)$", remote_address):
                alerts.append(_alert(
                    "NET-001", "high", "Connection to a frequently abused remote port",
                    "A process established a connection to a port frequently associated with unauthorized remote shells or testing tools.",
                ))
            remote_admin_processes = {"cmd.exe", "powershell.exe", "pwsh.exe", "python.exe", "pythonw.exe", "ncat.exe", "nc.exe", "psexec.exe", "winrs.exe"}
            if network_process in remote_admin_processes and _matches(r":(?:445|3389|5985|5986)$", remote_address):
                alerts.append(_alert(
                    "NET-002", "high", "Script or utility using a remote administration port",
                    "A command interpreter or remote-execution utility connected to SMB, RDP, or WinRM.",
                ))
        alerts.extend(detect_custom(event, custom_rules))
        alerts = apply_builtin_overrides(event, alerts, custom_rules)
        return sorted(alerts, key=lambda item: SEVERITY_ORDER[item["severity"]], reverse=True)

    name = (event.get("process_name") or "").lower()
    command = (event.get("command_line") or "").lower()
    executable = (event.get("executable") or "").lower()
    alerts = []

    for rule_id, severity, title, reason, name_pattern, command_pattern in BEHAVIOR_RULES:
        if _matches(name_pattern, name) and _matches(command_pattern, command):
            alerts.append(_alert(rule_id, severity, title, reason))

    for rule_id, severity, title, name_pattern, command_pattern in COMMAND_RISK_RULES:
        if _matches(name_pattern, name) and _matches(command_pattern, command):
            alerts.append(_alert(rule_id, severity, title, "A risk command matched the integrated detection rule."))

    nmap_pattern = rf"(?:{NMAP_COMMAND}|{NMAP_INSTALL_COMMAND}|{NMAP_ZENMAP_COMMAND})"
    zenmap_executable = _matches(r"\\nmap\\zenmap\\bin\\pythonw\.exe$", executable)
    zenmap_launch = name == "pythonw.exe" and zenmap_executable and _matches(NMAP_ZENMAP_COMMAND, command)
    if zenmap_launch or _scanner_activity_matches(name, command, r"^(?:nmap|nmap-[\d.]+-setup)\.exe$", nmap_pattern):
        alerts.append(_alert(
            "PROC-021", "high", "Nmap installation or execution",
            "Nmap or Zenmap was installed or launched for network discovery.",
        ))

    if _scanner_activity_matches(
        name, command,
        r"^advanced[_ -]?ip[_ -]?scanner(?:[_ -]?[\d.]+)?\.exe$",
        ADVANCED_IP_SCANNER_COMMAND,
    ):
        alerts.append(_alert(
            "PROC-024", "high", "Advanced IP Scanner installation or execution",
            "Advanced IP Scanner was installed or launched for network discovery.",
        ))

    remote_tool_profiles = (
        (
            "PROC-074", "AnyDesk installation or execution",
            r"^anydesk(?:\.exe)?$",
            r"\b(?:anydesk(?:\.exe)?|winget(?:\.exe)?\s+install\b[^\r\n]*anydesk|choco(?:\.exe)?\s+install\s+anydesk)\b",
            r"\\anydesk\\anydesk\.exe$|\\anydesk\.exe$",
            "AnyDesk was installed or launched. Validate that remote access is authorized.",
        ),
        (
            "PROC-087", "TeamViewer installation or execution",
            r"^teamviewer(?:_service|_desktop|_setup)?(?:\.exe)?$",
            r"\b(?:teamviewer(?:_service|_desktop|_setup)?(?:\.exe)?|winget(?:\.exe)?\s+install\b[^\r\n]*teamviewer|choco(?:\.exe)?\s+install\s+teamviewer)\b",
            r"\\teamviewer\\[^\\]*teamviewer[^\\]*\.exe$|\\appdata\\roaming\\teamviewer(?:\\|$)",
            "TeamViewer was installed or launched. Validate that remote access is authorized.",
        ),
        (
            "PROC-088", "RustDesk installation or execution",
            r"^rustdesk(?:-[\d.]+)?(?:\.exe)?$",
            r"\b(?:rustdesk(?:-[\d.]+)?(?:\.exe)?|winget(?:\.exe)?\s+install\b[^\r\n]*rustdesk|choco(?:\.exe)?\s+install\s+rustdesk)\b",
            r"\\rustdesk\\rustdesk\.exe$|\\appdata\\local\\rustdesk(?:\\|$)",
            "RustDesk was installed or launched. Validate that remote access is authorized.",
        ),
    )
    for rule_id, title, process_pattern, command_pattern, path_pattern, reason in remote_tool_profiles:
        if _remote_tool_activity_matches(
            name, command, executable, process_pattern, command_pattern, path_pattern,
        ):
            alerts.append(_alert(rule_id, "high", title, reason))

    remote_tool_names = {
        "anydesk.exe", "teamviewer.exe", "teamviewer_service.exe",
        "teamviewer_desktop.exe", "rustdesk.exe", "aeroadmin.exe",
        "dwagent.exe", "meshagent.exe", "screenconnect.clientservice.exe",
    }
    shared_or_transient_path = (
        r"(?:^\\\\|%(?:appdata|localappdata|temp|tmp|allusersprofile|public|homeshare)%|"
        r"\$env:(?:appdata|localappdata|temp|tmp|allusersprofile|public|homeshare)|"
        r"\\(?:appdata|temp|tmp|public|programdata)\\)"
    )
    observed_path = f"{executable} {command}"
    if name in remote_tool_names and _matches(shared_or_transient_path, observed_path):
        alerts.append(_alert(
            "PROC-089", "high", "Herramienta remota desde ruta compartida o temporal",
            "Una herramienta de acceso remoto se ejecuto desde un perfil, recurso compartido o directorio temporal.",
        ))

    ncat_invoked = name == "ncat.exe" or (name in SHELL_PROCESSES and _matches(NCAT_COMMAND, command))
    if ncat_invoked:
        alerts.append(_alert(
            "PROC-025", "high", "Ncat network utility execution",
            "Ncat was launched directly or through CMD, Windows PowerShell, or PowerShell Core.",
        ))

    smb_tools = {"smbclient.exe", "netexec.exe", "nxc.exe", "crackmapexec.exe", "enum4linux.exe", "rpcclient.exe"}
    if (name in SHELL_PROCESSES | smb_tools | {"net.exe", "nmap.exe"}) and _matches(SMB_DISCOVERY_COMMAND, command):
        alerts.append(_alert(
            "PROC-022", "high", "SMB discovery or enumeration",
            "A command attempted to discover SMB hosts, shares, sessions, mappings, users, or TCP ports 139/445.",
        ))

    if name in {"powershell.exe", "pwsh.exe"} and _matches(
        r"(?:-|/)(?:enc|encodedcommand)\b|frombase64string|windowstyle\s+hidden", command
    ):
        alerts.append(_alert(
            "PROC-001", "high", "PowerShell encoded or hidden execution",
            "PowerShell was launched with encoded content, Base64 decoding, or a hidden window.",
        ))

    download_tools = {
        "certutil.exe": ("-urlcache", "-decode", "-encode"),
        "bitsadmin.exe": ("/transfer", "/addfile", "/setnotifycmdline"),
        "curl.exe": ("http://", "https://", "-o", "--output"),
        "wget.exe": ("http://", "https://", "-o", "--output-document"),
        "ftp.exe": ("-s:", "open ", "get ", "put "),
        "tftp.exe": (" get ", " put "),
        "powershell.exe": ("invoke-webrequest", "downloadstring", "downloadfile"),
        "pwsh.exe": ("invoke-webrequest", "downloadstring", "downloadfile"),
    }
    indicators = download_tools.get(name, ())
    if indicators and any(value in command for value in indicators):
        alerts.append(_alert(
            "PROC-002", "medium", "Command-line transfer utility",
            f"{name} was launched with arguments commonly used to transfer or decode files.",
        ))

    if name in {"wscript.exe", "cscript.exe"} and _matches(r"https?://|javascript:|vbscript:|\.sct\b|\.hta\b", command):
        alerts.append(_alert(
            "PROC-003", "high", "Script host with remote or active content",
            f"{name} referenced remote or active script content.",
        ))

    if executable:
        path = PureWindowsPath(executable)
        parts = {part.lower() for part in path.parts}
        risky_directories = {"temp", "downloads", "appdata", "public", "programdata"}
        risky_extensions = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js"}
        if risky_directories & parts and path.suffix.lower() in risky_extensions:
            alerts.append(_alert(
                "PROC-004", "medium", "Executable launched from a user-writable directory",
                "A portable executable or script started from a temporary, downloads, or user-writable directory.",
            ))

    if name == "cmd.exe":
        for pattern, severity, title, reason in CMD_RULES:
            if _matches(pattern, command):
                alerts.append(_alert("PROC-005", severity, title, reason))

        if _matches(r"%[a-z_][a-z0-9_]*:~?-?\d+(?:,-?\d+)?%|![a-z_][a-z0-9_]*!|\^[a-z]", command):
            alerts.append(_alert(
                "PROC-006", "medium", "CMD obfuscated command",
                "cmd.exe used variable expansion or caret escaping that can conceal command content.",
            ))

        if _matches(r">\s*(?:c:\\windows\\system32\\|c:\\windows\\syswow64\\|%systemroot%\\system32\\)", command):
            alerts.append(_alert(
                "PROC-020", "high", "CMD writing to system directory",
                "cmd.exe attempted to redirect output into a Windows system directory.",
            ))

    if name == "rundll32.exe" and _matches(r"javascript:|vbscript:|\.dll\s*,.*(?:start|run|exec)|\\(?:temp|appdata|downloads)\\", command):
        alerts.append(_alert(
            "PROC-007", "high", "Rundll32 with script or suspicious DLL",
            "rundll32.exe executed script content or loaded a DLL from a user-writable path.",
        ))

    if name == "regsvr32.exe" and _matches(r"scrobj\.dll|\/i:https?", command):
        alerts.append(_alert(
            "PROC-008", "critical", "Regsvr32 remote scriptlet execution",
            "regsvr32.exe attempted to load a remote scriptlet through scrobj.dll.",
        ))

    if name == "mshta.exe" and _matches(r"https?://|\.hta\b|javascript:|vbscript:", command):
        alerts.append(_alert(
            "PROC-009", "high", "Mshta executing HTA or script",
            "mshta.exe executed an HTA file or active script content.",
        ))

    if name == "wmic.exe" and _matches(r"process\s+call\s+create|\/node:|\bos\s+get\b|computersystem\s+get|product\s+get", command):
        alerts.append(_alert(
            "PROC-010", "high", "WMIC execution or reconnaissance",
            "wmic.exe attempted process creation, remote operation, or system inventory.",
        ))

    if name == "schtasks.exe" and _matches(r"\/(?:create|change|run)\b", command):
        alerts.append(_alert(
            "PROC-011", "high", "Scheduled task activity",
            "schtasks.exe attempted to create, modify, or run a scheduled task.",
        ))

    security_services = r"(?:windefend|wscsvc|sense|msmpeng|avp|mcafee|symantec|sophos)"
    security_service_action = name == "sc.exe" and _matches(rf"\b(?:stop|delete|config)\s+{security_services}\b", command)
    if name == "sc.exe" and _matches(r"\b(?:create|config|start|delete|failure)\b", command) and not security_service_action:
        alerts.append(_alert(
            "PROC-012", "high", "Windows service manipulation",
            "sc.exe attempted to create, configure, start, or delete a Windows service.",
        ))

    if name == "net.exe" and _matches(r"\b(?:user\b.*\/add|localgroup\b.*\/add|group\b.*\/add|share\b.*\/(?:add|delete))\b", command):
        alerts.append(_alert(
            "PROC-013", "critical", "Account, group, or share manipulation",
            "net.exe attempted to create an account, alter group membership, or change a network share.",
        ))

    if name in {"vssadmin.exe", "wbadmin.exe"} and _matches(r"delete\s+(?:shadows|catalog|systemstatebackup)\b", command):
        alerts.append(_alert(
            "PROC-014", "critical", "Backup or shadow copy deletion",
            f"{name} attempted to delete shadow copies or backup information.",
        ))

    if name == "bcdedit.exe" and _matches(r"\/(?:set|delete|create)\b", command):
        alerts.append(_alert(
            "PROC-015", "critical", "Boot configuration modification",
            "bcdedit.exe attempted to modify the boot configuration database.",
        ))

    permission_indicators = {
        "icacls.exe": r"\/(?:grant|deny|remove|setowner)\b",
        "takeown.exe": r"\/f\b",
        "cacls.exe": r"\/(?:g|r|p|d)\b",
    }
    if name in permission_indicators and _matches(permission_indicators[name], command):
        alerts.append(_alert(
            "PROC-016", "medium", "Permission modification",
            f"{name} attempted to change file or directory permissions or ownership.",
        ))

    if name == "taskkill.exe" and _matches(r"\/im\s+(?:msmpeng|windefend|avp|mcafee|symantec|sophos|crowdstrike|sentinel)[^\s]*", command):
        alerts.append(_alert(
            "PROC-017", "critical", "Security process termination",
            "taskkill.exe attempted to terminate a security or antivirus process.",
        ))

    if security_service_action:
        alerts.append(_alert(
            "PROC-018", "critical", "Security service manipulation",
            "sc.exe attempted to stop, delete, or reconfigure a security service.",
        ))

    if name == "reg.exe" and _matches(r"\badd\b.*(?:disableantispyware|disableantivirus|disablerealtimemonitoring|enablelua|windefend|real-time protection)", command):
        alerts.append(_alert(
            "PROC-019", "critical", "Registry defense evasion",
            "reg.exe attempted to weaken antivirus, antispyware, real-time protection, or UAC settings.",
        ))

    alerts.extend(detect_custom(event, custom_rules))
    alerts = apply_builtin_overrides(event, alerts, custom_rules)
    if expand_shell and name in SHELL_PROCESSES:
        for invoked_name in _shell_invoked_processes(command):
            if invoked_name == name:
                continue
            invoked_event = dict(event)
            invoked_event["process_name"] = invoked_name
            invoked_event["executable"] = ""
            invoked_event["invoked_by"] = name
            alerts.extend(detect(invoked_event, custom_rules, expand_shell=False))
    unique = {}
    for alert in alerts:
        key = (alert["rule_id"], alert["title"])
        unique[key] = alert
    return sorted(unique.values(), key=lambda item: SEVERITY_ORDER[item["severity"]], reverse=True)
