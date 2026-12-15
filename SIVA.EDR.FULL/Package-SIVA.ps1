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

param(
    [string]$ProjectPath = $PSScriptRoot
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.IO.Compression

$outputPath = Join-Path (Split-Path -Parent $ProjectPath) "SIVA.BAKUPS/SIVA.EDR/paquetes"

function Add-FileItem {
    param($Items, [string]$Path, [string]$Relative)
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $Items.Add([pscustomobject]@{
            FullName = $Path
            Relative = $Relative.Replace("\", "/")
        })
    }
}

function Add-TreeItems {
    param($Items, [string]$Directory, [string]$Prefix)
    Get-ChildItem -LiteralPath $Directory -Recurse -File |
        Where-Object {
            $_.FullName -notmatch "\\__pycache__\\" -and
            $_.Extension -notin @(".pyc", ".db", ".db-wal", ".db-shm") -and
            $_.Name -notin @("ingest.token", "management.token", "session.secret", "initial_administrator_password.txt", "agent-config.json", "endpoint.id", "endpoint.identity.json", "pending.json", "policy.json")
        } |
        ForEach-Object {
            $relative = $_.FullName.Substring($Directory.Length).TrimStart("\")
            Add-FileItem $Items $_.FullName ($Prefix.TrimEnd("/") + "/" + $relative)
        }
}

function New-SivaZip {
    param([string]$ZipPath, $Items)
    $stream = [IO.File]::Open($ZipPath, [IO.FileMode]::Create)
    try {
        $archive = [IO.Compression.ZipArchive]::new(
            $stream,
            [IO.Compression.ZipArchiveMode]::Create,
            $false
        )
        try {
            foreach ($item in $Items) {
                $entry = $archive.CreateEntry(
                    $item.Relative,
                    [IO.Compression.CompressionLevel]::Optimal
                )
                $source = [IO.File]::OpenRead($item.FullName)
                try {
                    $destination = $entry.Open()
                    try { $source.CopyTo($destination) }
                    finally { $destination.Dispose() }
                }
                finally { $source.Dispose() }
            }
        }
        finally { $archive.Dispose() }
    }
    finally { $stream.Dispose() }
}

$deployment = [System.Collections.Generic.List[object]]::new()
$deploymentFiles = @(
    "iniciador.bat", "iniciador.py", "start_agent.bat", "start_dasboard.bat", "close_edr.bat", "config.json",
    "malware_hashes.json", "Test-SIVA-Rule.ps1", "Validate-SIVA-EventLogs.ps1", "Enable-SIVA-ProcessAudit.ps1",
    "Configure-SIVA-Agent.ps1", "Configure-SIVA-Server.ps1", "README.txt",
    "README.md", "CHANGELOG.txt", "GUIA_VALIDACION.txt", "VALIDACION_WINDOWS_EVENT_LOGS.txt", "comandos-prueba.txt", "coamndos prueba.txt",
    "agent.py", "dashboard.py", "block_notification.py", "file_scanner.py", "installer_agent.py",
    "Install-SIVA-ContextMenu.ps1", "Uninstall-SIVA-ContextMenu.ps1",
    "Build-SIVA.ps1", "Package-SIVA.ps1", "preparar-desarrollo.cmd",
    "run_validations.py", "validar_desarrollo.cmd", "requirements.txt",
    "requirements-build.txt"
)
foreach ($file in $deploymentFiles) {
    Add-FileItem $deployment (Join-Path $ProjectPath $file) $file
}
foreach ($directory in @("bin", "assets", "Bakup-Logs", "build_assets", "data", "edr", "linux-agent", "templates", "tools", "validation")) {
    Add-TreeItems $deployment (Join-Path $ProjectPath $directory) $directory
}

New-SivaZip (Join-Path $outputPath "edr-siva.zip") $deployment
New-SivaZip (Join-Path $outputPath "edr-siva_v1.12.5.zip") $deployment

$linuxAgent = [System.Collections.Generic.List[object]]::new()
Add-TreeItems $linuxAgent (Join-Path $ProjectPath "linux-agent") "siva-edr-linux"
New-SivaZip (Join-Path $outputPath "siva-edr-linux_v1.1.3.zip") $linuxAgent

$implementation = [System.Collections.Generic.List[object]]::new()
$implementationFiles = @(
    "2f284fbc-de35-41d6-bf5e-64b8372ba193.png", "agent.py", "Agente EDR.png",
    "block_notification.py", "file_scanner.py", "Build-SIVA.ps1", "CHANGELOG.txt", "comandos-prueba.txt", "coamndos prueba.txt",
    "config.json", "Configure-SIVA-Agent.ps1", "Configure-SIVA-Server.ps1",
    "Dashboard.png", "dashboard.py", "depends.chm", "depends.dll", "depends.exe",
    "Diseno y funcionamiento de EDR (1).png", "Diseno y funcionamiento de EDR (2).png",
    "Enable-SIVA-ProcessAudit.ps1", "Install-SIVA-ContextMenu.ps1", "Uninstall-SIVA-ContextMenu.ps1", "Eula.txt", "GUIA_VALIDACION.txt", "VALIDACION_WINDOWS_EVENT_LOGS.txt", "iniciador.bat", "iniciador.py",
    "installer_agent.py", "Logfile.CSV", "malware_hashes.json", "Muestreo_de_Alertas_Cortex.zip",
    "Package-SIVA.ps1", "preparar-desarrollo.cmd", "Presentacion.png", "validar_desarrollo.cmd",
    "Procmon.exe", "Procmon64.exe", "Procmon64a.exe", "README.md", "README.txt", "reglas.txt",
    "requirements-build.txt", "requirements.txt", "run_validations.py", "start_agent.bat",
    "start_dasboard.bat", "close_edr.bat", "Test-SIVA-Rule.ps1", "Validate-SIVA-EventLogs.ps1"
)
foreach ($file in $implementationFiles) {
    Add-FileItem $implementation (Join-Path $ProjectPath $file) $file
}
foreach ($directory in @("assets", "Bakup-Logs", "bin", "build_assets", "data", "edr", "linux-agent", "templates", "validation", "tools")) {
    Add-TreeItems $implementation (Join-Path $ProjectPath $directory) $directory
}

New-SivaZip (Join-Path $outputPath "20260913_EDR_implementacion.zip") $implementation

Get-FileHash -Algorithm SHA256 -LiteralPath @(
    (Join-Path $outputPath "edr-siva.zip"),
    (Join-Path $outputPath "edr-siva_v1.12.5.zip"),
    (Join-Path $outputPath "siva-edr-linux_v1.1.3.zip"),
    (Join-Path $outputPath "20260913_EDR_implementacion.zip")
) | Select-Object Path, Hash
