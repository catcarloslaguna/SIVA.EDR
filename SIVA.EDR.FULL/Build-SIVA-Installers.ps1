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

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PythonPath,
    [string]$OutputPath = "C:\Users\unam\Desktop\SIVA PROYECT\SIVA.EDR\Instaladores"
)

$ErrorActionPreference = "Stop"
$projectPath = $PSScriptRoot
$workPath = Join-Path $projectPath "build\installers"
$iconPath = Join-Path $projectPath "assets\favicon-blue.ico"
$versionPath = Join-Path $projectPath "build_assets\SIVA.version.txt"
$installerAssets = Join-Path $projectPath "build_assets\installer"

if (-not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) { throw "Python no encontrado: $PythonPath" }
if (-not (Test-Path -LiteralPath $iconPath -PathType Leaf)) { throw "Icono no encontrado: $iconPath" }
& $PythonPath -m PyInstaller --version | Out-Null
if ($LASTEXITCODE -ne 0) { throw "PyInstaller no esta disponible." }
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
New-Item -ItemType Directory -Path $workPath -Force | Out-Null

$common = @(
    "--noconfirm", "--clean", "--onefile", "--windowed", "--uac-admin",
    "--icon", $iconPath, "--version-file", $versionPath,
    "--distpath", $OutputPath, "--workpath", $workPath, "--specpath", $workPath
)

$agent = @(
    "--add-data", "$(Join-Path $projectPath 'bin\SIVA-Agent.exe');payload",
    "--add-data", "$(Join-Path $projectPath 'bin\SIVA-Notifier.exe');payload",
    "--add-data", "$(Join-Path $projectPath 'bin\SIVA-File-Scanner.exe');payload",
    "--add-data", "$(Join-Path $projectPath 'Enable-SIVA-ProcessAudit.ps1');payload",
    "--add-data", "$(Join-Path $projectPath 'Validate-SIVA-EventLogs.ps1');payload",
    "--add-data", "$(Join-Path $projectPath 'Install-SIVA-ContextMenu.ps1');payload",
    "--add-data", "$(Join-Path $projectPath 'Uninstall-SIVA-ContextMenu.ps1');payload",
    "--add-data", "$(Join-Path $installerAssets 'siva-blue-logo.png');payload",
    "--add-data", "$(Join-Path $installerAssets 'siva-blue.ico');payload",
    "--name", "SIVA-EDR-Agent-Windows-Setup_v1.0.0",
    (Join-Path $projectPath "installer_agent.py")
)
& $PythonPath -m PyInstaller @common @agent
if ($LASTEXITCODE -ne 0) { throw "Fallo la compilacion del instalador del agente." }

$portal = @(
    "--add-data", "$(Join-Path $projectPath 'bin\SIVA-Dashboard.exe');payload",
    "--add-data", "$(Join-Path $installerAssets 'siva-blue-logo.png');payload",
    "--add-data", "$(Join-Path $installerAssets 'siva-blue.ico');payload",
    "--name", "SIVA-EDR-Dashboard-Windows-Setup_v1.0.0",
    (Join-Path $projectPath "installer_dashboard.py")
)
& $PythonPath -m PyInstaller @common @portal
if ($LASTEXITCODE -ne 0) { throw "Fallo la compilacion del instalador del Dashboard." }

Get-FileHash -Algorithm SHA256 -LiteralPath @(
    (Join-Path $OutputPath "SIVA-EDR-Agent-Windows-Setup_v1.0.0.exe"),
    (Join-Path $OutputPath "SIVA-EDR-Dashboard-Windows-Setup_v1.0.0.exe")
) | Select-Object Path, Hash
