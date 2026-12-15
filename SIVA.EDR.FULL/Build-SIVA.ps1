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
param([string]$PythonPath = "")

$ErrorActionPreference = "Stop"
$projectPath = Split-Path -Parent $PSCommandPath
if (-not $PythonPath) { $PythonPath = Join-Path $projectPath ".venv38\Scripts\python.exe" }
$pythonPath = $PythonPath
$outputPath = Join-Path $projectPath "bin"
$workPath = Join-Path $projectPath "build"
$templatePath = Join-Path $projectPath "templates"
$assetPath = Join-Path $projectPath "assets"
$versionPath = Join-Path $projectPath "build_assets\SIVA.version.txt"
$iconPath = Join-Path $assetPath "autorun.ico"

if (-not (Test-Path -LiteralPath $pythonPath -PathType Leaf)) {
    throw "Python virtual environment was not found."
}

& $pythonPath -m PyInstaller --version | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller is not installed. Run: .\.venv38\Scripts\python.exe -m pip install -r requirements-build.txt"
}

New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
New-Item -ItemType Directory -Path $workPath -Force | Out-Null
if (-not (Test-Path -LiteralPath $iconPath -PathType Leaf)) { throw "Installer icon was not found: $iconPath" }

$commonArguments = @(
    "--noconfirm",
    "--clean",
    "--onefile",
    "--console",
    "--paths", $projectPath,
    "--version-file", $versionPath,
    "--distpath", $outputPath,
    "--workpath", $workPath,
    "--specpath", $workPath
)

& $pythonPath -m PyInstaller @commonArguments --name "SIVA-Agent" (Join-Path $projectPath "agent.py")
if ($LASTEXITCODE -ne 0) { throw "Agent build failed." }

& $pythonPath -m PyInstaller --noconfirm --clean --onefile --windowed --icon $iconPath --version-file $versionPath --add-data "$assetPath;assets" --name "SIVA-Notifier" --distpath $outputPath --workpath $workPath --specpath $workPath (Join-Path $projectPath "block_notification.py")
if ($LASTEXITCODE -ne 0) { throw "Notifier build failed." }

& $pythonPath -m PyInstaller @commonArguments --icon $iconPath --name "SIVA-Dashboard" --add-data "$templatePath;templates" --add-data "$assetPath;assets" (Join-Path $projectPath "dashboard.py")
if ($LASTEXITCODE -ne 0) { throw "Dashboard build failed." }

& $pythonPath -m PyInstaller --noconfirm --clean --onefile --windowed --icon $iconPath --paths $projectPath --version-file $versionPath --distpath $outputPath --workpath $workPath --specpath $workPath --name "SIVA-File-Scanner" (Join-Path $projectPath "file_scanner.py")
if ($LASTEXITCODE -ne 0) { throw "File scanner build failed." }

& $pythonPath -m PyInstaller @commonArguments --name "SIVA-RuleTester" (Join-Path $projectPath "tools\rule_tester.py")
if ($LASTEXITCODE -ne 0) { throw "Rule tester build failed." }

$installerArguments = @(
    "--noconfirm", "--clean", "--onefile", "--windowed",
    "--uac-admin",
    "--icon", $iconPath,
    "--version-file", $versionPath,
    "--add-data", "$(Join-Path $outputPath 'SIVA-Agent.exe');payload",
    "--add-data", "$(Join-Path $outputPath 'SIVA-Notifier.exe');payload",
    "--add-data", "$(Join-Path $outputPath 'SIVA-File-Scanner.exe');payload",
    "--add-data", "$(Join-Path $projectPath 'Enable-SIVA-ProcessAudit.ps1');payload",
    "--add-data", "$(Join-Path $projectPath 'Validate-SIVA-EventLogs.ps1');payload",
    "--add-data", "$(Join-Path $projectPath 'Install-SIVA-ContextMenu.ps1');payload",
    "--add-data", "$(Join-Path $projectPath 'Uninstall-SIVA-ContextMenu.ps1');payload",
    "--add-data", "$(Join-Path $projectPath 'build_assets\installer\agent-cover.png');payload",
    "--add-data", "$(Join-Path $projectPath 'build_assets\installer\agent-banner.png');payload",
    "--name", "SIVA-EDR-Agent-Windows-Setup_v1.0.0",
    "--distpath", $outputPath, "--workpath", $workPath, "--specpath", $workPath,
    (Join-Path $projectPath "installer_agent.py")
)
& $pythonPath -m PyInstaller @installerArguments
if ($LASTEXITCODE -ne 0) { throw "Installer build failed." }

Get-ChildItem -LiteralPath $outputPath -Filter "SIVA-*.exe" | Select-Object Name, Length, LastWriteTime
