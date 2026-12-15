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
param([string]$Version = "1.0.1")

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.IO.Compression
$root = $PSScriptRoot
$output = Join-Path $root "PAQUETES"
$excludedNames = @(
    "ingest.token", "management.token", "session.secret",
    "initial_administrator_password.txt", "endpoint.id",
    "endpoint.identity.json", "agent-config.json", "pending.json", "policy.json"
)
$excludedExtensions = @(".db", ".db-wal", ".db-shm", ".pyc")

function New-CleanZip {
    param([string]$Source, [string]$Destination)
    $stream = [IO.File]::Open($Destination, [IO.FileMode]::Create)
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            Get-ChildItem -LiteralPath $Source -Recurse -File | Where-Object {
                $_.FullName -notmatch "\\__pycache__\\" -and
                $_.Name -notin $excludedNames -and
                $_.Extension -notin $excludedExtensions
            } | ForEach-Object {
                $relative = Split-Path -Leaf $Source
                $relative += "/" + $_.FullName.Substring($Source.Length).TrimStart("\").Replace("\", "/")
                $entry = $archive.CreateEntry($relative, [IO.Compression.CompressionLevel]::Optimal)
                $input = [IO.File]::OpenRead($_.FullName)
                try {
                    $target = $entry.Open()
                    try { $input.CopyTo($target) } finally { $target.Dispose() }
                } finally { $input.Dispose() }
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
}

New-Item -ItemType Directory -Path $output -Force | Out-Null
$modules = @("SIVA.EDR.PORTAL", "SIVA.EDR.WINDOWS", "SIVA.EDR.LINUX", "SIVA.EDR.FULL")
$results = @()
foreach ($module in $modules) {
    $source = Join-Path $root $module
    if (-not (Test-Path -LiteralPath $source -PathType Container)) { throw "No existe $source" }
    $versioned = Join-Path $output ($module + "_v" + $Version + ".zip")
    $current = Join-Path $output ($module + ".zip")
    New-CleanZip $source $versioned
    Copy-Item -LiteralPath $versioned -Destination $current -Force
    $results += $versioned
    $results += $current
}

Get-FileHash -Algorithm SHA256 -LiteralPath $results | Select-Object Path, Hash
