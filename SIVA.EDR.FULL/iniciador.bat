@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul

set "BASE_DIR=%~dp0"
set "DASHBOARD_EXE=%BASE_DIR%bin\SIVA-Dashboard.exe"
set "AGENT_EXE=%BASE_DIR%bin\SIVA-Agent.exe"
set "CONFIG_FILE=%BASE_DIR%config.json"
set "TOKEN_FILE=%BASE_DIR%data\ingest.token"
set "DASHBOARD_PORT=8888"
set "DASHBOARD_URL=http://127.0.0.1:%DASHBOARD_PORT%/"
cd /d "%BASE_DIR%"

echo.
echo ============================================================
echo   EDR INTELIGENCIA SIVA - MODULO AUTONOMO
echo   Version Original SIVA
echo ============================================================
echo [*] Directorio: %BASE_DIR%
echo.

if not exist "%DASHBOARD_EXE%" (
    echo [ERROR] No se encontro bin\SIVA-Dashboard.exe.
    pause
    exit /b 1
)
if not exist "%AGENT_EXE%" (
    echo [ERROR] No se encontro bin\SIVA-Agent.exe.
    pause
    exit /b 1
)
if not exist "%CONFIG_FILE%" (
    echo [ERROR] No se encontro config.json.
    pause
    exit /b 1
)
if not exist "data" mkdir "data"

echo [*] Detectando la IPv4 principal del equipo...
set "LOCAL_IP="
for /f "usebackq delims=" %%A in (`powershell.exe -NoProfile -Command "$ip=Get-NetIPConfiguration|Where-Object {$_.NetAdapter.Status -eq 'Up' -and $_.IPv4DefaultGateway -and $_.IPv4Address}|ForEach-Object {$_.IPv4Address.IPAddress}|Where-Object {$_ -notlike '127.*' -and $_ -notlike '169.254.*'}|Select-Object -First 1;if($ip){$ip}"`) do if not defined LOCAL_IP set "LOCAL_IP=%%A"
if not defined LOCAL_IP set "LOCAL_IP=127.0.0.1"
echo [+] IP detectada: !LOCAL_IP!

if not exist "%TOKEN_FILE%" (
    echo [*] Preparando token de ingesta...
    powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop';$config=Get-Content -LiteralPath '%CONFIG_FILE%' -Raw|ConvertFrom-Json;$token=[string]$config.ingest_token;if([string]::IsNullOrWhiteSpace($token)){$bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create();$rng.GetBytes($bytes);$rng.Dispose();$token=[Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')};[IO.File]::WriteAllText('%TOKEN_FILE%',$token,(New-Object Text.ASCIIEncoding))"
    if errorlevel 1 (
        echo [ERROR] No fue posible crear data\ingest.token.
        pause
        exit /b 1
    )
)

set "INGEST_TOKEN="
for /f "usebackq delims=" %%T in ("%TOKEN_FILE%") do if not defined INGEST_TOKEN set "INGEST_TOKEN=%%T"
if not defined INGEST_TOKEN (
    echo [ERROR] data\ingest.token esta vacio.
    pause
    exit /b 1
)
echo [+] Token disponible. Su valor permanece oculto.

echo [*] Sincronizando config.json...
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop';$path='%CONFIG_FILE%';$config=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json;$config.dashboard_host='0.0.0.0';$config.dashboard_port=%DASHBOARD_PORT%;$config.server_url='http://127.0.0.1:%DASHBOARD_PORT%';$config.ingest_token='!INGEST_TOKEN!';$json=$config|ConvertTo-Json -Depth 10;[IO.File]::WriteAllText($path,$json,(New-Object Text.UTF8Encoding($false)))"
if errorlevel 1 (
    echo [ERROR] No fue posible sincronizar config.json.
    pause
    exit /b 1
)

echo [*] Comprobando el dashboard en %DASHBOARD_URL%...
powershell.exe -NoProfile -Command "try{$response=Invoke-WebRequest -Uri '%DASHBOARD_URL%' -UseBasicParsing -TimeoutSec 1;if($response.StatusCode -eq 200){exit 0}}catch{};exit 1"
if errorlevel 1 (
    echo [*] Iniciando el dashboard en 0.0.0.0:%DASHBOARD_PORT%...
    start "SIVA Dashboard" /D "%BASE_DIR%" "%DASHBOARD_EXE%" --host 0.0.0.0 --port %DASHBOARD_PORT%
) else (
    echo [+] El dashboard ya se encuentra activo.
)

echo [*] Esperando respuesta del servicio...
powershell.exe -NoProfile -Command "$url='%DASHBOARD_URL%';$ready=$false;for($i=0;$i -lt 30;$i++){try{$response=Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 1;if($response.StatusCode -eq 200){$ready=$true;break}}catch{};Start-Sleep -Milliseconds 500};if(-not $ready){exit 1}"
if errorlevel 1 (
    echo [ERROR] El dashboard no respondio en %DASHBOARD_URL%.
    echo Revise si el puerto %DASHBOARD_PORT% esta ocupado.
    pause
    exit /b 1
)

echo [*] Validando el token contra el servidor local...
powershell.exe -NoProfile -Command "$config=Get-Content -LiteralPath '%CONFIG_FILE%' -Raw|ConvertFrom-Json;$uri=$config.server_url.TrimEnd('/')+'/api/agent/policy?hostname='+$env:COMPUTERNAME;try{Invoke-RestMethod -Uri $uri -Headers @{'X-EDR-Ingest-Token'=$config.ingest_token} -Method Get -TimeoutSec 6|Out-Null;exit 0}catch{Write-Host ('[ERROR] '+$_.Exception.Message);exit 1}"
if errorlevel 1 (
    echo [ERROR] El token no fue aceptado por el servidor local.
    pause
    exit /b 1
)
echo [+] Conexion y token validados correctamente.

tasklist /FI "IMAGENAME eq SIVA-Agent.exe" 2>nul | find /I "SIVA-Agent.exe" >nul
if errorlevel 1 (
    echo [*] Iniciando el agente con consola visible...
    start "SIVA Agent" /D "%BASE_DIR%" "%AGENT_EXE%"
) else (
    echo [+] El agente ya se encuentra activo.
)

ping 127.0.0.1 -n 2 >nul
start "" "%DASHBOARD_URL%"

echo.
echo ============================================================
echo   SIVA EDR INICIADO
echo ============================================================
echo Dashboard local : http://127.0.0.1:%DASHBOARD_PORT%
echo Dashboard de red: http://!LOCAL_IP!:%DASHBOARD_PORT%
if exist "data\initial_administrator_password.txt" (
    echo.
    echo Credenciales iniciales:
    type "data\initial_administrator_password.txt"
)
echo.
echo Puede cerrar esta ventana. El dashboard y el agente continuaran activos.
endlocal
