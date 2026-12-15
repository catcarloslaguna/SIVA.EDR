@echo off
setlocal
chcp 65001 >nul

set "BASE_DIR=%~dp0"
set "DASHBOARD_EXE=%BASE_DIR%bin\SIVA-Dashboard.exe"
set "DASHBOARD_PORT=8888"
set "DASHBOARD_URL=http://127.0.0.1:%DASHBOARD_PORT%/"
cd /d "%BASE_DIR%"

fltmc >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Ejecute start_dasboard.bat como administrador.
    echo Se requieren permisos elevados para habilitar TCP/8888 en el perfil privado.
    pause
    exit /b 1
)

echo.
echo ============================================================
echo   EDR INTELIGENCIA SIVA - SERVIDOR CENTRAL Y DASHBOARD
echo ============================================================

if not exist "%DASHBOARD_EXE%" (
    echo [ERROR] No se encontro bin\SIVA-Dashboard.exe.
    pause
    exit /b 1
)

if not exist "data" mkdir "data"
powershell.exe -NoProfile -Command "if(Get-NetFirewallRule -DisplayName 'SIVA EDR Dashboard 8888' -ErrorAction SilentlyContinue){exit 0}else{exit 1}"
if errorlevel 1 (
    netsh advfirewall firewall add rule name="SIVA EDR Dashboard 8888" dir=in action=allow protocol=TCP localport=8888 profile=private
    if errorlevel 1 (
        echo [ERROR] No fue posible crear la regla de firewall para TCP/8888.
        pause
        exit /b 1
    )
)
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop';$path='%~dp0config.json';$config=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json;if([string]::IsNullOrWhiteSpace($config.ingest_token)){$bytes=New-Object byte[] 32;[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes);$config.ingest_token=[Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_');$json=$config|ConvertTo-Json -Depth 10;[IO.File]::WriteAllText($path,$json,(New-Object Text.UTF8Encoding($false)))};Set-Content -LiteralPath '%~dp0data\ingest.token' -Value $config.ingest_token -Encoding ASCII"
if errorlevel 1 (
    echo [ERROR] No fue posible preparar el token de ingesta.
    pause
    exit /b 1
)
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

echo [+] Dashboard disponible: %DASHBOARD_URL%
if exist "agent-config.json" echo [+] Configuracion para distribuir: %BASE_DIR%agent-config.json
start "" "%DASHBOARD_URL%"

if exist "data\initial_administrator_password.txt" (
    echo.
    echo Credenciales iniciales:
    type "data\initial_administrator_password.txt"
)

echo.
echo El servidor central permanece activo en el puerto %DASHBOARD_PORT%.
endlocal
