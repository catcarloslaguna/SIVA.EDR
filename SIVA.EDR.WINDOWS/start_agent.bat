@echo off
setlocal
chcp 65001 >nul

set "BASE_DIR=%~dp0"
set "AGENT_EXE=%BASE_DIR%bin\SIVA-Agent.exe"
set "CONFIG_FILE=%BASE_DIR%config.json"
cd /d "%BASE_DIR%"

echo.
echo ============================================================
echo   EDR INTELIGENCIA SIVA - AGENTE DE ENDPOINT
echo ============================================================

if not exist "%AGENT_EXE%" (
    echo [ERROR] No se encontro bin\SIVA-Agent.exe.
    pause
    exit /b 1
)

if not exist "%CONFIG_FILE%" (
    echo [ERROR] No se encontro config.json.
    echo Configure primero la direccion del servidor central.
    pause
    exit /b 1
)

if exist "%BASE_DIR%agent-config.json" (
    echo [*] Aplicando agent-config.json distribuido por el servidor...
    powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop';$path='%CONFIG_FILE%';$agentPath='%BASE_DIR%agent-config.json';$config=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json;$agent=Get-Content -LiteralPath $agentPath -Raw|ConvertFrom-Json;foreach($name in @('server_url','ingest_token','transport_require_https')){if($null -eq $agent.$name){continue};if($config.PSObject.Properties.Name -contains $name){$config.$name=$agent.$name}else{$config|Add-Member -NotePropertyName $name -NotePropertyValue $agent.$name}};$json=$config|ConvertTo-Json -Depth 10;[IO.File]::WriteAllText($path,$json,(New-Object Text.UTF8Encoding($false)))"
    if errorlevel 1 (
        echo [ERROR] agent-config.json no pudo aplicarse a config.json.
        pause
        exit /b 1
    )
)

powershell.exe -NoProfile -Command "$config=Get-Content -LiteralPath '%CONFIG_FILE%' -Raw|ConvertFrom-Json;if([string]::IsNullOrWhiteSpace($config.server_url)){exit 2};try{$uri=[uri]$config.server_url;if(-not $uri.IsAbsoluteUri){exit 3}}catch{exit 3};if([string]::IsNullOrWhiteSpace($config.ingest_token)){exit 4};Write-Host ('[+] Servidor central: '+$config.server_url)"
if errorlevel 4 (
    echo [ERROR] El token de ingesta no esta configurado.
    pause
    exit /b 1
)
if errorlevel 3 (
    echo [ERROR] La direccion del servidor no es valida.
    pause
    exit /b 1
)
if errorlevel 2 (
    echo [ERROR] server_url esta vacio en config.json.
    echo Ejecute Configure-SIVA-Agent.ps1 antes de iniciar el agente.
    pause
    exit /b 1
)
if errorlevel 1 (
    echo [ERROR] No fue posible validar config.json.
    pause
    exit /b 1
)

echo [*] Validando conexion, puerto y token con el servidor central...
powershell.exe -NoProfile -Command "$config=Get-Content -LiteralPath '%CONFIG_FILE%' -Raw|ConvertFrom-Json;$uri=$config.server_url.TrimEnd('/')+'/api/agent/policy?hostname='+$env:COMPUTERNAME;try{Invoke-RestMethod -Uri $uri -Headers @{'X-EDR-Ingest-Token'=$config.ingest_token} -Method Get -TimeoutSec 6|Out-Null;exit 0}catch{Write-Host ('[ERROR] '+$_.Exception.Message);exit 1}"
if errorlevel 1 (
    echo [ERROR] El agente no puede registrarse en el servidor central.
    echo Revise la direccion, el puerto, el firewall y el token de ingesta.
    echo Confirme que agent-config.json fue generado por el servidor correcto.
    pause
    exit /b 1
)
echo [+] Conexion y token validados correctamente.

tasklist /FI "IMAGENAME eq SIVA-Agent.exe" 2>nul | find /I "SIVA-Agent.exe" >nul
if not errorlevel 1 (
    echo [ADVERTENCIA] El agente ya se encuentra activo.
    exit /b 0
)

if not exist "data" mkdir "data"
echo [*] Iniciando el agente con consola visible...
start "SIVA Agent" /D "%BASE_DIR%" "%AGENT_EXE%"

echo [+] Agente iniciado correctamente.
echo Esta ventana puede cerrarse; la consola del agente permanecera visible.
endlocal
