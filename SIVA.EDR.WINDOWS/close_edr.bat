@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"

set "BASE_DIR=%~dp0"
set "PROCESSES=SIVA-Agent.exe SIVA-Dashboard.exe SIVA-Notifier.exe SIVA-File-Scanner.exe SIVA-RuleTester.exe SIVA-Agent-Setup.exe"
set "STOP_ERRORS=0"

echo.
echo ============================================================
echo   EDR INTELIGENCIA SIVA - APAGADO COMPLETO
echo ============================================================
echo [*] Directorio: %BASE_DIR%
echo.

schtasks /Query /TN "SIVA EDR" >nul 2>&1
if not errorlevel 1 (
    echo [*] Deteniendo la instancia de la tarea programada SIVA EDR...
    schtasks /End /TN "SIVA EDR" >nul 2>&1
    if errorlevel 1 (
        echo [ADVERTENCIA] La tarea no estaba activa o no pudo finalizarse.
    ) else (
        echo [OK] Instancia de la tarea programada detenida.
    )
) else (
    echo [-] La tarea programada SIVA EDR no esta registrada.
)

for %%P in (%PROCESSES%) do (
    tasklist /FI "IMAGENAME eq %%P" 2>nul | find /I "%%P" >nul
    if not errorlevel 1 (
        echo [*] Deteniendo %%P y sus procesos secundarios...
        taskkill /F /T /IM "%%P" >nul 2>&1
        if errorlevel 1 (
            echo [ERROR] No se pudo detener %%P.
            set /a STOP_ERRORS+=1
        ) else (
            echo [OK] %%P detenido.
        )
    ) else (
        echo [-] %%P no estaba en ejecucion.
    )
)

echo [*] Buscando ejecuciones Python iniciadas desde SIVA.EDR...
powershell.exe -NoProfile -Command "$base=[IO.Path]::GetFullPath('%BASE_DIR%');$targets=Get-CimInstance Win32_Process|Where-Object {$_.Name -in @('python.exe','pythonw.exe','py.exe') -and $_.CommandLine -and $_.CommandLine.IndexOf($base,[StringComparison]::OrdinalIgnoreCase) -ge 0 -and $_.CommandLine -match '(agent|dashboard|block_notification|file_scanner|rule_tester)\.py'};foreach($target in $targets){Write-Host ('[*] Deteniendo '+$target.Name+' PID '+$target.ProcessId);Invoke-CimMethod -InputObject $target -MethodName Terminate|Out-Null}"
if errorlevel 1 (
    echo [ERROR] No fue posible revisar o detener una ejecucion Python de SIVA EDR.
    set /a STOP_ERRORS+=1
)

ping 127.0.0.1 -n 2 >nul
set "REMAINING=0"
for %%P in (%PROCESSES%) do (
    tasklist /FI "IMAGENAME eq %%P" 2>nul | find /I "%%P" >nul
    if not errorlevel 1 (
        echo [ERROR] %%P continua activo.
        set /a REMAINING+=1
    )
)

powershell.exe -NoProfile -Command "$listeners=@(Get-NetTCPConnection -State Listen -LocalPort 8888 -ErrorAction SilentlyContinue);if($listeners.Count){$listeners|ForEach-Object {Write-Host ('[ADVERTENCIA] El puerto 8888 sigue ocupado por el PID '+$_.OwningProcess)};exit 2};exit 0"
if errorlevel 2 set /a REMAINING+=1

echo.
if !STOP_ERRORS! EQU 0 if !REMAINING! EQU 0 (
    echo ============================================================
    echo   SIVA EDR DETENIDO CORRECTAMENTE
    echo ============================================================
    echo El agente, el dashboard y los componentes auxiliares estan apagados.
    echo La configuracion, los eventos y las reglas se conservaron.
    endlocal
    exit /b 0
)

echo ============================================================
echo   APAGADO INCOMPLETO
echo ============================================================
echo Errores durante el apagado: !STOP_ERRORS!
echo Componentes o puertos pendientes: !REMAINING!
echo Ejecute este archivo como administrador y vuelva a intentarlo.
pause
endlocal
exit /b 1
