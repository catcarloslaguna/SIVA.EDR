@echo off
setlocal
chcp 65001 >nul
taskkill /F /T /IM "SIVA-Agent.exe" >nul 2>&1
if errorlevel 1 (
    echo El agente no estaba activo o no pudo detenerse.
) else (
    echo Agente SIVA EDR detenido correctamente.
)
endlocal
