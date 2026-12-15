@echo off
setlocal
chcp 65001 >nul
taskkill /F /T /IM "SIVA-Dashboard.exe" >nul 2>&1
if errorlevel 1 (
    echo El dashboard no estaba activo o no pudo detenerse.
) else (
    echo Dashboard SIVA EDR detenido correctamente.
)
endlocal
