@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -B run_validations.py
) else (
    py -3.14 -B run_validations.py
)
exit /b %errorlevel%
