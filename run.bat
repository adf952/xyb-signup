@echo off
chcp 65001 >nul
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo [Error] Python not found. Please install Python 3.10+ and enable 'Add python.exe to PATH'.
  pause
  exit /b 1
)
set PYTHONIOENCODING=utf-8
python -X utf8 "%~dp0main.py"
pause
