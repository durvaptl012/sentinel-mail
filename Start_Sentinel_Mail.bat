@echo off
title Sentinel Mail Launcher
echo Starting Sentinel Mail Backend (Port 8000)...
start "Sentinel Mail Backend" /min cmd /c "cd /d "%~dp0backend" && .venv\Scripts\uvicorn.exe main:app --host 127.0.0.1 --port 8000"

echo Starting Sentinel Mail Frontend (Port 5173)...
start "Sentinel Mail Frontend" /min cmd /c "cd /d "%~dp0frontend" && npm run dev -- --port 5173"

timeout /t 4 /nobreak >nul
start http://localhost:5173
echo Sentinel Mail is running at http://localhost:5173
