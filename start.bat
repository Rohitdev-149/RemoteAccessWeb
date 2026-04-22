@echo off
title Honeypot VNC Launcher
cd C:\honeypot

echo  [1/2] Starting websockify...
start "noVNC" cmd /k "python -m websockify --web novnc 6080 localhost:5900"
timeout /t 3 /nobreak > nul

echo  [2/2] Starting Flask...
start "Flask" cmd /k "python app.py"
timeout /t 2 /nobreak > nul

echo.
echo  Local:    http://localhost:5000
echo  Network:  http://10.136.199.199:5000
echo.
pause