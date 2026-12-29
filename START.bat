@echo off
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Install Node.js LTS from https://nodejs.org/ and run START.bat again.
  pause
  exit /b 1
)
echo Starting Nexora - Bharat Trust Log...
start "" http://localhost:3000
node server.js
pause
