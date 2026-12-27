@echo off
rem Call from a script with setlocal. No changes to global environment variables.
if not defined PSVPN_CACHE if exist "%~dp0.cache-path.local" set /p PSVPN_CACHE=<"%~dp0.cache-path.local"
if not defined PSVPN_CACHE set "PSVPN_CACHE=%LOCALAPPDATA%\PSVPN-Build"
set "TEMP=%PSVPN_CACHE%\tmp"
set "TMP=%TEMP%"
if not exist "%TMP%\" mkdir "%TMP%" || exit /b 1
exit /b 0
