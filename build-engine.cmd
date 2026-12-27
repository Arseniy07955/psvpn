@echo off
setlocal
pushd "%~dp0" || exit /b 1
call "%~dp0build-env.cmd" || goto :fail
set "CARGO_TARGET_DIR=%PSVPN_CACHE%\target"
set "OUT=dist\PSVPN\vendor\psvpn-engine"

python -B build_support.py engine || goto :fail
if not exist "%OUT%\" mkdir "%OUT%" || goto :fail
copy /y "%CARGO_TARGET_DIR%\release\pcap2socks.exe" "%OUT%\psvpn-engine.exe" >nul || goto :fail
copy /y "engine\LICENSE" "%OUT%\LICENSE" >nul || goto :fail
powershell.exe -NoProfile -NonInteractive -Command ^
    "$ErrorActionPreference='Stop'; $hash=(Get-FileHash -LiteralPath '%OUT%\psvpn-engine.exe' -Algorithm SHA256).Hash.ToUpperInvariant();" ^
    "Set-Content -LiteralPath '%OUT%\engine.sha256' -Value $hash -Encoding Ascii; Write-Host ('Engine SHA256: ' + $hash)"
if errorlevel 1 goto :fail
popd
exit /b 0

:fail
popd
exit /b 1
