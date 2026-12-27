@echo off
setlocal
cd /d "%~dp0"
call "%~dp0build-env.cmd" || exit /b 1
python -B build_client.py %*
exit /b %errorlevel%
