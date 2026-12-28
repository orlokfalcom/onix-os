@echo off
setlocal
set "MODE=%~1"
if "%MODE%"=="" set "MODE=desktop"
title Onix OS - Inicio Direto no WSL2 (%MODE%)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_onix_wsl.ps1" -Launch "%MODE%"
set "EC=%ERRORLEVEL%"
if not "%EC%"=="0" pause
exit /b %EC%
