@echo off
setlocal
set "SCRIPT=%~dp0scripts\setup_onix_vm.ps1"
if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -InstallISO "%~1"
)
if errorlevel 1 pause
endlocal
