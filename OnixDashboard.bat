@echo off
setlocal
echo Iniciando Onix OS Executive Web Dashboard (http://127.0.0.1:8787)...
node "%~dp0web-dashboard\server.mjs" %*
endlocal
