@echo off
setlocal
where node >nul 2>&1
if errorlevel 1 (
    echo [ERRO] Node.js 20+ nao encontrado no PATH. Instale Node.js para usar o Web Dashboard.
    pause
    exit /b 1
)
echo Iniciando Onix OS v7.0.0 Spatial Web Dashboard (http://127.0.0.1:8787)...
node "%~dp0web-dashboard\server.mjs" %*
endlocal
