@echo off
setlocal EnableExtensions EnableDelayedExpansion
title Onix OS v6.0.0 - Instalador Nativo Windows (Zero WSL / Zero-Trust)
color 0B

set "ROOT=%~dp0"
set "INST_PY=%ROOT%install_onix_standalone.py"
set "DEFAULT_PREFIX=%USERPROFILE%\onix-os-standalone"

if not exist "%INST_PY%" (
    echo [ERRO] Instalador nao encontrado: "%INST_PY%"
    pause
    exit /b 1
)

set "PY_CMD="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY_CMD=py -3"
if not defined PY_CMD (
    python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY_CMD=python3"
)
if not defined PY_CMD (
    python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY_CMD=python"
)
if not defined PY_CMD (
    echo [ERRO] Python 3.10+ nao encontrado no PATH do Windows.
    echo Instale Python 3.12+ em https://www.python.org/downloads/ marcando "Add Python to PATH".
    pause
    exit /b 1
)

if not "%~1"=="" (
    %PY_CMD% "%INST_PY%" %*
    exit /b %ERRORLEVEL%
)

:MENU
cls
echo ========================================================================
echo   ONIX OS v6.0.0  //  INSTALADOR NATIVO WINDOWS (SEM WSL / ZERO-DEPS)
echo ========================================================================
echo   Instalacao atomica com manifesto Ed25519 + SHA-256, 12 launchers,
echo   backup/rollback automatico, config MCP (32 tools) e atalhos Windows.
echo   Destino padrao: %DEFAULT_PREFIX%
echo ========================================================================
echo.
echo   [1] Instalar / Atualizar Onix OS no Windows + Atalhos   [Recomendado]
echo   [2] Assistente Interativo Guiado (--wizard: dominio, papel e --jail)
echo   [3] Abrir Onix OS Desktop GUI agora (sem instalar)
echo   [4] Abrir Onix Spatial Web Dashboard (http://127.0.0.1:8787)
echo   [5] Abrir Onix Office Pro (Writer / Calc / Slides)
echo   [6] Verificar Integridade Criptografica Ed25519 (--verify)
echo   [7] Rollback para Versao Anterior (--rollback)
echo   [8] Gerar Executavel Portatil Unico (.pyz + .sha256)
echo   [9] Desinstalar Onix OS Standalone (--uninstall)
echo   [0] Sair
echo.
set "OP="
set /p "OP=Escolha uma opcao [1-9, 0 para sair] (padrao=1): "
if "%OP%"=="" set "OP=1"

if "%OP%"=="1" goto OPT_INSTALL
if "%OP%"=="2" goto OPT_WIZARD
if "%OP%"=="3" goto OPT_DESKTOP
if "%OP%"=="4" goto OPT_WEB
if "%OP%"=="5" goto OPT_OFFICE
if "%OP%"=="6" goto OPT_VERIFY
if "%OP%"=="7" goto OPT_ROLLBACK
if "%OP%"=="8" goto OPT_PYZ
if "%OP%"=="9" goto OPT_UNINSTALL
if "%OP%"=="0" goto END

echo [AVISO] Opcao invalida: %OP%
timeout /t 2 >nul
goto MENU

:OPT_INSTALL
echo.
%PY_CMD% "%INST_PY%" --prefix "%DEFAULT_PREFIX%" --shortcuts
goto POST_RUN

:OPT_WIZARD
echo.
%PY_CMD% "%INST_PY%" --wizard
goto POST_RUN

:OPT_DESKTOP
call "%ROOT%OnixDesktop.bat"
goto MENU

:OPT_WEB
call "%ROOT%OnixDashboard.bat"
goto MENU

:OPT_OFFICE
call "%ROOT%OnixOffice.bat"
goto MENU

:OPT_VERIFY
echo.
%PY_CMD% "%INST_PY%" --verify "%DEFAULT_PREFIX%"
goto POST_RUN

:OPT_ROLLBACK
echo.
%PY_CMD% "%INST_PY%" --rollback "%DEFAULT_PREFIX%"
goto POST_RUN

:OPT_PYZ
echo.
%PY_CMD% "%INST_PY%" --build-zipapp "%ROOT%dist\onix-os-v6.pyz"
goto POST_RUN

:OPT_UNINSTALL
echo.
set "PFLAG="
set "PANS="
set /p "PANS=Remover tambem dados/cofre/auditoria (--purge)? (s/N): "
if /i "%PANS%"=="s" set "PFLAG=--purge"
%PY_CMD% "%INST_PY%" --uninstall "%DEFAULT_PREFIX%" %PFLAG%
goto POST_RUN

:POST_RUN
set "EC=%ERRORLEVEL%"
echo.
if "%EC%"=="0" (
    echo ========================================================================
    echo   [OK] Operacao concluida com sucesso!
    echo ========================================================================
) else (
    echo ========================================================================
    echo   [ERRO] Operacao encerrada com codigo %EC%.
    echo ========================================================================
)
echo.
pause
goto MENU

:END
endlocal
exit /b 0
