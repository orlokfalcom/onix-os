@echo off
setlocal EnableExtensions EnableDelayedExpansion
title Onix OS v6.0.0 - Instalador ^& Clean-Upgrade WSL2 / WSLg
color 0B

set "PS_SCRIPT=%~dp0scripts\setup_onix_wsl.ps1"
if not exist "%PS_SCRIPT%" (
    echo [ERRO] Script nao encontrado: "%PS_SCRIPT%"
    pause
    exit /b 1
)

where powershell >nul 2>&1
if errorlevel 1 (
    echo [ERRO] PowerShell nao encontrado no PATH do Windows.
    pause
    exit /b 1
)

:: Se recebeu argumentos pela linha de comando, executa direto sem menu interativo
if not "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" %*
    set "EC=%ERRORLEVEL%"
    exit /b !EC!
)

:MENU
cls
echo ========================================================================
echo   ONIX OS v6.0.0  //  INSTALADOR, ROLLBACK ^& WSLg START MENU
echo ========================================================================
echo   Clean-Upgrade automatico com snapshot de rollback, RBAC, C11 FFI,
echo   inicio direto WSLg e apps nativos no Menu Iniciar do Windows.
echo   (Sem WSL? Use a opcao [N] ou execute InstallOnixWindows.bat!)
echo ========================================================================
echo.
echo   [1] Instalar / Atualizar Onix OS no WSL2  (Desktop WSLg + Atalhos)  [Recomendado]
echo   [2] Instalar / Atualizar no WSL2          (Inicio Direto Console CLI)
echo   [3] Reinstalacao Limpa Total              (Backup + Reinicia /var/onix/state)
echo   [4] Instalar com Dominio ^& Papel RBAC     (domain + viewer/auditor/operator/admin)
echo   [5] Diagnostico do Ambiente WSL2 / WSLg   (Apenas leitura)
echo   [6] Simulacao Dry-Run                     (Mostra plano sem alterar nada)
echo   [7] Abrir Onix OS ja instalado no WSL2    (Desktop / Office / Console / Web)
echo   [8] Rollback para Versao Anterior         (Restaura snapshot de release)
echo   [9] Desinstalar Onix OS do WSL2           (Preservar ou limpar dados)
echo   [N] Instalar NATIVO no Windows (SEM WSL!) (InstallOnixWindows.bat)
echo   [0] Sair
echo.
set "OP="
set /p "OP=Escolha uma opcao [1-9, N, 0 para sair] (padrao=1): "
if "%OP%"=="" set "OP=1"

if "%OP%"=="1" goto OPT_INSTALL_DESKTOP
if "%OP%"=="2" goto OPT_INSTALL_CONSOLE
if "%OP%"=="3" goto OPT_CLEAN_STATE
if "%OP%"=="4" goto OPT_DOMAIN
if "%OP%"=="5" goto OPT_CHECK
if "%OP%"=="6" goto OPT_DRYRUN
if "%OP%"=="7" goto OPT_LAUNCH
if "%OP%"=="8" goto OPT_ROLLBACK
if "%OP%"=="9" goto OPT_UNINSTALL
if /i "%OP%"=="N" goto OPT_NATIVE_WIN
if "%OP%"=="0" goto END

echo.
echo [AVISO] Opcao invalida: %OP%
timeout /t 2 >nul
goto MENU

:OPT_INSTALL_DESKTOP
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -AsWslRoot -AutoStart desktop -CreateShortcuts
goto POST_RUN

:OPT_INSTALL_CONSOLE
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -AsWslRoot -AutoStart console -CreateShortcuts
goto POST_RUN

:OPT_CLEAN_STATE
echo.
echo [AVISO] Sera feito backup de /etc/onix e /var/onix/state antes de reiniciar o estado.
set "CONF="
set /p "CONF=Confirmar reinstalacao limpa total? (s/N): "
if /i not "%CONF%"=="s" goto MENU
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -AsWslRoot -AutoStart desktop -CleanState -CreateShortcuts
goto POST_RUN

:OPT_DOMAIN
echo.
echo Dominios Zero-Trust disponiveis (estilo Qubes OS / OpenBSD):
echo   work       - Produtividade padrao Zero-Trust
echo   vault      - Cofre isolado (bloqueia apps externos)
echo   untrusted  - Sandbox somente leitura (bloqueia escritas e apps)
echo   soc        - Operacoes defensivas e forense
echo   gaming     - Alto desempenho GPU/Vulkan com protecao Zero-Trust
echo.
set "DOM="
set /p "DOM=Digite o dominio desejado (padrao=vault): "
if "%DOM%"=="" set "DOM=vault"
set "ROL="
set /p "ROL=Digite o papel RBAC [viewer/auditor/operator/admin] (padrao=operator): "
if "%ROL%"=="" set "ROL=operator"
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -AsWslRoot -Domain "%DOM%" -Role "%ROL%" -AutoStart desktop -CreateShortcuts
goto POST_RUN

:OPT_CHECK
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -CheckOnly
goto POST_RUN

:OPT_DRYRUN
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -DryRun
goto POST_RUN

:OPT_LAUNCH
echo.
echo Escolha o modo para abrir no WSL2:
echo   [1] Concept Desktop (WSLg)
echo   [2] Onix Office Suite (WSLg)
echo   [3] Console CLI Zero-Trust
echo   [4] Web Spatial Shell (http://127.0.0.1:8787)
set "LMODE="
set /p "LMODE=Modo [1-4] (padrao=1): "
if "%LMODE%"=="" set "LMODE=1"
set "LARG=desktop"
if "%LMODE%"=="2" set "LARG=office"
if "%LMODE%"=="3" set "LARG=console"
if "%LMODE%"=="4" set "LARG=web"
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -Launch "%LARG%"
goto POST_RUN

:OPT_ROLLBACK
echo.
set "RCONF="
set /p "RCONF=Restaurar snapshot da versao anterior do Onix OS no WSL2? (s/N): "
if /i not "%RCONF%"=="s" goto MENU
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -AsWslRoot -Rollback
goto POST_RUN

:OPT_UNINSTALL
echo.
set "PURGE_OPT="
set "PANS="
set /p "PANS=Remover tambem logs/auditoria em /var/onix (--purge)? (s/N): "
if /i "%PANS%"=="s" set "PURGE_OPT=-Purge"
set "UCONF="
set /p "UCONF=Confirmar desinstalacao do Onix OS no WSL2? (s/N): "
if /i not "%UCONF%"=="s" goto MENU
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -AsWslRoot -Uninstall %PURGE_OPT%
goto POST_RUN

:OPT_NATIVE_WIN
call "%~dp0InstallOnixWindows.bat"
goto MENU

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
