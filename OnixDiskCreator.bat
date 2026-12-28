@echo off
setlocal
set "ROOT=%~dp0"
set "PY_CMD="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY_CMD=py -3"
if not defined PY_CMD (
    python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY_CMD=python3"
)
if not defined PY_CMD (
    python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY_CMD=python"
)
if not defined PY_CMD (
    echo [ERRO] Python 3.10+ nao encontrado no sistema.
    pause
    exit /b 1
)
if exist "%ROOT%onix-disk-creator.pyz" (
    %PY_CMD% "%ROOT%onix-disk-creator.pyz" --source "%ROOT%." %*
) else (
    %PY_CMD% "%ROOT%onix-disk-creator\onix_disk_creator.py" --source "%ROOT%." %*
)
endlocal
