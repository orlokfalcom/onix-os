@echo off
setlocal
set "ROOT=%~dp0"
if exist "%ROOT%onix-disk-creator.pyz" (
    python "%ROOT%onix-disk-creator.pyz" --source "%ROOT%." %*
) else (
    python "%ROOT%onix-disk-creator\onix_disk_creator.py" --source "%ROOT%." %*
)
endlocal
