@echo off
setlocal
set "QEMU=C:\Program Files\qemu\qemu-system-x86_64.exe"
set "OVMF=C:\Program Files\qemu\share\edk2-x86_64-code.fd"
set "DISK=%~dp0dist\onix-vm.qcow2"

if not exist "%QEMU%" (
    echo [ERRO] QEMU nao encontrado em %QEMU%
    pause
    exit /b 1
)
if not exist "%DISK%" (
    echo [ERRO] Disco virtual nao encontrado em %DISK%
    pause
    exit /b 1
)

echo Iniciando Onix OS no QEMU 11.1.0 (UEFI)...
"%QEMU%" -m 2048 -smp 2 ^
    -drive "if=pflash,format=raw,readonly=on,file=%OVMF%" ^
    -drive "file=%DISK%,format=qcow2,if=virtio" ^
    -netdev "user,id=net0" ^
    -device "virtio-net-pci,netdev=net0"
endlocal
