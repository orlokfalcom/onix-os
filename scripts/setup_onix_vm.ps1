<#
.SYNOPSIS
    Prepara e executa a instalacao/boot do Onix OS no emulador QEMU (UEFI/OVMF).
.EXAMPLE
    .\scripts\setup_onix_vm.ps1 -CheckOnly
    .\scripts\setup_onix_vm.ps1 -InstallISO C:\ISOs\debian-live-amd64.iso
    .\scripts\setup_onix_vm.ps1
#>

param(
    [string]$InstallISO = "",
    [int]$DiskSizeGB = 36,
    [int]$MemoryMB = 2048,
    [int]$Cpus = 2,
    [switch]$CheckOnly,
    [switch]$RecreateDisk
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot "dist"
$VmDisk = Join-Path $DistDir "onix-vm.qcow2"
$MediaDir = Join-Path $DistDir "onix-install-disk"

function Find-QemuDir {
    $candidates = @(
        "C:\Program Files\qemu",
        "C:\Program Files (x86)\qemu",
        "C:\tools\qemu"
    )
    $cmd = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        return Split-Path -Parent $cmd.Source
    }
    foreach ($dir in $candidates) {
        if (Test-Path (Join-Path $dir "qemu-system-x86_64.exe")) {
            return $dir
        }
    }
    return ""
}

$QemuDir = Find-QemuDir
$QemuBin = if ($QemuDir) { Join-Path $QemuDir "qemu-system-x86_64.exe" } else { "" }
$QemuImg = if ($QemuDir) { Join-Path $QemuDir "qemu-img.exe" } else { "" }
$OvmfCode = ""
if ($QemuDir) {
    foreach ($ov in @(
        (Join-Path $QemuDir "share\edk2-x86_64-code.fd"),
        (Join-Path $QemuDir "edk2-x86_64-code.fd")
    )) {
        if (Test-Path $ov) { $OvmfCode = $ov; break }
    }
}

Write-Host "=== Onix OS - Emulador QEMU (UEFI/OVMF) ===" -ForegroundColor Cyan
Write-Host "  QEMU        : $(if ($QemuBin) { $QemuBin } else { 'NAO INSTALADO' })"
Write-Host "  OVMF (UEFI) : $(if ($OvmfCode) { $OvmfCode } else { 'NAO ENCONTRADO' })"
Write-Host "  Midia Onix  : $(if (Test-Path (Join-Path $MediaDir 'SHA256SUMS.txt')) { 'PRONTA (' + $MediaDir + ')' } else { 'NAO GERADA' })"
Write-Host "  Disco VM    : $(if (Test-Path $VmDisk) { 'EXISTENTE (' + $VmDisk + ')' } else { 'A CRIAR (' + $DiskSizeGB + ' GiB qcow2)' })"

if (-not $QemuBin) {
    Write-Host ""
    Write-Host "[BLOQUEADO] QEMU nao esta instalado nesta maquina." -ForegroundColor Yellow
    Write-Host "Para instalar com Chocolatey (abra um PowerShell como Administrador):"
    Write-Host "  choco install qemu -y" -ForegroundColor Green
    Write-Host "Ou baixe o instalador oficial em: https://qemu.weilnetz.de/w64/"
    if ($CheckOnly) { exit 0 }
    exit 1
}

if ($CheckOnly) {
    Write-Host "[OK] Ambiente QEMU pronto." -ForegroundColor Green
    exit 0
}

if (-not (Test-Path $DistDir)) {
    New-Item -ItemType Directory -Path $DistDir | Out-Null
}

if (-not (Test-Path (Join-Path $MediaDir "SHA256SUMS.txt"))) {
    Write-Host "[INFO] Gerando midia de instalacao em $MediaDir..."
    py -3 (Join-Path $RepoRoot "onix-disk-creator.pyz") --output $MediaDir --profile dedicated --blue-team --encrypt --zram
}

if ($RecreateDisk -and (Test-Path $VmDisk)) {
    Remove-Item -Force $VmDisk
}

if (-not (Test-Path $VmDisk)) {
    Write-Host "[INFO] Criando disco virtual esparso de ${DiskSizeGB} GiB: $VmDisk"
    & $QemuImg create -f qcow2 $VmDisk "${DiskSizeGB}G"
}

$argsList = @(
    "-m", "$MemoryMB",
    "-smp", "$Cpus",
    "-drive", "file=$VmDisk,format=qcow2,if=virtio",
    "-netdev", "user,id=net0",
    "-device", "virtio-net-pci,netdev=net0"
)

if ($OvmfCode) {
    $argsList += @("-drive", "if=pflash,format=raw,readonly=on,file=$OvmfCode")
}

if ($InstallISO) {
    if (-not (Test-Path $InstallISO)) {
        Write-Host "[ERRO] ISO nao encontrada: $InstallISO" -ForegroundColor Red
        exit 1
    }
    $isoFull = (Resolve-Path $InstallISO).Path
    $argsList += @(
        "-cdrom", $isoFull,
        "-boot", "d",
        "-drive", "file=fat:ro:$MediaDir,format=raw,if=virtio"
    )
    Write-Host ""
    Write-Host "[INFO] Iniciando QEMU em MODO INSTALACAO (Live ISO + Midia Onix em /dev/vdb1)..." -ForegroundColor Cyan
    Write-Host "Dentro da VM Linux Live, execute:" -ForegroundColor Green
    Write-Host "  sudo mkdir -p /mnt/onix && sudo mount /dev/vdb1 /mnt/onix"
    Write-Host "  sudo bash /mnt/onix/AUTORUN_ONIX.sh"
    Write-Host "  sudo bash /mnt/onix/onix-installer/onix-install.sh --interactive"
} else {
    Write-Host "[INFO] Iniciando QEMU em MODO BOOT ($VmDisk)..." -ForegroundColor Cyan
}

& $QemuBin @argsList
