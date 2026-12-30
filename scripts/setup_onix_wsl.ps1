<#
.SYNOPSIS
    Orquestrador Windows -> WSL2/WSLg v6.0.0 para instalar, diagnosticar, abrir e gerenciar o Onix OS.
.EXAMPLE
    .\scripts\setup_onix_wsl.ps1
    .\scripts\setup_onix_wsl.ps1 -CheckOnly
    .\scripts\setup_onix_wsl.ps1 -Distro Debian -Domain vault -EnableSystemd -CreateShortcuts
    .\scripts\setup_onix_wsl.ps1 -Launch desktop
    .\scripts\setup_onix_wsl.ps1 -Uninstall
#>

param(
    [string]$Distro = "",
    [ValidateSet("work", "vault", "untrusted", "soc", "gaming")]
    [string]$Domain = "work",
    [ValidateSet("viewer", "auditor", "operator", "admin")]
    [string]$Role = "operator",
    [ValidateSet("desktop", "console", "off")]
    [string]$AutoStart = "desktop",
    [string]$Jail = "",
    [switch]$NoGui,
    [switch]$NoWeb,
    [switch]$WithRust,
    [switch]$NoRust,
    [switch]$NoTools,
    [switch]$EnableSystemd,
    [switch]$CreateShortcuts,
    [switch]$NoLaunchAfterInstall,
    [switch]$CleanState,
    [switch]$Rollback,
    [switch]$CheckOnly,
    [switch]$DryRun,
    [switch]$AsWslRoot,
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$AutoInstallWsl,
    [switch]$FallbackStandalone,
    [ValidateSet("", "console", "desktop", "office", "web")]
    [string]$Launch = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

function Convert-WinPathToWsl([string]$WinPath) {
    $full = (Resolve-Path $WinPath).Path
    $drive = $full.Substring(0, 1).ToLower()
    $rest = $full.Substring(2).Replace("\", "/")
    return "/mnt/$drive$rest"
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-VirtualizationStatus {
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.HypervisorPresent) { return "Hypervisor ATIVO" }
        $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cpu -and $cpu.VirtualizationFirmwareEnabled) { return "VT-x/AMD-V habilitado na BIOS" }
        return "nao confirmado (verifique VT-x/AMD-V na BIOS)"
    } catch {
        return "indisponivel"
    }
}

function Format-PosixArg([string]$Val) {
    return "'" + ($Val -replace "'", "'`"`'`"`'") + "'"
}

function Invoke-WslCapture([string[]]$WslArgs) {
    $prevEnc = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::Unicode
        $raw = & wsl.exe @WslArgs 2>&1
        $code = $LASTEXITCODE
        $txt = ($raw | Out-String) -replace "`0", ""
        return @{ Code = $code; Text = $txt }
    } finally {
        [Console]::OutputEncoding = $prevEnc
    }
}

function Get-WslDistros {
    $res = Invoke-WslCapture @("-l", "-q")
    $code = $res.Code
    $textList = $res.Text
    if ($code -ne 0 -or $textList -match "WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED|no installed distributions|nao tem distribuicoes|not installed") {
        return @{
            Ready = $false
            Raw   = $textList.Trim()
            Names = @()
        }
    }
    $names = @($textList -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    return @{
        Ready = ($names.Count -gt 0)
        Raw   = $textList.Trim()
        Names = $names
    }
}

function New-OnixWslShortcuts([string]$TargetDistro) {
    $desktopDir = [Environment]::GetFolderPath("Desktop")
    if (-not (Test-Path $desktopDir)) { return }
    # Remove atalhos antigos do Onix WSL antes de recriar os da nova versao
    Get-ChildItem -Path $desktopDir -Filter "Onix*WSL*.lnk" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    $wsh = New-Object -ComObject WScript.Shell
    $items = @(
        @{ Name = "Onix OS (WSL Console).lnk";       Args = "-d `"$TargetDistro`" -- onix" },
        @{ Name = "Onix OS (WSL Desktop WSLg).lnk";  Args = "-d `"$TargetDistro`" -- onix-desktop" },
        @{ Name = "Onix Office (WSL WSLg).lnk";      Args = "-d `"$TargetDistro`" -- onix-office" },
        @{ Name = "Onix Web HUD (WSL).lnk";          Args = "-d `"$TargetDistro`" -- onix-web" }
    )
    foreach ($it in $items) {
        $lnkPath = Join-Path $desktopDir $it.Name
        $sc = $wsh.CreateShortcut($lnkPath)
        $sc.TargetPath = "wsl.exe"
        $sc.Arguments = $it.Args
        $sc.WorkingDirectory = $RepoRoot
        $sc.Description = "Onix OS Zero-Trust via WSL2 ($TargetDistro)"
        $sc.Save()
    }
    Write-Host "[OK] 4 atalhos atualizados na Area de Trabalho do Windows." -ForegroundColor Green
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ONIX OS v6.0.0 - Instalador, Rollback & WSLg Start Menu" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

$osVer = [System.Environment]::OSVersion.Version
$isAdmin = Test-IsAdmin
$virtInfo = Get-VirtualizationStatus
$wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue

Write-Host "  Windows Build   : $($osVer.Major).$($osVer.Minor).$($osVer.Build)"
Write-Host "  Privilegio Admin: $(if ($isAdmin) { 'SIM' } else { 'NAO (usuario padrao)' })"
Write-Host "  Virtualizacao   : $virtInfo"
Write-Host "  wsl.exe         : $(if ($wslCmd) { $wslCmd.Source } else { 'AUSENTE' })"

if (-not $wslCmd) {
    Write-Host ""
    Write-Host "[BLOQUEADO] wsl.exe nao encontrado neste Windows." -ForegroundColor Red
    Write-Host "Requisitos: Windows com suporte a WSL2 (build 19041+)." -ForegroundColor Yellow
    exit 1
}

$wslStatusRes = Invoke-WslCapture @("--status")
$wslStatusRaw = $wslStatusRes.Text
$distroInfo = Get-WslDistros

if (-not $distroInfo.Ready) {
    Write-Host "  Distros WSL     : nenhuma instalada" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "[PRE-REQUISITO] O WSL2 ainda nao esta ativado ou nao possui distro Linux." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Voce tem duas opcoes rapidas:" -ForegroundColor Cyan
    Write-Host "  [1] Instalar Onix OS v6.0.0 NATIVO no Windows agora (SEM WSL e sem reiniciar!) [Recomendado]" -ForegroundColor Green
    Write-Host "  [2] Ativar WSL2 + instalar Debian automaticamente como Administrador (UAC)" -ForegroundColor Yellow
    Write-Host "  [0] Sair sem alterar nada"
    Write-Host ""
    if ($CheckOnly -or $DryRun) { exit 0 }

    $choice = ""
    if ($FallbackStandalone) {
        $choice = "1"
    } elseif ($AutoInstallWsl) {
        $choice = "2"
    } elseif ([Environment]::UserInteractive) {
        $choice = Read-Host "Escolha [1/2/0] (padrao=1)"
        if ([string]::IsNullOrWhiteSpace($choice)) { $choice = "1" }
    }

    if ($choice -eq "1") {
        $pyExe = $null
        $pyArgs = @()
        if (Get-Command py -ErrorAction SilentlyContinue) { $pyExe = "py"; $pyArgs = @("-3") }
        elseif (Get-Command python3 -ErrorAction SilentlyContinue) { $pyExe = "python3" }
        elseif (Get-Command python -ErrorAction SilentlyContinue) { $pyExe = "python" }
        if (-not $pyExe) {
            Write-Host "[ERRO] Python 3.10+ nao encontrado no PATH do Windows." -ForegroundColor Red
            exit 1
        }
        $prefix = Join-Path $env:USERPROFILE "onix-os-standalone"
        $instScript = Join-Path $RepoRoot "install_onix_standalone.py"
        Write-Host "[INFO] Instalando Onix OS v6.0.0 Nativo Standalone em $prefix..." -ForegroundColor Cyan
        & $pyExe @pyArgs $instScript --prefix $prefix --domain $Domain --role $Role --shortcuts
        exit $LASTEXITCODE
    }

    if ($choice -eq "2") {
        Write-Host "[INFO] Solicitando elevacao UAC para executar 'wsl --install -d Debian'..." -ForegroundColor Yellow
        $cmdLine = "wsl --install -d Debian; wsl --set-default-version 2; wsl --update; Write-Host ''; Write-Host 'Concluido! Reinicie o Windows, crie seu usuario Linux no Debian e rode InstallOnixWSL.bat novamente.' -ForegroundColor Green"
        try {
            Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList @("-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $cmdLine)
            Write-Host "[OK] Instalacao do WSL2 + Debian iniciada na janela de Administrador." -ForegroundColor Green
            Write-Host "     Apos reiniciar o Windows e criar seu usuario no Debian, execute InstallOnixWSL.bat novamente." -ForegroundColor Cyan
            exit 0
        } catch {
            Write-Host "[ERRO] Elevacao cancelada ou indisponivel. Execute manualmente em PowerShell Admin:" -ForegroundColor Red
            Write-Host "  wsl --install -d Debian"
            Write-Host "  wsl --set-default-version 2"
            Write-Host "  wsl --update"
            exit 1
        }
    }

    Write-Host "Dica: Voce pode rodar o instalador nativo Windows a qualquer momento com InstallOnixWindows.bat" -ForegroundColor Cyan
    exit 0
}

Write-Host "  Distros WSL     : $($distroInfo.Names -join ', ')" -ForegroundColor Green
if ($wslStatusRaw.Trim()) {
    $firstLine = ($wslStatusRaw -split "`r?`n" | Where-Object { $_.Trim() -ne "" } | Select-Object -First 2) -join " | "
    Write-Host "  Status WSL      : $firstLine"
}

if (-not $Distro) {
    $preferred = $distroInfo.Names | Where-Object { $_ -match "^(kali-linux|Kali|Debian|Ubuntu)" } | Select-Object -First 1
    $Distro = if ($preferred) { $preferred } else { $distroInfo.Names[0] }
} elseif ($distroInfo.Names -notcontains $Distro) {
    Write-Host "[ERRO] Distro '$Distro' nao encontrada. Disponiveis: $($distroInfo.Names -join ', ')" -ForegroundColor Red
    exit 1
}

$wslRepo = Convert-WinPathToWsl $RepoRoot
Write-Host "  Distro alvo     : $Distro"
Write-Host "  Dominio / Papel : domain=$Domain | role=$Role"
Write-Host "  Inicio direto   : $AutoStart"
Write-Host "  Repositorio WSL : $wslRepo"
Write-Host "============================================================" -ForegroundColor Cyan

# Modo Launch direto (sem reinstalar)
if ($Launch -ne "" -and -not $CheckOnly -and -not $Uninstall -and -not $DryRun) {
    $cmdMap = @{
        "console" = "onix"
        "desktop" = "onix-desktop"
        "office"  = "onix-office"
        "web"     = "onix-web"
    }
    $targetCmd = $cmdMap[$Launch]
    Write-Host "[INFO] Abrindo '$targetCmd' no WSL ($Distro)..." -ForegroundColor Cyan
    & wsl.exe -d $Distro -- bash -lc $targetCmd
    exit $LASTEXITCODE
}

# Monta argumentos seguros para scripts/install_onix_wsl.sh
$installerFlags = @("--src", $wslRepo, "--domain", $Domain, "--role", $Role, "--autostart", $AutoStart)
if ($AsWslRoot) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $rawUser = (& wsl.exe -d $Distro -- id -un 2>$null | Out-String)
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $defUser = ($rawUser -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match "^[a-z_][a-z0-9_-]*$" } | Select-Object -Last 1)
    if ($defUser -and $defUser -ne "root") {
        $installerFlags += @("--user", $defUser)
    }
}
if ($Jail)          { $installerFlags += @("--jail", $Jail) }
if ($NoGui)         { $installerFlags += "--no-gui" }
if ($NoWeb)         { $installerFlags += "--no-web" }
if ($WithRust)      { $installerFlags += "--with-rust" }
if ($NoRust)        { $installerFlags += "--no-rust" }
if ($NoTools)       { $installerFlags += "--no-tools" }
if ($EnableSystemd) { $installerFlags += "--enable-systemd" }
if ($CleanState)    { $installerFlags += "--clean-state" }
if ($Rollback)      { $installerFlags += "--rollback" }
if ($CheckOnly)     { $installerFlags += "--check" }
if ($DryRun)        { $installerFlags += "--dry-run" }
if ($Uninstall)     { $installerFlags += "--uninstall" }
if ($Purge)         { $installerFlags += "--purge" }

# Gera bootstrap POSIX seguro em Base64 (sem variaveis $ no comando externo; preserva TTY do sudo)
$quotedArgs = ($installerFlags | ForEach-Object { Format-PosixArg $_ }) -join " "
$quotedRepo = Format-PosixArg $wslRepo
$runnerPrefix = if ($CheckOnly -or $DryRun -or $AsWslRoot) { "bash" } else { "sudo bash" }
$uid = [guid]::NewGuid().ToString("N").Substring(0, 12)
$tmpBoot = "/tmp/onix_boot_$uid.sh"
$tmpScript = "/tmp/onix_install_$uid.sh"

$bootstrapLines = @(
    "#!/usr/bin/env bash"
    "set -euo pipefail"
    "trap 'rm -f $tmpBoot $tmpScript' EXIT"
    "tr -d '\r' < $quotedRepo/scripts/install_onix_wsl.sh > $tmpScript"
    "chmod +x $tmpScript"
    "$runnerPrefix $tmpScript $quotedArgs"
)
$bootstrapLf = ($bootstrapLines -join "`n") + "`n"
$bootB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($bootstrapLf))

$outerCmd = "printf %s $bootB64 | base64 -d > $tmpBoot && exec bash $tmpBoot"

Write-Host "[INFO] Executando orquestracao dentro do WSL ($Distro)..." -ForegroundColor Cyan
if ($AsWslRoot -and -not $CheckOnly -and -not $DryRun) {
    & wsl.exe -d $Distro -u root -- bash -c $outerCmd
} else {
    & wsl.exe -d $Distro -- bash -c $outerCmd
}
$code = $LASTEXITCODE

if ($code -eq 0 -and $CreateShortcuts -and -not $CheckOnly -and -not $DryRun -and -not $Uninstall -and -not $Rollback) {
    New-OnixWslShortcuts -TargetDistro $Distro
}

if ($code -eq 0 -and $EnableSystemd -and -not $CheckOnly -and -not $DryRun -and -not $Uninstall -and -not $Rollback) {
    Write-Host ""
    Write-Host "[DICA] Para ativar o systemd imediatamente no WSL2, execute:" -ForegroundColor Yellow
    Write-Host "  wsl --shutdown"
}

if ($code -eq 0 -and -not $NoLaunchAfterInstall -and -not $CheckOnly -and -not $DryRun -and -not $Uninstall -and -not $Rollback) {
    $launchCmd = if ($AutoStart -eq "console" -or $NoGui) { "onix" } else { "onix-desktop" }
    Write-Host ""
    Write-Host "[INFO] Iniciando Onix OS diretamente no WSL ($Distro -> $launchCmd)..." -ForegroundColor Green
    & wsl.exe -d $Distro -- bash -lc $launchCmd
    $code = $LASTEXITCODE
}

exit $code
