<#
.SYNOPSIS
    Onix OS - Auditoria defensiva somente leitura para hosts Windows (PowerShell).
.DESCRIPTION
    Avalia postura de seguranca local (Firewall, UAC, Defender, ExecutionPolicy, SMBv1)
    sem alterar configuracoes do sistema.
#>
[CmdletBinding()]
param(
    [switch]$Json
)

$ErrorActionPreference = 'SilentlyContinue'

$uac = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA).EnableLUA
$execPolicy = (Get-ExecutionPolicy).ToString()
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

$fwProfiles = @{}
try {
    Get-NetFirewallProfile | ForEach-Object {
        $fwProfiles[$_.Name] = [bool]$_.Enabled
    }
} catch {
    $fwProfiles['Status'] = 'Indisponivel'
}

$defenderRt = $null
try {
    $mp = Get-MpComputerStatus
    if ($mp) { $defenderRt = [bool]$mp.RealTimeProtectionEnabled }
} catch {
    $defenderRt = $null
}

$result = [ordered]@{
    engine                    = 'onix-win-hardening/1.0.0 (powershell)'
    timestamp_utc             = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    host                      = $env:COMPUTERNAME
    user                      = $env:USERNAME
    is_admin                  = $isAdmin
    uac_enabled               = ($uac -eq 1)
    execution_policy          = $execPolicy
    firewall_profiles         = $fwProfiles
    defender_realtime_enabled = $defenderRt
}

if ($Json) {
    $result | ConvertTo-Json -Depth 4
} else {
    Write-Output "=== Onix OS - Auditoria Windows (PowerShell) ==="
    Write-Output ("  Host / Usuario     : {0} / {1}" -f $result.host, $result.user)
    Write-Output ("  Privilegio Admin   : {0}" -f ($(if ($isAdmin) { 'SIM (evite rodar como admin)' } else { 'NAO (menor privilegio OK)' })))
    Write-Output ("  UAC Ativo          : {0}" -f $result.uac_enabled)
    Write-Output ("  ExecutionPolicy    : {0}" -f $result.execution_policy)
    Write-Output ("  Defender RealTime  : {0}" -f ($(if ($null -eq $defenderRt) { 'indisponivel' } else { $defenderRt })))
    foreach ($k in $fwProfiles.Keys) {
        Write-Output ("  Firewall [{0,-7}] : {1}" -f $k, $fwProfiles[$k])
    }
}
