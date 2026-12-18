#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs irohnet.exe on Windows, creates C:\ProgramData\irohnet with restricted
  ACLs, and optionally registers a SYSTEM boot-time Scheduled Task.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,

    [string]$WintunDll = "",
    [string]$InstallDir = "C:\Program Files\irohnet",
    [string]$DataDir = "C:\ProgramData\irohnet",
    [switch]$RegisterTask
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BinaryPath)) {
    throw "irohnet binary not found at $BinaryPath"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

Copy-Item -Force $BinaryPath (Join-Path $InstallDir "irohnet.exe")
if ($WintunDll -ne "") {
    if (-not (Test-Path $WintunDll)) {
        throw "wintun.dll not found at $WintunDll"
    }
    Copy-Item -Force $WintunDll (Join-Path $InstallDir "wintun.dll")
}

# Restrict C:\ProgramData\irohnet to SYSTEM and Administrators only.
& icacls $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" | Out-Null

# Add InstallDir to system PATH if not already present.
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($machinePath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$machinePath;$InstallDir", "Machine")
}

if ($RegisterTask) {
    $exe = Join-Path $InstallDir "irohnet.exe"
    $cfg = Join-Path $DataDir "node.toml"
    $log = Join-Path $DataDir "irohnet.log"
    $action = New-ScheduledTaskAction -Execute $exe -Argument "up --config `"$cfg`" --log-file `"$log`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName "irohnet" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "Registered boot-time Scheduled Task 'irohnet' (run 'Start-ScheduledTask -TaskName irohnet' after joining)."
}

Write-Host "Installed irohnet to $InstallDir (config dir: $DataDir)."
Write-Host "Next: irohnet.exe join --out-dir `"$DataDir`" 'irohnet://invite/...'"
