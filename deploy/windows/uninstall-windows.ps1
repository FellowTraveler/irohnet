#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Uninstalls the irohnet Scheduled Task and binary on Windows (keeps C:\ProgramData\irohnet unless -Purge is passed).
#>
param(
    [string]$InstallDir = "C:\Program Files\irohnet",
    [string]$DataDir = "C:\ProgramData\irohnet",
    [switch]$Purge
)

$ErrorActionPreference = "Stop"

$task = Get-ScheduledTask -TaskName "irohnet" -ErrorAction SilentlyContinue
if ($null -ne $task) {
    Stop-ScheduledTask -TaskName "irohnet" -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName "irohnet" -Confirm:$false
}

Get-Process -Name "irohnet" -ErrorAction SilentlyContinue | Stop-Process -Force

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
}
if ($Purge -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force $DataDir
}

Write-Host "Uninstalled irohnet."
