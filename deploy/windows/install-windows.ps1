#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs irohnet.exe + wintun.dll on Windows, creates C:\ProgramData\irohnet with
  restricted ACLs, and registers a boot-time SYSTEM Scheduled Task by default.
#>
param(
    [string]$BinaryPath = "",
    [string]$WintunDll = "",
    [string]$InstallDir = "C:\Program Files\irohnet",
    [string]$DataDir = "C:\ProgramData\irohnet",
    [switch]$RegisterTask,
    [switch]$SkipTask
)

$ErrorActionPreference = "Stop"

# Auto-detect irohnet.exe when run from an extracted release zip or repo checkout.
if ($BinaryPath -eq "") {
    $candidates = @(
        (Join-Path $PSScriptRoot "..\..\irohnet.exe"),
        (Join-Path $PSScriptRoot "..\..\target\release\irohnet.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) {
            $BinaryPath = (Resolve-Path $candidate).Path
            break
        }
    }
}
if ($BinaryPath -eq "" -or -not (Test-Path $BinaryPath)) {
    throw "irohnet.exe not found (pass -BinaryPath <path-to-irohnet.exe>)"
}
$BinaryPath = (Resolve-Path $BinaryPath).Path

# Auto-detect wintun.dll next to irohnet.exe or in the repo's third_party directory.
if ($WintunDll -eq "") {
    $binDir = Split-Path -Parent $BinaryPath
    $dllCandidates = @(
        (Join-Path $binDir "wintun.dll"),
        (Join-Path $PSScriptRoot "..\..\easytier\third_party\x86_64\wintun.dll")
    )
    foreach ($candidate in $dllCandidates) {
        if (Test-Path $candidate) {
            $WintunDll = (Resolve-Path $candidate).Path
            break
        }
    }
} elseif (-not (Test-Path $WintunDll)) {
    throw "wintun.dll not found at $WintunDll"
}

$installedExe = Join-Path $InstallDir "irohnet.exe"
$installedDll = Join-Path $InstallDir "wintun.dll"

# Stop any running irohnet task/process so upgrading in place doesn't hit file locks.
$existingTask = Get-ScheduledTask -TaskName "irohnet" -ErrorAction SilentlyContinue
if ($null -ne $existingTask) {
    Stop-ScheduledTask -TaskName "irohnet" -ErrorAction SilentlyContinue
}
$running = Get-Process -Name "irohnet" -ErrorAction SilentlyContinue
if ($null -ne $running) {
    $running | Stop-Process -Force
    Start-Sleep -Milliseconds 500
}

foreach ($dir in @($InstallDir, $DataDir)) {
    if (Test-Path -LiteralPath $dir) {
        $item = Get-Item -LiteralPath $dir -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to install into symlink/junction reparse point: $dir"
        }
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

foreach ($dir in @($InstallDir, $DataDir)) {
    $item = Get-Item -LiteralPath $dir -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to use symlink/junction reparse point: $dir"
    }
}

Copy-Item -Force $BinaryPath $installedExe
Unblock-File -Path $installedExe -ErrorAction SilentlyContinue

if ($WintunDll -ne "") {
    Copy-Item -Force $WintunDll $installedDll
    Unblock-File -Path $installedDll -ErrorAction SilentlyContinue
} elseif (-not (Test-Path $installedDll)) {
    throw "wintun.dll not found beside irohnet.exe or in $InstallDir (pass -WintunDll <path-to-amd64-wintun.dll>)"
}

# Take ownership and restrict C:\ProgramData\irohnet and all existing children
# (without following symlinks/junctions) so pre-created files cannot hijack the SYSTEM service.
# (OI)(CI) inheritance flags apply only to directories; files receive (F) directly.
function Protect-IrohnetTree {
    param([string]$RootPath)
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($RootPath)
    while ($queue.Count -gt 0) {
        $dirPath = $queue.Dequeue()
        $dirItem = Get-Item -LiteralPath $dirPath -Force
        if (($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to use symlink/junction reparse point: $dirPath"
        }
        & icacls $dirPath /setowner "*S-1-5-32-544" /L | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls failed to set ownership on $dirPath (exit $LASTEXITCODE)"
        }
        & icacls $dirPath /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" /L | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls failed to set ACLs on $dirPath (exit $LASTEXITCODE)"
        }
        foreach ($child in (Get-ChildItem -LiteralPath $dirPath -Force)) {
            if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to use symlink/junction reparse point: $($child.FullName)"
            }
            if ($child.PSIsContainer) {
                $queue.Enqueue($child.FullName)
            } else {
                & icacls $child.FullName /setowner "*S-1-5-32-544" /L | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw "icacls failed to set ownership on $($child.FullName) (exit $LASTEXITCODE)"
                }
                & icacls $child.FullName /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" /L | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw "icacls failed to set ACLs on $($child.FullName) (exit $LASTEXITCODE)"
                }
            }
        }
    }
}
Protect-IrohnetTree -RootPath $DataDir

# Add InstallDir to system PATH if not already present.
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($machinePath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$machinePath;$InstallDir", "Machine")
}

# Register the boot-time SYSTEM Scheduled Task by default (keep -RegisterTask for compatibility).
$shouldRegisterTask = (-not $SkipTask) -or $RegisterTask
$cfg = Join-Path $DataDir "node.toml"
if ($shouldRegisterTask) {
    $log = Join-Path $DataDir "irohnet.log"
    $action = New-ScheduledTaskAction `
        -Execute $installedExe `
        -Argument "up --config `"$cfg`" --log-file `"$log`"" `
        -WorkingDirectory $InstallDir
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal `
        -UserId "NT AUTHORITY\SYSTEM" `
        -LogonType ServiceAccount `
        -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask `
        -TaskName "irohnet" `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Force | Out-Null
    Write-Host "Registered boot-time SYSTEM Scheduled Task 'irohnet' (WorkingDirectory: $InstallDir)."
}

Write-Host "Installed irohnet.exe and wintun.dll to $InstallDir (config dir: $DataDir)."
if ($shouldRegisterTask -and (Test-Path -LiteralPath $cfg)) {
    $cfgItem = Get-Item -LiteralPath $cfg -Force
    if (($cfgItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to start SYSTEM task with reparse-point config: $cfg"
    }
    $cfgOwnerSid = (Get-Acl -LiteralPath $cfg).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($cfgOwnerSid -notin @("S-1-5-18", "S-1-5-32-544")) {
        throw "Refusing to start SYSTEM task with untrusted config owner SID '$cfgOwnerSid' on $cfg"
    }
    Start-ScheduledTask -TaskName "irohnet"
    Write-Host "Started Scheduled Task 'irohnet'. Check status with: & `"$installedExe`" status"
} else {
    Write-Host "Next steps (in Administrator PowerShell):"
    Write-Host "  1. irohnet.exe join --psk-file <psk.txt> `"irohnet://invite/...`""
    if ($shouldRegisterTask) {
        Write-Host "  2. Start-ScheduledTask -TaskName irohnet"
        Write-Host "  3. irohnet.exe status"
    } else {
        Write-Host "  2. irohnet.exe up --config `"$cfg`""
    }
}
