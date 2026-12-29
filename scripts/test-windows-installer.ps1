#Requires -RunAsAdministrator
<#
.SYNOPSIS
  End-to-end Windows installer, join, SYSTEM Scheduled Task, upgrade, --force re-join,
  and uninstall verification script for CI (windows-latest).
#>
param(
    [string]$BinaryPath = "target\release\irohnet.exe",
    [string]$WintunDll = "easytier\third_party\x86_64\wintun.dll",
    [string]$InstallScript = "deploy\windows\install-windows.ps1",
    [string]$UninstallScript = "deploy\windows\uninstall-windows.ps1",
    [string]$TrustScript = "deploy\windows\trust-signing-cert.ps1",
    [switch]$RequireSigned
)

$ErrorActionPreference = "Stop"

$work = Join-Path $env:RUNNER_TEMP ("irohnet-win-e2e-" + [Guid]::NewGuid().ToString("N"))
$stage = Join-Path $work "release-zip"
$adminDir = Join-Path $work "admin"
New-Item -ItemType Directory -Force -Path "$stage\deploy\windows", $adminDir | Out-Null

function Start-LocalInvite {
    param(
        [string]$Exe,
        [string]$AdminKey,
        [string]$BundlePath,
        [string]$PskFile,
        [string]$DeviceName,
        [string]$OutLog,
        [string]$ErrLog
    )
    $proc = Start-Process -FilePath $Exe -ArgumentList @(
        "invite",
        "--admin-key", $AdminKey,
        "--bundle-toml", $BundlePath,
        "--name", $DeviceName,
        "--tag", "member",
        "--psk-file", $PskFile,
        "--no-qr"
    ) -RedirectStandardOutput $OutLog -RedirectStandardError $ErrLog -PassThru -NoNewWindow

    $uri = $null
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 250
        if (Test-Path $OutLog) {
            $match = Select-String -Path $OutLog -Pattern 'irohnet://invite/[A-Za-z0-9_-]+' -AllMatches
            if ($match) {
                $uri = $match.Matches[0].Value.Trim()
                break
            }
        }
        if ($proc.HasExited) {
            $out = if (Test-Path $OutLog) { Get-Content $OutLog -Raw } else { "" }
            $err = if (Test-Path $ErrLog) { Get-Content $ErrLog -Raw } else { "" }
            throw "irohnet invite exited early ($($proc.ExitCode)):`nSTDOUT:`n$out`nSTDERR:`n$err"
        }
    }
    if (-not $uri) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        throw "timed out waiting for invite URI in $OutLog"
    }
    return @{ Process = $proc; Uri = $uri }
}

try {
    Write-Host "=== 1. Stage extracted release layout & run install-windows.ps1 (zero flags) ==="
    Copy-Item $BinaryPath "$stage\irohnet.exe"
    Copy-Item $WintunDll "$stage\wintun.dll"
    Copy-Item $InstallScript "$stage\deploy\windows\install-windows.ps1"
    Copy-Item $UninstallScript "$stage\deploy\windows\uninstall-windows.ps1"
    Copy-Item $TrustScript "$stage\deploy\windows\trust-signing-cert.ps1"
    Copy-Item "deploy\windows\irohnet-codesign-root.cer" "$stage\deploy\windows\"
    Copy-Item "deploy\windows\irohnet-codesign.cer" "$stage\deploy\windows\"

    $execPolicy = "Bypass"
    if ($RequireSigned) {
        Write-Host "=== 1b. Trust irohnet signing CA & verify Authenticode signatures ==="
        & powershell -ExecutionPolicy Bypass -File "$stage\deploy\windows\trust-signing-cert.ps1"
        if ($LASTEXITCODE -ne 0) { throw "trust-signing-cert.ps1 failed ($LASTEXITCODE)" }
        foreach ($signedFile in @(
            "$stage\irohnet.exe",
            "$stage\deploy\windows\install-windows.ps1",
            "$stage\deploy\windows\uninstall-windows.ps1",
            "$stage\deploy\windows\trust-signing-cert.ps1"
        )) {
            $sig = Get-AuthenticodeSignature -FilePath $signedFile
            Write-Host "$(Split-Path $signedFile -Leaf): $($sig.Status) | $($sig.SignerCertificate.Subject) | TSA=$($null -ne $sig.TimeStamperCertificate)"
            if ($sig.Status -ne "Valid") {
                throw "Expected Valid Authenticode signature on ${signedFile}, got $($sig.Status): $($sig.StatusMessage)"
            }
            if ($null -eq $sig.TimeStamperCertificate) {
                throw "Missing RFC 3161 timestamp on $signedFile"
            }
        }
        $execPolicy = "AllSigned"
    }

    & powershell -ExecutionPolicy $execPolicy -File "$stage\deploy\windows\install-windows.ps1"
    if ($LASTEXITCODE -ne 0) { throw "install-windows.ps1 failed ($LASTEXITCODE)" }

    $exe = "C:\Program Files\irohnet\irohnet.exe"
    $dll = "C:\Program Files\irohnet\wintun.dll"
    $dataDir = "C:\ProgramData\irohnet"
    if (-not (Test-Path $exe)) { throw "missing $exe" }
    if (-not (Test-Path $dll)) { throw "missing $dll" }
    if (Test-Path "$dataDir\node.toml") { throw "installer must NOT pre-create $dataDir\node.toml" }
    if (Test-Path "$dataDir\device.key") { throw "installer must NOT pre-create $dataDir\device.key" }

    $task = Get-ScheduledTask -TaskName "irohnet"
    if ($task.Actions[0].WorkingDirectory -ne "C:\Program Files\irohnet") {
        throw "unexpected WorkingDirectory: $($task.Actions[0].WorkingDirectory)"
    }

    Write-Host "=== 2. Prepare offline admin bundle & verify invalid --name fails loudly ==="
    $adminKey = Join-Path $adminDir "admin.key"
    $seedKey = Join-Path $adminDir "seed.key"
    $bundleToml = Join-Path $adminDir "bundle.toml"
    $bundleSigned = Join-Path $adminDir "bundle.signed"
    $pskFile = Join-Path $adminDir "psk.txt"

    & $exe bundle keygen --out $adminKey | Out-Null
    & $exe init --key $seedKey | Out-Null
    $seedId = (& $exe info --key $seedKey | Select-String 'endpoint_id:\s+(\S+)').Matches[0].Groups[1].Value
    Set-Content -Path $pskFile -Value "win-ci-e2e-psk-value" -NoNewline

    @"
version = 1
serial = 1
network_name = "wintest"
subnet = "10.78.0.0/16"
relay_urls = []

[[devices]]
name = "seed.austin"
endpoint_id = "$seedId"
ipv4 = "10.78.0.1"
tags = ["member"]

[[policy.rules]]
src = ["tag:member"]
dst = ["tag:member"]
proto = "any"
ports = ["*"]
"@ | Set-Content -Path $bundleToml

    & $exe bundle sign --admin-key $adminKey --in $bundleToml --out $bundleSigned
    if ($LASTEXITCODE -ne 0) { throw "bundle sign failed" }

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $badOut = (& $exe invite --admin-key $adminKey --bundle-toml $bundleSigned --name "win_bad.austin" --no-qr 2>&1) | Out-String
    $badCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($badCode -eq 0) { throw "invalid --name with underscore should have failed" }
    if ($badOut -notmatch 'try --name "win-bad\.austin"') {
        throw "expected dotted hint for invalid --name, got: $badOut"
    }

    Write-Host "=== 3. Real invite + join into C:\ProgramData\irohnet ==="
    $inv1 = Start-LocalInvite -Exe $exe -AdminKey $adminKey -BundlePath $bundleSigned `
        -PskFile $pskFile -DeviceName "win-ci.austin" `
        -OutLog "$adminDir\inv1.out" -ErrLog "$adminDir\inv1.err"
    try {
        & $exe join --psk-file $pskFile $inv1.Uri
        if ($LASTEXITCODE -ne 0) { throw "first irohnet join failed ($LASTEXITCODE)" }
        $inv1.Process.WaitForExit(15000) | Out-Null
    } finally {
        if (-not $inv1.Process.HasExited) { Stop-Process -Id $inv1.Process.Id -Force }
    }

    foreach ($f in @("device.key", "bundle.signed", "bundle.signed.serial", "node.toml")) {
        if (-not (Test-Path (Join-Path $dataDir $f))) { throw "join did not write $dataDir\$f" }
    }

    Write-Host "=== 4. Verify join without --force refuses to overwrite existing node.toml ==="
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $dupOut = (& $exe join --psk-file $pskFile $inv1.Uri 2>&1) | Out-String
    $dupCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($dupCode -eq 0) { throw "join without --force should have failed" }
    if ($dupOut -notmatch 'already exists') {
        throw "unexpected duplicate-join output: $dupOut"
    }

    Write-Host "=== 5. In-place upgrade via install-windows.ps1 & verify live SYSTEM task + Named Pipe status ==="
    & powershell -ExecutionPolicy $execPolicy -File "$stage\deploy\windows\install-windows.ps1"
    if ($LASTEXITCODE -ne 0) { throw "upgrade install-windows.ps1 failed ($LASTEXITCODE)" }

    $statusOk = $false
    $statusOut = ""
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        $statusOut = (& $exe status 2>&1) | Out-String
        if ($LASTEXITCODE -eq 0 -and $statusOut -match "win-ci\.austin") {
            $statusOk = $true
            break
        }
    }
    $ErrorActionPreference = $prevEap
    if (-not $statusOk) {
        Write-Host "--- last status output ---"
        Write-Host $statusOut
        Write-Host "--- irohnet.log ---"
        if (Test-Path "$dataDir\irohnet.log") { Get-Content "$dataDir\irohnet.log" -Tail 80 }
        throw "SYSTEM Scheduled Task failed to come up and answer status:`n$statusOut"
    }
    Write-Host $statusOut

    Write-Host "=== 6. Stop task and verify join --force overwrites cleanly ==="
    Stop-ScheduledTask -TaskName "irohnet"
    Get-Process -Name "irohnet" -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Milliseconds 500

    $inv2 = Start-LocalInvite -Exe $exe -AdminKey $adminKey -BundlePath $bundleSigned `
        -PskFile $pskFile -DeviceName "win-ci2.austin" `
        -OutLog "$adminDir\inv2.out" -ErrLog "$adminDir\inv2.err"
    try {
        & $exe join --force --psk-file $pskFile $inv2.Uri
        if ($LASTEXITCODE -ne 0) { throw "join --force failed ($LASTEXITCODE)" }
        $inv2.Process.WaitForExit(15000) | Out-Null
    } finally {
        if (-not $inv2.Process.HasExited) { Stop-Process -Id $inv2.Process.Id -Force }
    }

    Write-Host "=== 7. Verify uninstall preserves data by default, and -Purge removes all ==="
    & powershell -ExecutionPolicy $execPolicy -File "$stage\deploy\windows\uninstall-windows.ps1"
    if ($LASTEXITCODE -ne 0) { throw "uninstall failed" }
    if (Test-Path $exe) { throw "uninstall did not remove $exe" }
    if (-not (Test-Path "$dataDir\node.toml")) { throw "uninstall without -Purge removed $dataDir\node.toml" }

    & powershell -ExecutionPolicy $execPolicy -File "$stage\deploy\windows\uninstall-windows.ps1" -Purge
    if ($LASTEXITCODE -ne 0) { throw "uninstall -Purge failed" }
    if (Test-Path $dataDir) { throw "uninstall -Purge did not remove $dataDir" }

    Write-Host "Windows E2E installer & join verification PASSED!"
} finally {
    & powershell -ExecutionPolicy Bypass -File "deploy\windows\uninstall-windows.ps1" -Purge 2>$null
    if ($RequireSigned) {
        & powershell -ExecutionPolicy Bypass -File "deploy\windows\trust-signing-cert.ps1" -Remove 2>$null
    }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
