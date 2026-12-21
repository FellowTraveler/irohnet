#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Install or remove the irohnet self-managed Authenticode code-signing certificates.
.DESCRIPTION
  Imports irohnet-codesign-root.cer into LocalMachine\Root and
  irohnet-codesign.cer into LocalMachine\TrustedPublisher so Windows verifies
  irohnet.exe and PowerShell helper scripts as Valid under RemoteSigned/AllSigned.
#>
param(
    [string]$RootCertPath = (Join-Path $PSScriptRoot "irohnet-codesign-root.cer"),
    [string]$PublisherCertPath = (Join-Path $PSScriptRoot "irohnet-codesign.cer"),
    [switch]$Remove
)

$ErrorActionPreference = "Stop"

foreach ($p in @($RootCertPath, $PublisherCertPath)) {
    if (-not (Test-Path $p)) {
        throw "Certificate file not found: $p"
    }
}

$rootFull = (Resolve-Path $RootCertPath).Path
$pubFull = (Resolve-Path $PublisherCertPath).Path
$rootCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($rootFull)
$pubCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pubFull)

if ($Remove) {
    foreach ($entry in @(
        @{ Store = "Cert:\LocalMachine\Root"; Cert = $rootCert },
        @{ Store = "Cert:\LocalMachine\TrustedPublisher"; Cert = $pubCert }
    )) {
        $target = Join-Path $entry.Store $entry.Cert.Thumbprint
        if (Test-Path $target) {
            Remove-Item -Path $target -Force
            Write-Host "Removed $($entry.Cert.Subject) ($($entry.Cert.Thumbprint)) from $($entry.Store)"
        } else {
            Write-Host "Not installed in $($entry.Store): $($entry.Cert.Thumbprint)"
        }
    }
    exit 0
}

Import-Certificate -FilePath $rootFull -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
Write-Host "Trusted Root CA: $($rootCert.Subject) ($($rootCert.Thumbprint))"

Import-Certificate -FilePath $pubFull -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
Write-Host "Trusted Publisher: $($pubCert.Subject) ($($pubCert.Thumbprint))"
