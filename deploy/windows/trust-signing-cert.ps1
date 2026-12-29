#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Install or remove the irohnet self-managed Authenticode code-signing certificates.
.DESCRIPTION
  Verifies the SHA-256 fingerprints of the bundled certificates, imports
  irohnet-codesign-root.cer into LocalMachine\Root with its Windows store
  Enhanced Key Usage strictly restricted to Code Signing (1.3.6.1.5.5.7.3.3),
  and imports irohnet-codesign.cer into LocalMachine\TrustedPublisher so
  Windows verifies irohnet.exe and PowerShell helper scripts as Valid under
  RemoteSigned/AllSigned without trusting the CA for TLS or other usages.
#>
param(
    [string]$RootCertPath = (Join-Path $PSScriptRoot "irohnet-codesign-root.cer"),
    [string]$PublisherCertPath = (Join-Path $PSScriptRoot "irohnet-codesign.cer"),
    [switch]$SkipHashCheck,
    [switch]$Remove
)

$ErrorActionPreference = "Stop"

$ExpectedRootSha256 = "1B8E3823D8F656FE0E46A53A5D69AB3A5A3E6F17A132EA9083539EC252D119CC"
$ExpectedPublisherSha256 = "954DB08997C3B7E2A494EACD87E5F4D7456ADA514C1E1D6CDEB240EE2D2EA2CC"
$CodeSigningOid = "1.3.6.1.5.5.7.3.3"

foreach ($p in @($RootCertPath, $PublisherCertPath)) {
    if (-not (Test-Path $p)) {
        throw "Certificate file not found: $p"
    }
}

$rootFull = (Resolve-Path $RootCertPath).Path
$pubFull = (Resolve-Path $PublisherCertPath).Path

if (-not $SkipHashCheck) {
    $actualRootHash = (Get-FileHash -Algorithm SHA256 -Path $rootFull).Hash.ToUpperInvariant()
    if ($actualRootHash -ne $ExpectedRootSha256) {
        throw "Root CA SHA-256 mismatch for ${rootFull}: expected $ExpectedRootSha256, got $actualRootHash"
    }
    $actualPubHash = (Get-FileHash -Algorithm SHA256 -Path $pubFull).Hash.ToUpperInvariant()
    if ($actualPubHash -ne $ExpectedPublisherSha256) {
        throw "Publisher cert SHA-256 mismatch for ${pubFull}: expected $ExpectedPublisherSha256, got $actualPubHash"
    }
}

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

if (-not ("IrohnetCertEku" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class IrohnetCertEku {
    private const uint CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG = 0x00000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct CERT_ENHKEY_USAGE {
        public uint cUsageIdentifier;
        public IntPtr rgpszUsageIdentifier;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertSetEnhancedKeyUsage(
        IntPtr pCertContext,
        ref CERT_ENHKEY_USAGE pUsage);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertGetEnhancedKeyUsage(
        IntPtr pCertContext,
        uint dwFlags,
        IntPtr pUsage,
        ref uint pcbUsage);

    public static void RestrictToOid(IntPtr certContext, string oid) {
        IntPtr oidPtr = Marshal.StringToHGlobalAnsi(oid);
        IntPtr arrPtr = Marshal.AllocHGlobal(IntPtr.Size);
        try {
            Marshal.WriteIntPtr(arrPtr, oidPtr);
            var usage = new CERT_ENHKEY_USAGE {
                cUsageIdentifier = 1,
                rgpszUsageIdentifier = arrPtr
            };
            if (!CertSetEnhancedKeyUsage(certContext, ref usage)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CertSetEnhancedKeyUsage failed");
            }
        } finally {
            Marshal.FreeHGlobal(arrPtr);
            Marshal.FreeHGlobal(oidPtr);
        }
    }

    public static string[] GetStorePropertyEkus(IntPtr certContext) {
        uint cb = 0;
        if (!CertGetEnhancedKeyUsage(certContext, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, IntPtr.Zero, ref cb)) {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CertGetEnhancedKeyUsage(size) failed");
        }
        if (cb == 0) {
            return new string[0];
        }
        IntPtr buf = Marshal.AllocHGlobal((int)cb);
        try {
            if (!CertGetEnhancedKeyUsage(certContext, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, buf, ref cb)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CertGetEnhancedKeyUsage(data) failed");
            }
            var usage = (CERT_ENHKEY_USAGE)Marshal.PtrToStructure(buf, typeof(CERT_ENHKEY_USAGE));
            var result = new string[usage.cUsageIdentifier];
            for (int i = 0; i < (int)usage.cUsageIdentifier; i++) {
                IntPtr strPtr = Marshal.ReadIntPtr(usage.rgpszUsageIdentifier, i * IntPtr.Size);
                result[i] = Marshal.PtrToStringAnsi(strPtr);
            }
            return result;
        } finally {
            Marshal.FreeHGlobal(buf);
        }
    }
}
"@
}

$rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
    [System.Security.Cryptography.X509Certificates.StoreName]::Root,
    [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
)
$rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try {
    $rootStore.Add($rootCert)
    $installed = $rootStore.Certificates.Find(
        [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
        $rootCert.Thumbprint,
        $false
    ) | Select-Object -First 1
    if (-not $installed) {
        throw "Failed to locate imported Root CA ($($rootCert.Thumbprint)) in LocalMachine\Root"
    }
    [IrohnetCertEku]::RestrictToOid($installed.Handle, $CodeSigningOid)
} finally {
    $rootStore.Close()
}

# Re-open read-only to confirm the store-persisted EKU restriction took effect.
$verifyStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
    [System.Security.Cryptography.X509Certificates.StoreName]::Root,
    [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
)
$verifyStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
try {
    $verified = $verifyStore.Certificates.Find(
        [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
        $rootCert.Thumbprint,
        $false
    ) | Select-Object -First 1
    if (-not $verified) {
        throw "Imported Root CA disappeared from LocalMachine\Root"
    }
    $ekus = [IrohnetCertEku]::GetStorePropertyEkus($verified.Handle)
    if ($ekus.Count -ne 1 -or $ekus[0] -ne $CodeSigningOid) {
        throw "Expected Root CA store EKU [$CodeSigningOid], got [$($ekus -join ', ')]"
    }
} finally {
    $verifyStore.Close()
}
Write-Host "Trusted Root CA (Code Signing EKU only): $($rootCert.Subject) ($($rootCert.Thumbprint))"

Import-Certificate -FilePath $pubFull -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
Write-Host "Trusted Publisher: $($pubCert.Subject) ($($pubCert.Thumbprint))"
