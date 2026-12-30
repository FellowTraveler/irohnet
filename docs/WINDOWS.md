# Windows Support Guide

`irohnet` compiles and runs natively on Windows (`x86_64-pc-windows-msvc`), using:

- **Wintun** (via EasyTier's built-in Windows TUN backend) for the virtual IPv4 adapter
- **Windows Named Pipes** (`\\.\pipe\irohnet-status`) for read-only `irohnet status` IPC (outbound-only pipe with a DACL restricted to `SYSTEM`, `Administrators`, and the creating user)
- **NTFS ACL hardening + `LockFileEx`** in `key_store_windows.rs` (strips inherited ACEs on newly generated `device.key`, grants access only to `SYSTEM`, `Administrators`, and the creating user, verifies owner token SID and NTFS DACLs on load, rejects symlinks/reparse points, and falls back to `device.pub` when `irohnet info` runs while the daemon holds the mandatory lock)
- **Windows NRPT** (Name Resolution Policy Table) for split-DNS (`*.<network_name>`) without touching global DNS

## 1. Quick Install from a Release Zip (PowerShell as Administrator)

Download `irohnet-<version>-x86_64-pc-windows-msvc.zip` from GitHub Releases. The release zip includes Authenticode-signed `irohnet.exe` and PowerShell scripts, the official WHQL-signed `wintun.dll`, and the public `irohnet` code-signing certificates (`deploy\windows\irohnet-codesign-root.cer` and `irohnet-codesign.cer`).

```powershell
# Strip Mark-of-the-Web before extracting:
Unblock-File .\irohnet-*-x86_64-pc-windows-msvc.zip
Expand-Archive .\irohnet-*-x86_64-pc-windows-msvc.zip -DestinationPath .\irohnet-release
cd .\irohnet-release\irohnet-*-x86_64-pc-windows-msvc

# Optional (one-time per Windows machine): trust irohnet's self-managed code-signing CA so
# Get-AuthenticodeSignature reports Valid and PowerShell runs signed scripts under RemoteSigned/AllSigned:
powershell -ExecutionPolicy Bypass -File .\deploy\windows\trust-signing-cert.ps1

# Install irohnet.exe + wintun.dll into C:\Program Files\irohnet, lock down C:\ProgramData\irohnet,
# and register a boot-time SYSTEM Scheduled Task (auto-restarts on failure, runs without login/UAC):
.\deploy\windows\install-windows.ps1
# (Or if you skipped trust-signing-cert.ps1: powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-windows.ps1)

# Join via invite link (writes device.key, bundle.signed, node.toml to C:\ProgramData\irohnet;
# prefer --psk-file or $env:IROHNET_INVITE_PSK over passing --psk on the command line):
irohnet.exe join --psk-file .\join.psk 'irohnet://invite/...'

# Start the background service immediately (starts automatically on every reboot after this):
Start-ScheduledTask -TaskName irohnet

# Verify live mesh status in Administrator PowerShell (open a new shell or use the full path if PATH hasn't refreshed):
& "C:\Program Files\irohnet\irohnet.exe" status
```

To manage the background service later:
```powershell
Get-ScheduledTask -TaskName irohnet
Stop-ScheduledTask -TaskName irohnet
Start-ScheduledTask -TaskName irohnet
Get-Content C:\ProgramData\irohnet\irohnet.log -Tail 50
```

Pass `-SkipTask` to `install-windows.ps1` if you only want foreground CLI usage (`irohnet.exe up --config C:\ProgramData\irohnet\node.toml`).

## 2. Self-Managed Authenticode Signing & SmartScreen / Defender Notes

Official Windows releases are SHA-256 Authenticode-signed (with RFC 3161 timestamps) by `irohnet`'s own 2-tier code-signing CA (`deploy/windows/irohnet-codesign-root.cer` + `irohnet-codesign.cer`), while bundled `wintun.dll` retains its upstream WireGuard/Microsoft WHQL signature:

- **Root CA (`CN=irohnet Release Root CA, O=irohnet`, offline key):**
  - SHA-1 thumbprint: `883B70DED192C2C82ECB3FDEBA74418D92A3C483`
  - SHA-256 fingerprint: `1B:8E:38:23:D8:F6:56:FE:0E:46:A5:3A:5D:69:AB:3A:5A:3E:6F:17:A1:32:EA:90:83:53:9E:C2:52:D1:19:CC`
- **Publisher cert (`CN=irohnet Code Signing, O=irohnet`):**
  - SHA-1 thumbprint: `3A2CBD9A0AE51B6C770D5F653F37492BCAE44F78`
  - SHA-256 fingerprint: `95:4D:B0:89:97:C3:B7:E2:A4:94:EA:CD:87:E5:F4:D7:45:6A:DA:51:4C:1E:1D:6C:DE:B2:40:EE:2D:2E:A2:CC`

Run `deploy\windows\trust-signing-cert.ps1` once per Windows machine (Administrator PowerShell) to install the Root CA into `LocalMachine\Root` and the Publisher cert into `LocalMachine\TrustedPublisher` (undo anytime with `trust-signing-cert.ps1 -Remove`). The script verifies the pinned SHA-256 certificate hashes above before importing and restricts the Root CA's Windows store enhanced key usage strictly to Code Signing (`1.3.6.1.5.5.7.3.3`) so Windows will never trust it for TLS/HTTPS or email. Once installed:
- `Get-AuthenticodeSignature "C:\Program Files\irohnet\irohnet.exe"` reports `Valid`.
- PowerShell runs `install-windows.ps1` and `uninstall-windows.ps1` cleanly under `RemoteSigned` and `AllSigned` with no bypass flag.
- Future leaf-cert rotations signed by the same offline Root CA are trusted automatically.

Because this is a self-managed CA rather than a commercial Microsoft-trusted CA:
- **Windows Defender SmartScreen popup (if not yet trusted / Mark-of-the-Web present):** run `Unblock-File` on the zip before extracting, or click **More info -> Run anyway**.
- **Windows Defender AV quarantine/block:** add an exclusion for the install folder in Administrator PowerShell:
  ```powershell
  Add-MpPreference -ExclusionPath "C:\Program Files\irohnet"
  ```
- **Windows 11 Smart App Control (enforced mode):** Microsoft restricts Smart App Control to Microsoft-rooted / major commercial CA chains and does not honor user-installed root CAs. On machines with Smart App Control enforced, either build locally on the Windows machine (section 3 below) or turn off Smart App Control in Windows Security.

## 3. Building from Source on Windows

Prerequisites:
- Rust toolchain (`rustup`, Rust 1.95+) with MSVC build tools (Visual Studio Build Tools with C++ workload)
- `protoc` (`choco install protoc` or `winget install Google.Protobuf`)

```powershell
cargo build --locked --release -p easytier-iroh --bin irohnet
cargo test --locked -p easytier-iroh

# Install the locally built binary + bundled wintun.dll and register the boot-time task:
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-windows.ps1
```

`install-windows.ps1` automatically picks up `target\release\irohnet.exe` and `easytier\third_party\x86_64\wintun.dll` when run from a repository checkout (or pass `-BinaryPath` and `-WintunDll` explicitly).

## 4. Split-DNS with Windows NRPT

Windows NRPT forwards DNS queries to port `53`. Because `irohnet` supports binding `dns_listen_addr` to the node's own local TUN IPv4, set:

```toml
# C:\ProgramData\irohnet\node.toml
dns_listen_addr = "<your-mesh-ipv4>:53"
```

Then add a scoped NRPT rule (Administrator PowerShell):

```powershell
Add-DnsClientNrptRule -Namespace ".corp" -NameServers "<your-mesh-ipv4>"
Resolve-DnsName server1.corp
```

To remove the NRPT rule later:

```powershell
Get-DnsClientNrptRule | Where-Object { $_.Namespace -eq ".corp" } | Remove-DnsClientNrptRule -Force
```

## 5. Uninstalling & Future Native Windows Service Notes

To stop and remove the Scheduled Task and `C:\Program Files\irohnet` (preserving `C:\ProgramData\irohnet` unless `-Purge` is passed):
```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\uninstall-windows.ps1
```

For a future native Windows Service Control Manager (SCM) integration (so `sc.exe start irohnet` / Services.msc control it directly without a Scheduled Task):
- Add a `#[cfg(windows)]` subcommand (`irohnet service run`) using the `windows-service` crate that invokes `cmd_up` inside `service_dispatcher::start` and wires `ServiceControl::Stop` / `Shutdown` into `up_cmd.rs`'s shutdown token.
- Package an MSI / WiX installer with automatic NRPT rule registration.
