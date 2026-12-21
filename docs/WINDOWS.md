# Windows Support Guide

`irohnet` compiles and runs natively on Windows (`x86_64-pc-windows-msvc`), using:

- **Wintun** (via EasyTier's built-in Windows TUN backend) for the virtual IPv4 adapter
- **Windows Named Pipes** (`\\.\pipe\irohnet-status`) for read-only `irohnet status` IPC
- **NTFS ACL hardening + `LockFileEx`** in `key_store_windows.rs` (strips inherited ACEs on newly generated `device.key`, grants access only to `SYSTEM`, `Administrators`, and the creating user, rejects symlinks/reparse points, and falls back to `device.pub` when `irohnet info` runs while the daemon holds the mandatory lock)
- **Windows NRPT** (Name Resolution Policy Table) for split-DNS (`*.<network_name>`) without touching global DNS

## 1. Quick Install from a Release Zip (PowerShell as Administrator)

Download `irohnet-<version>-x86_64-pc-windows-msvc.zip` from GitHub Releases. The release zip includes `irohnet.exe`, the official WHQL-signed `wintun.dll`, and `deploy\windows\install-windows.ps1`.

```powershell
# Strip Mark-of-the-Web before extracting so Windows doesn't flag the downloaded files:
Unblock-File .\irohnet-*-x86_64-pc-windows-msvc.zip
Expand-Archive .\irohnet-*-x86_64-pc-windows-msvc.zip -DestinationPath .\irohnet-release
cd .\irohnet-release\irohnet-*-x86_64-pc-windows-msvc

# Install irohnet.exe + wintun.dll into C:\Program Files\irohnet, lock down C:\ProgramData\irohnet,
# and register a boot-time SYSTEM Scheduled Task (auto-restarts on failure, runs without login/UAC):
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-windows.ps1

# Join via invite link (writes device.key, bundle.signed, node.toml to C:\ProgramData\irohnet):
irohnet.exe join --psk "$env:JOIN_PSK" 'irohnet://invite/...'

# Start the background service immediately (starts automatically on every reboot after this):
Start-ScheduledTask -TaskName irohnet

# Verify live mesh status (open a new PowerShell or use the full path if PATH hasn't refreshed):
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

## 2. Code Signing & SmartScreen / Defender Notes

Official Windows releases support Authenticode signing via SignPath Foundation (free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/); see [Code Signing Policy](../SECURITY.md#7-code-signing-policy)).

For local source builds or pre-signing releases where `irohnet.exe` / `install-windows.ps1` are unsigned, Windows may block downloaded files on first run:

- **PowerShell refuses to run `install-windows.ps1`:** run `Unblock-File` on the zip before extracting and invoke with `powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-windows.ps1`.
- **Windows Defender SmartScreen popup:** click **More info → Run anyway** (or run `Unblock-File "C:\Program Files\irohnet\irohnet.exe"`).
- **Windows Defender AV quarantine/block:** add an exclusion for the install folder in Administrator PowerShell:
  ```powershell
  Add-MpPreference -ExclusionPath "C:\Program Files\irohnet"
  ```
- **Windows 11 Smart App Control (hard block with no "Run anyway"):** Smart App Control blocks unsigned executables downloaded from the internet. Until releases are Authenticode-signed, either build locally on the Windows machine (section 3 below) or disable Smart App Control in Windows Security.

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
- Wire Authenticode code signing (Azure Trusted Signing or SignPath Foundation) into `.github/workflows/irohnet-release.yml`, and package an MSI / WiX installer with automatic NRPT rule registration.
