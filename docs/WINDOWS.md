# Windows Support Guide

`irohnet` compiles and runs natively on Windows (`x86_64-pc-windows-msvc`), using:

- **Wintun** (via EasyTier's built-in Windows TUN backend) for the virtual IPv4 adapter
- **Windows Named Pipes** (`\\.\pipe\irohnet-status`) for read-only `irohnet status` IPC
- **NTFS ACL hardening + `LockFileEx`** in `key_store_windows.rs` (strips inherited ACEs on newly generated `device.key`, grants access only to `SYSTEM`, `Administrators`, and the creating user, rejects symlinks/reparse points, and falls back to `device.pub` when `irohnet info` runs while the daemon holds the mandatory lock)
- **Windows NRPT** (Name Resolution Policy Table) for split-DNS (`*.<network_name>`) without touching global DNS

## 1. Building on Windows

Prerequisites:
- Rust toolchain (`rustup`, Rust 1.95+) with MSVC build tools (Visual Studio Build Tools with C++ workload)
- `protoc` (`choco install protoc` or `winget install Google.Protobuf`)

```powershell
cargo build --locked --release -p easytier-iroh --bin irohnet
cargo test --locked -p easytier-iroh
```

The release binary is produced at `target\release\irohnet.exe`.

## 2. Wintun driver DLL

Place the matching `wintun.dll` (from [wintun.net](https://www.wintun.net/), `amd64` for x86_64) in the same directory as `irohnet.exe` (`C:\Program Files\irohnet\wintun.dll`).

## 3. Installing and joining a mesh (PowerShell as Administrator)

```powershell
# Install binary and create C:\ProgramData\irohnet with restricted ACLs:
.\deploy\windows\install-windows.ps1 -BinaryPath .\target\release\irohnet.exe -WintunDll .\wintun.dll

# Join via invite link (writes device.key, bundle.signed, node.toml to C:\ProgramData\irohnet):
irohnet.exe join --psk "$env:JOIN_PSK" 'irohnet://invite/...'

# Test in the foreground first:
irohnet.exe up --config C:\ProgramData\irohnet\node.toml

# Query live status from another PowerShell window:
irohnet.exe status
```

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

## 5. Background execution & future Windows Service SCM notes

`deploy\windows\install-windows.ps1` registers a `SYSTEM` Scheduled Task (`irohnet`) that starts at boot and restarts on failure — zero external wrapper dependencies.

For a native Windows Service Control Manager (SCM) integration (so `sc.exe start irohnet` / Services.msc control it directly without a wrapper):
- Add a `#[cfg(windows)]` subcommand (`irohnet service run`) using the `windows-service` crate that invokes `cmd_up` inside `service_dispatcher::start` and wires `ServiceControl::Stop` / `Shutdown` into `up_cmd.rs`'s shutdown token.
- Add a Windows MSI / WiX or Inno Setup bundle packaging `irohnet.exe` + signed `wintun.dll` + automatic NRPT rule registration.
