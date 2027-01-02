# Operations & Packaging Guide (M7)

## 1. Building binaries

```sh
# Apple Silicon macOS (native):
cargo build --release -p easytier-iroh --bin irohnet

# Intel macOS (cross-compile from Apple Silicon):
rustup target add x86_64-apple-darwin
cargo build --release --target x86_64-apple-darwin -p easytier-iroh --bin irohnet

# Linux:
cargo build --release -p easytier-iroh --bin irohnet

# Windows (see docs/WINDOWS.md for Wintun + NRPT setup):
cargo build --release -p easytier-iroh --bin irohnet
```

## 2. Installing on macOS (LaunchDaemon + log rotation + `meshctl`)

```sh
sudo IROHNET_BIN=./target/release/irohnet ./deploy/macos/install-macos.sh
# Add --install-resolver to also create /etc/resolver/mesh (127.0.0.1:10053).
```

This installs:
- `/usr/local/bin/irohnet` and symlink `/usr/local/bin/meshctl -> irohnet`
- `/etc/irohnet` (`0750 root:admin`) with `/etc/irohnet/device.key` (`0600`) and `/etc/irohnet/device.pub` (`0644`) — preserved if already present
- `/etc/irohnet/node.toml` (template; never overwrites an existing file)
- `/Library/LaunchDaemons/com.irohnet.daemon.plist` (rotates `/var/log/irohnet/irohnet.log` in-process via `--log-file`, `0640 root:admin`)

Edit `/etc/irohnet/node.toml`, copy `bundle.signed` to `/etc/irohnet/bundle.signed`, then start:

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/com.irohnet.daemon.plist
```

### Live status (non-root, D11 compliant)

```sh
meshctl status
# or JSON output:
meshctl status --json
```

`status` queries the daemon's read-only Unix socket (`/var/run/irohnet.sock`, `0660 root:admin`, accessible to local `admin` users without `sudo`) without touching `device.key` or binding an iroh endpoint.

### Uninstalling on macOS

```sh
sudo ./deploy/macos/uninstall-macos.sh           # keeps /etc/irohnet keys & config
sudo ./deploy/macos/uninstall-macos.sh --purge   # removes everything
```

## 2b. Linux installation (Fedora RPM or systemd tarball)

### Fedora 44 / 45 RPM (single-step install & upgrade)

Download and install directly from the [GitHub Releases](https://github.com/FellowTraveler/irohnet/releases) page:

```sh
sudo dnf install -y "https://github.com/FellowTraveler/irohnet/releases/download/irohnet-v0.1.7/irohnet-0.1.7-1.$(uname -m).rpm"
```

The RPM installs `/usr/bin/irohnet` (plus `/usr/bin/meshctl` symlink), `/usr/lib/systemd/system/irohnet.service`, `/usr/lib/systemd/system/irohnet@.service`, `/usr/lib/sysusers.d/irohnet.conf` (creating system user `irohnet` with home `/var/lib/irohnet`), `/etc/irohnet` (`0750 root:irohnet`), and `/var/lib/irohnet` (`0750 irohnet:irohnet`). Subsequent RPM upgrades restart running `irohnet` / `irohnet@*` services automatically.

### Cutting a new official release

Versions follow SemVer in `easytier-iroh/Cargo.toml` and use `irohnet-v<X.Y.Z>` git tags (keeping upstream EasyTier `v2.x.y` tags separate). Pushing a matching tag runs `.github/workflows/irohnet-release.yml`, builds and verifies RPMs on both `fedora:44` and `fedora:45`, builds macOS `.pkg` + `.tar.gz`, Linux `.tar.gz`, and Authenticode-signed Windows `.zip` (signed in an isolated job with RFC 3161 timestamps and real `AllSigned` E2E verification on `windows-latest`), and publishes the GitHub Release with `SHA256SUMS.txt` and SLSA build provenance attestations (`gh attestation verify <asset> --owner FellowTraveler`):

```sh
# After bumping version in easytier-iroh/Cargo.toml and committing on main:
git tag -a irohnet-v0.1.7 -m "irohnet 0.1.7"
git push origin irohnet-v0.1.7
```

### Manual Linux systemd install (from source or tarball)

```sh
cargo build --release -p easytier-iroh --bin irohnet
sudo IROHNET_BIN=target/release/irohnet ./deploy/linux/install-linux.sh

# Turnkey system join: creates the `irohnet` system user (home /var/lib/irohnet) if missing,
# places bundle.signed in the service home dir, keeps /etc/irohnet read-only (0440 key),
# and configures all ownership and permissions automatically:
sudo irohnet join --psk-file /path/to/join.psk --system irohnet 'irohnet://invite/...'
sudo systemctl enable --now irohnet
# Run with sudo, or add your user to the `irohnet` group (/run/irohnet/status.sock is 0660 irohnet:irohnet):
sudo meshctl status
```

To remove the Linux service and binary (preserving `/etc/irohnet` unless `--purge` is passed):

```sh
sudo ./deploy/linux/uninstall-linux.sh
```

### Multiple simultaneous networks on Linux (`irohnet@.service`)

`install-linux.sh` also installs a systemd template unit (`irohnet@.service`) so one host can join multiple independent meshes (for example `work`, `home`, `family`) at the same time:

1. Give each mesh a **non-overlapping `subnet`** in its `bundle.toml` (e.g. `10.77.0.0/16`, `10.78.0.0/16`, `10.79.0.0/16`).
2. Join each network with `--system <user> --multi <name>` (places config in `/etc/irohnet/<name>`, mutable `bundle.signed` in `<service_home>/<name>`, and `status_socket_path` in `/run/irohnet/<name>/status.sock` with hardened permissions):
   ```sh
   sudo irohnet join --psk-file ./work.psk --system irohnet --multi work 'irohnet://invite/...'
   sudo irohnet join --psk-file ./home.psk --system irohnet --multi home 'irohnet://invite/...'
   ```
3. Give each mesh a distinct `dns_listen_addr` (for example `127.0.0.1:10053` and `127.0.0.1:10054`) and add an interface-independent `/etc/systemd/dns-delegate.d/irohnet-<name>.dns-delegate` drop-in per mesh (see [docs/DNS.md](DNS.md)). On Linux and Windows, `irohnet join` defaults `dev_name` to `irohnet` (or `iroh-<name>` with `--multi <name>`); pass `--dev-name <ifname>` to override.
4. Start each instance:
   ```sh
   sudo systemctl enable --now irohnet@work irohnet@home
   sudo meshctl status --socket /run/irohnet/work/status.sock
   sudo meshctl status --socket /run/irohnet/home/status.sock
   ```

### Multiple device keys / identities in one process (`extra_key_paths`)

When one server hosts multiple services (for example file storage, database, and internal web apps) and you want each service to have its own cryptographic `device.key`, virtual IPv4, DNS name, and policy tags so you can migrate any service to another host later without re-addressing clients:

```toml
# /etc/irohnet/node.toml
key_path = "/etc/irohnet/host.key"
extra_key_paths = [
    "/etc/irohnet/files.key",
    "/etc/irohnet/db.key",
    "/etc/irohnet/wiki.key",
]
dev_name = "iroh0"   # optional on Linux/Windows (defaults to "iroh0"); required on macOS (e.g. "utun9")
admin_pubkey = "..."
bundle_path = "/var/lib/irohnet/bundle.signed"
```

All co-hosted keys share **one OS TUN interface** (assigning each identity's IPv4 to `iroh0` and dispatching outbound packets by source IP with zero routing-table conflicts), **one `BundleStore`**, **one DNS responder**, and **one `irohnet status` IPC socket**. Enroll each key into the signed bundle (`irohnet init --key ...` or `irohnet join`) and assign each service its own DNS name and tags; to migrate a service later, simply move its `.key` file to the new host.

### LAN direct discovery when internet is down (`mdns`)

`node.toml` supports `mdns = "listen"` (default), `"advertise"`, or `"off"`:
- **`"listen"` (default, ideal for laptops):** listens for LAN peers advertising over `_irohnet._udp.local` without broadcasting this device's own presence or IP addresses.
- **`"advertise"` (ideal for home/office servers):** publishes only direct non-excluded LAN UDP addresses (never private relay URLs or virtual TUN/VPN subnets) so LAN clients mount NFS/SSH directly at LAN speed even when the upstream internet connection is down.
- **`"off"`:** disables mDNS sockets completely (automatically enforced when `relay_only = true`).

## 3. Enrolling a new device via invite link / QR code

On your offline admin machine (where `admin.key` and `bundle.toml` or `bundle.signed` live):

```sh
# Interactive single-use invite (10m default timeout):
irohnet invite \
  --admin-key ~/.config/irohnet-admin/admin.key \
  --bundle ~/.config/irohnet-admin/bundle.signed \
  --name laptop-1 \
  --tag workstations
# Passing a signed bundle to --bundle / --bundle-toml updates it in-place when writable.
# Add --invert-qr on dark terminals, --no-qr for link-only, --timeout 2h,
# --ip 10.77.0.x, or --push-bundle /var/lib/irohnet/bundle.signed.

# Unattended batch invite with out-of-band PSK (>= 12 chars; defaults to 24h timeout; PSK is never in URI/QR):
irohnet invite \
  --admin-key ~/.config/irohnet-admin/admin.key \
  --bundle /var/lib/irohnet/work/bundle.signed \
  --psk-file ~/.config/irohnet-admin/join.psk \
  --max-uses 10 \
  --tag servers
```
(If `admin.key` is passphrase-encrypted, `irohnet invite` prompts once at startup — or reads `--passphrase-file` / `IROHNET_ADMIN_KEY_PASSPHRASE`.)

On the new device, scan the QR code or paste the printed link:

```sh
sudo irohnet join 'irohnet://invite/...'
# Or for PSK batch enrollment (use --psk-file or IROHNET_INVITE_PSK to keep secrets out of ps):
printf '%s\n' 'irohnet://invite/...' | IROHNET_INVITE_PSK="$JOIN_PSK" sudo -E irohnet join -
```

`irohnet join` generates (or reuses) `/etc/irohnet/device.key` (`0600`), proves key ownership via QUIC TLS 1.3 to the ephemeral inviter endpoint, verifies the newly signed bundle against the pinned `admin_pubkey`, and writes `bundle.signed` and `node.toml` (omitting `dns_tld` when it matches `network_name` in `bundle.signed`, so `node.toml` inherits `network_name` automatically).

- **Parallel-safe invites & anti-equivocation:** Multiple concurrent `irohnet invite` sessions targeting the same bundle serialize via `<bundle>.enroll.lock`, and `bundle sign` / `invite` share `<admin_key>.sign.lock` and `<admin_key>.serial` to prevent signing conflicting bundles at the same serial. Committed bundles are written before sending and re-delivered verbatim if a client retries after a disconnect.
- **Zero-touch self-bootstrap:** When the newly enrolled device starts, you do **not** need to copy `bundle.signed` onto an existing mesh node. The new node connects on `irohnet/bundle/1` and presents its admin-signed newer bundle provisionally; the receiving peer verifies the Ed25519 admin signature, strictly newer serial, and caller membership before sending any reply, admitting the peer, and gossiping the bundle across the mesh.

### Scalable peering & lazy tunneling (`node.toml`)

By default, nodes only maintain EasyTier tunnels to peers permitted by the active policy (unrelated peers appear as `policy-isolated` in `irohnet status`), gossip bundles over a dynamic binary-trie Kademlia $O(\log N)$ overlay, keep all actively communicating data tunnels open without cap, and switch automatically to on-demand lazy dialing once policy-permitted peers exceed `max_inactive_tunnels` (bounding only inactive/overhead-only standby tunnels):

```toml
# "auto" (default: eager up to max_inactive_tunnels, lazy above), "eager", or "lazy"
tunnel_mode = "auto"
max_inactive_tunnels = 32
idle_tunnel_timeout_secs = 300
```

## 4. Admin key encryption & rotating membership, policy, or revoking a device

### Passphrase-protecting `admin.key`

Encrypt `admin.key` at rest (Argon2id + XChaCha20-Poly1305) when creating it or migrate an existing plaintext `admin.key` in place (same `admin_pubkey`, no mesh disruption):

```sh
# New encrypted admin key (prompts for passphrase, >= 12 bytes):
irohnet bundle keygen --out admin.key --encrypt

# Encrypt an existing raw admin.key in place:
irohnet bundle encrypt-key --admin-key admin.key
```

`bundle sign` and `invite` detect encrypted keys automatically and prompt on a TTY, or accept `--passphrase-file <path>` / `IROHNET_ADMIN_KEY_PASSPHRASE` for non-interactive use.

### Updating or revoking a device

1. On your offline admin machine, edit `bundle.toml` and **increment `serial`** (optionally set `expires_at = <unix_timestamp>` to bound bundle validity).
2. Sign offline:
   ```sh
   irohnet bundle sign --admin-key admin.key --in bundle.toml --out bundle.signed
   ```
3. Atomically copy `bundle.signed` onto **any one online node** (`/etc/irohnet/bundle.signed.new` → `mv` to `/etc/irohnet/bundle.signed`).
4. That node reloads within 1.5 s, updates its allowlist/guard/DNS/connections, and gossips the signed bundle to all remaining peers over `irohnet/bundle/1`. Removed peers are disconnected immediately (`CODE_PEER_REVOKED = 0x1003`).

## 5. Upstream EasyTier sync

```sh
./scripts/upstream-sync.sh v2.7.2                   # dry-run overlap report
./scripts/upstream-sync.sh v2.7.2 --create-branch   # start an integration branch
```

## 6. Manual two-Mac acceptance & benchmark checklist

Once installed on both Apple Silicon and Intel Macs (Tailscale running side by side):
- [ ] `meshctl status` shows `signed-bundle`, expected `serial`, `path="direct"` (or `relayed`), and `0` unexpected guard drops.
- [ ] `dscacheutil -q host -a name <peer>.mesh` resolves `<peer>.mesh` → `10.77.0.x` while `*.ts.net` continues resolving via Tailscale.
- [ ] `ping -D -s 1092 <peer>.mesh` passes (MTU 1120 DF: 1092 payload + 20 IP + 8 ICMP = 1120 B).
- [ ] `ssh <peer>.mesh`, macOS Screen Sharing (`open vnc://<peer>.mesh`), and a local web service all succeed on allowed ports; a non-allowed port is blocked by `MeshGuard`.
- [ ] Sleep/wake and Wi-Fi ↔ cellular hotspot roaming recover automatically.
- [ ] Throughput & latency comparison (`iperf3` / `ping`) vs Tailscale on the same link.
