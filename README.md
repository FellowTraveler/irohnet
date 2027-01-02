# irohnet

![irohnet — Your network. Your keys. Your rules. Private zero-trust mesh VPN over iroh QUIC & EasyTier.](docs/images/irohnet-banner.jpg)

[English](README.md) | [简体中文](README_CN.md)

**Tailscale-style NAT traversal and one-command onboarding — with zero cloud accounts and zero online control server.**

A private, deny-by-default mesh VPN for macOS, Linux, and Windows where your
entire control plane is an offline-signed file gossiped peer-to-peer over
post-quantum QUIC. Built by pairing
[EasyTier](https://github.com/EasyTier/EasyTier) (`v2.7.2`) for
TUN/utun/Wintun, routing, and userspace proxying with
[iroh](https://github.com/n0-computer/iroh) (`v1.7.0`, enforced hybrid
`X25519MLKEM768` post-quantum key exchange on peer & enrollment handshakes) and
an admin-signed trust boundary.

## What Problem Does irohnet Solve?

Mainstream mesh VPNs force a three-way tradeoff:

- **Tailscale / ZeroTier** give you effortless NAT traversal and onboarding,
  *but* rely on a third-party cloud control plane and vendor accounts.
- **Headscale / NetBird** remove the vendor cloud, *but* replace it with a live
  online control server and database you have to run, patch, and defend — if
  that server is compromised, an attacker controls your mesh.
- **Plain WireGuard / Nebula** avoid a live control server, *but* plain
  WireGuard has no NAT traversal, no dynamic invites, and manual config
  distribution; Nebula still requires static-IP lighthouses and manual
  certificate/blocklist distribution.

**`irohnet` eliminates the online control server without giving up modern mesh UX.**
You keep one Ed25519 admin key completely offline. Membership, static mesh IPs,
firewall rules, subnet routes, and exit nodes live in a single signed
`bundle.signed` file. New machines join with a one-time QR code, link, or PSK
(`irohnet invite` / `irohnet join`), gossip signed updates and revocations
peer-to-peer, and punch directly through NAT/CGNAT over QUIC (falling back to
your own tiny stateless relay when direct UDP is blocked). Even a fully
compromised relay server cannot add a peer, forge a route, or decrypt traffic.

| Capability | Tailscale | Headscale | Plain WireGuard | Nebula | **irohnet** |
|---|---|---|---|---|---|
| **No third-party cloud / accounts** | No | Yes | Yes | Yes | **Yes** |
| **No always-on control server / DB** | No | No | Yes | Lighthouses | **Yes (offline-signed file + P2P gossip)** |
| **Works across double-NAT / CGNAT** | Yes (DERP) | Yes (DERP) | Manual port-forward | Hole-punch + relay hosts | **Yes (QUIC hole-punch + stateless relay)** |
| **One-step QR / link device onboarding** | Yes (SSO) | CLI + login | No (manual keys/IPs) | No (manual certs) | **Yes (`irohnet invite` / `join`)** |
| **Live peer revocation without SSHing everywhere** | Yes | Yes | No | Manual blocklist push | **Yes (P2P gossip + immediate QUIC close)** |
| **Compromised server cannot add peers or decrypt** | Yes (with Tailnet Lock) | No (control server can add peers) | N/A | Yes | **Yes (offline admin Ed25519 key)** |
| **Post-quantum key exchange** | Yes (v1.106+ on both peers) | Yes (0.29.8+, v1.106+ clients) | Manual PSK only | No | **Enforced (`X25519MLKEM768`)** |

*If you want managed SSO/OAuth and don't mind a cloud or online control server,
Tailscale or Headscale is a great fit. Pick `irohnet` when you want zero
accounts, zero online control plane to defend, offline cryptographic authority,
and self-hosted NAT traversal.*

## Key Capabilities

- **Deny-by-default identity & policy:** Every device is identified by an
  Ed25519 iroh endpoint key (`0600` or root-owned group-readonly `0640`/`0440`).
  Membership, static virtual IPv4 addresses, port policy, subnet routes, and
  exit-node grants live in a single offline-admin-signed bundle with persisted
  monotonic serial anti-rollback.
- **Fail-closed mesh guard:** EasyTier's peer layer is not used as a trust
  boundary. `MeshGuard` inside `easytier-iroh` enforces WireGuard-style
  cryptokey routing (source/destination IP bound to the proven remote Ed25519
  key), packet-type allowlisting, fragment rejection, deny-by-default port
  policy with bounded stateful reply tracking, and immediate live peer
  revocation (`irohnet/bundle/1` gossip + QUIC close `0x1003`).
- **Scales beyond small meshes:**
  - *Policy-scoped peering:* Nodes only maintain data-plane tunnels to peers
    permitted by the active policy (hot-reloaded live on bundle updates;
    unrelated nodes stay `policy-isolated`).
  - *On-demand lazy dialing + inactive-tunnel cap:* Active tunnels carrying real
    data traffic are never capped or evicted. Above `max_inactive_tunnels` (or
    in `tunnel_mode = "lazy"`), tunnels dial on the first packet, replay the
    initial burst cleanly, bound only inactive (control-overhead-only / idle)
    standby tunnels via a 4-generation/4-tier MGLRU pool, and reap idle tunnels
    (`0x1006`).
  - *Dynamic binary-trie Kademlia gossip:* Bundle updates propagate in
    $O(\log N)$ connections with bucket width auto-scaled from known network
    size, backoff-aware failover, and random anti-entropy peers.
- **Zero-touch enrollment & self-bootstrap:** One-time QR/link invites and
  unattended PSK batch invites (`irohnet invite` / `irohnet join`) serialize
  parallel sessions via cross-process file locks. Newly enrolled devices
  self-introduce over `irohnet/bundle/1` by presenting their admin-signed
  newer bundle to any existing peer (hardened with an isolated 4-slot pool,
  3 s timeout, token bucket, 60 s negative cooldown, and zero information leak
  before signature/serial/membership verification) — no manual copying of
  `bundle.signed` onto existing nodes.
- **Private NAT traversal, relay & LAN mDNS:** Uses `iroh` `presets::Minimal` —
  zero n0 DNS/pkarr discovery and zero default public relays. Direct UDP hole
  punching works across NAT/CGNAT, with LAN mDNS (`listen` by default,
  `advertise` for LAN servers, `off` to disable; forced `off` under
  `relay_only`) and a self-hosted `iroh-relay 1.7.0` fallback enforcing
  `iroh-relay-v3`, `[access] allowlist`, optional bearer auth, and live
  reconnect when relays are rotated or removed.
- **Multi-mesh, multi-identity & Tailscale coexistence:** Runs cleanly
  alongside Tailscale (default `10.77.0.0/16`, excludes `100.64.0.0/10`) and
  multiple simultaneous meshes (`irohnet@.service` on Linux, separate
  LaunchDaemons on macOS, or `extra_key_paths` multi-identity co-hosting over a
  single TUN). Keeps `/etc` read-only at runtime on Linux via `StateDirectory`,
  and serves authoritative DNS for dotted hierarchical hostnames on loopback or
  the node's virtual TUN IP (defaulting `dns_tld` to `network_name`).

## Architecture

### Overview Video (turn sound on)

https://github.com/user-attachments/assets/7c702b4d-3420-4cc7-b54a-97275bb03057

![irohnet Network Topology & Zero-Trust Architecture: offline Ed25519 control plane, one-time QR enrollment, peer-to-peer bundle gossip, encrypted QUIC underlay, authorized subnet/exit routing, and fail-closed MeshGuard.](docs/images/irohnet-architecture.jpg)

### Interactive Animated Field Guide

![18-second animated preview of the 14-chapter irohnet field guide](docs/animation/irohnet-readme-preview.gif)

[Interactive 14-chapter walkthrough (download & open in browser)](docs/animation/irohnet-walkthrough.html) · [14-chapter animated SVG](docs/animation/irohnet-explainer.svg) · [4-act overview SVG](docs/images/irohnet-overview.svg) · [Chapter contact sheet](docs/animation/irohnet-chapter-contact-sheet.png) · [Transcript](docs/animation/CHAPTERS.md) · [Quick-start reference](docs/animation/SETUP-REFERENCE.md)

### How Public Keys and Virtual IPs Work Together

`irohnet` uses **public keys on the wire** and **virtual private IPs inside the tunnel**:

- **Between devices (underlay):** `irohnet` connects strictly by each device's
  Ed25519 public key (`iroh://<endpoint_id>`). You never configure real Wi-Fi,
  home, or cellular IP addresses — iroh handles NAT hole-punching and relay
  fallback using only the public key.
- **Inside the tunnel (overlay):** Regular apps (`ssh`, Finder Screen Sharing,
  browsers, `ping`) only speak IP, not iroh keys. The signed bundle gives each
  device a stable **virtual** IPv4 in `10.77.0.0/16` (just like Tailscale's
  `100.x.y.z` addresses) plus a `<name>.mesh` DNS name, and `MeshGuard`
  cryptographically pins each virtual IP to its owner's Ed25519 key:

```text
ssh mac-intel.mesh
  -> local mesh DNS resolves mac-intel.mesh -> virtual IP 10.77.0.2
  -> OS sends packet into utun/tun0 (10.77.0.0/16)
  -> irohnet maps 10.77.0.2 -> mac-intel's Ed25519 public key (signed bundle)
  -> iroh delivers it over encrypted QUIC to that public key (direct or relayed)
  -> mac-intel's MeshGuard verifies the sender's Ed25519 key owns the source IP
```

### Components

- **`easytier-core` / `easytier` (minimal upstream seam):** Generic
  `NativeExternalTransport` listener/connector seam, `AllowedTunnelTypes`
  admission gate (`["iroh"]` in mesh mode), shared-subnet TUN support for
  co-hosted identities, and pending-admission protection against idle peer
  reaping. Upstream EasyTier behavior is unchanged when no external transport
  is registered.
- **`easytier-iroh/` (new workspace crate & `irohnet` binary):**
  - `key_store` / `key_encrypt` — `0600` (and Linux root-owned `0640`/`0440`)
    device/admin Ed25519 keys with `fstat`/NTFS-DACL checks, optional
    Argon2id + XChaCha20-Poly1305 passphrase encryption for `admin.key`, and
    exclusive daemon lock.
  - `endpoint` / `path_selector` / `admission` / `mdns` — `presets::Minimal`
    iroh endpoint, `MeshPathSelector` (prevents TUN-in-TUN loops and Tailscale
    piggybacking), optional LAN mDNS, bearer-authenticated relays, and
    `EndpointHooks` peer allowlist with provisional `irohnet/bundle/1` gate.
  - `framing` / `tunnel` / `listener` / `connector` — EasyTier `Tunnel` over
    iroh QUIC datagrams with lazy unidirectional stream fallback for packets
    above path `max_datagram_size()`.
  - `bundle` / `bundle_store` / `bundle_sync` / `mglru` / `registry` — strict
    Ed25519 signed bundles, `.serial` anti-rollback persistence, dynamic
    binary-trie Kademlia $O(\log N)$ gossip, hardened provisional
    self-introduction, policy-scoped dial hot-reload, on-demand lazy dialing
    with adaptive MGLRU peer eviction, and live connection revocation.
  - `policy` / `conntrack` / `packet_parse` / `guard` — deny-by-default
    evaluator, bounded reply tracker, strict IPv4/L4 parser, and per-tunnel
    fail-closed guard.
  - `dns` / `status` — signed-bundle authoritative UDP + TCP DNS responder
    supporting dotted hierarchical names (`A`/`AAAA`/`PTR`, loopback or TUN-IP
    bind), conditional subdomain & reverse-zone delegation (`[[dns.delegations]]`
    with UDP/TCP forwarding and RFC 2136 updates), and read-only status IPC
    (Unix domain socket / Windows Named Pipe).
  - `invite` — one-time QR/link & PSK batch enrollment over ephemeral
    `irohnet/enroll/1` QUIC sessions with cross-process file locking and
    turnkey Linux `--system` / `--multi` installers.

See [docs/ARCHITECTURE-NOTES.md](docs/ARCHITECTURE-NOTES.md) and
[SECURITY.md](SECURITY.md) for the full design, call graphs, and threat model.

## Quick Start

### Install from GitHub Releases (Fedora 44/45 RPM, macOS `.pkg`, Linux, Windows)

Prebuilt releases are published under `irohnet-v<X.Y.Z>` tags on the
[GitHub Releases](https://github.com/FellowTraveler/irohnet/releases) page
(Fedora 44/45-verified RPMs for `x86_64` and `aarch64`, macOS `.pkg` installers
for Apple Silicon and Intel, Linux/macOS tarballs, self-contained Windows zip
with `wintun.dll`, `SHA256SUMS.txt`, and SLSA build provenance attestations).

**Fedora 44/45 (or other recent RPM distros)** — install or upgrade in one step
(places `/usr/bin/irohnet`, `/usr/bin/meshctl`, `/usr/lib/systemd/system/irohnet{,@}.service`,
and the `irohnet` system account via `sysusers.d`):

```sh
sudo dnf install -y "https://github.com/FellowTraveler/irohnet/releases/download/irohnet-v0.1.7/irohnet-0.1.7-1.$(uname -m).rpm"
```

Bootstrap a new Linux server in 3 commands (with a PSK batch invite):

```sh
sudo dnf install -y "https://github.com/FellowTraveler/irohnet/releases/download/irohnet-v0.1.7/irohnet-0.1.7-1.$(uname -m).rpm"
printf '%s\n' "$INVITE_URI" | sudo irohnet join --system irohnet --psk-file "$PSK_FILE" -
sudo systemctl enable --now irohnet
```

**macOS (`.pkg` installer)** — installs `/usr/local/bin/irohnet`, `/usr/local/bin/meshctl`,
`/Library/LaunchDaemons/com.irohnet.daemon.plist`, and restarts the daemon on upgrades:

```sh
ARCH=$(uname -m | sed 's/arm64/aarch64/')
curl -fsSLO "https://github.com/FellowTraveler/irohnet/releases/download/irohnet-v0.1.7/irohnet-0.1.7-${ARCH}-apple-darwin.pkg"
sudo installer -pkg "irohnet-0.1.7-${ARCH}-apple-darwin.pkg" -target /
```

**Windows** — download `irohnet-0.1.7-x86_64-pc-windows-msvc.zip` (includes Authenticode-signed
`irohnet.exe` and PowerShell scripts, WHQL-signed `wintun.dll`, `deploy\windows\trust-signing-cert.ps1`,
and `deploy\windows\install-windows.ps1` with a boot-time `SYSTEM` Scheduled Task); see
[docs/WINDOWS.md](docs/WINDOWS.md).

### Or build from source

Requires Rust `1.95` (pinned by [rust-toolchain.toml](rust-toolchain.toml)).

```sh
cargo build --release -p easytier-iroh --bin irohnet
```

### 1. Create an offline admin key (keep off mesh nodes)

```sh
irohnet bundle keygen --out admin.key --encrypt
# Prints admin_pubkey: <ADMIN_PUBKEY> and writes admin.pub
# Omit --encrypt for an unencrypted 0600 key, or encrypt an existing key later:
# irohnet bundle encrypt-key --admin-key admin.key
```

### 2. Initialize each device key

```sh
sudo irohnet init --key /etc/irohnet/device.key
# Prints endpoint_id: <DEVICE_ENDPOINT_ID>
```

### 3. Author and sign the mesh bundle

Create `bundle.toml` (device names may include hierarchical dots such as
`app.us-east`; `ports` accepts integers, `"start-end"` ranges, or `"*"`;
`proto` accepts `"tcp"`, `"udp"`, `"icmp"`, `"any"`, or an array like
`["tcp", "udp"]`; optional `expires_at` sets a Unix expiry timestamp):

```toml
version = 1
serial = 1
network_name = "mesh"
subnet = "10.77.0.0/16"
relay_urls = ["https://relay.example.com/"]

[[devices]]
name = "mac-arm"
endpoint_id = "<ARM_ENDPOINT_ID>"
ipv4 = "10.77.0.1"
tags = ["workstations"]

[[devices]]
name = "mac-intel"
endpoint_id = "<INTEL_ENDPOINT_ID>"
ipv4 = "10.77.0.2"
tags = ["workstations"]

[[policy.rules]]
src = ["tag:workstations"]
dst = ["tag:workstations"]
proto = "tcp"
ports = [22, 5900]   # also supports ranges like "8000-8080" or "*"

[[policy.rules]]
src = ["*"]
dst = ["*"]
proto = "icmp"
```

Sign, verify, and inspect offline:

```sh
irohnet bundle sign --admin-key admin.key --in bundle.toml --out bundle.signed
irohnet bundle verify --admin-pubkey "$(cat admin.pub)" --in bundle.signed
irohnet bundle show --admin-pubkey "$(cat admin.pub)" --in bundle.signed
```

### 4. Configure and start each node

Create `/etc/irohnet/node.toml` (or see [deploy/macos/node.toml.example](deploy/macos/node.toml.example); on Linux systemd, `bundle_path` lives in `/var/lib/irohnet/bundle.signed` so `/etc/irohnet` stays read-only):

```toml
key_path = "/etc/irohnet/device.key"
admin_pubkey = "<ADMIN_PUBKEY>"
bundle_path = "/etc/irohnet/bundle.signed"    # Linux systemd: "/var/lib/irohnet/bundle.signed"
status_socket_path = "/var/run/irohnet.sock"  # Linux: "/run/irohnet/status.sock", Windows: "\\\\.\\pipe\\irohnet-status"
require_relay_v3 = true
exclude_cidrs = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
dns_listen_addr = "127.0.0.1:10053"           # or "<virtual_ipv4>:53" (required for Windows NRPT)
# dns_tld defaults to network_name from bundle.signed (e.g. "mesh"); set explicitly to override
```

Inspect, start, and check live status (macOS `admin` users run `status` without `sudo`; on Linux use `sudo` or add your user to the `irohnet` group; on Windows use Administrator PowerShell):

```sh
irohnet info --config /etc/irohnet/node.toml
sudo irohnet up --config /etc/irohnet/node.toml
irohnet status            # auto-detects default socket/pipe; supports --config and --json
```

### 5. Adding new devices with one-time invites, PSK batch invites & self-bootstrap

Once your mesh is bootstrapped, you don't need to copy keys or signed bundles by hand. Run `irohnet invite` on the admin machine — pass either an unsigned `bundle.toml` or an existing `bundle.signed` (updated in place), and feel free to run multiple invites in parallel (serialized safely via cross-process file locking):

```sh
# Interactive single-use invite (10m default timeout, QR + URI; add --invert-qr on dark terminals):
irohnet invite \
  --admin-key ~/.config/irohnet-admin/admin.key \
  --bundle ~/.config/irohnet-admin/bundle.signed \
  --name macbook-air \
  --tag workstations

# Headless/batch invite with out-of-band PSK (24h default timeout; pass PSK via env or --psk-file so it stays out of ps):
IROHNET_INVITE_PSK="$JOIN_PSK" irohnet invite \
  --admin-key ~/.config/irohnet-admin/admin.key \
  --bundle ~/.config/irohnet-admin/bundle.signed \
  --max-uses 10 \
  --tag servers
```

On the new device, join via URI or stdin (`-` keeps the one-time token out of `ps` and shell history). On Linux, `--system <user>` sets up the system account, read-only `/etc/irohnet` (`0440` key), and `/var/lib/<user>` automatically (add `--multi <name>` for `irohnet@<name>.service`):

```sh
# macOS / generic join:
printf '%s\n' 'irohnet://invite/...' | sudo irohnet join -

# Linux turnkey system service join (with optional IROHNET_INVITE_PSK for headless batch invites):
printf '%s\n' 'irohnet://invite/...' | IROHNET_INVITE_PSK="$JOIN_PSK" sudo -E irohnet join --system irohnet -
```

The joining device proves possession of its `device.key` over QUIC TLS 1.3, receives the newly signed higher-`serial` bundle, verifies it against `admin_pubkey`, and writes its local config. When the new device starts, it **self-introduces** on `irohnet/bundle/1` by presenting its signed bundle to any existing mesh peer, which verifies the signature, newer serial, and enrollment before admitting it and gossiping the update to the rest of the mesh.

### 6. CLI & `node.toml` Quick Reference

| Command | Purpose |
| --- | --- |
| `irohnet init --key <path>` | Create a `0600` device key (idempotent) and print its `endpoint_id`. |
| `irohnet info --config <node.toml>` | Show local `endpoint_id`, config, and active bundle summary without binding sockets. |
| `irohnet up --config <node.toml>` | Run the node daemon (optional `--log-file`, `--log-max-bytes`, `--log-keep`). |
| `irohnet status [--config \| --socket] [--json]` | Query live peers, paths, MTU, guard counters, and bundle serial (`0660` socket / DACL pipe). |
| `irohnet bundle {keygen,encrypt-key,sign,verify,show}` | Offline admin keygen (optional `--encrypt`), in-place key encryption, signing, verification, and inspection. |
| `irohnet dns resolver-config --config <node.toml>` | Print copy-pasteable macOS `/etc/resolver/`, Linux `systemd-resolved`, and Windows NRPT setup. |
| `irohnet invite [options]` | Host a temporary `irohnet/enroll/1` QR/link or PSK batch enrollment session. |
| `irohnet join [--system <user>] [--multi <name>] [--dev-name <ifname>] <uri\|->` | Enroll a device and write its key, verified bundle, and `node.toml`. |

Key optional `node.toml` settings beyond the Quick Start:

| Key | Default | Description |
| --- | --- | --- |
| `tunnel_mode` | `"auto"` | `"auto"` (eager up to `max_inactive_tunnels`, lazy above), `"eager"`, or `"lazy"`. |
| `max_inactive_tunnels` | `32` | Maximum inactive (idle / overhead-only) standby tunnels kept open (`0` closes as soon as idle; active data tunnels are never capped). |
| `idle_tunnel_timeout_secs` | `300` | Seconds of inactivity before a lazy tunnel is reaped (`0x1006`). |
| `mdns` | `"listen"` | LAN discovery: `"listen"`, `"advertise"` (LAN servers), or `"off"` (forced `"off"` if `relay_only`). |
| `relay_only` / `require_relay_v3` | `false` / `false` | Force relay-only transport (no direct UDP) / require `iroh-relay-v3`. |
| `relay_auth_token` | unset | Bearer token (`Authorization: Bearer ...`) for private `iroh-relay` servers. |
| `extra_key_paths` | `[]` | Additional `0600`/`0440` device keys co-hosted over one shared TUN device. |
| `serial_state_path` | `<bundle>.serial` | Custom writable path for anti-rollback serial state (keeps `/etc` read-only). |
| `accept_routes` / `use_exit_node` / `exit_routes` | `true` / unset / `[]` | Signed peer subnet routing and exit-node selection (see [docs/ROUTES.md](docs/ROUTES.md)). |

### 7. Optional guides

- **Self-hosted relay:** [docs/RELAY.md](docs/RELAY.md) and [deploy/relay/](deploy/relay/)
- **Mesh DNS (`<name>.<network>` via `/etc/resolver/`, `systemd-resolved`, or Windows NRPT):** [docs/DNS.md](docs/DNS.md) (`irohnet dns resolver-config --config /etc/irohnet/node.toml`)
- **Subnet routes & exit nodes:** [docs/ROUTES.md](docs/ROUTES.md)
- **macOS/Linux install, multi-network, multi-key co-hosting, lazy tunneling & operations:** [docs/OPERATIONS.md](docs/OPERATIONS.md)
- **Windows support (Wintun, Named Pipe IPC & NRPT split-DNS):** [docs/WINDOWS.md](docs/WINDOWS.md)
- **Security model & fuzzing:** [SECURITY.md](SECURITY.md) and [fuzz/](fuzz/)

## Testing

```sh
# Unit + integration tests (macOS, Linux, and Windows):
cargo test -p easytier-iroh

# Lint & formatting:
cargo fmt --all -- --check
cargo clippy -p easytier-iroh --all-targets --no-deps -- -D warnings

# Fuzzing (requires nightly + cargo-fuzz):
cargo +nightly fuzz run framing -- -max_total_time=60
cargo +nightly fuzz run bundle -- -max_total_time=60
cargo +nightly fuzz run policy -- -max_total_time=60
cargo +nightly fuzz run dns -- -max_total_time=60
cargo +nightly fuzz run invite -- -max_total_time=60
cargo +nightly fuzz run conntrack -- -max_total_time=60
cargo +nightly fuzz run packet_parse -- -max_total_time=60
```

## Upstream Relationship & License

`irohnet` is forked from [EasyTier](https://github.com/EasyTier/EasyTier)
`v2.7.2` and licensed under the same terms ([LICENSE](LICENSE)). The generic
external-transport seam and `AllowedTunnelTypes` gate in `easytier-core` /
`easytier` are kept dependency-free so they can be proposed upstream cleanly,
while `easytier-iroh` and mesh policy/relay/DNS tooling live downstream here.
