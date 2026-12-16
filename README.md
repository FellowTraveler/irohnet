# irohnet

![irohnet — Your network. Your keys. Your rules. Private zero-trust mesh VPN over iroh QUIC & EasyTier.](docs/images/irohnet-banner.jpg)

[English](README.md) | [简体中文](README_CN.md)

A private, deny-by-default mesh VPN for macOS and Linux built by pairing
[EasyTier](https://github.com/EasyTier/EasyTier) (`v2.7.1`) for TUN/utun,
routing, and userspace proxying with [iroh](https://github.com/n0-computer/iroh)
(`v1.7.0`) as a native QUIC peer transport (with post-quantum hybrid `X25519MLKEM768` key exchange by default) and an admin-signed trust boundary.

## Why irohnet

- **Deny-by-default identity & policy:** Every device is identified by an
  Ed25519 iroh endpoint key (`0600` key file). Membership, static virtual IPv4
  addresses, port policy, subnet routes, and exit-node grants are carried in a
  single offline-admin-signed bundle with persisted monotonic serial
  anti-rollback.
- **Fail-closed mesh guard:** EasyTier's peer layer is not used as a trust
  boundary. `MeshGuard` inside `easytier-iroh` enforces WireGuard-style
  cryptokey routing (source/destination IP bound to the proven remote Ed25519
  key), packet-type allowlisting, fragment rejection, deny-by-default port
  policy with bounded stateful reply tracking, and immediate live peer
  revocation (`irohnet/bundle/1` gossip + QUIC close `0x1003`).
- **Private NAT traversal & relay:** Uses `iroh` `presets::Minimal` — zero n0
  DNS/pkarr discovery and zero default public relays. Direct UDP hole punching
  works across NAT/CGNAT, with a self-hosted `iroh-relay 1.7.0` fallback
  enforcing `iroh-relay-v3`, `[access] allowlist`, and rate limits.
- **Coexists cleanly with Tailscale:** Uses `10.77.0.0/16` (configurable),
  excludes Tailscale CIDRs (`100.64.0.0/10`) from iroh underlay path selection,
  and runs an authoritative loopback `.mesh` DNS responder on port `10053`
  paired with macOS `/etc/resolver/mesh` without touching `100.100.100.100`.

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
  `NativeExternalTransport` listener/connector seam and an
  `AllowedTunnelTypes` admission gate (`["iroh"]` in mesh mode). Upstream
  EasyTier behavior is unchanged when no external transport is registered; all
  2089 upstream tests pass.
- **`easytier-iroh/` (new workspace crate & `irohnet` binary):**
  - `key_store` — `0600` device/admin Ed25519 keys with `fstat` checks and
    exclusive daemon lock.
  - `endpoint` / `path_selector` / `admission` — `presets::Minimal` iroh
    endpoint, `MeshPathSelector` (prevents TUN-in-TUN loops and Tailscale
    piggybacking), and `EndpointHooks` peer allowlist.
  - `framing` / `tunnel` / `listener` / `connector` — EasyTier `Tunnel` over
    iroh QUIC datagrams with lazy unidirectional stream fallback for packets
    above path `max_datagram_size()`.
  - `bundle` / `bundle_store` / `bundle_sync` / `registry` — strict Ed25519
    signed bundles, `.serial` anti-rollback persistence, `irohnet/bundle/1`
    gossip, and live connection revocation.
  - `policy` / `conntrack` / `packet_parse` / `guard` — deny-by-default
    evaluator, bounded reply tracker, strict IPv4/L4 parser, and per-tunnel
    fail-closed guard.
  - `dns` — signed-bundle authoritative loopback DNS responder (`<name>.mesh`
    `A`/`AAAA`/`PTR`).
  - `invite` — one-time invite link & terminal QR code enrollment over
    ephemeral `irohnet/enroll/1` QUIC sessions.

See [docs/ARCHITECTURE-NOTES.md](docs/ARCHITECTURE-NOTES.md) and
[SECURITY.md](SECURITY.md) for the full design, call graphs, and threat model.

## Quick Start

Requires Rust `1.95` (pinned by [rust-toolchain.toml](rust-toolchain.toml)).

```sh
cargo build --release -p easytier-iroh --bin irohnet
```

### 1. Create an offline admin key (keep off mesh nodes)

```sh
irohnet bundle keygen --out admin.key
# Prints admin_pubkey: <ADMIN_PUBKEY> and writes admin.pub
```

### 2. Initialize each device key

```sh
sudo irohnet init --key /etc/irohnet/device.key
# Prints endpoint_id: <DEVICE_ENDPOINT_ID>
```

### 3. Author and sign the mesh bundle

Create `bundle.toml`:

```toml
version = 1
serial = 1
network_name = "irohnet"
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
ports = [22, 5900]

[[policy.rules]]
src = ["*"]
dst = ["*"]
proto = "icmp"
```

Sign and verify offline:

```sh
irohnet bundle sign --admin-key admin.key --in bundle.toml --out bundle.signed
irohnet bundle verify --admin-pubkey "$(cat admin.pub)" --in bundle.signed
```

### 4. Configure and start each node

Create `/etc/irohnet/node.toml`:

```toml
key_path = "/etc/irohnet/device.key"
admin_pubkey = "<ADMIN_PUBKEY>"
bundle_path = "/etc/irohnet/bundle.signed"
status_socket_path = "/var/run/irohnet.sock" # Linux systemd: "/run/irohnet/irohnet.sock"
require_relay_v3 = true
exclude_cidrs = ["100.64.0.0/10"]
dns_listen_addr = "127.0.0.1:10053"
dns_tld = "mesh"
```

Inspect and run:

```sh
irohnet info --config /etc/irohnet/node.toml
sudo irohnet up --config /etc/irohnet/node.toml
```

### 5. Adding new devices with one-time invite links & QR codes

Once your mesh is bootstrapped, you don't need to copy public keys or files by hand to enroll another laptop or server. Run `irohnet invite` on the admin machine (where `admin.key` and `bundle.toml` live):

```sh
irohnet invite \
  --admin-key ~/.config/irohnet-admin/admin.key \
  --bundle-toml ~/.config/irohnet-admin/bundle.toml \
  --name macbook-air \
  --tag workstations
```

It opens a temporary single-use iroh QUIC endpoint (`irohnet/enroll/1`) with a 128-bit one-time token and 10-minute expiry, renders a terminal QR code (`--invert-qr` for dark backgrounds, `--no-qr` for link-only), and prints a one-line join command for the new device:

```sh
sudo irohnet join 'irohnet://invite/...'
```

The joining device proves possession of its `device.key` over QUIC TLS 1.3; you confirm `[y/N]` on the admin machine; `admin.key` stays offline and signs the bumped `serial` bundle; and the new device verifies the signature against `admin_pubkey` before writing `device.key`, `bundle.signed`, and `node.toml`.

### 6. Optional guides

- **Self-hosted relay:** [docs/RELAY.md](docs/RELAY.md) and [deploy/relay/](deploy/relay/)
- **Mesh DNS (`<name>.mesh` via `/etc/resolver/mesh`):** [docs/DNS.md](docs/DNS.md) (`irohnet dns resolver-config --config /etc/irohnet/node.toml`)
- **Subnet routes & exit nodes:** [docs/ROUTES.md](docs/ROUTES.md)
- **macOS/Linux install, `meshctl status`, log rotation & upstream sync:** [docs/OPERATIONS.md](docs/OPERATIONS.md)
- **Security model & fuzzing:** [SECURITY.md](SECURITY.md) and [fuzz/](fuzz/)

## Testing

```sh
# Unit + integration tests (macOS and Linux):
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
```

## Upstream Relationship & License

`irohnet` is forked from [EasyTier](https://github.com/EasyTier/EasyTier)
`v2.7.1` and licensed under the same terms ([LICENSE](LICENSE)). The generic
external-transport seam and `AllowedTunnelTypes` gate in `easytier-core` /
`easytier` are kept dependency-free so they can be proposed upstream cleanly,
while `easytier-iroh` and mesh policy/relay/DNS tooling live downstream here.
