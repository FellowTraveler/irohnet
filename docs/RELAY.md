# Self-Hosted `iroh-relay` Guide (M3)

`iroh-relay` is a stateless rendezvous and encrypted-packet fallback server for
`irohnet`. It is **never a trust authority**: all peer traffic is end-to-end
encrypted by iroh's TLS 1.3 handshake between device keys, and every node still
enforces its own peer allowlist (and signed bundle + guard in M4).

## 1. Recommended host (design decision D9)

Run `iroh-relay` on a **small Linux cloud VPS** (e.g., 1 vCPU / 512 MiB–1 GiB
RAM, Ubuntu 24.04, AWS Lightsail / Hetzner / DigitalOcean) rather than a home
Mac:

- A compromised or flooded relay cannot pivot onto your home LAN.
- It gives both home and roaming devices a stable public IP and clean ACME
  Let's Encrypt TLS without opening ports on your home router.

## 2. DNS and firewall

1. Point a DNS `A` (and optionally `AAAA`) record at the VPS public IP, e.g.
   `relay.example.com`.
2. Open only these inbound ports on the VPS firewall:
   - **TCP 80** — Captive-portal check (optional if only HTTPS is needed)
   - **TCP 443** — HTTPS relay WebSocket/HTTP upgrade endpoint + Let's Encrypt **TLS-ALPN-01** ACME challenge
   - **UDP 7842** — QUIC Address Discovery (QAD), used for NAT hole-punching
   - *(Keep metrics disabled or bound to `127.0.0.1` only.)*

## 3. Build `iroh-relay` 1.7.0

Pin to tag `v1.7.0` (matching `iroh = "=1.7.0"` in `easytier-iroh`):

```sh
cargo install --locked --git https://github.com/n0-computer/iroh --tag v1.7.0 \
  --features server iroh-relay
```

(Or build from a local checkout: `cargo build --release -p iroh-relay --features server --bin iroh-relay`.)

## 4. Install and configure (Linux systemd)

```sh
sudo IROH_RELAY_BIN=/path/to/iroh-relay ./deploy/relay/install-relay.sh
```

Edit `/etc/iroh-relay/relay.toml` (template in [relay.toml.example](../deploy/relay/relay.toml.example)):

- Set `relay_urls = ["https://relay.example.com/"]`
- Set `tls.hostname = ["relay.example.com"]` and `tls.contact = "you@example.com"`
- Keep `min_protocol_version = "iroh-relay-v3"` (blocks relay-to-relay
  handshake replay attacks)
- Populate `[access] allowlist = [...]` with the exact 64-char hex endpoint IDs
  printed by `irohnet info --key <path>` on each enrolled device
- Tune `[limits]` (`accept_conn_limit`, `limits.client.rx`) to your VPS link

Start and verify:

```sh
sudo systemctl enable --now iroh-relay
sudo journalctl -u iroh-relay -f
```

## 5. Point `irohnet` nodes exclusively at your relay

In each Mac's `node.toml`:

```toml
hostname = "mac-arm"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/etc/irohnet/device.key"
mtu = 1120
relay_urls = ["https://relay.example.com/"]
require_relay_v3 = true
# Optional when coexisting with Tailscale so iroh never hops onto Tailscale's utun:
exclude_cidrs = ["100.64.0.0/10"]
# Set relay_only = true only if you want to disable direct UDP hole-punching.

[[peers]]
name = "mac-intel"
endpoint_id = "<INTEL_ENDPOINT_ID>"
```

Because `easytier-iroh` uses `iroh::endpoint::presets::Minimal` and only
configures `RelayMode::Custom(RelayMap)` from `relay_urls`, **n0 default relays
and n0 DNS/pkarr discovery are completely disabled**.

## 6. Optional macOS LaunchDaemon

If you must run `iroh-relay` on a Mac instead of a VPS, a template plist is
provided at [com.irohnet.relay.plist](../deploy/relay/com.irohnet.relay.plist).
You will need port forwarding (TCP 443 for HTTPS + TLS-ALPN-01 ACME, UDP 7842 for QAD, and optional TCP 80 for captive-portal checks) and non-privileged bind ports behind a reverse proxy or `pf` redirect if running as an unprivileged user, and should isolate the host from trusted LAN services.
