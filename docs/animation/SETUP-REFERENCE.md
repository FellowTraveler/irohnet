# IrohNet quick-start reference

Illustrative signed-bundle setup. Review the [README](https://github.com/FellowTraveler/irohnet/blob/main/README.md) and [operational guides](https://github.com/FellowTraveler/irohnet/tree/main/docs).

## 01  Build and initialize

Record each printed endpoint_id; keep the admin private key on the trusted admin machine. The normal nodes receive only the admin public key and the signed bundle.

```
# Requires Rust 1.95. Build and make the binary available on each host.
git clone https://github.com/FellowTraveler/irohnet.git
cd irohnet
cargo build --release -p easytier-iroh --bin irohnet
# On the trusted admin machine:
irohnet bundle keygen --out admin.key
# On each mesh node (create the directory first if needed):
sudo mkdir -p /etc/irohnet
sudo irohnet init --key /etc/irohnet/device.key
```

## 02  Author bundle.toml

Replace the endpoint IDs and relay hostname with real values. If omitting the relay, supply working signed direct address hints/reachability. This example grants SSH only; it does not grant ping or HTTPS.

```
version = 1
serial = 1
network_name = "irohnet"
subnet = "10.77.0.0/16"
relay_urls = ["https://relay.example.com/"]

[[devices]]
name = "macbook"
endpoint_id = "<MACBOOK_ID>"
ipv4 = "10.77.0.1"

[[devices]]
name = "server"
endpoint_id = "<SERVER_ID>"
ipv4 = "10.77.0.2"

[[policy.rules]]
src = ["device:macbook"]
dst = ["device:server"]
proto = "tcp"
ports = [22]
```

## 03  Sign and distribute

Copy bundle.signed to /etc/irohnet/bundle.signed on each device, and use the printed admin public key in node.toml. Do not copy admin.key.

```
irohnet bundle sign --admin-key admin.key --in bundle.toml --out bundle.signed
irohnet bundle verify --admin-pubkey "$(cat admin.pub)" --in bundle.signed
```

## 04  Configure each node

DNS is optional. Set up the OS split resolver as described in docs/DNS.md. For macOS, /etc/resolver/mesh should contain nameserver 127.0.0.1 and port 10053. For Linux, consult the systemd-resolved guide. The Tailscale CIDR exclusion is a configurable coexistence measure.

```
# /etc/irohnet/node.toml
key_path = "/etc/irohnet/device.key"
admin_pubkey = "<ADMIN_PUBKEY>"
bundle_path = "/etc/irohnet/bundle.signed"
require_relay_v3 = true
exclude_cidrs = ["100.64.0.0/10"]
dns_listen_addr = "127.0.0.1:10053"
dns_tld = "mesh"
```

## 05  Start and verify

Run on both nodes and inspect signed-bundle status, serial, direct/relay path, guard counters and DNS. The server must actually have an SSH service and normal SSH authentication must succeed.

```
irohnet info --config /etc/irohnet/node.toml
sudo irohnet up --config /etc/irohnet/node.toml
# From another terminal (meshctl symlink supplied by macOS installer):
irohnet status
ssh server.mesh
```

## 06  Private relay (if needed)

Deploy to a public VPS with TCP 80/443 and UDP 7842 as documented; replace relay.example.com with its actual URL. Add the device endpoint IDs to the relay allowlist. Direct paths are preferred; the relay transports encrypted data.

```
cargo install --locked --git https://github.com/n0-computer/iroh --tag v1.6.0 --features server iroh-relay
sudo IROH_RELAY_BIN=/path/to/iroh-relay ./deploy/relay/install-relay.sh
# Configure /etc/irohnet/relay.toml first (TLS, v3, allowlist, limits).
sudo systemctl enable --now iroh-relay
```

## 07  Invite another device

Confirm approval on the admin machine. The joiner verifies its signed enrollment. Seed the new signed bundle into an online existing node (the invite command supports --push-bundle); also update the relay allowlist where applicable. A strictly allowlisted relay may not accept the fresh ephemeral inviter ID or the not-yet-enrolled joining ID. Arrange a reachable direct/LAN enrollment path or appropriately authorized enrollment relay access; remote enrollment is not guaranteed merely by creating an invite.

```
irohnet invite --admin-key admin.key --bundle-toml bundle.toml --name laptop
# New device: use the actual printed, one-time link.
sudo irohnet join 'irohnet://invite/...' 
```

## 08  Rotate policy or revoke

Reachable peers exchange and verify the new bundle. Revocation is effective locally when applied. Address and OS-route changes may require a restart; verify status. Use docs/OPERATIONS.md for service installation and routine operation.

```
# Edit bundle.toml; increase serial. Remove a member or change a rule.
irohnet bundle sign --admin-key admin.key --in bundle.toml --out bundle.signed
# On one online node, atomically replace bundle.signed:
sudo cp bundle.signed /etc/irohnet/bundle.signed.new
sudo mv /etc/irohnet/bundle.signed.new /etc/irohnet/bundle.signed
```