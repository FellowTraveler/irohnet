# Subnet Routes & Exit Nodes Guide (M6)

`irohnet` supports both **subnet routers** (accessing a home/office LAN behind
an enrolled device) and **exit nodes** (routing internet traffic through an
enrolled device) over iroh QUIC tunnels, governed strictly by the
**admin-signed bundle** and `MeshGuard`.

## Security model

- **Signed route grants only:** A device can advertise a subnet or act as an
  exit node **only** when the offline admin signs `advertise_routes` or
  `exit_node = true` on its `[[devices]]` entry.
- **No OSPF route injection:** Clients pass `set_routes(Some(granted))` to
  EasyTier's route monitor, so rogue OSPF route advertisements never enter the
  OS routing table.
- **Deny-by-default policy & exit pinning:** Even when a router is authorized to
  advertise a subnet or exit node, clients cannot send packets through it without
  an explicit `[[policy.rules]]` rule targeting `dst = ["cidr:<ipv4/prefix>"]` or
  `dst = ["exit"]`. When `use_exit_node` is configured, `MeshGuard` pins outbound
  `EXIT_NODE` traffic strictly to that peer so another peer with `exit_node = true`
  cannot hijack exit traffic.
- **Userspace proxying (`smoltcp`):** Subnet routers and exit nodes enable
  EasyTier's built-in `smoltcp` TCP/UDP/ICMP proxy automatically, requiring no
  manual `iptables` or `pf` NAT rules on the router host.

## 1. Authorize routes & exit node in the signed bundle

In your unsigned bundle payload TOML (signed offline with `irohnet bundle sign`):

```toml
version = 1
serial = 1
network_name = "irohnet"
subnet = "10.77.0.0/16"

[[devices]]
name = "mac-laptop"
endpoint_id = "<LAPTOP_ENDPOINT_ID>"
ipv4 = "10.77.0.1"
tags = ["roaming"]

[[devices]]
name = "mac-home"
endpoint_id = "<HOME_ENDPOINT_ID>"
ipv4 = "10.77.0.2"
tags = ["gateway"]
# Authorize mac-home to route the 192.168.50.0/24 home LAN and act as an exit node:
advertise_routes = ["192.168.50.0/24"]
exit_node = true

# Grant mac-laptop access to home LAN HTTP/HTTPS and full internet via exit node:
[[policy.rules]]
src = ["device:mac-laptop"]
dst = ["cidr:192.168.50.0/24"]
proto = "tcp"
ports = [80, 443]

[[policy.rules]]
src = ["device:mac-laptop"]
dst = ["exit"]
proto = "any"
```

Validation rules enforced by `BundlePayload::validate()`:
- `advertise_routes` cannot overlap the mesh virtual subnet (`10.77.0.0/16`),
  cannot overlap another device's `advertise_routes`, and cannot contain
  `0.0.0.0/0` (use `exit_node = true`).
- `cidr:...` and `exit` selectors are valid only in `dst`, never in `src`.

## 2. Opt in on a client's `node.toml`

Subnet routes granted to peers are accepted by default (`accept_routes = true`;
set `accept_routes = false` on a node to opt out).

To route internet traffic through an authorized exit node, set `use_exit_node`
in the client's `node.toml`:

```toml
key_path = "/etc/irohnet/device.key"
admin_pubkey = "<ADMIN_PUBLIC_KEY>"
bundle_path = "/etc/irohnet/bundle.signed"
accept_routes = true
use_exit_node = "mac-home"
# Optional: restrict which external CIDRs go through the exit node
# (defaults to ["0.0.0.0/1", "128.0.0.0/1"] when omitted):
# exit_routes = ["203.0.113.0/24"]
```

If `use_exit_node` names a device that is missing or does not have
`exit_node = true` in the signed bundle, `irohnet up` refuses to start.
