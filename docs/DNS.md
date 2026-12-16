# Mesh DNS (`<name>.mesh`) Guide (M5)

`irohnet` includes an authoritative, loopback-only DNS responder backed
strictly by the **admin-signed bundle**. Every enrolled device resolves at
`<device.name>.mesh` (and reverse `PTR` for its `10.77.x.y` IP) without
trusting OSPF peer advertisements and without disturbing Tailscale MagicDNS.

## Security & coexistence properties

- **Signed authority only:** Answers come directly from the verified
  `SignedBundle` (updated atomically in memory on bundle reload or
  `irohnet/bundle/1` gossip). Revoked devices immediately return `NXDOMAIN`.
- **Loopback-only:** `dns_listen_addr` refuses non-loopback IPs so the DNS
  responder is never exposed to LAN or WAN.
- **Non-recursive:** Queries outside `.mesh` (and non-mesh `in-addr.arpa`)
  immediately return `REFUSED`.
- **Tailscale-safe:** Binding `127.0.0.1:10053` and routing only `.mesh` via
  macOS `/etc/resolver/mesh` leaves Tailscale (`100.100.100.100`, `*.ts.net`)
  and normal internet DNS completely untouched.

## 1. Enable in `node.toml`

Add `dns_listen_addr` (and optionally `dns_tld`, default `"mesh"`) to each
node's `node.toml`:

```toml
key_path = "/etc/irohnet/device.key"
admin_pubkey = "<ADMIN_PUBLIC_KEY>"
bundle_path = "/etc/irohnet/bundle.signed"
dns_listen_addr = "127.0.0.1:10053"
dns_tld = "mesh"
```

## 2. Configure macOS split-DNS (`/etc/resolver/mesh`)

Print the exact file and copy-paste commands for your config:

```sh
irohnet dns resolver-config --config /etc/irohnet/node.toml
```

That produces `/etc/resolver/mesh`:

```text
nameserver 127.0.0.1
port 10053
```

Install:

```sh
sudo mkdir -p /etc/resolver
printf 'nameserver 127.0.0.1\nport 10053\n' | sudo tee /etc/resolver/mesh >/dev/null
```

Verify (both native macOS resolver and direct UDP):

```sh
scutil --dns | grep -A4 'domain   : mesh'
dscacheutil -q host -a name mac-intel.mesh
dig @127.0.0.1 -p 10053 mac-intel.mesh A
ssh mac-intel.mesh
```

Uninstall cleanly:

```sh
sudo rm -f /etc/resolver/mesh
```

## 3. Linux (`systemd-resolved`) per-link split-DNS

On Linux nodes with `systemd-resolved`, attach the mesh responder **per-link**
to the `irohnet` TUN interface (do **not** set it in global `resolved.conf`,
because `irohnet` returns `REFUSED` for non-`.mesh` domains):

```sh
# Replace <tun> with the irohnet TUN interface name (e.g. tun0):
sudo resolvectl dns <tun> 127.0.0.1:10053
sudo resolvectl domain <tun> '~mesh'
resolvectl query mac-intel.mesh
```
