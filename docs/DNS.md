# Mesh DNS (`<name>.mesh`) & Delegated Subdomains Guide (M5)

`irohnet` includes an authoritative UDP + TCP DNS responder backed strictly by
the **admin-signed bundle**. Every enrolled device resolves at
`<device.name>.mesh` (and reverse `PTR` for its mesh IPv4) without trusting
OSPF peer advertisements and without disturbing Tailscale MagicDNS.

You can also delegate subdomains (for example `ipa.mesh` for FreeIPA/BIND) and
reverse zones (`*.in-addr.arpa`) to enrolled mesh devices directly in
`bundle.toml` via `[[dns.delegations]]`.

## Security & coexistence properties

- **Signed authority only:** Answers and delegation targets come directly from
  the verified `SignedBundle` (updated atomically in memory on bundle reload or
  `irohnet/bundle/1` gossip). Revoked devices immediately return `NXDOMAIN`.
- **Loopback or local TUN IP only:** `dns_listen_addr` refuses any IP other
  than loopback or the node's own mesh `virtual_ipv4`, so the DNS responder is
  never exposed to LAN or WAN.
- **Non-recursive:** Queries outside `.<tld>` and non-delegated `in-addr.arpa`
  immediately return `REFUSED`.
- **UDP + TCP on the same address:** Binds both UDP and TCP on
  `dns_listen_addr` so large `SRV`/DNSSEC responses and RFC 2136 dynamic DNS
  updates work over TCP fallback cleanly.
- **No SSRF / ACLs preserved:** Delegations target enrolled mesh device names
  or `endpoint_id`s (never raw IPs), and forwarded queries travel over the mesh
  TUN interface subject to `MeshGuard` policy rules.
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

## 4. Delegated subdomains & FreeIPA (`[[dns.delegations]]`)

To let an enrolled mesh peer (such as FreeIPA's integrated BIND server) manage
a subdomain under your mesh TLD — including `SRV`, `TXT`, `DNSSEC`, `SSHFP`,
and RFC 2136 dynamic DNS updates (`ipa-client-install` / `sssd`) — add
`[[dns.delegations]]` to `bundle.toml` and re-sign:

```toml
[[dns.delegations]]
zone = "ipa"                        # delegates ipa.<tld> and *.ipa.<tld>
devices = ["ipa1.austin"]           # enrolled device name(s) or 64-hex endpoint_id(s) (failover order)
port = 53                           # optional; defaults to 53

# Optional: let FreeIPA serve reverse PTR records for the mesh subnet (e.g. Kerberos rdns).
# When omitted, irohnet serves built-in <device.name>.<tld> PTR records for all devices.
[[dns.delegations]]
zone = "75.10.in-addr.arpa"
devices = ["ipa1.austin"]
```

### Validation & security rules

- **Enrolled peers only:** Every entry in `devices` must match an enrolled
  device's `name` or 64-hex `endpoint_id` in `[[devices]]` (raw IPs are
  rejected). Listing multiple devices enables automatic failover on timeout or
  `SERVFAIL`.
- **No direct registration inside delegated zones:** `BundlePayload::validate()`
  and `irohnet invite` reject any `[[devices]]` entry whose `name` equals or
  falls underneath a delegated subdomain (for example, `ipa` or `dc1.ipa` when
  `zone = "ipa"`). Give the FreeIPA server a mesh device name outside the
  delegated zone (such as `ipa1.austin`).
- **No overlapping delegations:** Duplicate or nested zones (e.g. both `ipa`
  and `sub.ipa`) are rejected.
- **Policy rules still apply:** Allow UDP and TCP port `53` in `[policy]` from
  mesh clients to your FreeIPA server(s):

```toml
[[policy.rules]]
src = ["tag:members"]
dst = ["tag:ipa"]
proto = "udp"
ports = [53]

[[policy.rules]]
src = ["tag:members"]
dst = ["tag:ipa"]
proto = "tcp"
ports = [53]
```

- **Upgrade ordering:** Bundles without `[[dns.delegations]]` omit `[dns]`
  completely and remain wire-compatible with older nodes. Upgrade mesh nodes to
  `v0.1.3+` **before** signing a bundle that adds `[[dns.delegations]]`.
