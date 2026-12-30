# Mesh DNS (`<name>.mesh`) & Zone Delegation Guide

`irohnet` includes an authoritative UDP + TCP DNS responder backed strictly by
the **admin-signed bundle**. Every enrolled device resolves at
`<device.name>.<tld>` (and reverse `PTR` for its mesh IPv4) without trusting
OSPF peer advertisements and without disturbing other local resolvers.

You can also delegate subdomains (for example `corp.<tld>`) and IPv4 reverse
zones (`*.in-addr.arpa`) to enrolled mesh devices in `bundle.toml` via
`[[dns.delegations]]`.

## Security & coexistence properties

- **Signed authority only:** Answers and delegation targets come directly from
  the verified `SignedBundle` (updated atomically in memory on bundle reload or
  `irohnet/bundle/1` gossip). Revoked devices immediately return `NXDOMAIN`.
- **Loopback or local TUN IP only:** `dns_listen_addr` refuses any IP other
  than loopback or the node's own mesh `virtual_ipv4`, so the responder is
  never exposed to LAN or WAN.
- **Non-recursive:** Queries outside `.<tld>` and non-delegated `in-addr.arpa`
  immediately return `REFUSED`.
- **UDP + TCP on the same address:** Binds both UDP and TCP on
  `dns_listen_addr` so large responses (DNSSEC, `SRV`, etc.) and RFC 2136
  dynamic updates work over both transports.
- **No raw-IP forwarding / ACLs preserved:** Delegations target enrolled mesh
  device names or `endpoint_id`s. Outbound forwarding sockets bind to the node's
  own mesh IPv4, traffic traverses the mesh TUN interface subject to `MeshGuard`
  policy rules, and remote mesh clients querying a node's TUN IPv4 are checked
  against `[policy]` before forwarding.

## 1. Enable in `node.toml`

Add `dns_listen_addr` (and optionally `dns_tld`, which defaults to
`network_name` from the signed bundle, or `"mesh"`) to each node's `node.toml`:

```toml
key_path = "/etc/irohnet/device.key"
admin_pubkey = "<ADMIN_PUBLIC_KEY>"
bundle_path = "/etc/irohnet/bundle.signed"
dns_listen_addr = "127.0.0.1:10053"
dns_tld = "mesh"
```

## 2. Configure macOS split-DNS (`/etc/resolver/<tld>`)

Print the exact files and copy-paste commands for your config:

```sh
irohnet dns resolver-config --config /etc/irohnet/node.toml
```

Install `/etc/resolver/mesh`:

```sh
sudo mkdir -p /etc/resolver
printf 'nameserver 127.0.0.1\nport 10053\n' | sudo tee /etc/resolver/mesh >/dev/null
```

Verify:

```sh
scutil --dns | grep -A4 'domain   : mesh'
dscacheutil -q host -a name mac-intel.mesh
dig @127.0.0.1 -p 10053 mac-intel.mesh A
```

Uninstall:

```sh
sudo rm -f /etc/resolver/mesh
```

## 3. Configure Linux split-DNS (`systemd-resolved`)

### systemd 258+ (Fedora 43/44/45 and current distributions)

Install an interface-independent `systemd.dns-delegate(5)` drop-in at
`/etc/systemd/dns-delegate.d/irohnet.dns-delegate`:

```ini
[Delegate]
DNS=127.0.0.1:10053
Domains=~mesh
```

Then reload `systemd-resolved`:

```sh
sudo systemctl reload-or-restart systemd-resolved
resolvectl query mac-intel.mesh
```

`[Delegate]` scopes default to `DefaultRoute=no`, so non-`.mesh` queries never
hit `irohnet` (unlike global `DNS=` in `/etc/systemd/resolved.conf.d/`, where
the global scope is always a default route and sends internet lookups to
`127.0.0.1:10053`). If your host enables `DNSSEC=yes`, exempt the unsigned mesh
TLD via `/etc/dnssec-trust-anchors.d/mesh.negative` containing `mesh` rather
than disabling DNSSEC globally.

### Older systemd (< 258)

On systems without `dns-delegate.d`, attach the responder per-link on the
`irohnet` TUN interface:

```sh
sudo resolvectl dns <tun> 127.0.0.1:10053
sudo resolvectl domain <tun> '~mesh'
resolvectl query mac-intel.mesh
```

## 4. Delegating subdomains and reverse zones (`[[dns.delegations]]`)

To delegate a subdomain under `.<tld>` or an IPv4 reverse zone to authoritative
DNS server(s) running on enrolled mesh devices, add `[[dns.delegations]]` to
`bundle.toml` and re-sign:

```toml
[[dns.delegations]]
zone = "corp"                       # delegates corp.<tld> and *.corp.<tld>
devices = ["ns1", "ns2"]            # enrolled device name(s) or 64-hex endpoint_id(s) (failover order)
port = 53                           # optional; defaults to 53

# Optional: delegate an IPv4 reverse zone instead of using built-in PTR records.
[[dns.delegations]]
zone = "77.10.in-addr.arpa"
devices = ["ns1"]
```

### Behavior & validation rules

- **Enrolled peers only:** Every entry in `devices` must match an enrolled
  device's `name` or 64-hex `endpoint_id` in `[[devices]]` (raw IPs are
  rejected). Multiple entries are tried in order on timeout, I/O error, or
  `SERVFAIL`.
- **No direct registration inside delegated zones:** `BundlePayload::validate()`
  and `irohnet invite` reject any `[[devices]]` entry whose `name` equals or
  falls underneath a delegated subdomain (for example `corp` or `host1.corp`
  when `zone = "corp"`). Register the authoritative server itself outside the
  delegated zone (for example `ns1`).
- **No overlapping delegations:** Duplicate or nested zones (for example `corp`
  and `sub.corp`, or `77.10.in-addr.arpa` and `0.77.10.in-addr.arpa`) are
  rejected.
- **Raw wire forwarding:** Matching queries (any RR type) and RFC 2136 dynamic
  updates (`OPCODE=5`) are forwarded verbatim over UDP or TCP to the target
  device(s).
- **Policy rules still apply:** Permit UDP and TCP traffic on the delegated
  port in `[policy]`:

```toml
[[policy.rules]]
src = ["*"]
dst = ["tag:dns"]
proto = ["tcp", "udp"]
ports = [53]
```

- **Upgrade ordering:** Bundles without `[[dns.delegations]]` omit `[dns]`
  completely and remain wire-compatible with older nodes. Upgrade mesh nodes to
  `v0.1.3+` (`v0.1.4+` if using `proto` arrays) before signing a bundle that
  uses these fields.
