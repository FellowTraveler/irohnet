# IrohNet animated field guide — chapter transcript

## 01 · The private mesh (0:00)

**Your network. Your keys. Your rules.**

A private, administrator-governed IPv4 mesh VPN for macOS and Linux. EasyTier provides virtual interfaces and routing; iroh provides endpoint-key-addressed QUIC transport. The signed bundle is the authority, not a relay or a central server.

## 02 · Architecture (0:09)

**Three planes. One trust boundary at every peer.**

The offline administrator signs a policy bundle. Every enrolled device verifies it using a pinned public key. Direct QUIC connections carry encrypted data; a self-hosted relay provides rendezvous and fallback. No default public discovery or public relays are enabled.

## 03 · Build & initialize (0:22)

**Start with two independent device identities.**

Install Rust 1.95, clone and build the repository. Run the admin key generator on a trusted admin machine, and initialize a persistent key on every device. Copy only the public endpoint IDs to the admin. Never distribute admin.key or the device secret keys.

## 04 · Authorize & sign (0:37)

**The signed bundle is your network constitution.**

Author bundle.toml with membership, unique virtual IPv4 addresses, names, relay URLs and explicit policy. Sign it with the admin key and verify with the pinned admin public key. The monotonic serial is persisted to prevent rollback. Copy the signed bundle and admin public key to both enrolled devices.

## 05 · Configure & start (0:57)

**Install the bundle on each macOS or Linux node.**

Put device.key, bundle.signed and node.toml in /etc/irohnet. Set admin_pubkey and bundle_path, then start the daemon with root privileges for TUN/utun. The optional loopback DNS responder uses signed .mesh records; configure the OS resolver separately. For persistent operation use the launchd or systemd packaging.

## 06 · Enroll new peers (1:16)

**One-time invitation. Explicit admin approval.**

Once bootstrapped, the admin runs irohnet invite with the admin key, bundle TOML and a device name. The joining device runs the generated sudo irohnet join command and proves its endpoint-key ownership in an ephemeral QUIC session. The admin approves and signs a bumped serial. The joiner verifies the bundle; seed the updated bundle to an existing online peer using --push-bundle or an atomic copy. The token defaults to ten minutes. The admin signing key never leaves the admin machine. A strictly allowlisted relay may not accept the fresh ephemeral inviter ID or the not-yet-enrolled joining ID. Arrange a reachable direct/LAN enrollment path or appropriately authorized enrollment relay access; remote enrollment is not guaranteed merely by creating an invite.

## 07 · Open an SSH session (1:31)

**A name becomes a virtual IP, then a proven key.**

With mesh DNS and OS split-DNS configured, ssh server.mesh resolves locally to 10.77.0.2. The OS sends an IPv4 packet into TUN/utun. EasyTier selects the peer tunnel; MeshGuard checks source/destination binding and policy before iroh sends encrypted QUIC. The receiver verifies the proven remote key and checks policy again before EasyTier delivers the packet to SSH. The DNS query itself is local, not forwarded over the mesh.

## 08 · Direct vs. relay (1:46)

**One encrypted session. Two possible underlay paths.**

iroh prefers direct UDP after NAT traversal. If a direct path is unavailable, a configured private relay can forward encrypted QUIC packets without decrypting them. The relay is not the trust authority. Without a relay, peers need usable direct reachability/address hints. The minimal endpoint preset disables n0 DNS/pkarr discovery and default relays. MeshPathSelector rejects underlay paths through the virtual subnet and configured exclusions.

## 09 · Run your private relay (2:01)

**Rendezvous and fallback without public relay dependency.**

For a private relay, install iroh-relay v1.6.0 on a public VPS. Configure TLS, min_protocol_version=iroh-relay-v3, endpoint allowlist and rate limits. Add its HTTPS URL to the signed bundle; configure require_relay_v3 on each node. Update the relay allowlist when membership changes. Relay setup and direct connectivity are deployment-dependent.

## 10 · MeshGuard (2:16)

**Allowed traffic passes. Everything else is denied.**

MeshGuard applies both inbound and outbound checks. It binds the virtual address to the proven Ed25519 key, validates packet types and IPv4/L4 structure, rejects fragments, and applies explicit TCP/UDP/ICMP rules. Bounded connection tracking allows replies for permitted flows without opening the reverse direction. The example allows SSH on TCP/22 but blocks an ungranted port and spoofed source addresses.

## 11 · Change policy & revoke (2:30)

**One new signature propagates through reachable peers.**

Increment the serial, sign the changed bundle, and seed it to one online node. Peer gossip over irohnet/bundle/1 propagates the new signed policy. Each receiving node verifies the signature and persisted serial, updates allowlist/policy/DNS, flushes conntrack and closes revoked connections. Disconnected peers update only after they receive the bundle; some address/route changes may need restart.

## 12 · Subnet & exit routes (2:44)

**Extend the mesh only with explicit grants.**

A signed gateway may advertise a LAN subnet or be an exit node. A policy rule must separately grant access to the destination CIDR or exit. Clients accept subnet routes by default, can opt out, and explicitly opt in to an exit node with use_exit_node. EasyTier uses smoltcp userspace proxying. Traffic outside the gateway is no longer protected by the mesh tunnel itself.

## 13 · Benefits & trade-offs (2:58)

**Control comes with responsibility.**

Benefits: self-controlled trust, direct connectivity, private relay, stable names and IPs, explicit per-service policy, no always-online controller, coexistence with Tailscale through scoped DNS and path exclusions. Trade-offs: manage the admin key, signed bundles and relay availability; IPv4-only overlay; no default public discovery; revocations depend on propagation; static mode lacks the signed-bundle guard; this is not an anonymity service or a security audit. Default key exchange is classical, not post-quantum.

## 14 · Verify & operate (3:16)

**Your mesh is ready when the checks pass.**

Check meshctl status or irohnet status, confirm signed-bundle mode and serial, test .mesh resolution, ping if ICMP is allowed, SSH on the authorized port, and inspect direct/relayed path and guard counters. Keep the admin key off normal nodes, maintain relay and bundle configuration, and review the security and operations guides. The repo documents testing, but this explainer does not independently execute the VPN.