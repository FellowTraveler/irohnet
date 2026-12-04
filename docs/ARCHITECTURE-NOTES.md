# irohnet architecture notes (M0 recon)

Recon of EasyTier's peer transport, and the proposed seam for an iroh
transport. Every claim cites a file in this repository (EasyTier v2.7.1,
merged as the fork base) or in iroh v1.6.0.

## Pinned versions

| Project | Version | Notes |
|---|---|---|
| EasyTier | `v2.7.1` (commit `0d9c52b1`, 2026-11-16) | Workspace pins Rust 1.95 (`rust-toolchain.toml`). |
| iroh | `1.6.0` (tag `v1.6.0`, 2026-12-02) | `rust-version = "1.91"`. QUIC engine is `noq` 1.6 (n0's quinn fork). |

A spike adding `iroh = "=1.6.0"` to the `easytier` crate built cleanly on
macOS arm64 with Rust 1.95, beside EasyTier's own `quinn` 0.11.

## Crate roles

- `easytier-core`: portable policy. Peers, routing (OSPF), connectivity
  (manual, direct, hole punching, STUN), listeners, packet plane, ACL.
  It must not open real sockets (`docs/core-architecture.md`, "Crate
  dependency direction").
- `easytier`: native composition root. Real sockets, TUN, routes, DNS, and
  the native protocol engines (WebSocket, QUIC, WireGuard, KCP).
- `easytier-proto`: generated protobuf and RPC types.

## How a tunnel protocol plugs in

A **Tunnel** is a split packet stream and sink plus metadata
(`easytier-core/src/tunnel/mod.rs:86-92`):

```rust
pub type SplitTunnel = (Pin<Box<dyn ZCPacketStream>>, Pin<Box<dyn ZCPacketSink>>);
pub trait Tunnel: Send { fn split(&self) -> SplitTunnel; fn info(&self) -> Option<TunnelInfo>; }
```

`TunnelInfo` carries only `tunnel_type`, `local_addr`, `remote_addr` and
`resolved_remote_addr` (`easytier-proto/proto/common.proto:238-243`). The
accepted-tunnel handler rejects a tunnel without info
(`easytier-core/src/peers/admission.rs:37-39`).

There are two seams:

1. **Socket upgraders** (TCP, UDP, QUIC, WireGuard, WebSocket). Core opens a
   socket to a resolved `IP:port`, then a `ClientProtocolUpgrader` /
   `ServerProtocolUpgrader` turns it into a Tunnel
   (`easytier-core/src/connectivity/protocol/mod.rs:66-154`). QUIC uses this
   seam: `ConnectedTransport::Udp` in
   `easytier/src/tunnel/protocol/adapters/quic.rs:46`.
2. **External tunnels** (FakeTCP, Unix, WASI WebSocket). A factory produces a
   finished Tunnel, so the protocol owns its own sockets:
   - listen side: `ExternalListenerFactory` →
     `SocketListener<Accepted = AcceptedTransport>` returning
     `AcceptedTransport::Tunnel` (`easytier-core/src/listener/mod.rs:28-44`,
     `easytier-core/src/listener/transport.rs:40-44`, `127-129`);
   - connect side: `ExternalTunnelConnector`
     (`easytier-core/src/connectivity/manual/mod.rs:122-127`), reached through
     `ConnectorRuntime::connect_external_tunnel`
     (`easytier-core/src/connectivity/composite.rs:105-115`).

**iroh belongs on seam 2.** It dials an endpoint ID, not an `IP:port`, and owns
its sockets, hole punching and relays. QUIC is the wrong template.

Before M1, seam 2 was only half built for native hosts: the native external
listener factory knew only `faketcp` and `unix`, no native type implemented
`connect_external_tunnel`, and `validate_manual_url` rejected unknown schemes
before the external branch could run.

### The seam as built in M1

Nothing in upstream EasyTier registers a transport, so its behaviour is
unchanged. M2 plugs iroh in through one public entry point:

- **Entry point.** `NativeInstanceFactory::with_external_transport` takes a
  `NativeExternalTransport` (listener factory, connector, optional admission
  policy) and wires it through the production composition path
  (`easytier/src/instance/external_transport.rs`,
  `easytier/src/instance/factory.rs:143`,
  `easytier/src/instance/composition.rs:223`).
  `easytier/tests/external_transport.rs` proves it from outside the crate:
  two instances peer over an in-memory transport.
- **Listener plan.** Any configured listener scheme the external factory
  supports, and that core does not plan itself, becomes an `External`
  listener with no IPv6 shadow (`easytier-core/src/listener/plan.rs:164`).
  Accepted tunnels take the existing `AcceptedTransport::Tunnel` path that
  `unix` and `faketcp` use.
- **Dialling.** `validate_connector_url` accepts a scheme the host connects as
  an external tunnel (`easytier-core/src/connectivity/manual/mod.rs:61`), and
  endpoint resolution stops at such a scheme (`:650`), so `connect`,
  `add_connector` and `reconnect` reach `connect_external_tunnel`.
  `ConnectorHostAdapter` carries the instance's connector and asks it before
  the process-wide runtime (`easytier-core/src/connectivity/composite.rs:155`,
  `:240`).
- **Native listeners.** `RuntimeExternalListenerFactory::with_extra` adds the
  transport's factory beside `faketcp` and `unix`
  (`easytier/src/instance/listeners.rs:18-60`).
- **Tunnel admission.** The policy reaches the peer manager through
  `CoreHostAdapters.tunnel_admission`
  (`easytier-core/src/instance/mod.rs:309`) and is checked before any
  handshake, outbound and inbound
  (`easytier-core/src/peers/peer_manager.rs:2042`, `:2095`). Every
  non-test `PeerConn` is built in one of those two functions; the
  foreign-network path (`:2199`) is reached only from the inbound one.
  `AllowedTunnelTypes` admits an exact list of tunnel types and refuses a
  tunnel with no info. The policy can be set once; with none, every tunnel is
  admitted.

### Requirements the iroh transport must meet (found in M1)

- A dialled tunnel must report the dialled URL (`iroh://<endpoint-id>`) as
  `TunnelInfo.remote_addr`. The connector manager marks a connector alive by
  that field (`easytier-core/src/peers/conn/peer_map.rs:85-98`); otherwise it
  redials every second.
- A peer found through TXT/SRV/HTTP discovery reports tunnel type
  `txt-iroh` (or similar), which an exact-match `["iroh"]` policy refuses.
  Mesh mode does not use discovery URLs, so this fails closed; allow the
  prefixed form only if discovery is ever wanted.
- Every instance runs an internal `ring://<uuid>` listener, and in-process
  "attached ring" tunnels pass the same admission check. An iroh-only policy
  refuses them; M2 must confirm nothing mesh mode needs depends on them.
- One transport per factory: every instance the factory creates shares it,
  which suits the one-instance daemon.

### Places a new scheme must be registered

Traced from `quic` and `wg`:

- `easytier/src/tunnel/mod.rs:127-156` (`IpScheme`; drives `-l` parsing).
- `easytier/src/core.rs:539-579` (listener CLI parsing).
- `easytier-core/src/connectivity/protocol/mod.rs:23-64` (scheme metadata).
- `easytier-core/src/listener/plan.rs:141-163` (listener kinds).
- `easytier-core/src/connectivity/manual/mod.rs:46-75` (manual URL validation).
- `easytier-core/src/connectivity/direct/mod.rs:430-432` (drops listener
  URLs without host/port).
- `easytier/src/tunnel/protocol/adapters/mod.rs:17-43` (adapter registry).
- `easytier/src/instance/listeners.rs:19-41` (native external listeners).

## Call graph

### Inbound

```
iroh Endpoint::accept ─► (new) iroh SocketListener::accept
  └─► AcceptedTransport::Tunnel ─► ProtocolAcceptedTransportHandler
        (easytier-core/src/listener/transport.rs:104-169)
      └─► PeerAcceptedTunnelHandler::handle_tunnel   (peers/admission.rs:35-77)
          └─► PeerConnectionAdmission::add_tunnel_as_server_with_origin
                (peers/peer_manager.rs:2061-2182)
              ├─ check_resolved_remote_addr_not_from_virtual_network  (:2067, def :786-812)
              ├─ PeerConn::do_handshake_as_server_ext   (Noise XX or secret digest)
              └─ add_new_peer_conn   (peers/peer_manager.rs:382-419)
                 └─ PeerConn::start_recv_loop   (peers/conn/peer_conn.rs:1357-1437)
                    └─ PeerPacketRouter::handle_packet   (peers/peer_manager.rs:3088-3219)
                       ├─ to_peer_id != me → forward (≤7 hops)
                       └─ handle_local_packet → filter pipeline
                          └─ NicPacketProcessor → TUN   (peers/peer_manager.rs:457-486)
```

### Outbound

```
-p iroh://<id> ─► ManualConnectorManager::add_connector ─► validate_manual_url
  └─► reconnect_with_ip_version (connectivity/manual/mod.rs:780-901)
      ├─ host.supports_external_tunnel(scheme) → connect_external_tunnel   (new, native)
      └─► add_client_tunnel_with_peer_id_hint → do_handshake_as_client → add_new_peer_conn
TUN packet ─► PeerOutboundPacketRouter (ACL outbound, peers/peer_manager.rs:2551-2560)
  └─► send_msg_internal ─► PeerConn sink ─► Tunnel sink ─► iroh connection
```

## Discovery, NAT traversal, relaying in EasyTier

- **Direct connector:** asks peers over RPC for their listener URLs and dials
  them (`easytier-core/src/connectivity/direct/mod.rs:370-473`, `1051-1076`).
- **Hole punching:** UDP and TCP state machines under
  `easytier-core/src/connectivity/hole_punch/`, gated by
  `disable_udp_hole_punching` / `disable_tcp_hole_punching`. STUN, direct and
  hole-punch modules exist only in `CoreConnectivityMode::Full`
  (`easytier-core/src/instance/mod.rs:535`, `720-733`).
- **Relaying:** packets with `to_peer_id != my_peer_id` are forwarded through
  peers along the OSPF route (`easytier-core/src/peers/peer_manager.rs:3114-3213`).
  `disable_relay_data` drops forwarded data at the transit node; `p2p_only`
  refuses to send without a direct connection. Control and RPC traffic is
  still forwarded.

With iroh, discovery, NAT traversal and relaying move into the transport.
EasyTier's own direct connector, hole punching, STUN and peer relaying are
redundant.

## Security findings that shape the design

These are properties of upstream EasyTier, established in the code.

1. **No binding between a packet's source and the connection it came in on.**
   `start_recv_loop` tags each packet with its ingress connection but never
   checks `from_peer_id` against it (`easytier-core/src/peers/conn/peer_conn.rs:1366-1424`).
   `NicPacketProcessor` writes any decoded data packet to the TUN device
   without checking its source IP (`easytier-core/src/peers/peer_manager.rs:457-486`).
2. **Virtual IPs are self-asserted.** A node advertises its own `ipv4_addr` and
   `proxy_cidrs`; receivers accept the advertisement, and conflicts resolve by
   path length (`easytier-core/src/peers/route/peer_ospf_route.rs:550-617`,
   `787-796`).
3. **The ACL fails open.** It passes every non-data packet and any packet it
   cannot parse ("allow all unknown packets",
   `easytier-core/src/peers/acl/filter.rs:316-337`). Transit nodes do not run it.
4. **Peer IDs are random self-chosen `u32`s** (`easytier-core/src/peers/peer_manager.rs:192`).
5. **Proxy features act on a peer's behalf as root.** KCP and QUIC proxies,
   SOCKS5 and port forwarding open sockets on the receiving node. Their
   traffic is not plain IP packets, so a port policy on IP headers cannot see
   it. This is the "forwarding escapes policy" class from Tailscale's
   [SSH findings](https://tailscale.com/blog/tailscale-ssh-findings-fixes).

Conclusion: EasyTier's peer layer cannot be the trust boundary. The only
trustworthy fact at a receiver is "this packet arrived on the iroh connection
whose remote key is K".

## iroh facts used by the design

- **Admission hook:** `EndpointHooks::after_handshake` runs once the remote
  endpoint ID is proven and can reject the connection
  (`iroh/src/endpoint/hooks.rs:87-111`). NAT traversal starts *before* it, so
  a rejected remote may already know our direct addresses (`hooks.rs:93-95`).
- **Datagrams:** `send_datagram`, `read_datagram`, `max_datagram_size`
  (`iroh/src/endpoint/connection.rs:918-1038`). The size is only guaranteed to
  be "a little over a kilobyte" and changes with path MTU.
- **Relays:** `RelayMode::{Disabled, Default, Staging, Custom(RelayMap)}`
  (`iroh/src/endpoint.rs:2051-2063`). `presets::N0` also publishes to and
  resolves from n0's DNS/pkarr servers (`iroh/src/endpoint/presets.rs:98-136`);
  `presets::Minimal` sets only the crypto provider.
- **Path type:** `Connection::paths()` lists direct (`Ip`) and `Relay` paths,
  for the direct-versus-relayed log.

### Constraints that shape the daemon and CLI

Checked in the iroh 1.6.0 source (first reported against 1.0.0 by a sibling
project):

- **One live relay connection per endpoint key.** A second client with the
  same key makes the relay drop the first: "Another endpoint connected with
  the same endpoint id" (`iroh-relay/src/protos/relay.rs:126-128`). So only
  the daemon may bind an endpoint with the device key. `info` and status
  commands must ask the daemon over its RPC, and a restarted daemon must not
  overlap the old one (single launchd instance, lock on the key file).
- **A fixed listen port is all-or-nothing.** `bind_addr` fails when the port
  is taken unless `bind_addr_with_opts` marks it not required
  (`iroh/src/endpoint.rs:371`, `432-499`). Default to port 0. A fixed port
  is optional config, for firewall rules and hermetic tests.
- **Post-quantum key exchange is opt-in.** It needs the `tls-aws-lc-rs` feature
  (`iroh/Cargo.toml:162`) plus rustls `prefer-post-quantum`; the default ring
  backend is classical X25519. Endpoint identity stays Ed25519 either way.
  This is a candidate hardening item for `SECURITY.md`.
- **Dialling your own endpoint ID is refused** with `SelfConnect`
  (`iroh/src/endpoint.rs:947-948`, check at `1158`). The membership list
  includes the local device, so the full-mesh dialler must skip itself.

### Measured datagram budget

Spike: two iroh 1.6.0 endpoints on one Mac, `presets::Minimal`, a local
`iroh-relay --dev`.

| Path | `max_datagram_size()` | 1 byte more |
|---|---|---|
| Direct (loopback UDP) | 1414 | `TooLarge` |
| Relayed (local relay, HTTP) | 1414 | `TooLarge` |

Real internet paths start lower (iroh's initial QUIC MTU) and grow with path
MTU discovery. A 1280-byte TUN MTU plus EasyTier's peer header fits a
settled path; packets that don't fit take the stream fallback.

## Proposed seam

1. **iroh tunnel adapter** (new crate, native side): one `iroh::Endpoint` per
   instance, registered as an external listener factory and as the native
   `connect_external_tunnel` for scheme `iroh`. Peer URLs are
   `iroh://<endpoint-id>`. Each EasyTier packet travels as one QUIC datagram,
   or on a length-prefixed stream when larger than `max_datagram_size()`.
   `TunnelInfo.remote_addr` carries the endpoint ID.
2. **Mesh guard inside the adapter**, where both the proven endpoint ID and
   the packet are available. It applies cryptokey routing (as in WireGuard):
   inbound data must come from an address the signed membership list assigns
   to that endpoint; outbound data may only go to the endpoint that owns the
   destination address. The policy is checked on both ends, and unknown
   packet types are dropped. EasyTier encryption is off on this path because
   iroh's TLS 1.3 already provides it; the guard drops any packet still
   marked encrypted or compressed, so it fails closed.
3. **One upstream admission gate** next to
   `easytier-core/src/peers/peer_manager.rs:2067`: in mesh mode, reject every
   tunnel that is not `iroh`. This closes all other paths into
   `add_new_peer_conn` (TCP/UDP listeners, direct connector, hole punching)
   in one place.

## M0 test evidence

- **Build:** `cargo build -p easytier --bins` on macOS arm64, Rust 1.95: OK
  (1m45s, upstream warnings only).
- **Two local nodes (macOS, `--no-tun`):** B peered with A over
  `tcp://127.0.0.1`, `p2p`, latency 0.25 ms, 0% loss. An SSH session through
  B's SOCKS5 to A's virtual IP `10.77.0.1:22` completed the SSH handshake
  (`SSH-2.0-OpenSSH_10.5`, host key exchanged); login was refused only
  because the test had no authorized key.
- **TUN ping and the upstream test baseline** need root, so they run in a
  Linux VM (Colima profile `irohgate`, Ubuntu 24.04 aarch64, Rust 1.95).
- **Real TUN, two network namespaces joined by a veth pair:** each node got a
  `tun0` with its virtual IP. `ping 10.77.0.1` from the other namespace:
  5/5 received, average 0.6 ms. A TCP payload sent to `10.77.0.1:41800`
  arrived intact.
- **Upstream test baseline:** `cargo nextest run --profile ci` over
  `--package easytier --package easytier-core --features full`, as root:
  **2089 tests run, 2089 passed, 5 skipped** (307 s).
  The run needs upstream CI's environment from `.github/workflows/test.yml`:
  `miniupnpd`, `modprobe br_netfilter tun`,
  `net.bridge.bridge-nf-call-iptables=0` (and `ip6tables`), IPv6 on `lo` with
  `2001:db8::2/64`, `nofile` 1048576 and
  `EASYTIER_LINUX_BPF_INTEGRATION=required`. Without the bridge sysctl, 468
  namespace tests time out, because Docker's `FORWARD DROP` policy filters
  bridged traffic.

## M2 findings and test evidence

Built in the new workspace crate `easytier-iroh/` (`iroh = "=1.6.0"`, binary
`irohnet`), with zero edits to upstream EasyTier crates beyond adding the
workspace member in root `Cargo.toml`.

- **Ring-tunnel independence confirmed:** Mesh-mode instances configured with
  `AllowedTunnelTypes::new(["iroh"])` start, peer, exchange routes, and pass
  ICMP/TCP traffic over real TUN devices without admitting any internal `ring`
  tunnels.
- **Tunnel-in-tunnel routing loop prevented (`MeshPathSelector`):** When
  EasyTier brings up `tun0`/`utun` (e.g. `10.77.0.1/16`), iroh's interface
  watcher discovers that local IP and advertises it during QUIC NAT traversal.
  In a relayed Linux netns test, iroh upgraded the relayed connection to a
  "direct" path at `10.77.0.1:<port>`, looping QUIC inside TUN inside QUIC.
  `easytier-iroh/src/path_selector.rs` installs a custom `iroh` `PathSelector`
  (`unstable-custom-transports` feature, zero extra dependencies) that excludes
  any IP path whose remote or local address lies inside the mesh virtual subnet
  (`virtual_ipv4.network()`), while preserving direct-over-relay and IPv6 bias
  for real underlay addresses.
- **Automated test evidence (macOS arm64 + Linux aarch64 `irohgate` VM):**
  - `cargo test -p easytier-iroh`: 25 unit + 2 integration tests passed on both
    macOS and Linux (including real local `iroh-relay --dev` with
    `disable_ip_transports = true`, unauthorized peer rejection in
    `after_handshake`, oversized stream fallback, and `CODE_FRAME_VIOLATION`
    connection closure).
  - `cargo clippy -p easytier-iroh -p easytier -p easytier-core --all-targets --no-deps -- -D warnings`
    in the Linux VM: 0 warnings, 0 errors. `cargo fmt --all -- --check`: clean.
  - Real Linux TUN (`mtu 1280`) across 3 network namespaces (`m2a`, `m2b`,
    relay `m2r`):
    - Direct UDP: 5/5 ping (1.27 ms avg), 3/3 exact 1280B DF ping (`-M do -s 1252`),
      64 KiB TCP payload verified byte-for-byte, `path="direct"` logged
      (`max_datagram` 1162 → 1288).
    - Relayed (direct UDP between `m2a` and `m2b` dropped via `iptables`):
      5/5 ping (1.82 ms avg), 3/3 exact 1280B DF ping, 64 KiB TCP payload
      verified byte-for-byte, `path="relayed"` logged (no loop into
      `10.77.0.0/16`).
- **Manual two-Mac cross-network acceptance (Apple Silicon arm64 on Wi-Fi ↔
  Intel x86_64 on cellular phone hotspot, Tailscale running side-by-side):**
  - Ping `10.77.0.1` ↔ `10.77.0.2`: 5/5 received (0% loss, 54.5 ms min /
    100.6 ms avg). Exact 1280B DF ping (`ping -D -s 1252`): 3/3 received (0%
    loss).
  - SSH (`10.77.0.1` → `10.77.0.2`) and interactive macOS Screen Sharing
    (`open vnc://10.77.0.2`, `RFB 003.889`) both succeeded over `utun` at MTU
    1280 while Tailscale stayed active undisturbed.
  - Observed initial `max_datagram=Some(1162)` on the cellular path (below the
    1280B TUN MTU + 16B header), confirming the uni-stream fallback is
    exercised on real internet paths and handles full-MTU ICMP and Screen
    Sharing cleanly (validates D12).
  - iroh holepunched direct to the cellular CGNAT endpoint (`172.56.95.135`,
    ~60 ms), and also noticed Tailscale's `utun` IP (`100.82.204.68`) as a
    candidate. Added optional `exclude_cidrs` in `node.toml` (wired into
    `MeshPathSelector` alongside the automatic mesh virtual subnet) so
    deployments coexisting with Tailscale can exclude `100.64.0.0/10`.

## M3 findings and test evidence (self-hosted `iroh-relay`)

Added relay hardening options (`relay_only`, `require_relay_v3` →
`Builder::min_relay_protocol_version(RelayProtocolVersion::V3)`) to
`easytier-iroh`, plus `iroh-relay 1.6.0` deployment artifacts in
`deploy/relay/` (`relay.toml.example`, hardened `iroh-relay.service`,
`install-relay.sh`, optional `com.irohnet.relay.plist`) and `docs/RELAY.md`.

- **Relay protocol v3 and allowlist behavior (`iroh-relay 1.6.0`):**
  - Setting `min_protocol_version = "iroh-relay-v3"` with canonical `relay_urls`
    on the server and `require_relay_v3 = true` on `irohnet` binds each client's
    handshake signature to the dialed relay URL, preventing relay-to-relay
    handshake replay.
  - Note on `[access] allowlist` client logs: an unlisted client still receives
    a latency probe reply and logs `home is now relay ...` before the
    authenticated WebSocket upgrade; the relay then rejects the upgraded
    connection (`The relay denied our authentication (not authorized)`), so the
    unlisted endpoint never completes `endpoint.online().await`.
- **Automated tests (macOS arm64 + Linux aarch64 `irohgate` VM):**
  - `cargo test -p easytier-iroh`: 26 unit + 2 integration tests passed on both
    macOS and Linux (including `relay_only` / `require_relay_v3` validation and
    live relayed peering).
  - `cargo clippy -p easytier-iroh --all-targets --no-deps --offline -- -D warnings`
    clean on macOS and Linux; `cargo fmt --all -- --check` clean.
- **Linux VM symmetric-NAT + private-relay acceptance (`ref/m3/vm-symmetric-nat-test.sh`):**
  - **Template TLS boot:** `deploy/relay/relay.toml.example` (patched with
    self-signed `Manual` cert and loopback ports) booted `iroh-relay 1.6.0`
    cleanly with TLS, `iroh-relay-v3`, `[access] allowlist`, and `[limits]`;
    `https://127.0.0.1:43443/ping` returned HTTP `200`.
  - **Symmetric NAT (no internet / n0 relays unreachable):** Two `irohnet` nodes
    (`m3a`, `m3b`) behind independent `iptables MASQUERADE --random-fully`
    routers with stateful inbound `DROP` peered via our private `iroh-relay`
    with `require_relay_v3 = true` and `access.allowlist = [ID_A, ID_B]`:
    - Standard ping: 5/5 received (0% loss, 1.354 / 1.675 / 1.920 ms).
    - Exact 1280B DF ping (`-M do -s 1252`): 3/3 received (0% loss, 1.733 ms avg).
    - 64 KiB TCP transfer: matched byte-for-byte.
    - Selected path logged `path="relayed" addr=relay:http://198.51.100.254:43342/ max_datagram=Some(1162)`.
  - **Relay allowlist enforcement:** Unlisted 3rd node `m3c` on the WAN bridge
    was rejected on every upgrade attempt (`The relay denied our authentication
    (not authorized)`) and never came online.
- **Pending manual acceptance (Task 4):** Deploy `iroh-relay` on a cloud VPS
  with Let's Encrypt TLS and verify Apple Silicon ↔ Intel Mac over the VPS
  relay with `require_relay_v3 = true`.

## M4 findings and test evidence (signed bundle, policy, guard, revocation)

Implemented the full M4 trust boundary inside `easytier-iroh/` with zero edits
to upstream EasyTier crates:

- **Signed bundle + monotonic serial store (`bundle.rs`, `bundle_store.rs`):**
  - TOML envelope carrying the exact UTF-8 payload text signed with strict
    Ed25519 (`iroh::PublicKey::verify`) over domain-separated bytes
    `b"irohnet-bundle-v1\0" || payload_bytes`. Both envelope and payload reject
    unknown fields (`deny_unknown_fields`), cap bundle size at 256 KiB before
    parsing, and persist the highest verified serial atomically to
    `<bundle_path>.serial` before updating the bundle file.
- **Deny-by-default policy + bounded conntrack (`policy.rs`, `conntrack.rs`):**
  - Compiles membership + `(src, dst, proto, ports)` rules with `*`,
    `device:<name>`, and `tag:<tag>` selectors. Bounded conntrack (4096 entries;
    TCP 300 s, UDP 60 s, ICMP 30 s) allows return packets for unidirectional
    rules while refusing unsolicited reverse TCP `SYN` packets, and flushes on
    every bundle update.
- **Fail-closed mesh guard (`guard.rs`, `packet_parse.rs`, `tunnel.rs`):**
  - Runs inside `IrohTunnel` on both ingress and egress: enforces membership,
    D5 marker rejection (`ENCRYPTED`, `COMPRESSED`, `EXIT_NODE`), packet-type
    allowlist (`Data`, `HandShake`, `Ping`, `Pong`, `RpcReq`, `RpcResp`),
    `forward_counter <= 2` (EasyTier initializes `forward_counter = 1` in
    `fill_peer_manager_hdr` and increments once to `2` on direct outbound
    routing), strict IPv4 + L4 parsing rejecting all IPv4 fragments, D4
    cryptokey address binding, and policy + conntrack with atomic drop counters.
- **Live revocation & peer sync (`registry.rs`, `bundle_sync.rs`, `listener.rs`, `connector.rs`):**
  - `ConnectionRegistry` tracks live peer QUIC connections and immediately
    closes revoked peers with application code `0x1003` (`CODE_PEER_REVOKED`).
  - `BundleRuntime` watches local `bundle_path` and gossips newer signed
    bundles over ALPN `irohnet/bundle/1` using uni streams (preserving
    `MAX_CONCURRENT_BIDI_STREAMS = 0`).
- **Fuzz targets & security documentation:** Added `cargo-fuzz` targets under
  `fuzz/fuzz_targets/` (`framing`, `bundle`, `policy`) and root `SECURITY.md`.
- **Automated & Linux VM real-TUN verification:**
  - `cargo test -p easytier-iroh`: **41/41 passed** (38 unit + 3 integration,
    including live `irohnet/bundle/1` sync, `CODE_PEER_REVOKED` connection
    teardown, forged/replayed bundle rejection, and 257-case adversarial parser
    corpus) on both macOS arm64 and Linux aarch64 (`irohgate` VM).
  - `cargo clippy -p easytier-iroh --all-targets --no-deps --offline -- -D warnings`
    and `cargo fmt --all -- --check`: clean on macOS and Linux.
  - Real Linux TUN 3-namespace acceptance (`ref/m4/vm-m4-security-test.sh`):
    - Startup refused both rogue-signed and byte-tampered bundles.
    - Allowed unidirectional rule (`m4a → m4b:41822` TCP) + stateful TCP reply
      passed; denied port (`41880`) and reverse direction (`m4b → m4a:41822`)
      both blocked by `MeshGuard`.
    - D4 source-IP spoofing (`m4c` claiming `10.77.0.1` on `tun0` to reach
      `m4b:41822`) blocked.
    - Live revocation: writing `serial = 2` (removing `m4c`) to `m4a` synced
      to `m4b` over `irohnet/bundle/1` and persisted `serial = 2` in <10 s,
      cutting off `m4c` from both `m4a` and `m4b` while `m4a ↔ m4b` stayed
      online (3/3 ping, 1.38 ms avg). Rolling `m4b`'s bundle back to `serial = 1`
      and restarting failed closed with `refusing bundle rollback`.

## M5 findings and test evidence (signed-bundle mesh DNS)

Added an authoritative, loopback-only UDP DNS responder (`easytier-iroh/src/dns.rs`)
backed strictly by the admin-signed bundle (rather than EasyTier's OSPF-driven
MagicDNS, avoiding untrusted peer name advertisements and Tailscale `100.100.100.100`
conflicts):

- **Authoritative resolution & live updates:** Serves `A`, `AAAA` (NODATA), and
  `PTR` (`in-addr.arpa`) for `<device>.<dns_tld>` (default `.mesh`, TTL 30 s)
  from an `ArcSwap<DnsCatalog>` updated atomically by `BundleRuntime` on local
  bundle reload or `irohnet/bundle/1` sync. Returns `NXDOMAIN` for unknown/revoked
  `.mesh` names and `REFUSED` for any non-mesh domain. Refuses non-loopback
  `dns_listen_addr`.
- **macOS `/etc/resolver/mesh` helper & docs:** Added `irohnet dns resolver-config`
  and `docs/DNS.md` (default loopback port `127.0.0.1:10053` documented in
  `.env.example`), plus `fuzz/fuzz_targets/dns.rs`.
- **Verification (macOS arm64 + Linux aarch64 `irohgate` VM):**
  - `cargo test -p easytier-iroh --offline`: **45/45 passed** (42 unit + 3
    integration, including live UDP catalog swap and 257-case adversarial DNS
    parser corpus) on macOS and Linux.
  - `cargo clippy -p easytier-iroh --all-targets --no-deps --offline -- -D warnings`
    and `cargo fmt --all -- --check`: clean on macOS and Linux.
  - Real Linux TUN + OS stub-resolver test (`ref/m5/vm-m5-dns-test.sh`):
    - `m5a` (`/etc/netns/m5a/resolv.conf -> 127.0.0.1:53`) resolved `m5b.mesh`
      → `10.77.0.2`, reverse PTR `10.77.0.2` → `m5b.mesh`, and passed `ping -c 3
      m5b.mesh` (3/3, 1.21 ms avg).
    - `m5b` on non-standard port `127.0.0.1:10053` answered `m5c.mesh` →
      `10.77.0.3`, `nobody.mesh` → `NXDOMAIN`, `example.com` → `REFUSED`.
    - Live bundle sync (`serial = 2`, revoking `m5c` and adding `m5d = 10.77.0.4`)
      propagated over `irohnet/bundle/1` and updated DNS atomically on both
      nodes (`m5c.mesh` → `NXDOMAIN`, `m5d.mesh` → `10.77.0.4`).

## M6 findings and test evidence (signed subnet routes & exit nodes)

Enabled subnet routers (`advertise_routes`) and exit nodes (`exit_node`) over
iroh while keeping the admin-signed bundle and `MeshGuard` as the sole trust
boundary, with zero edits to upstream EasyTier crates:

- **Signed bundle route grants & policy selectors (`bundle.rs`, `policy.rs`):**
  - Added optional `advertise_routes: Vec<Ipv4Cidr>` and `exit_node: bool` on
    `BundleDevice`, validated fail-closed (no overlap with mesh subnet, no
    `0.0.0.0/0` in `advertise_routes`, no overlapping advertised routes across
    devices).
  - Added `dst` policy selectors `"cidr:<ipv4/prefix>"` and `"exit"` (valid in
    `dst` only; deny-by-default).
- **`MeshGuard` route/exit enforcement (`guard.rs`):**
  - Extended D4 cryptokey routing with `RouteScope` (`MeshDevice`,
    `SubnetRequest`/`SubnetReply`, `ExitRequest`/`ExitReply`). Forward exit
    traffic requires `hdr.is_exit_node()` AND `policy.is_exit_node(&gateway)`
    AND `policy.allows_exit(...)`; forward subnet traffic requires
    `policy.advertises_ip(&gateway, dst_ip)` AND `policy.allows_cidr(...)`;
    return traffic must match bounded reverse conntrack (blocking unsolicited
    inbound connections from routed subnets or exit gateways).
- **EasyTier feature & config wiring (`easytier-iroh/Cargo.toml`, `config.rs`):**
  - Enabled EasyTier `"smoltcp"` and `"proxy-cidr-monitor"` features (fixing
    the M2/M3 `proxy CIDR monitor host is unavailable` message and enabling
    userspace TCP/UDP/ICMP proxying without manual NAT rules).
  - Clients set `config.set_routes(Some(signed_peer_routes + exit_routes))`
    (blocking rogue OSPF route injection) and exclude peer `advertise_routes`
    in `MeshPathSelector`.
- **Verification (macOS arm64 + Linux aarch64 `irohgate` VM):**
  - `cargo test -p easytier-iroh --offline`: **47/47 passed** (44 unit + 3
    integration) on both macOS and Linux; clippy `-D warnings` and `cargo fmt`
    clean.
  - Real Linux TUN 4-namespace acceptance (`ref/m6/vm-m6-routes-test.sh`):
    - Signed subnet route (`198.51.100.0/24` behind `m6router`): 3/3 ping
      (1.32 ms avg), allowed TCP `41880` echo passed (`LAN-REPLY:hello-subnet`),
      denied TCP `41822` blocked by `MeshGuard`.
    - Signed exit node (`203.0.113.10` via `0.0.0.0/1` + `128.0.0.0/1`): 3/3
      ping (1.29 ms avg), allowed TCP `41943` echo passed
      (`WAN-REPLY:hello-exit`), denied TCP `41880` blocked by `MeshGuard`.
    - Live revocation (`serial = 2` clearing `advertise_routes` & `exit_node`
      gossiped via `irohnet/bundle/1`): immediately blocked both `198.51.100.10`
      and `203.0.113.10` while mesh device ping (`10.77.0.1 ↔ 10.77.0.2`)
      continued cleanly (3/3, 1.12 ms avg).

## M7 findings and test evidence (packaging, live status IPC, ops & CI)

Completed operational packaging, live daemon status querying (D11), upstream
sync tooling, bilingual documentation, and CI/supply-chain checks with zero
edits to upstream EasyTier crates:

- **Live daemon status IPC (`status.rs`, `irohnet status` / `meshctl status`):**
  - Read-only Unix domain socket server (`status_socket_path`, default
    `/var/run/irohnet.sock`) emits a bounded JSON `StatusSnapshot` (version,
    hostname, endpoint ID, virtual IPv4, uptime, bundle serial, policy rules,
    DNS listener, granted/peer/exit routes, `MeshGuard` allow/drop counters,
    and per-peer live iroh path + `max_datagram`) with zero secret material, so
    non-root users can query a root LaunchDaemon without binding the device key.
- **macOS & Linux packaging (`deploy/macos/`, `deploy/linux/`):**
  - macOS LaunchDaemon (`com.irohnet.daemon.plist`), `newsyslog.d` log rotation
    (`irohnet.newsyslog.conf`, 10 MiB × 5 archives), `node.toml.example`,
    idempotent `install-macos.sh` (creates `meshctl -> irohnet` symlink) and
    `uninstall-macos.sh`, plus Linux `deploy/linux/irohnet.service`.
- **Ops, CI & supply-chain checks:**
  - Safe dry-run-by-default `scripts/upstream-sync.sh` for auditing upstream
    EasyTier tags against our minimal M1 seam.
  - `.github/workflows/irohnet-ci.yml` (Linux fmt/clippy/test, macOS arm64
    build & test, macOS `x86_64-apple-darwin` cross-build, `cargo-audit` +
    `cargo-deny`) and root `deny.toml`.
  - Updated `README.md`, added Simplified Chinese `README_CN.md`, and wrote
    `docs/OPERATIONS.md`.
- **Verification:**
  - `cargo test -p easytier-iroh --offline`: **48/48 passed** (45 unit + 3
    integration) on both macOS arm64 and Linux aarch64 (`irohgate`).
  - `cargo clippy -p easytier-iroh --all-targets --no-deps --offline -- -D warnings`,
    `cargo fmt --all -- --check`, and Intel Mac `cargo check --target x86_64-apple-darwin -p easytier-iroh --bin irohnet`:
    all clean.
  - `plutil -lint` passed on both macOS plists; `bash -n` passed on all 4 shell
    scripts.
