# Security Model (`irohnet`)

`irohnet` is a private mesh VPN built by pairing EasyTier's virtual NIC and
routing plane with an **iroh 1.7.0** QUIC transport and a fail-closed mesh
guard. This document describes the trust boundaries, cryptographic guarantees,
hardening controls, and known limitations.

## 1. Threat Model & Trust Boundaries

| Component | Trust Level | Security Property |
|---|---|---|
| **Offline admin signing key** | Fully trusted (kept offline; never stored on mesh nodes) | Root of authority for device membership, virtual IP assignment, relay list, and port policy. |
| **Pinned `admin_pubkey` + local `device.key`** | Trusted per node | Device identity (`0600` file) and verification anchor for signed bundles. |
| **`MeshGuard` inside `easytier-iroh`** | **Primary enforcement boundary (D3)** | Sees both the cryptographically proven remote `EndpointId` and the plaintext EasyTier packet. |
| **EasyTier peer/routing layer** | **Not a trust boundary** | Upstream EasyTier trusts self-asserted virtual IPs and peer IDs, and its ACL fails open on unknown packets. `irohnet` restricts EasyTier to `AllowedTunnelTypes::new(["iroh"])` (D6) and enforces all security invariants in `MeshGuard`. |
| **Self-hosted `iroh-relay`** | **Untrusted for confidentiality and authorization (D8)** | Sees only encrypted QUIC packets and public `EndpointId`s. A compromised relay can deny service, but cannot read traffic, forge packets, or admit unauthorized devices. |
| **Enrolled peer devices** | Least-privileged | A compromised member can only communicate using its own assigned IPv4 and only on ports allowed by the signed policy. It cannot spoof another device's IP, forge bundles, or roll back policy. |
| **Unenrolled / internet hosts** | Hostile | Rejected at both the relay `[access] allowlist` and the node's `PeerAllowlist` (`EndpointHooks::after_handshake`, close code `0x1001`). |

## 2. Cryptographic Primitives & Key Management

- **Device & admin identities:** Ed25519 keys (`iroh::SecretKey` / `PublicKey`).
  - Device keys and admin keys are stored with mode `0600`; `key_store` checks
    file permissions via `fstat` and refuses to load any key readable by group
    or other (`mode & 0o077 != 0`).
  - Secret key material is held in `zeroize::Zeroizing` buffers during loading
    and never printed in logs, CLI output, or `Debug` formatting.
  - Exclusive file locking (`File::try_lock`) prevents two local daemons from
    binding the same device key simultaneously (D11).
- **Transport encryption:** TLS 1.3 over QUIC (`iroh` 1.7.0 / `noq`) with
  post-quantum hybrid key exchange (`X25519MLKEM768`, enabled by default via
  `tls-ring-ml-kem`) and mutual Ed25519 peer authentication. EasyTier's own encryption and compression
  are disabled in mesh mode (D5) so `MeshGuard` can inspect plaintext IP/L4
  headers; any packet carrying `ENCRYPTED` or `COMPRESSED` flags is dropped
  fail-closed.
- **Signed bundles (D10):**
  - Signed with Ed25519 over domain-separated bytes
    `b"irohnet-bundle-v1\0" || payload_bytes` and verified using strict Ed25519
    verification (`ed25519_dalek::VerifyingKey::verify_strict` via
    `iroh::PublicKey::verify`).
  - Both envelope and payload TOML reject unknown fields (`deny_unknown_fields`).
  - **Anti-rollback:** Each bundle carries a strictly positive monotonic
    `serial`. When a newer bundle is accepted, the bundle file is atomically
    written and fsynced first, and then `<bundle_path>.serial` is atomically
    updated and fsynced so a crash or `ENOSPC` mid-update can never leave
    `.serial` ahead of `bundle.signed` and brick startup. Replaying an older
    valid bundle over the network or across a daemon restart is refused.
- **No third-party discovery (D7):** `IrohEndpoint` uses `presets::Minimal`
  (n0 DNS/pkarr and default n0 relays are never enabled).

## 3. Fail-Closed Guard Invariants (`easytier-iroh/src/guard.rs`)

Every packet on every `iroh://` tunnel passes through `MeshGuard` on both
egress and ingress:

1. **Membership check:** Both local and remote `EndpointId`s must be present in
   the currently active verified bundle.
2. **D5 marker check:** Packets with `ENCRYPTED` or `COMPRESSED` flags set in
   `PeerManagerHeader` are dropped. The `EXIT_NODE` flag is permitted only on
   `Data` packets routed toward a device explicitly granted `exit_node = true`
   in the signed bundle.
3. **Packet-type allowlist:** Only `Data`, `HandShake`, `Ping`, `Pong`,
   `RpcReq`, and `RpcResp` are permitted. Proxy/forwarding/legacy types
   (`KcpSrc/Dst`, `QuicSrc/Dst`, `ForeignNetworkPacket`, `NoiseHandshake*`,
   `RelayHandshake*`, unknown) are dropped.
4. **No multi-hop data forwarding:** `Data` packets with `forward_counter > 2`
   are dropped.
5. **Strict IPv4 + L4 parsing:** Non-IPv4 packets, truncated headers, invalid
   lengths, **all IPv4 fragments** (MF bit or non-zero fragment offset),
   unsupported IP protocols (only TCP, UDP, ICMPv4 Echo Request/Reply are
   allowed), and malformed L4 headers are dropped.
6. **Cryptokey routing (D4):**
   - Device-to-device ingress requires `src_ip == ipv4(remote_id)` and
     `dst_ip == ipv4(local_id)`; egress requires `src_ip == ipv4(local_id)` and
     `dst_ip == ipv4(remote_id)`.
   - Subnet-route traffic is permitted only when the external address falls
     inside the gateway peer's admin-signed `advertise_routes` and matches a
     `dst = ["cidr:..."]` policy rule (or a tracked stateful reply).
   - Exit-node traffic is permitted only when the gateway peer has
     `exit_node = true` in the signed bundle, `EXIT_NODE` is set on the forward
     path, and the client matches a `dst = ["exit"]` policy rule (or a tracked
     stateful reply).
7. **Deny-by-default policy + bounded stateful replies:** Traffic not matched by
   an explicit rule in `[policy.rules]` is dropped unless it matches a live
   reverse flow in the bounded `Conntrack` table (max 4096 entries; TCP 300 s,
   UDP 60 s, ICMP 30 s; pure TCP `SYN` packets are never treated as replies).
   Conntrack is flushed on every bundle update so revoked rules take effect
   immediately.

## 4. Revocation & Resource Limits

- **Live revocation:** When a newer signed bundle removes a peer (via local
  file reload or `irohnet/bundle/1` peer gossip), `BundleRuntime` atomically
  replaces `PeerAllowlist`, swaps `CompiledPolicy`, flushes `Conntrack`, and
  calls `ConnectionRegistry::retain_allowed` to close all live QUIC connections
  of removed peers with application code `0x1003` (`peer revoked`).
- **Bounded inputs & queues:**
  - Wire frames are length-validated *before* allocation (`16..=4096` bytes);
    stream framing violations close the connection with code `0x1002`.
  - Signed bundles are capped at `256 KiB` before reading/parsing.
  - Per-tunnel queues are bounded (128 items), incoming handshakes are capped
    (32 concurrent), and QUIC transport limits cap streams at `0` bidi and `2`
    uni per connection.
- **Relay hardening:** Production `iroh-relay 1.7.0` configuration enforces
  `min_protocol_version = "iroh-relay-v3"` (URL-bound handshake signatures),
  `[access] allowlist`, and token-bucket `[limits]`.

## 5. Fuzzing

`cargo-fuzz` targets under [fuzz/fuzz_targets/](fuzz/fuzz_targets/) exercise
all untrusted input parsers:
- `framing` — `decode_zc_packet` and `parse_ipv4_packet`
- `bundle` — `SignedBundle::verify_bytes`, `parse_unverified`, `BundlePayload::from_toml_str`
- `policy` — `PolicySpec` TOML parsing, compilation, and evaluation (`allows`, `allows_cidr`, `allows_exit`)
- `dns` — `handle_dns_query` RFC 1035 / EDNS0 / PTR parser
- `invite` — `InviteToken::decode_uri` binary invite parser

Run with nightly `cargo-fuzz`:
```sh
cargo +nightly fuzz run framing -- -max_total_time=60
cargo +nightly fuzz run bundle -- -max_total_time=60
cargo +nightly fuzz run policy -- -max_total_time=60
cargo +nightly fuzz run dns -- -max_total_time=60
cargo +nightly fuzz run invite -- -max_total_time=60
```

## 6. Known Limitations & Planned Hardening

- **EasyTier control plane (`RpcReq`/`RpcResp`):** Control packets between
  enrolled members are permitted for direct OSPF peer discovery (with
  per-peer rate limiting and zero multi-hop forwarding enforced by `MeshGuard`).
  Data plane security does not rely on OSPF advertisements because D4 address
  binding uses only the signed bundle.
- **Full-tunnel exit nodes (`/1` default capture):** `use_exit_node` currently
  requires explicit non-underlay `exit_routes` so `iroh`'s own underlay sockets
  are not routed back into the TUN until physical-interface binding is added.
- **IPv6 data plane:** IPv6 data packets are intentionally dropped fail-closed;
  IPv4 mesh devices, signed IPv4 subnet routes, and signed IPv4 exit nodes are
  supported.

## 7. Release Signing

- **Windows Authenticode signing:** Official Windows release artifacts (`irohnet.exe`, `deploy/windows/install-windows.ps1`, `deploy/windows/uninstall-windows.ps1`, and `deploy/windows/trust-signing-cert.ps1`) are signed on GitHub-hosted runners in `.github/workflows/irohnet-release.yml` with SHA-256 Authenticode signatures and RFC 3161 timestamps using `irohnet`'s self-managed 2-tier PKI:
  - Offline Root CA (`CN=irohnet Release Root CA, O=irohnet`, `deploy/windows/irohnet-codesign-root.cer`, SHA-256 `1B:8E:38:23:D8:F6:56:FE:0E:46:A5:3A:5D:69:AB:3A:5A:3E:6F:17:A1:32:EA:90:83:53:9E:C2:52:D1:19:CC`) — private key kept offline, never stored in CI.
  - Leaf code-signing certificate (`CN=irohnet Code Signing, O=irohnet`, `deploy/windows/irohnet-codesign.cer`, SHA-256 `95:4D:B0:89:97:C3:B7:E2:A4:94:EA:CD:87:E5:F4:D7:45:6A:DA:51:4C:1E:1D:6C:DE:B2:40:EE:2D:2E:A2:CC`) — stored encrypted in GitHub Actions secrets and deleted from the runner immediately after signing.
  - Bundled `wintun.dll` retains its upstream WireGuard/Microsoft WHQL signature and is never re-signed.
- **Checksums:** Every GitHub Release publishes `SHA256SUMS.txt` covering all release archives and installers.

## 8. Reporting Vulnerabilities

Please report security issues privately via GitHub Security Advisories on the
repository rather than opening a public issue.
