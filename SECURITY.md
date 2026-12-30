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
  - Device keys and admin keys are stored with mode `0600` (or root-owned
    group-readonly `0640`/`0440` on Linux); `key_store` checks file permissions
    via `fstat` on Unix and owner token SID + NTFS DACLs (rejecting reparse
    points) on Windows (`key_store_windows.rs`), refusing to load keys readable
    by unauthorized users.
  - Admin keys can be stored passphrase-encrypted (`irohnet bundle keygen
    --encrypt` or `irohnet bundle encrypt-key`), using Argon2id (64 MiB, t=3,
    p=1) + XChaCha20-Poly1305 with AAD binding the envelope header, KDF
    parameters, salt, and `pubkey`.
  - Secret key material is held in `zeroize::Zeroizing` buffers during loading
    and never printed in logs, CLI output, or `Debug` formatting.
  - Exclusive file locking (`File::try_lock`) prevents two local daemons from
    binding the same device key simultaneously (D11).
- **Transport encryption:** TLS 1.3 over QUIC (`iroh` 1.7.0 / `noq`) with
  post-quantum hybrid key exchange (`X25519MLKEM768`, via `tls-ring-ml-kem`)
  and mutual Ed25519 peer authentication. `EndpointHooks::after_handshake`
  enforces `X25519MLKEM768` on all peer and enrollment QUIC handshakes
  (`CODE_PQ_REQUIRED = 0x1007`), preventing a classical-only, misconfigured, or
  compromised peer from forcing a harvest-now-decrypt-later classical session
  while leaving relay HTTPS TLS compatible with classical TLS proxies. EasyTier's
  own encryption and compression are disabled in mesh mode (D5) so `MeshGuard`
  can inspect plaintext IP/L4 headers; any packet carrying `ENCRYPTED` or
  `COMPRESSED` flags is dropped fail-closed.
- **Signed bundles (D10):**
  - Signed with Ed25519 over domain-separated bytes
    `b"irohnet-bundle-v1\0" || payload_bytes` and verified using strict Ed25519
    verification (`ed25519_dalek::VerifyingKey::verify_strict` via
    `iroh::PublicKey::verify`).
  - Both envelope and payload TOML reject unknown fields (`deny_unknown_fields`).
  - Optional `expires_at` (Unix timestamp) bounds bundle validity when set.
  - **Anti-rollback & anti-equivocation:** Each bundle carries a strictly
    positive monotonic `serial`. When a newer bundle is accepted, the bundle
    file is atomically written and fsynced first, and then
    `<bundle_path>.serial` is atomically updated and fsynced so a crash or
    `ENOSPC` mid-update can never leave `.serial` ahead of `bundle.signed` and
    brick startup. Replaying an older valid bundle over the network or across a
    daemon restart is refused. On the admin side, `bundle sign` and `invite`
    coordinate via `<admin_key>.sign.lock` and `<admin_key>.serial` to prevent
    signing conflicting bundles at the same serial; nodes track any conflicting
    signature at the current serial in `bundle_equivocations`.
- **No third-party discovery (D7):** `IrohEndpoint` uses `presets::Minimal`
  (n0 DNS/pkarr and default n0 relays are never enabled).

## 3. Fail-Closed Guard Invariants (`easytier-iroh/src/guard/`)

Every packet on every `iroh://` tunnel passes through `MeshGuard` on both
egress and ingress:

1. **Membership & policy-scoped admission:** Both local and remote `EndpointId`s
   must be present in the currently active verified bundle. `PeerAllowlist`
   gates data-plane `PEER_ALPN` connections to policy-permitted peers while
   keeping `BUNDLE_ALPN` open to all enrolled members.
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
     path, outbound traffic is pinned to the client's configured
     `use_exit_node`, and the client matches a `dst = ["exit"]` policy rule (or
     a tracked stateful reply).
   - Delegated DNS forwarding (`[[dns.delegations]]`) checks `[policy]` for
     remote mesh clients and binds outbound forwarding sockets to the node's own
     mesh IPv4.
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
  - Provisional `irohnet/bundle/1` self-introduction uses uniform close codes
    and per-IP rate limiting; `irohnet invite` enforces a 12-byte minimum PSK,
    per-peer cooldowns, and commit-before-send with verbatim re-delivery.
  - Remote QUIC error strings are stripped of C0/C1 control characters and
    length-capped before logging or surfacing over IPC.
- **Local IPC & file permissions:** Status IPC uses a group-restricted Unix
  socket (`0660` — `root:admin` on macOS, `irohnet:irohnet` on Linux) or an
  outbound-only DACL-restricted Windows Named Pipe (`SYSTEM`, `Administrators`,
  and creating user). Bundles and logs are created `0640` with `O_NOFOLLOW`
  ownership/mode handling.
- **Relay hardening:** Production `iroh-relay 1.7.0` configuration enforces
  `min_protocol_version = "iroh-relay-v3"` (URL-bound handshake signatures),
  `[access] allowlist`, and token-bucket `[limits]`.

## 5. Fuzzing

`cargo-fuzz` targets under [fuzz/fuzz_targets/](fuzz/fuzz_targets/) exercise
all untrusted input parsers:
- `framing` — `decode_zc_packet` and `parse_ipv4_packet`
- `bundle` — `SignedBundle::verify_bytes`, `parse_unverified`, `BundlePayload::from_toml_str`
- `policy` — `PolicySpec` TOML parsing, compilation, and evaluation (`allows`, `allows_cidr`, `allows_exit`)
- `dns` — `handle_dns_query` RFC 1035 / EDNS0 / PTR / delegated-zone / RFC 2136 parser
- `invite` — `InviteToken::decode_uri` binary invite parser
- `conntrack` — bounded stateful reply tracker eviction and TCP/UDP/ICMP state transitions
- `packet_parse` — strict IPv4/L4 header and fragment parser

All targets also run in a weekly scheduled CI fuzz smoke sweep. Run locally with nightly `cargo-fuzz`:
```sh
cargo +nightly fuzz run framing -- -max_total_time=60
cargo +nightly fuzz run bundle -- -max_total_time=60
cargo +nightly fuzz run policy -- -max_total_time=60
cargo +nightly fuzz run dns -- -max_total_time=60
cargo +nightly fuzz run invite -- -max_total_time=60
cargo +nightly fuzz run conntrack -- -max_total_time=60
cargo +nightly fuzz run packet_parse -- -max_total_time=60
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
  - Windows signing runs in an isolated CI job separate from Cargo compilation; the leaf key is decrypted only in that job and deleted immediately after signing.
  - `deploy/windows/trust-signing-cert.ps1` verifies the pinned SHA-256 certificate hashes before import and restricts the Root CA's Windows store trust strictly to Code Signing (`1.3.6.1.5.5.7.3.3`) so Windows will not trust it for TLS/HTTPS or email.
  - Bundled `wintun.dll` retains its upstream WireGuard/Microsoft WHQL signature and is never re-signed.
- **Checksums & provenance:** Every GitHub Release publishes `SHA256SUMS.txt` and GitHub SLSA build provenance attestations (verifiable with `gh attestation verify <asset> --owner FellowTraveler`).

## 8. Reporting Vulnerabilities

Please report security issues privately via GitHub Security Advisories on the
repository rather than opening a public issue.
