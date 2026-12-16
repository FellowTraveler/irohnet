//! Live invite-link & QR-code device enrollment over iroh QUIC (`ALPN irohnet/enroll/1`).
//!
//! Security model:
//! - Invite URIs (`irohnet://invite/<base64url>`) embed a 128-bit one-time secret,
//!   an ephemeral inviter `EndpointId`, the pinned `admin_pubkey`, expiration timestamp,
//!   and relay/direct connection hints.
//! - The joining device authenticates its permanent Ed25519 `EndpointId` via the iroh
//!   QUIC TLS handshake (proof-of-possession; no manual ID copy-paste or impersonation).
//! - The joiner verifies the returned `bundle.signed` against `invite.admin_pubkey`
//!   before writing any files locally.
//! - Invites expire automatically and accept at most one approved device.

mod client;
mod provisioning;
mod server;
mod token;
mod wire;

/// Default one-time invite lifetime (10 minutes).
pub const DEFAULT_INVITE_TTL_SECS: u64 = 600;

pub use client::{JoinOutcome, join_with_invite};
pub use provisioning::{
    generate_node_toml, next_available_ipv4, now_unix_secs, sanitize_device_name,
};
pub use server::{ApprovalDecision, EnrolledDevice, InviteServer, InviteServerConfig, PendingJoin};
pub use token::{INVITE_URI_PREFIX, InviteToken};

#[cfg(test)]
mod tests;
