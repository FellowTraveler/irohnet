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
mod guard;
mod provisioning;
mod server;
mod token;
mod wire;

/// Minimum recommended/enforced length for out-of-band `--psk` secrets.
pub const MIN_INVITE_PSK_BYTES: usize = 12;

/// Default interactive invite lifetime (10 minutes).
pub const DEFAULT_INVITE_TTL_SECS: u64 = 600;

/// Default invite lifetime when `--psk` is provided (24 hours).
pub const DEFAULT_PSK_INVITE_TTL_SECS: u64 = 86_400;

pub use client::{JoinOutcome, join_with_invite, join_with_invite_psk};
pub use provisioning::{
    DEFAULT_TUN_DEV_NAME, NodeTomlOptions, default_join_dev_name, generate_node_toml,
    next_available_ipv4, now_unix_secs, sanitize_device_name, validate_explicit_device_name,
};
pub use server::{ApprovalDecision, EnrolledDevice, InviteServer, InviteServerConfig, PendingJoin};
pub use token::{INVITE_URI_PREFIX, InviteToken};
pub use wire::{compute_psk_proof, parse_timeout_secs, verify_psk_proof};

#[cfg(test)]
mod tests;
