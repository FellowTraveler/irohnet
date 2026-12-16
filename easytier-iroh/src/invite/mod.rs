//! One-time invite link & QR code device enrollment (`irohnet invite` / `irohnet join`).
//!
//! Security model:
//! - The offline admin signing key (`admin.key`) NEVER leaves the admin's machine and is
//!   NEVER placed inside an invite URI or QR code.
//! - Each invite spawns a fresh ephemeral [`iroh::Endpoint`] listening on [`crate::ENROLL_ALPN`]
//!   with a 128-bit random one-time token and an explicit expiration timestamp.
//! - The joining device dials the inviter using its persistent `device.key`, so QUIC TLS 1.3
//!   cryptographically proves ownership of the joining device's [`iroh::EndpointId`].
//! - The joiner verifies the signed bundle against `invite.admin_pubkey` and confirms its
//!   own [`iroh::EndpointId`] is enrolled BEFORE closing cleanly with `CODE_ENROLL_OK`.

mod protocol;
mod provisioning;
mod token;

#[cfg(test)]
mod tests;

pub use protocol::{
    ApprovalDecision, EnrolledDevice, InviteServer, InviteServerConfig, JoinOutcome, PendingJoin,
    join_with_invite,
};
pub use provisioning::{
    generate_node_toml, next_available_ipv4, now_unix_secs, sanitize_device_name,
};
pub use token::{INVITE_URI_PREFIX, InviteToken, render_qr_unicode};

/// Default invite expiration window (10 minutes).
pub const DEFAULT_INVITE_TTL_SECS: u64 = 600;
