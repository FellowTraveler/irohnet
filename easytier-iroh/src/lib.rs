//! iroh 1.7.0 native external transport for EasyTier.
//!
//! Plugs into EasyTier via M1's [`NativeExternalTransport`] seam using scheme
//! `iroh://<endpoint-id>`.

use std::sync::Arc;

use anyhow::{Context as _, bail, ensure};
use easytier::instance::external_transport::NativeExternalTransport;
use easytier_core::peers::tunnel_admission::AllowedTunnelTypes;
use iroh::EndpointId;
use url::Url;

pub mod admission;
pub mod bundle;
pub mod bundle_store;
pub mod bundle_sync;
pub mod config;
pub mod connector;
pub mod conntrack;
pub mod dns;
pub mod endpoint;
pub mod framing;
pub mod guard;
pub(crate) mod hex;
pub mod invite;
pub mod key_encrypt;
pub mod key_store;
pub mod listener;
pub mod mdns;
pub mod mglru;
pub mod packet_parse;
pub mod path_selector;
pub mod policy;
pub mod registry;
pub mod status;
pub mod tunnel;

/// URL scheme and `TunnelInfo.tunnel_type` used by the iroh transport.
pub const SCHEME: &str = "iroh";

/// ALPN negotiated for EasyTier peer tunnels over iroh QUIC connections.
pub const PEER_ALPN: &[u8] = b"irohnet/peer/1";

/// ALPN negotiated for peer-to-peer signed bundle sync over iroh QUIC connections.
pub const BUNDLE_ALPN: &[u8] = b"irohnet/bundle/1";

/// ALPN negotiated for one-time device enrollment (`irohnet invite` / `irohnet join`).
pub const ENROLL_ALPN: &[u8] = b"irohnet/enroll/1";

/// Strips C0/C1 control characters (including CR, LF, ESC, and 8-bit CSI) and
/// caps byte length on untrusted remote peer text (hostnames, QUIC close reasons,
/// rejection messages, and remote-triggered QUIC I/O error strings) before logging.
pub(crate) fn sanitize_remote_text(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Sanitizes an [`std::io::Error`] whose message may contain remote-controlled
/// QUIC `ConnectionClose` / `ApplicationClose` reason bytes while preserving its [`std::io::ErrorKind`].
pub(crate) fn sanitize_io_error(err: &std::io::Error) -> std::io::Error {
    std::io::Error::new(err.kind(), sanitize_remote_text(&err.to_string(), 256))
}

/// Builds the [`NativeExternalTransport`] that wires an [`endpoint::IrohEndpoint`]
/// into EasyTier's `NativeInstanceFactory::with_external_transport`, with an
/// `AllowedTunnelTypes::new(["iroh"])` admission gate (design decision D6).
pub fn build_external_transport(iroh: &endpoint::IrohEndpoint) -> NativeExternalTransport {
    NativeExternalTransport {
        listener_factory: Arc::new(listener::IrohListenerFactory::new(iroh.endpoint().clone())),
        connector: Arc::new(connector::IrohConnector::new(iroh.endpoint().clone())),
        admission: Some(Arc::new(AllowedTunnelTypes::new([SCHEME]))),
    }
}

/// Builds the full M4 [`NativeExternalTransport`] with [`guard::MeshGuard`],
/// live revocation [`registry::ConnectionRegistry`], and [`BUNDLE_ALPN`]
/// incoming sync dispatch.
pub fn build_guarded_external_transport(
    iroh: &endpoint::IrohEndpoint,
    runtime: Arc<bundle_sync::BundleRuntime>,
) -> NativeExternalTransport {
    let guard = runtime.guard().clone();
    let registry = runtime.registry().clone();
    let bundle_handler: listener::BundleConnectionHandler = Arc::new(move |conn| {
        let rt = runtime.clone();
        tokio::spawn(async move {
            rt.handle_incoming(conn).await;
        });
    });

    NativeExternalTransport {
        listener_factory: Arc::new(listener::IrohListenerFactory::with_m4(
            iroh.endpoint().clone(),
            guard.clone(),
            registry.clone(),
            Some(bundle_handler),
        )),
        connector: Arc::new(connector::IrohConnector::with_m4(
            iroh.endpoint().clone(),
            guard,
            registry,
        )),
        admission: Some(Arc::new(AllowedTunnelTypes::new([SCHEME]))),
    }
}

/// Formats an endpoint ID as its canonical `iroh://<endpoint-id>` URL.
pub fn endpoint_url(id: EndpointId) -> anyhow::Result<Url> {
    Url::parse(&format!("{SCHEME}://{id}"))
        .with_context(|| format!("failed to format canonical endpoint URL for {id}"))
}

/// Parses an `iroh://<endpoint-id>` URL into an [`EndpointId`].
///
/// Rejects other schemes, credentials, ports, paths, queries, and fragments so
/// every peer URL unambiguously identifies one endpoint key.
pub fn parse_endpoint_url(url: &Url) -> anyhow::Result<EndpointId> {
    ensure!(
        url.scheme() == SCHEME,
        "expected {SCHEME}:// URL, got scheme {:?}",
        url.scheme()
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "iroh URL must not contain credentials: {url}"
    );
    ensure!(
        url.port().is_none(),
        "iroh URL must not specify a port: {url}"
    );
    ensure!(
        url.path().is_empty() || url.path() == "/",
        "iroh URL must not contain a path: {url}"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "iroh URL must not contain query or fragment: {url}"
    );

    let Some(host) = url.host_str() else {
        bail!("iroh URL is missing an endpoint ID host: {url}");
    };
    ensure!(
        !host.is_empty(),
        "iroh URL is missing an endpoint ID host: {url}"
    );

    host.parse::<EndpointId>()
        .with_context(|| format!("invalid iroh endpoint ID in URL: {url}"))
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    #[test]
    fn endpoint_url_round_trips_generated_id() {
        let id = SecretKey::generate().public();
        let url = endpoint_url(id).unwrap();
        assert_eq!(url.scheme(), SCHEME);
        assert_eq!(url.as_str(), format!("iroh://{id}"));
        assert_eq!(parse_endpoint_url(&url).unwrap(), id);
    }

    #[test]
    fn parse_endpoint_url_rejects_non_canonical_urls() {
        let id = SecretKey::generate().public();
        let bad_cases = [
            format!("tcp://{id}"),
            "iroh://".to_owned(),
            "iroh://not-a-valid-key".to_owned(),
            format!("iroh://{id}:1234"),
            format!("iroh://{id}/extra"),
            format!("iroh://{id}?relay=foo"),
            format!("iroh://{id}#frag"),
            format!("iroh://user@{id}"),
        ];
        for raw in bad_cases {
            let url = Url::parse(&raw).unwrap();
            assert!(
                parse_endpoint_url(&url).is_err(),
                "expected error for URL {raw}"
            );
        }
    }

    #[test]
    fn sanitize_remote_text_strips_c0_c1_controls_and_caps_utf8_bytes() {
        let raw = " peer\r\n\x1b[31m\u{009b}2Jfake-log\x00 ";
        assert_eq!(sanitize_remote_text(raw, 64), "peer[31m2Jfake-log");
        // Multi-byte UTF-8 boundary cap must not panic or exceed max_len bytes.
        let capped = sanitize_remote_text("héllo-wörld", 5);
        assert!(capped.len() <= 5);
        assert_eq!(capped, "héll");

        let io_err = std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "closed: \x1b[2J\u{009b}31m\nspoof",
        );
        let clean = sanitize_io_error(&io_err);
        assert_eq!(clean.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(clean.to_string(), "closed: [2J31mspoof");
    }
}
