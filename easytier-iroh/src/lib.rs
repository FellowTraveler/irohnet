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
}
