//! Outbound [`ExternalTunnelConnector`] for dialling `iroh://<endpoint-id>`.

use std::{sync::Arc, time::Duration};

use anyhow::{Context as _, ensure};
use async_trait::async_trait;
use easytier_core::{connectivity::manual::ExternalTunnelConnector, tunnel::Tunnel};
use iroh::Endpoint;
use url::Url;

use crate::{
    PEER_ALPN, SCHEME, guard::MeshGuard, parse_endpoint_url, registry::ConnectionRegistry,
    tunnel::IrohTunnel,
};

/// Dials `iroh://<endpoint-id>` peers using the instance's shared [`Endpoint`].
#[derive(Debug, Clone)]
pub struct IrohConnector {
    endpoint: Endpoint,
    mesh_guard: Option<Arc<MeshGuard>>,
    registry: Option<Arc<ConnectionRegistry>>,
}

impl IrohConnector {
    pub fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            mesh_guard: None,
            registry: None,
        }
    }

    pub fn with_m4(
        endpoint: Endpoint,
        mesh_guard: Arc<MeshGuard>,
        registry: Arc<ConnectionRegistry>,
    ) -> Self {
        Self {
            endpoint,
            mesh_guard: Some(mesh_guard),
            registry: Some(registry),
        }
    }
}

/// Default connect timeout budget for `iroh://` dials (covers relay setup,
/// QUIC + PQ TLS 1.3 handshake, and EasyTier peer handshake).
pub const IROH_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[async_trait]
impl ExternalTunnelConnector for IrohConnector {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == SCHEME
    }

    fn connect_timeout(&self, scheme: &str) -> Option<Duration> {
        (scheme == SCHEME).then_some(IROH_CONNECT_TIMEOUT)
    }

    async fn connect(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>> {
        let remote_id = parse_endpoint_url(url)?;
        ensure!(
            remote_id != self.endpoint.id(),
            "refusing to dial own iroh endpoint ID {remote_id}"
        );

        let conn = tokio::time::timeout(
            IROH_CONNECT_TIMEOUT,
            self.endpoint.connect(remote_id, PEER_ALPN),
        )
        .await
        .with_context(|| format!("timed out connecting to iroh peer {url}"))?
        .with_context(|| format!("failed to connect to iroh peer {url}"))?;

        if let Some(ref reg) = self.registry {
            ensure!(
                reg.register(conn.clone()),
                "peer {remote_id} was revoked during outbound connect"
            );
        }

        // Pass the exact dialled URL as remote_addr so EasyTier's connector
        // manager recognises the tunnel as alive and does not redial.
        Ok(Box::new(IrohTunnel::new_with_guard(
            conn,
            self.endpoint.id(),
            url.clone(),
            self.mesh_guard.clone(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;
    use crate::{
        endpoint::{IrohEndpoint, IrohEndpointConfig},
        endpoint_url,
        mdns::MdnsMode,
    };

    #[tokio::test]
    async fn connector_supports_only_iroh_and_refuses_self_dial() {
        let ep = IrohEndpoint::bind(IrohEndpointConfig {
            secret_key: SecretKey::generate(),
            relay_urls: Vec::new(),
            peers: Vec::new(),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            disable_ip_transports: false,
            require_relay_v3: false,
            relay_auth_token: None,
            excluded_cidrs: Vec::new(),
            mdns: MdnsMode::Off,
            extra_alpns: Vec::new(),
        })
        .await
        .unwrap();

        let connector = IrohConnector::new(ep.endpoint().clone());
        assert!(connector.supports_scheme(SCHEME));
        assert!(!connector.supports_scheme("tcp"));
        assert!(!connector.supports_scheme("udp"));

        let err = connector
            .connect(&endpoint_url(ep.id()).unwrap())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("own iroh endpoint ID"), "{err}");

        ep.close().await;
    }
}
