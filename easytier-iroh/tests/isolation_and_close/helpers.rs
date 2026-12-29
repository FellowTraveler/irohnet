//! Shared test fixtures for `isolation_and_close` integration tests.

use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use easytier_iroh::{
    bundle::{
        BUNDLE_FORMAT_VERSION, BundleDevice, BundlePayload, BundleStore, PolicyProto,
        PolicyRuleSpec, PolicySpec, PortRange, SignedBundle,
    },
    bundle_sync::BundleRuntime,
    endpoint::{IrohEndpoint, IrohEndpointConfig, PeerHint},
    guard::MeshGuard,
    mdns::MdnsMode,
    policy::CompiledPolicy,
    registry::ConnectionRegistry,
};
use iroh::{
    Endpoint, EndpointId, RelayMode, SecretKey,
    endpoint::{Connection, SendStream, VarInt, presets},
};

pub const CODE_SYNC_DONE: VarInt = VarInt::from_u32(0);
pub const CODE_SYNC_BUSY: VarInt = VarInt::from_u32(0x1004);
pub const CODE_SYNC_FAILED: VarInt = VarInt::from_u32(0x1005);

pub fn sign_bundle(
    admin_key: &SecretKey,
    serial: u64,
    devices: Vec<(String, EndpointId, Ipv4Addr)>,
) -> SignedBundle {
    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial,
        network_name: "iso-test".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: devices
            .into_iter()
            .map(|(name, endpoint_id, ipv4)| BundleDevice {
                name,
                endpoint_id,
                ipv4,
                tags: vec!["member".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            })
            .collect(),
        policy: PolicySpec {
            rules: vec![PolicyRuleSpec {
                src: vec!["tag:member".to_owned()],
                dst: vec!["tag:member".to_owned()],
                proto: PolicyProto::Any.into(),
                ports: vec![PortRange::Any],
            }],
        },
        dns: Default::default(),
        expires_at: None,
    };
    SignedBundle::sign(&payload, admin_key).unwrap()
}

pub struct NodeFixture {
    _dir: tempfile::TempDir,
    pub iroh: IrohEndpoint,
    pub runtime: Arc<BundleRuntime>,
    pub addr: SocketAddr,
}

pub async fn start_node(
    key: SecretKey,
    admin_key: &SecretKey,
    bundle: &SignedBundle,
    extra_alpns: Vec<Vec<u8>>,
) -> NodeFixture {
    let dir = tempfile::tempdir().unwrap();
    let bundle_path = dir.path().join("bundle.signed");
    fs::write(&bundle_path, bundle.raw_bytes()).unwrap();
    let store = Arc::new(BundleStore::load(admin_key.public(), bundle_path, None).unwrap());
    let compiled = Arc::new(CompiledPolicy::compile(bundle.payload()).unwrap());
    let local_id = key.public();
    let peers: Vec<PeerHint> = bundle
        .payload()
        .devices
        .iter()
        .filter(|d| d.endpoint_id != local_id)
        .map(|d| PeerHint {
            id: d.endpoint_id,
            direct_addrs: Vec::new(),
        })
        .collect();
    let iroh = IrohEndpoint::bind(IrohEndpointConfig {
        secret_key: key,
        relay_urls: Vec::new(),
        peers,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        disable_ip_transports: false,
        require_relay_v3: false,
        relay_auth_token: None,
        excluded_cidrs: Vec::new(),
        mdns: MdnsMode::Off,
        extra_alpns,
    })
    .await
    .unwrap();
    let addr = iroh.endpoint().bound_sockets().into_iter().next().unwrap();
    let guard = Arc::new(MeshGuard::new(local_id, compiled));
    let registry = Arc::new(ConnectionRegistry::with_allowlist(iroh.allowlist().clone()));
    let runtime = BundleRuntime::new(local_id, iroh.clone(), store, guard, registry);
    NodeFixture {
        _dir: dir,
        iroh,
        runtime,
        addr,
    }
}

pub async fn bind_client(key: SecretKey) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap()
}

pub async fn write_bundle_uni(conn: &Connection, raw: &[u8]) -> SendStream {
    let mut s = conn.open_uni().await.unwrap();
    s.write_all(&(raw.len() as u32).to_be_bytes())
        .await
        .unwrap();
    s.write_all(raw).await.unwrap();
    s.finish().unwrap();
    s
}

pub async fn read_bundle_uni(conn: &Connection) -> Vec<u8> {
    let mut r = conn.accept_uni().await.unwrap();
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.unwrap();
    let mut eof = [0u8; 1];
    assert!(r.read(&mut eof).await.unwrap().is_none());
    body
}
