#![no_main]

use iroh::SecretKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(policy) = toml::from_str::<easytier_iroh::bundle::PolicySpec>(text) else {
        return;
    };

    let id_a = SecretKey::from_bytes(&[1u8; 32]).public();
    let id_b = SecretKey::from_bytes(&[2u8; 32]).public();
    let payload = easytier_iroh::bundle::BundlePayload {
        version: easytier_iroh::bundle::BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "fuzz".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            easytier_iroh::bundle::BundleDevice {
                name: "dev-a".to_owned(),
                endpoint_id: id_a,
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: vec!["t1".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            easytier_iroh::bundle::BundleDevice {
                name: "dev-b".to_owned(),
                endpoint_id: id_b,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: vec!["t2".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: vec!["198.51.100.0/24".parse().unwrap()],
                exit_node: true,
            },
        ],
        policy,
        dns: Default::default(),
        expires_at: None,
    };

    if let Ok(compiled) = easytier_iroh::policy::CompiledPolicy::compile(&payload) {
        let _ = compiled.allows(id_a, id_b, easytier_iroh::policy::IpProto::Tcp, Some(22));
        let _ = compiled.allows(id_b, id_a, easytier_iroh::policy::IpProto::Udp, Some(53));
        let _ = compiled.allows(id_a, id_b, easytier_iroh::policy::IpProto::Icmp, None);
        let _ = compiled.allows_cidr(
            id_a,
            "198.51.100.10".parse().unwrap(),
            easytier_iroh::policy::IpProto::Tcp,
            Some(443),
        );
        let _ = compiled.allows_exit(id_a, easytier_iroh::policy::IpProto::Tcp, Some(443));
    }
});
