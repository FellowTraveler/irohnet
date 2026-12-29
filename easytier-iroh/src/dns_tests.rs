use super::{
    wire::{
        QCLASS_IN, QTYPE_A, QTYPE_PTR, RCODE_FORMERR, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED,
    },
    *,
};

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 6]); // AN/NS/AR = 0
    for label in name.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    pkt
}

fn rcode(resp: &[u8]) -> u8 {
    resp[3] & 0x0f
}

fn ancount(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[6], resp[7]])
}

#[test]
fn resolves_a_aaaa_ptr_nxdomain_and_refused_cleanly() {
    let catalog = DnsCatalog::from_entries([
        ("mac-arm".to_owned(), "10.77.0.1".parse().unwrap()),
        ("mac-intel".to_owned(), "10.77.0.2".parse().unwrap()),
    ]);

    // Case-insensitive A record for known device.
    let q_a = build_query(0x1234, "MAC-INTEL.mesh", QTYPE_A);
    let r_a = handle_dns_query(&q_a, "mesh", &catalog).unwrap();
    assert_eq!(&r_a[0..2], &0x1234u16.to_be_bytes());
    assert_eq!(rcode(&r_a), RCODE_NOERROR);
    assert_eq!(ancount(&r_a), 1);
    assert_eq!(&r_a[r_a.len() - 4..], &[10, 77, 0, 2]);

    // AAAA record for known device → authoritative NODATA (NOERROR, 0 answers).
    let q_aaaa = build_query(0x1235, "mac-intel.mesh", 28);
    let r_aaaa = handle_dns_query(&q_aaaa, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&r_aaaa), RCODE_NOERROR);
    assert_eq!(ancount(&r_aaaa), 0);

    // Unknown name inside .mesh → NXDOMAIN.
    let q_nx = build_query(0x1236, "revoked.mesh", QTYPE_A);
    let r_nx = handle_dns_query(&q_nx, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&r_nx), RCODE_NXDOMAIN);
    assert_eq!(ancount(&r_nx), 0);

    // External domain → REFUSED (never recursive).
    let q_ext = build_query(0x1237, "example.com", QTYPE_A);
    let r_ext = handle_dns_query(&q_ext, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&r_ext), RCODE_REFUSED);
    assert_eq!(ancount(&r_ext), 0);

    // Reverse PTR lookup for mesh IP.
    let q_ptr = build_query(0x1238, "2.0.77.10.in-addr.arpa", QTYPE_PTR);
    let r_ptr = handle_dns_query(&q_ptr, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&r_ptr), RCODE_NOERROR);
    assert_eq!(ancount(&r_ptr), 1);
    let expected_rdata = b"\x09mac-intel\x04mesh\x00";
    assert!(r_ptr.ends_with(expected_rdata));

    // Reverse PTR lookup for non-mesh IP → REFUSED.
    let q_ptr_ext = build_query(0x1239, "1.1.1.1.in-addr.arpa", QTYPE_PTR);
    let r_ptr_ext = handle_dns_query(&q_ptr_ext, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&r_ptr_ext), RCODE_REFUSED);
}

#[test]
fn resolves_hierarchical_dotted_device_names_ptr_and_rfc8020_ent() {
    use crate::bundle::validate_device_name;

    for ok in [
        "files.us-east",
        "files.eu-west",
        "db.cloud",
        "web1.app",
        "prod.api",
        "dev.api",
    ] {
        assert!(validate_device_name(ok).is_ok(), "{ok} should be valid");
    }
    for bad in [
        "",
        ".leading",
        "trailing.",
        "double..dot",
        "-bad.label",
        "bad.-label",
        "Upper.case",
    ] {
        assert!(validate_device_name(bad).is_err(), "{bad} should fail");
    }

    let catalog = DnsCatalog::from_entries([
        ("files.us-east".to_owned(), "10.77.0.10".parse().unwrap()),
        ("prod.api".to_owned(), "10.77.0.20".parse().unwrap()),
    ]);

    // Multi-label A lookup (case-insensitive).
    let q_a = build_query(0x2001, "PROD.API.corp", QTYPE_A);
    let r_a = handle_dns_query(&q_a, "corp", &catalog).unwrap();
    assert_eq!(rcode(&r_a), RCODE_NOERROR);
    assert_eq!(ancount(&r_a), 1);
    assert_eq!(&r_a[r_a.len() - 4..], &[10, 77, 0, 20]);

    // RFC 8020 Empty Non-Terminal (`api.corp`) must return NOERROR NODATA, not NXDOMAIN.
    let q_ent = build_query(0x2002, "api.corp", QTYPE_A);
    let r_ent = handle_dns_query(&q_ent, "corp", &catalog).unwrap();
    assert_eq!(rcode(&r_ent), RCODE_NOERROR);
    assert_eq!(ancount(&r_ent), 0);

    // Unknown sibling under the ENT returns NXDOMAIN.
    let q_nx = build_query(0x2003, "staging.api.corp", QTYPE_A);
    let r_nx = handle_dns_query(&q_nx, "corp", &catalog).unwrap();
    assert_eq!(rcode(&r_nx), RCODE_NXDOMAIN);

    // Reverse PTR encodes all labels cleanly (`prod.api.corp.`).
    let q_ptr = build_query(0x2004, "20.0.77.10.in-addr.arpa", QTYPE_PTR);
    let r_ptr = handle_dns_query(&q_ptr, "corp", &catalog).unwrap();
    assert_eq!(rcode(&r_ptr), RCODE_NOERROR);
    assert_eq!(ancount(&r_ptr), 1);
    assert!(r_ptr.ends_with(b"\x04prod\x03api\x04corp\x00"));
}

#[test]
fn dns_parser_never_panics_on_adversarial_inputs() {
    let catalog = DnsCatalog::from_entries([("a".to_owned(), "10.77.0.1".parse().unwrap())]);
    let mut state: u64 = 0xfeed_face_cafe_beef;
    let mut next_byte = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 32) as u8
    };
    for len in 0..=256 {
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = next_byte();
        }
        let _ = handle_dns_query(&buf, "mesh", &catalog);
    }
    // Compression pointer loop in question must return FORMERR, never loop.
    let mut loop_pkt = vec![0u8; 18];
    loop_pkt[5] = 1; // QDCOUNT = 1
    loop_pkt[12] = 0xc0;
    loop_pkt[13] = 0x0c;
    let resp = handle_dns_query(&loop_pkt, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&resp), RCODE_FORMERR);
}

#[tokio::test]
async fn udp_server_refuses_non_loopback_and_updates_live_on_catalog_swap() {
    let handle = DnsCatalogHandle::new(DnsCatalog::from_entries([(
        "mac-arm".to_owned(),
        "10.77.0.1".parse().unwrap(),
    )]));

    // Non-loopback bind must be rejected.
    assert!(
        MeshDnsServer::bind(
            "0.0.0.0:0".parse().unwrap(),
            "mesh".to_owned(),
            handle.clone()
        )
        .await
        .is_err()
    );

    let server = MeshDnsServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        "mesh".to_owned(),
        handle.clone(),
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let cancel = CancellationToken::new();
    server.spawn(cancel.clone());

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut resp = [0u8; 512];

    // Query enrolled device -> 10.77.0.1.
    client
        .send_to(&build_query(1, "mac-arm.mesh", QTYPE_A), addr)
        .await
        .unwrap();
    let (n, _) = client.recv_from(&mut resp).await.unwrap();
    assert_eq!(rcode(&resp[..n]), RCODE_NOERROR);
    assert_eq!(&resp[n - 4..n], &[10, 77, 0, 1]);

    // Swap catalog to revoke mac-arm and add mac-mini -> immediate live update.
    handle.update(DnsCatalog::from_entries([(
        "mac-mini".to_owned(),
        "10.77.0.5".parse().unwrap(),
    )]));

    client
        .send_to(&build_query(2, "mac-arm.mesh", QTYPE_A), addr)
        .await
        .unwrap();
    let (n, _) = client.recv_from(&mut resp).await.unwrap();
    assert_eq!(rcode(&resp[..n]), RCODE_NXDOMAIN);

    client
        .send_to(&build_query(3, "mac-mini.mesh", QTYPE_A), addr)
        .await
        .unwrap();
    let (n, _) = client.recv_from(&mut resp).await.unwrap();
    assert_eq!(rcode(&resp[..n]), RCODE_NOERROR);
    assert_eq!(&resp[n - 4..n], &[10, 77, 0, 5]);

    cancel.cancel();
}

#[test]
fn rejects_oversized_queries_non_strict_arpa_and_invalid_ptr_labels() {
    let catalog = DnsCatalog::from_entries([
        ("mac-arm".to_owned(), "10.77.0.1".parse().unwrap()),
        // Malformed hostname (empty label `..`) must not emit corrupt DNS wire labels on PTR.
        ("bad..name".to_owned(), "10.77.0.9".parse().unwrap()),
    ]);

    // Oversized datagram (> 1232 bytes) must be dropped cleanly.
    let mut big = build_query(9, "mac-arm.mesh", QTYPE_A);
    big.resize(MAX_UDP_DNS_BYTES + 1, 0);
    assert!(handle_dns_query(&big, "mesh", &catalog).is_none());

    // Non-strict in-addr.arpa octets (`+1`, leading zero `01`) must not match reverse IP.
    let plus_ptr = build_query(10, "+1.+0.+77.+10.in-addr.arpa", QTYPE_PTR);
    let resp = handle_dns_query(&plus_ptr, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&resp), RCODE_REFUSED);

    let leading_zero_ptr = build_query(11, "01.0.77.10.in-addr.arpa", QTYPE_PTR);
    let resp = handle_dns_query(&leading_zero_ptr, "mesh", &catalog).unwrap();
    assert_eq!(rcode(&resp), RCODE_REFUSED);

    // PTR for malformed label entry must return NODATA (0 answers), not corrupt RDATA.
    let bad_ptr = build_query(12, "9.0.77.10.in-addr.arpa", QTYPE_PTR);
    let resp = handle_dns_query(&bad_ptr, "mesh", &catalog).unwrap();
    assert_eq!(ancount(&resp), 0);
}
