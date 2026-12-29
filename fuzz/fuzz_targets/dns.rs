#![no_main]

use std::net::SocketAddr;

use easytier_iroh::dns::{CompiledDelegation, DnsCatalog, handle_dns_query};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let upstream: SocketAddr = "10.77.0.53:53".parse().unwrap();
    let catalog = DnsCatalog::from_entries([
        ("mac-arm".to_owned(), "10.77.0.1".parse().unwrap()),
        ("mac-intel.austin".to_owned(), "10.77.0.2".parse().unwrap()),
    ])
    .with_delegations(vec![
        CompiledDelegation {
            zone: "corp".to_owned(),
            is_reverse: false,
            upstreams: vec![upstream],
        },
        CompiledDelegation {
            zone: "77.10.in-addr.arpa".to_owned(),
            is_reverse: true,
            upstreams: vec![upstream],
        },
    ]);
    // Exercises local A/AAAA/PTR, empty non-terminals, delegated forward/reverse
    // zones, EDNS0 OPT parsing, and RFC 2136 UPDATE packets.
    let _ = handle_dns_query(data, "mesh", &catalog);
});
