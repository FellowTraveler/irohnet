#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let catalog = easytier_iroh::dns::DnsCatalog::from_entries([
        ("mac-arm".to_owned(), "10.77.0.1".parse().unwrap()),
        ("mac-intel".to_owned(), "10.77.0.2".parse().unwrap()),
    ]);
    let _ = easytier_iroh::dns::handle_dns_query(data, "mesh", &catalog);
});
