#![no_main]

use iroh::SecretKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let admin_pub = SecretKey::from_bytes(&[7u8; 32]).public();

    // Verify path (must never panic on arbitrary bytes or oversized inputs).
    let _ = easytier_iroh::bundle::SignedBundle::verify_bytes(data, &admin_pub);

    // Unverified CLI inspection path.
    let _ = easytier_iroh::bundle::SignedBundle::parse_unverified(data);

    // Unsigned payload parser + validator.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = easytier_iroh::bundle::BundlePayload::from_toml_str(text);
    }
});
