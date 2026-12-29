#![no_main]

use easytier_iroh::invite::{
    InviteToken, parse_timeout_secs, sanitize_device_name, validate_explicit_device_name,
    verify_psk_proof,
};
use iroh::SecretKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = InviteToken::decode_uri(text);
        let _ = sanitize_device_name(text);
        let _ = validate_explicit_device_name(text);
        let _ = parse_timeout_secs(text);

        let inviter = SecretKey::from_bytes(&[1u8; 32]).public();
        let joiner = SecretKey::from_bytes(&[2u8; 32]).public();
        let secret = [3u8; 16];
        let _ = verify_psk_proof("fuzz-psk-secret-1234", inviter, joiner, &secret, text);
    }
});
