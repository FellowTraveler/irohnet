#![no_main]

use easytier_iroh::invite::{InviteToken, sanitize_device_name};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = InviteToken::decode_uri(text);
        let _ = sanitize_device_name(text);
    }
});
