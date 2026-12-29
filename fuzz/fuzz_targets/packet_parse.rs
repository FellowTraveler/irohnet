#![no_main]

use easytier_iroh::packet_parse::parse_ipv4_packet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_ipv4_packet(data);
});
