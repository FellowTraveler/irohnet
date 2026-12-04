#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. EasyTier ZCPacket datagram decoder (bounded length + header validation).
    let _ = easytier_iroh::framing::decode_zc_packet(Bytes::copy_from_slice(data));

    // 2. Fail-closed IPv4 + TCP/UDP/ICMPv4 parser used by MeshGuard.
    let _ = easytier_iroh::packet_parse::parse_ipv4_packet(data);
});
