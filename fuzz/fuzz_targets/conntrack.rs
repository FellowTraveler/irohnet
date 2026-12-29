#![no_main]

use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use easytier_iroh::{
    conntrack::{Conntrack, FlowDirection, FlowKey, TcpCloseState},
    policy::IpProto,
};
use iroh::SecretKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    const MAX_TOTAL: usize = 16;
    const MAX_PER_PEER: usize = 4;

    let peers = [
        SecretKey::from_bytes(&[1u8; 32]).public(),
        SecretKey::from_bytes(&[2u8; 32]).public(),
        SecretKey::from_bytes(&[3u8; 32]).public(),
        SecretKey::from_bytes(&[4u8; 32]).public(),
    ];

    let mut ct = Conntrack::with_limits(MAX_TOTAL, MAX_PER_PEER);
    let mut now = Instant::now();
    let mut serial: u64 = 1;

    for chunk in data.chunks_exact(8) {
        let op = chunk[0] % 6;
        let peer = peers[(chunk[1] as usize) % peers.len()];
        let proto = match chunk[2] % 3 {
            0 => IpProto::Tcp,
            1 => IpProto::Udp,
            _ => IpProto::Icmp,
        };
        let direction = if chunk[3] & 1 == 0 {
            FlowDirection::Outbound
        } else {
            FlowDirection::Inbound
        };
        let close_state = match (chunk[3] >> 1) % 3 {
            0 => TcpCloseState::Open,
            1 => TcpCloseState::Fin,
            _ => TcpCloseState::Rst,
        };
        let is_pure_syn = (chunk[3] & 0x20) != 0;
        let local_port = u16::from_be_bytes([chunk[4], chunk[5]]);
        let remote_port = u16::from_be_bytes([chunk[6], chunk[7]]);
        let key = FlowKey {
            peer,
            proto,
            local_ip: Ipv4Addr::new(10, 77, 0, 1),
            remote_ip: Ipv4Addr::new(10, 77, 0, 2 + (chunk[1] % 8)),
            local_port,
            remote_port,
            direction,
        };

        now += Duration::from_secs(u64::from(chunk[2] & 0x1f));

        match op {
            0 => {
                let _ = ct.record_for_serial_detailed(serial, key, now, is_pure_syn, close_state);
            }
            1 => {
                let _ = ct.check_and_refresh_for_serial_detailed(serial, &key, now, close_state);
            }
            2 => {
                let _ = ct.refresh_existing_initiator_detailed(serial, &key, now, close_state);
            }
            3 => {
                let _ = ct.contains_live(serial, &key, now);
            }
            4 => {
                ct.remove_peer(&peer);
            }
            _ => {
                serial = serial.saturating_add(1);
                ct.clear_for_serial(serial);
            }
        }

        assert!(ct.len() <= MAX_TOTAL);
        assert!(ct.peer_len(&peer) <= MAX_PER_PEER);
    }
});
