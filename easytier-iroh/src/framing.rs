//! Framing of EasyTier [`ZCPacket`]s over iroh QUIC datagrams and the
//! length-prefixed unidirectional stream fallback.
//!
//! Each EasyTier packet is serialized in [`ZCPacketType::DummyTunnel`] form
//! (starting directly at `PeerManagerHeader`, with no extra tunnel header).
//! Packets that fit in `conn.max_datagram_size()` travel as one QUIC datagram.
//! Larger packets (up to [`MAX_FRAME_BYTES`]) travel on a lazily opened
//! unidirectional QUIC stream with a big-endian `u16` length prefix.
//!
//! All incoming lengths are validated **before** allocating a receive buffer.

use bytes::{Bytes, BytesMut};
use easytier_core::packet::{PEER_MANAGER_HEADER_SIZE, ZCPacket, ZCPacketType};
use iroh::endpoint::VarInt;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Minimum valid EasyTier peer packet size (the 16-byte `PeerManagerHeader`).
pub const MIN_FRAME_BYTES: usize = PEER_MANAGER_HEADER_SIZE;

/// Maximum permitted packet size on both datagram and stream fallback paths
/// (design spec §6).
pub const MAX_FRAME_BYTES: usize = 4096;

/// Application close code sent when a peer violates framing limits.
pub const CODE_FRAME_VIOLATION: VarInt = VarInt::from_u32(0x1002);

/// Framing validation and I/O errors.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame too short: {0} bytes (minimum {MIN_FRAME_BYTES})")]
    TooShort(usize),
    #[error("frame too large: {0} bytes (maximum {MAX_FRAME_BYTES})")]
    TooLarge(usize),
    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,
    #[error("stream I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates that `len` is within `[MIN_FRAME_BYTES, MAX_FRAME_BYTES]`.
pub fn check_frame_len(len: usize) -> Result<(), FrameError> {
    if len < MIN_FRAME_BYTES {
        return Err(FrameError::TooShort(len));
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    Ok(())
}

/// Converts a [`ZCPacket`] into its raw wire bytes (`PeerManagerHeader` +
/// payload) and checks framing bounds.
pub fn encode_zc_packet(packet: ZCPacket) -> Result<Bytes, FrameError> {
    let bytes = packet.convert_type(ZCPacketType::DummyTunnel).into_bytes();
    check_frame_len(bytes.len())?;
    Ok(bytes)
}

/// Validates wire bytes and wraps them as a [`ZCPacket`] of type
/// [`ZCPacketType::DummyTunnel`].
pub fn decode_zc_packet(bytes: Bytes) -> Result<ZCPacket, FrameError> {
    check_frame_len(bytes.len())?;
    let buf = bytes
        .try_into_mut()
        .unwrap_or_else(|shared| BytesMut::from(shared.as_ref()));
    Ok(ZCPacket::new_from_buf(buf, ZCPacketType::DummyTunnel))
}

/// Writes one `u16` big-endian length-prefixed frame to `writer`.
pub async fn write_stream_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), FrameError> {
    check_frame_len(payload.len())?;
    let len = u16::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    let mut framed = Vec::with_capacity(2 + payload.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(payload);
    writer.write_all(&framed).await?;
    Ok(())
}

/// Reads one `u16` big-endian length-prefixed frame from `reader`.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary. Validates the frame
/// length against `[MIN_FRAME_BYTES, MAX_FRAME_BYTES]` **before** allocating
/// the receive buffer.
pub async fn read_stream_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<BytesMut>, FrameError> {
    let mut len_buf = [0u8; 2];
    if reader.read(&mut len_buf[..1]).await? == 0 {
        return Ok(None);
    }
    if let Err(err) = reader.read_exact(&mut len_buf[1..]).await {
        return if err.kind() == std::io::ErrorKind::UnexpectedEof {
            Err(FrameError::UnexpectedEof)
        } else {
            Err(FrameError::Io(err))
        };
    }

    let frame_len = u16::from_be_bytes(len_buf) as usize;
    check_frame_len(frame_len)?;

    let mut buf = BytesMut::zeroed(frame_len);
    if let Err(err) = reader.read_exact(&mut buf).await {
        return if err.kind() == std::io::ErrorKind::UnexpectedEof {
            Err(FrameError::UnexpectedEof)
        } else {
            Err(FrameError::Io(err))
        };
    }
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use easytier_core::packet::PacketType;
    use tokio::io::AsyncWriteExt as _;

    use super::*;

    fn sample_packet(payload: &[u8]) -> ZCPacket {
        let mut pkt = ZCPacket::new_with_payload(payload);
        pkt.fill_peer_manager_hdr(42, 99, PacketType::Data as u8);
        pkt
    }

    #[test]
    fn zc_packet_round_trips_through_wire_bytes() {
        let payload = b"hello over iroh datagram";
        let wire = encode_zc_packet(sample_packet(payload)).unwrap();
        assert_eq!(wire.len(), MIN_FRAME_BYTES + payload.len());

        let decoded = decode_zc_packet(wire).unwrap();
        assert_eq!(decoded.packet_type(), ZCPacketType::DummyTunnel);
        let hdr = decoded.peer_manager_header().unwrap();
        assert_eq!(hdr.from_peer_id.get(), 42);
        assert_eq!(hdr.to_peer_id.get(), 99);
        assert_eq!(hdr.packet_type, PacketType::Data as u8);
        assert_eq!(decoded.payload(), payload);
    }

    #[test]
    fn decode_rejects_short_and_oversized_frames() {
        assert!(matches!(
            decode_zc_packet(Bytes::from_static(&[0u8; 0])),
            Err(FrameError::TooShort(0))
        ));
        assert!(matches!(
            decode_zc_packet(Bytes::from(vec![0u8; MIN_FRAME_BYTES - 1])),
            Err(FrameError::TooShort(_))
        ));
        assert!(matches!(
            decode_zc_packet(Bytes::from(vec![0u8; MAX_FRAME_BYTES + 1])),
            Err(FrameError::TooLarge(_))
        ));
    }

    #[tokio::test]
    async fn stream_framing_round_trips_min_typical_and_max_sizes() {
        let (mut tx, mut rx) = tokio::io::duplex(16 * 1024);
        let payloads = [
            vec![0x11u8; MIN_FRAME_BYTES],
            vec![0x22u8; 1300],
            vec![0x33u8; MAX_FRAME_BYTES],
        ];

        for frame in &payloads {
            write_stream_frame(&mut tx, frame).await.unwrap();
        }
        tx.shutdown().await.unwrap();

        for expected in &payloads {
            let got = read_stream_frame(&mut rx).await.unwrap().unwrap();
            assert_eq!(got.as_ref(), expected.as_slice());
        }
        assert!(read_stream_frame(&mut rx).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn stream_reader_rejects_out_of_bounds_lengths_without_payload() {
        for bad_len in [
            0u16,
            (MIN_FRAME_BYTES - 1) as u16,
            (MAX_FRAME_BYTES + 1) as u16,
            u16::MAX,
        ] {
            let (mut tx, mut rx) = tokio::io::duplex(64);
            // Send ONLY the 2-byte length header and no payload: if bounds were
            // not checked before reading/allocating, this would block or hit EOF.
            tx.write_all(&bad_len.to_be_bytes()).await.unwrap();
            tx.shutdown().await.unwrap();

            let err = read_stream_frame(&mut rx).await.unwrap_err();
            if usize::from(bad_len) < MIN_FRAME_BYTES {
                assert!(matches!(err, FrameError::TooShort(_)), "{err:?}");
            } else {
                assert!(matches!(err, FrameError::TooLarge(_)), "{err:?}");
            }
        }
    }

    #[tokio::test]
    async fn stream_reader_rejects_truncated_length_and_body() {
        // Truncated 1-byte length prefix
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(&[0x00]).await.unwrap();
        tx.shutdown().await.unwrap();
        assert!(matches!(
            read_stream_frame(&mut rx).await,
            Err(FrameError::UnexpectedEof)
        ));

        // Valid length prefix (32) with only 10 bytes of body
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(&32u16.to_be_bytes()).await.unwrap();
        tx.write_all(&[0xaa; 10]).await.unwrap();
        tx.shutdown().await.unwrap();
        assert!(matches!(
            read_stream_frame(&mut rx).await,
            Err(FrameError::UnexpectedEof)
        ));
    }
}
