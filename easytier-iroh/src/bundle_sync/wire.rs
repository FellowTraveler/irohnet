//! Unidirectional QUIC wire framing for `irohnet/bundle/1` sync streams.

use std::time::Duration;

use anyhow::{Context as _, ensure};
use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};

use crate::bundle::MAX_BUNDLE_BYTES;

pub(super) const SYNC_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const BUNDLE_READ_CHUNK_BYTES: usize = 16 * 1024;
pub(super) const CODE_SYNC_DONE: VarInt = VarInt::from_u32(0);
pub(super) const CODE_SYNC_BUSY: VarInt = VarInt::from_u32(0x1004);

pub(super) async fn send_bundle_stream(conn: &Connection, bytes: &[u8]) -> anyhow::Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BUNDLE_BYTES,
        "bundle size {} out of bounds",
        bytes.len()
    );
    let mut stream: SendStream = conn
        .open_uni()
        .await
        .context("failed to open bundle uni stream")?;
    let len_buf = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len_buf).await?;
    stream.write_all(bytes).await?;
    stream.finish()?;
    // Wait until the peer acknowledges the full stream + FIN so a subsequent
    // `conn.close()` never truncates delivery of our bundle.
    let _ = stream.stopped().await;
    Ok(())
}

pub(super) async fn recv_bundle_stream(conn: &Connection) -> anyhow::Result<Vec<u8>> {
    let mut stream: RecvStream = conn
        .accept_uni()
        .await
        .context("failed to accept peer bundle stream")?;
    read_bundle_frame(&mut stream).await
}

async fn read_bundle_frame(stream: &mut RecvStream) -> anyhow::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("failed reading bundle length prefix")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        (1..=MAX_BUNDLE_BYTES).contains(&len),
        "peer offered bundle length {len} outside 1..={MAX_BUNDLE_BYTES}"
    );
    // Read incrementally in bounded chunks so a 4-byte length prefix cannot trigger
    // a 256 KiB heap allocation before payload bytes actually arrive.
    let mut buf = Vec::with_capacity(len.min(BUNDLE_READ_CHUNK_BYTES));
    let mut scratch = [0u8; BUNDLE_READ_CHUNK_BYTES];
    while buf.len() < len {
        let want = (len - buf.len()).min(scratch.len());
        match stream
            .read(&mut scratch[..want])
            .await
            .context("failed reading bundle payload bytes")?
        {
            Some(0) | None => anyhow::bail!(
                "truncated bundle payload: expected {len} bytes, got {}",
                buf.len()
            ),
            Some(n) => buf.extend_from_slice(&scratch[..n]),
        }
    }
    Ok(buf)
}
