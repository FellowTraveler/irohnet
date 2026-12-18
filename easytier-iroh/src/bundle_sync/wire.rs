//! Unidirectional QUIC wire framing for `irohnet/bundle/1` sync streams.

use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, StoppedError, VarInt};

use crate::bundle::MAX_BUNDLE_BYTES;

pub(super) const SYNC_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const BUNDLE_READ_CHUNK_BYTES: usize = 16 * 1024;
pub(super) const CODE_SYNC_DONE: VarInt = VarInt::from_u32(0);
pub(super) const CODE_SYNC_BUSY: VarInt = VarInt::from_u32(0x1004);
pub(super) const CODE_SYNC_FAILED: VarInt = VarInt::from_u32(0x1005);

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
    // Wait until the peer acknowledges the full stream + FIN (or closes cleanly
    // with `CODE_SYNC_DONE` after receiving our bundle) so stopped streams and
    // premature connection drops are never reported as successful delivery.
    match stream.stopped().await {
        Ok(None) => Ok(()),
        Ok(Some(code)) => bail!("peer stopped bundle stream (code {code})"),
        Err(StoppedError::ConnectionLost(ConnectionError::ApplicationClosed(frame)))
            if frame.error_code == CODE_SYNC_DONE =>
        {
            Ok(())
        }
        Err(err) => Err(err).context("bundle stream lost before peer acknowledgement"),
    }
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
            Some(0) | None => bail!(
                "truncated bundle payload: expected {len} bytes, got {}",
                buf.len()
            ),
            Some(n) => buf.extend_from_slice(&scratch[..n]),
        }
    }
    // Consume the stream FIN so `RecvStream::drop` does not emit a spurious
    // `STOP_SENDING(0)` frame and any trailing garbage is rejected.
    let mut trailing = [0u8; 1];
    ensure!(
        stream
            .read(&mut trailing)
            .await
            .context("failed verifying bundle stream EOF")?
            .is_none(),
        "unexpected trailing bytes after bundle payload"
    );
    Ok(buf)
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
