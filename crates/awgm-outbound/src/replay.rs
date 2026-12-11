//! Cancel-safe framing helper for UDP-over-stream `recv_from` implementations.
//!
//! `recv_from` futures are routinely dropped mid-flight by `tokio::select!` / `timeout`
//! (idle timers in TUN, tproxy, SOCKS relays). A frame parser built from several sequential
//! `read_exact` calls loses the bytes it already consumed when that happens, and the stream
//! falls out of sync forever. [`ReplayReader`] records every byte read between [`begin`] and
//! [`commit`]; if a parse is abandoned, the next [`begin`] replays the recorded bytes first, so
//! the parser restarts from the frame boundary without touching its logic.
//!
//! [`begin`]: ReplayReader::begin
//! [`commit`]: ReplayReader::commit

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

/// Upper bound on one in-flight frame (u16 payload + address/header overhead).
const MAX_REPLAY_FRAME: usize = 64 * 1024 + 1024;

pub(crate) struct ReplayReader<R> {
    inner: R,
    rec: Vec<u8>,
    pos: usize,
    active: bool,
}

impl<R> ReplayReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            rec: Vec::new(),
            pos: 0,
            active: false,
        }
    }

    /// Starts (or, after a cancelled attempt, restarts) parsing one frame.
    pub(crate) fn begin(&mut self) {
        if !self.active {
            self.rec.clear();
            self.active = true;
        }
        self.pos = 0;
    }

    /// Marks the current frame as fully consumed.
    pub(crate) fn commit(&mut self) {
        self.active = false;
        self.rec.clear();
        self.pos = 0;
        if self.rec.capacity() > 4096 {
            self.rec.shrink_to(4096);
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ReplayReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.rec.len() {
            let avail = &this.rec[this.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if this.active {
                    let new = &buf.filled()[before..];
                    if this.rec.len() + new.len() > MAX_REPLAY_FRAME {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "UDP-over-stream frame exceeds replay limit",
                        )));
                    }
                    this.rec.extend_from_slice(new);
                    this.pos = this.rec.len();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn cancelled_frame_is_replayed_from_boundary() {
        let (mut tx, rx) = tokio::io::duplex(64);
        let mut r = ReplayReader::new(rx);

        // First attempt: header arrives, body does not -> cancelled by timeout.
        tx.write_all(&[0x00, 0x03]).await.unwrap();
        r.begin();
        let attempt = async {
            let len = r.read_u16().await? as usize;
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).await?;
            Ok::<_, io::Error>(body)
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), attempt)
                .await
                .is_err()
        );

        // Body arrives; the restarted parse must see the whole frame again.
        tx.write_all(b"abc").await.unwrap();
        r.begin();
        let len = r.read_u16().await.unwrap() as usize;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        r.commit();
        assert_eq!(body, b"abc");

        // Next frame parses independently.
        tx.write_all(&[0x00, 0x01, b'z']).await.unwrap();
        r.begin();
        let len = r.read_u16().await.unwrap() as usize;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        r.commit();
        assert_eq!(body, b"z");
    }
}
