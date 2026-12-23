use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use n0_error::{Result, StackResultExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::trace;

#[cfg(test)]
pub(crate) use self::prebuffered::Prebuffered;

#[cfg(test)]
mod prebuffered;

/// Maximum size of a header section, as HTTP/3 counts it (RFC 9114 Section 4.2.2).
///
/// Larger requests or responses are rejected to prevent memory exhaustion attacks.
pub(crate) const HEADER_SECTION_MAX_LENGTH: u64 = 16 * 1024;

/// Copies data in both directions between a downstream and an upstream reader and writer.
///
/// Shuts down each writer once its direction ends, and returns the bytes
/// copied down-to-up and up-to-down.
pub(crate) async fn forward_bidi(
    downstream_recv: &mut (impl AsyncRead + Send + Unpin),
    downstream_send: &mut (impl AsyncWrite + Send + Unpin),
    upstream_recv: &mut (impl AsyncRead + Send + Unpin),
    upstream_send: &mut (impl AsyncWrite + Send + Unpin),
) -> Result<(u64, u64)> {
    let start = n0_future::time::Instant::now();
    let (r1, r2) = tokio::join!(
        async {
            let res = tokio::io::copy(downstream_recv, upstream_send).await;
            upstream_send.shutdown().await.ok();
            trace!(?res, elapsed=?start.elapsed(), "forward down-to-up finished");
            res
        },
        async {
            let res = tokio::io::copy(upstream_recv, downstream_send).await;
            downstream_send.shutdown().await.ok();
            trace!(?res, elapsed=?start.elapsed(), "forward up-to-down finished");
            res
        }
    );
    let r1 = r1.context("failed to copy down-to-up")?;
    let r2 = r2.context("failed to copy up-to-down")?;
    Ok((r1, r2))
}

/// An I/O wrapper reporting the bytes read from or written to `inner` via `inc`.
pub(crate) struct TrackedIo<T, F> {
    inner: T,
    inc: F,
}

impl<T: Unpin, F: Fn(u64) + Unpin> TrackedIo<T, F> {
    pub(crate) fn new(inner: T, inc: F) -> Self {
        Self { inner, inc }
    }
}

impl<R: AsyncRead + Unpin, F: Fn(u64) + Unpin> AsyncRead for TrackedIo<R, F> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let after = buf.filled().len();
            let diff = after.saturating_sub(before);
            if diff > 0 {
                (this.inc)(diff as u64);
            }
        }
        result
    }
}

/// A reader ending early once `stop` resolves.
#[cfg(feature = "upstream")]
pub(crate) struct StoppableRead<R, F> {
    inner: R,
    stop: Option<Pin<Box<F>>>,
}

#[cfg(feature = "upstream")]
impl<R: AsyncRead + Unpin, F: Future> StoppableRead<R, F> {
    pub(crate) fn new(inner: R, stop: F) -> Self {
        Self {
            inner,
            stop: Some(Box::pin(stop)),
        }
    }
}

#[cfg(feature = "upstream")]
impl<R: AsyncRead + Unpin, F: Future> AsyncRead for StoppableRead<R, F> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(stop) = &mut this.stop else {
            return Poll::Ready(Ok(()));
        };
        if stop.as_mut().poll(cx).is_ready() {
            this.stop = None;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<W: AsyncWrite + Unpin, F: Fn(u64) + Unpin> AsyncWrite for TrackedIo<W, F> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && n > 0
        {
            (this.inc)(n as u64);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Not part of the public API.
#[doc(hidden)]
#[macro_export]
macro_rules! inc_by_delta {
    ($metrics:ident, $field:tt) => {{
        let metrics = $metrics.clone();
        move |d| {
            metrics.$field.inc_by(d);
        }
    }};
}
