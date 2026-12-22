use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use iroh::endpoint::{SendStream, VarInt};
use n0_error::{Result, StackResultExt, StdResultExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::trace;

pub(crate) use self::prebuffered::Prebuffered;
use crate::traits::Prebufferable;

mod prebuffered;

/// Maximum bytes to buffer when reading HTTP header sections.
///
/// Requests or responses with header sections exceeding this limit are rejected
/// to prevent memory exhaustion attacks.
pub(crate) const HEADER_SECTION_MAX_LENGTH: usize = 16 * 1024;

/// Finishes `send` after `result`, or resets it so a cut-off body does not arrive as complete.
pub(crate) fn finish_or_reset<T>(send: &mut SendStream, result: Result<T>) -> Result<T> {
    match result {
        Ok(value) => {
            send.finish().anyerr()?;
            Ok(value)
        }
        Err(err) => {
            send.reset(VarInt::from_u32(0)).ok();
            Err(err)
        }
    }
}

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

/// Tracks bytes read and reports them via `inc`.
pub(crate) struct TrackedRead<R, F, G = ()> {
    inner: R,
    inc: F,
    _guard: Option<G>,
}

impl<R: AsyncRead + Unpin, F: Fn(u64) + Unpin> TrackedRead<R, F> {
    pub(crate) fn new(inner: R, inc: F) -> Self {
        Self {
            inner,
            inc,
            _guard: None,
        }
    }
}

impl<R: AsyncRead + Unpin, F: Fn(u64) + Unpin, G: Unpin> TrackedRead<R, F, G> {
    // pub(crate) fn into_parts(self) -> (R, F) {
    //     (self.inner, self.inc)
    // }

    #[cfg(feature = "downstream")]
    pub(crate) fn with_guard<GG>(self, guard: GG) -> TrackedRead<R, F, GG> {
        TrackedRead {
            inner: self.inner,
            inc: self.inc,
            _guard: Some(guard),
        }
    }
}

impl<R: AsyncRead + Unpin + Send, F: Fn(u64) + Unpin + Send, G: Unpin + Send> Prebufferable
    for TrackedRead<Prebuffered<R>, F, G>
{
    fn is_full(&self) -> bool {
        self.inner.is_full()
    }

    fn buffer(&self) -> &[u8] {
        self.inner.buffer()
    }

    fn discard(&mut self, n: usize) {
        self.inner.discard(n)
    }

    async fn buffer_more(&mut self) -> tokio::io::Result<usize> {
        match self.inner.buffer_more().await {
            Ok(n) => {
                (self.inc)(n as u64);
                Ok(n)
            }
            Err(err) => Err(err),
        }
    }
}

impl<R: AsyncRead + Unpin, F: Fn(u64) + Unpin, G: Unpin> AsyncRead for TrackedRead<R, F, G> {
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

/// Tracks bytes written and reports them via `inc`.
pub(crate) struct TrackedWrite<W, F, G = ()> {
    inner: W,
    inc: F,
    _guard: Option<G>,
}

impl<W: AsyncWrite + Unpin, F: Fn(u64) + Unpin> TrackedWrite<W, F> {
    pub(crate) fn new(inner: W, inc: F) -> Self {
        Self {
            inner,
            inc,
            _guard: None,
        }
    }
}
impl<W: AsyncWrite + Unpin, F: Fn(u64) + Unpin, G: Unpin> TrackedWrite<W, F, G> {
    #[cfg(feature = "downstream")]
    pub(crate) fn get_ref(&self) -> &W {
        &self.inner
    }

    #[cfg(feature = "downstream")]
    pub(crate) fn into_inner(self) -> W {
        self.inner
    }

    #[cfg(feature = "downstream")]
    pub(crate) fn with_guard<GG>(self, guard: GG) -> TrackedWrite<W, F, GG> {
        TrackedWrite {
            inner: self.inner,
            inc: self.inc,
            _guard: Some(guard),
        }
    }
}

impl<W: AsyncWrite + Unpin, F: Fn(u64) + Unpin, G: Unpin> AsyncWrite for TrackedWrite<W, F, G> {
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
