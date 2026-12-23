use std::{
    borrow::BorrowMut,
    io,
    ops::Deref,
    pin::Pin,
    task::{Context, Poll, ready},
};

use iroh::endpoint::{SendStream, VarInt};
use n0_error::{Result, StackResultExt, StdResultExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::trace;

pub(crate) use self::prebuffered::Prebuffered;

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

/// A send stream reset on drop unless shut down, so a cut-off stream does not arrive as complete.
#[derive(Debug)]
pub(crate) struct SendGuard<S: BorrowMut<SendStream> = SendStream> {
    send: S,
    is_finished: bool,
}

impl<S: BorrowMut<SendStream>> SendGuard<S> {
    pub(crate) fn new(send: S) -> Self {
        Self {
            send,
            is_finished: false,
        }
    }
}

impl<S: BorrowMut<SendStream>> Deref for SendGuard<S> {
    type Target = SendStream;

    fn deref(&self) -> &SendStream {
        self.send.borrow()
    }
}

impl<S: BorrowMut<SendStream> + Unpin> AsyncWrite for SendGuard<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(self.get_mut().send.borrow_mut()), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().send.borrow_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = ready!(Pin::new(this.send.borrow_mut()).poll_shutdown(cx));
        if result.is_ok() {
            this.is_finished = true;
        }
        Poll::Ready(result)
    }
}

impl<S: BorrowMut<SendStream>> Drop for SendGuard<S> {
    fn drop(&mut self) {
        if !self.is_finished {
            self.send.borrow_mut().reset(VarInt::from_u32(0)).ok();
        }
    }
}

/// Resets `send` if `result` is an error, so a cut-off tunnel does not arrive as complete.
pub(crate) fn reset_on_error<T>(send: &mut SendStream, result: Result<T>) -> Result<T> {
    if result.is_err() {
        send.reset(VarInt::from_u32(0)).ok();
    }
    result
}

/// Copies data in both directions between a downstream and an upstream reader and writer.
///
/// Shuts down each writer once its direction ends, and returns the bytes
/// copied down-to-up and up-to-down. An error ends both directions without a
/// shutdown, so callers can reset the streams.
pub(crate) async fn forward_bidi(
    downstream_recv: &mut (impl AsyncRead + Send + Unpin),
    downstream_send: &mut (impl AsyncWrite + Send + Unpin),
    upstream_recv: &mut (impl AsyncRead + Send + Unpin),
    upstream_send: &mut (impl AsyncWrite + Send + Unpin),
) -> Result<(u64, u64)> {
    let start = n0_future::time::Instant::now();
    tokio::try_join!(
        async {
            let copied = tokio::io::copy(downstream_recv, upstream_send)
                .await
                .context("failed to copy down-to-up")?;
            upstream_send.shutdown().await.ok();
            trace!(copied, elapsed=?start.elapsed(), "forward down-to-up finished");
            Ok(copied)
        },
        async {
            let copied = tokio::io::copy(upstream_recv, downstream_send)
                .await
                .context("failed to copy up-to-down")?;
            downstream_send.shutdown().await.ok();
            trace!(copied, elapsed=?start.elapsed(), "forward up-to-down finished");
            Ok(copied)
        }
    )
}

/// An I/O wrapper reporting the bytes read from or written to `inner` via `inc`.
pub(crate) struct TrackedIo<T, F, G = ()> {
    inner: T,
    inc: F,
    _guard: Option<G>,
}

impl<T: Unpin, F: Fn(u64) + Unpin> TrackedIo<T, F> {
    pub(crate) fn new(inner: T, inc: F) -> Self {
        Self {
            inner,
            inc,
            _guard: None,
        }
    }
}

impl<T: Unpin, F: Fn(u64) + Unpin, G: Unpin> TrackedIo<T, F, G> {
    #[cfg(feature = "downstream")]
    pub(crate) fn get_ref(&self) -> &T {
        &self.inner
    }

    #[cfg(feature = "downstream")]
    pub(crate) fn into_inner(self) -> T {
        self.inner
    }

    #[cfg(feature = "downstream")]
    pub(crate) fn with_guard<GG>(self, guard: GG) -> TrackedIo<T, F, GG> {
        TrackedIo {
            inner: self.inner,
            inc: self.inc,
            _guard: Some(guard),
        }
    }
}

impl<R: AsyncRead + Unpin, F: Fn(u64) + Unpin, G: Unpin> AsyncRead for TrackedIo<R, F, G> {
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
pub(crate) struct StoppableRead<R, F> {
    inner: R,
    stop: Option<Pin<Box<F>>>,
}

impl<R: AsyncRead + Unpin, F: Future> StoppableRead<R, F> {
    pub(crate) fn new(inner: R, stop: F) -> Self {
        Self {
            inner,
            stop: Some(Box::pin(stop)),
        }
    }
}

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

impl<W: AsyncWrite + Unpin, F: Fn(u64) + Unpin, G: Unpin> AsyncWrite for TrackedIo<W, F, G> {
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
