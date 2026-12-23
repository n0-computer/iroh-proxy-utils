//! HTTP/3 between the proxies, with the `h3` crate's QUIC traits on iroh streams.

use std::{
    collections::HashMap,
    io, mem,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use h3::{
    error::{Code, StreamError},
    quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf},
};
use iroh::endpoint::{self, ConnectionError, ReadError, VarInt, WriteError};
use n0_future::boxed::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A slot for the future opening or accepting a stream.
type StreamSlot<T> = Option<BoxFuture<Result<T, ConnectionError>>>;

/// An iroh connection carrying HTTP/3.
pub(crate) struct Connection {
    conn: endpoint::Connection,
    accept_bi: StreamSlot<(endpoint::SendStream, endpoint::RecvStream)>,
    accept_uni: StreamSlot<endpoint::RecvStream>,
    opener: Opener,
}

impl Connection {
    /// Wraps `conn`, recording in `signals` when the peer stops reading a request stream.
    pub(crate) fn new(conn: endpoint::Connection, signals: StopSignals) -> Self {
        Self {
            opener: Opener::new(conn.clone(), signals),
            conn,
            accept_bi: None,
            accept_uni: None,
        }
    }
}

impl quic::Connection<Bytes> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<RecvStream, ConnectionErrorIncoming>> {
        let conn = &self.conn;
        let recv = ready!(poll_slot(&mut self.accept_uni, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.accept_uni().await })
        }))
        .map_err(connection_error)?;
        Poll::Ready(RecvStream::new(recv).map_err(internal_error))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream, ConnectionErrorIncoming>> {
        let conn = &self.conn;
        let (send, recv) = ready!(poll_slot(&mut self.accept_bi, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.accept_bi().await })
        }))
        .map_err(connection_error)?;
        let stream = BidiStream::new(send, recv, &self.opener.signals);
        Poll::Ready(stream.map_err(internal_error))
    }

    fn opener(&self) -> Opener {
        self.opener.clone()
    }
}

impl quic::OpenStreams<Bytes> for Connection {
    type BidiStream = BidiStream;
    type SendStream = SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream, StreamErrorIncoming>> {
        quic::OpenStreams::poll_open_bidi(&mut self.opener, cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::poll_open_send(&mut self.opener, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        quic::OpenStreams::close(&mut self.opener, code, reason);
    }
}

/// An opener of streams on an iroh connection.
pub(crate) struct Opener {
    conn: endpoint::Connection,
    open_bi: StreamSlot<(endpoint::SendStream, endpoint::RecvStream)>,
    open_uni: StreamSlot<endpoint::SendStream>,
    signals: StopSignals,
}

impl Opener {
    fn new(conn: endpoint::Connection, signals: StopSignals) -> Self {
        Self {
            conn,
            open_bi: None,
            open_uni: None,
            signals,
        }
    }
}

impl Clone for Opener {
    fn clone(&self) -> Self {
        Self::new(self.conn.clone(), self.signals.clone())
    }
}

impl quic::OpenStreams<Bytes> for Opener {
    type BidiStream = BidiStream;
    type SendStream = SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream, StreamErrorIncoming>> {
        let conn = &self.conn;
        let (send, recv) = ready!(poll_slot(&mut self.open_bi, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.open_bi().await })
        }))
        .map_err(stream_connection_error)?;
        let stream = BidiStream::new(send, recv, &self.signals);
        Poll::Ready(stream.map_err(|err| stream_connection_error_incoming(internal_error(err))))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream, StreamErrorIncoming>> {
        let conn = &self.conn;
        let send = ready!(poll_slot(&mut self.open_uni, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.open_uni().await })
        }))
        .map_err(stream_connection_error)?;
        let stream = SendStream::new(send, None);
        Poll::Ready(stream.map_err(|err| stream_connection_error_incoming(internal_error(err))))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(varint(code.value()), reason);
    }
}

/// Polls the future in `slot`, started by `start` if there is none.
fn poll_slot<T>(
    slot: &mut StreamSlot<T>,
    cx: &mut Context<'_>,
    start: impl FnOnce() -> BoxFuture<Result<T, ConnectionError>>,
) -> Poll<Result<T, ConnectionError>> {
    let pending = slot.get_or_insert_with(start);
    let result = ready!(pending.as_mut().poll(cx));
    *slot = None;
    Poll::Ready(result)
}

/// Futures resolving once a peer stops reading a request stream, by stream id.
#[derive(derive_more::Debug, Clone, Default)]
#[debug("StopSignals")]
pub(crate) struct StopSignals(Arc<Mutex<HashMap<u64, BoxFuture<()>>>>);

impl StopSignals {
    /// Returns a future resolving once the peer stops reading the stream `id`.
    ///
    /// The future also resolves once the stream is finished and acknowledged.
    pub(crate) fn take(&self, id: StreamId) -> StopSignal {
        let stopped = self.lock().remove(&id.into_inner());
        StopSignal(Some(
            stopped.unwrap_or_else(|| Box::pin(std::future::pending())),
        ))
    }

    fn insert(&self, id: StreamId, stream: &endpoint::SendStream) {
        let stopped = stream.stopped();
        let stopped = Box::pin(async move {
            stopped.await.ok();
        });
        self.lock().insert(id.into_inner(), stopped);
    }

    fn remove(&self, id: StreamId) {
        self.lock().remove(&id.into_inner());
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, BoxFuture<()>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A future resolving once a peer stops reading a stream, and at every poll after.
pub(crate) struct StopSignal(Option<BoxFuture<()>>);

impl Future for StopSignal {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(stopped) = &mut self.0 {
            ready!(stopped.as_mut().poll(cx));
            self.0 = None;
        }
        Poll::Ready(())
    }
}

/// A bidirectional iroh stream carrying an HTTP/3 request.
pub(crate) struct BidiStream {
    send: SendStream,
    recv: RecvStream,
}

impl BidiStream {
    fn new(
        send: endpoint::SendStream,
        recv: endpoint::RecvStream,
        signals: &StopSignals,
    ) -> Result<Self, h3::quic::InvalidStreamId> {
        let send = SendStream::new(send, Some(signals.clone()))?;
        let recv = RecvStream::new(recv)?;
        Ok(Self { send, recv })
    }
}

impl quic::BidiStream<Bytes> for BidiStream {
    type SendStream = SendStream;
    type RecvStream = RecvStream;

    fn split(self) -> (SendStream, RecvStream) {
        (self.send, self.recv)
    }
}

impl quic::RecvStream for BidiStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        quic::RecvStream::poll_data(&mut self.recv, cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        quic::RecvStream::stop_sending(&mut self.recv, error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.id
    }
}

impl quic::SendStream<Bytes> for BidiStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        quic::SendStream::poll_ready(&mut self.send, cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        quic::SendStream::send_data(&mut self.send, data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        quic::SendStream::poll_finish(&mut self.send, cx)
    }

    fn reset(&mut self, reset_code: u64) {
        quic::SendStream::reset(&mut self.send, reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.id
    }
}

/// The receiving half of an iroh stream carrying HTTP/3.
pub(crate) struct RecvStream {
    stream: endpoint::RecvStream,
    id: StreamId,
}

impl RecvStream {
    fn new(stream: endpoint::RecvStream) -> Result<Self, h3::quic::InvalidStreamId> {
        let id = StreamId::try_from(u64::from(stream.id()))?;
        Ok(Self { stream, id })
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        // The read registers the waker with the stream, so a dropped read loses nothing.
        let read = std::pin::pin!(self.stream.read_chunk(usize::MAX));
        let chunk = ready!(read.poll(cx)).map_err(read_error)?;
        Poll::Ready(Ok(chunk))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.stream.stop(varint(error_code)).ok();
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

/// The sending half of an iroh stream carrying HTTP/3.
pub(crate) struct SendStream {
    stream: endpoint::SendStream,
    id: StreamId,
    writing: Option<WriteBuf<Bytes>>,
    is_closed: bool,
    signals: Option<StopSignals>,
}

impl SendStream {
    fn new(
        stream: endpoint::SendStream,
        signals: Option<StopSignals>,
    ) -> Result<Self, h3::quic::InvalidStreamId> {
        let id = StreamId::try_from(u64::from(stream.id()))?;
        if let Some(signals) = &signals {
            signals.insert(id, &stream);
        }
        Ok(Self {
            stream,
            id,
            writing: None,
            is_closed: false,
            signals,
        })
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if let Some(signals) = &self.signals {
            signals.remove(self.id);
        }
        // A dropped iroh stream finishes, and a cut-off message would look complete.
        if !self.is_closed {
            let code = varint(Code::H3_REQUEST_CANCELLED.value());
            self.stream.reset(code).ok();
        }
    }
}

impl quic::SendStream<Bytes> for SendStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = &mut self.writing {
            while data.has_remaining() {
                let write = Pin::new(&mut self.stream).poll_write(cx, data.chunk());
                let written = ready!(write).map_err(write_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            let err = "send_data called while a write is pending".to_owned();
            return Err(stream_connection_error_incoming(
                ConnectionErrorIncoming::InternalError(err),
            ));
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(quic::SendStream::poll_ready(self, cx))?;
        self.is_closed = true;
        let finished = self.stream.finish();
        Poll::Ready(finished.map_err(|err| StreamErrorIncoming::Unknown(Box::new(err))))
    }

    fn reset(&mut self, reset_code: u64) {
        self.is_closed = true;
        self.stream.reset(varint(reset_code)).ok();
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

/// Returns `value` as a QUIC variable-length integer, saturating at its maximum.
fn varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

fn internal_error(err: impl std::fmt::Display) -> ConnectionErrorIncoming {
    ConnectionErrorIncoming::InternalError(err.to_string())
}

fn stream_connection_error_incoming(err: ConnectionErrorIncoming) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: err,
    }
}

fn stream_connection_error(err: ConnectionError) -> StreamErrorIncoming {
    stream_connection_error_incoming(connection_error(err))
}

fn connection_error(err: ConnectionError) -> ConnectionErrorIncoming {
    match err {
        ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
            error_code: close.error_code.into_inner(),
        },
        ConnectionError::ConnectionClosed(close) => ConnectionErrorIncoming::ConnectionClosed {
            error_code: close.error_code.into(),
        },
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        err @ (ConnectionError::VersionMismatch
        | ConnectionError::TransportError(_)
        | ConnectionError::Reset
        | ConnectionError::LocallyClosed
        | ConnectionError::CidsExhausted) => ConnectionErrorIncoming::Undefined(Arc::new(err)),
    }
}

fn read_error(err: ReadError) -> StreamErrorIncoming {
    match err {
        ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        ReadError::ConnectionLost(err) => stream_connection_error(err),
        err @ (ReadError::ClosedStream | ReadError::ZeroRttRejected) => {
            StreamErrorIncoming::Unknown(Box::new(err))
        }
    }
}

fn write_error(err: WriteError) -> StreamErrorIncoming {
    match err {
        WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        WriteError::ConnectionLost(err) => stream_connection_error(err),
        err @ (WriteError::ClosedStream | WriteError::ZeroRttRejected) => {
            StreamErrorIncoming::Unknown(Box::new(err))
        }
    }
}

/// The receiving half of a request stream, on either side of a connection.
pub(crate) trait RecvHalf: Send + Unpin + 'static {
    /// Polls for the next chunk of content, or `None` at its end.
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>>;
}

/// The sending half of a request stream, on either side of a connection.
pub(crate) trait SendHalf: Send + Unpin + 'static {
    /// Sends `chunk` of content.
    fn send_chunk(&mut self, chunk: Bytes) -> impl Future<Output = Result<(), StreamError>> + Send;

    /// Ends the content and finishes the stream.
    fn finish(&mut self) -> impl Future<Output = Result<(), StreamError>> + Send;
}

macro_rules! impl_halves {
    ($stream:ident) => {
        impl RecvHalf for h3::$stream::RequestStream<RecvStream, Bytes> {
            fn poll_chunk(
                &mut self,
                cx: &mut Context<'_>,
            ) -> Poll<Result<Option<Bytes>, StreamError>> {
                let chunk = ready!(self.poll_recv_data(cx))?;
                Poll::Ready(Ok(
                    chunk.map(|mut chunk| chunk.copy_to_bytes(chunk.remaining()))
                ))
            }
        }

        impl SendHalf for h3::$stream::RequestStream<SendStream, Bytes> {
            fn send_chunk(
                &mut self,
                chunk: Bytes,
            ) -> impl Future<Output = Result<(), StreamError>> + Send {
                self.send_data(chunk)
            }

            fn finish(&mut self) -> impl Future<Output = Result<(), StreamError>> + Send {
                h3::$stream::RequestStream::finish(self)
            }
        }
    };
}

impl_halves!(client);
impl_halves!(server);

/// A reader of the content of a request stream.
pub(crate) struct ContentReader<R> {
    recv: R,
    chunk: Bytes,
}

impl<R: RecvHalf> ContentReader<R> {
    pub(crate) fn new(recv: R) -> Self {
        Self {
            recv,
            chunk: Bytes::new(),
        }
    }
}

impl<R: RecvHalf> AsyncRead for ContentReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.chunk.is_empty() {
            match ready!(this.recv.poll_chunk(cx)) {
                Ok(Some(chunk)) => this.chunk = chunk,
                Ok(None) => return Poll::Ready(Ok(())),
                Err(err) => return Poll::Ready(Err(io::Error::other(err))),
            }
        }
        let len = this.chunk.len().min(buf.remaining());
        buf.put_slice(&this.chunk.split_to(len));
        Poll::Ready(Ok(()))
    }
}

/// A writer of the content of a request stream, finishing it on shutdown.
pub(crate) struct ContentWriter<S> {
    state: WriterState<S>,
    is_finishing: bool,
}

impl<S: SendHalf> ContentWriter<S> {
    pub(crate) fn new(send: S) -> Self {
        Self {
            state: WriterState::Idle(send),
            is_finishing: false,
        }
    }

    /// Polls a pending send or finish to its end.
    fn poll_idle(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let WriterState::Busy(busy) = &mut self.state {
            let (send, result) = ready!(busy.as_mut().poll(cx));
            self.state = match self.is_finishing {
                true => WriterState::Closed,
                false => WriterState::Idle(send),
            };
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: SendHalf> AsyncWrite for ContentWriter<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_idle(cx))?;
        let WriterState::Idle(mut send) = mem::replace(&mut this.state, WriterState::Closed) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let chunk = Bytes::copy_from_slice(buf);
        this.state = WriterState::Busy(Box::pin(async move {
            let result = send.send_chunk(chunk).await;
            (send, result)
        }));
        // The chunk is taken now, and a later poll sends it.
        match this.poll_idle(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            _ => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_idle(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_idle(cx))?;
        if let WriterState::Idle(mut send) = mem::replace(&mut this.state, WriterState::Closed) {
            this.is_finishing = true;
            this.state = WriterState::Busy(Box::pin(async move {
                let result = send.finish().await;
                (send, result)
            }));
            ready!(this.poll_idle(cx))?;
        }
        Poll::Ready(Ok(()))
    }
}

/// The send half of a [`ContentWriter`], and any send or finish in flight.
enum WriterState<S> {
    Idle(S),
    Busy(BoxFuture<(S, Result<(), StreamError>)>),
    Closed,
}
