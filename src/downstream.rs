use std::{
    collections::HashMap,
    convert::Infallible,
    fmt::Debug,
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use h3::{error::StreamError, ext::Protocol};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Version, header, uri::Scheme};
use http_body_util::{BodyExt, Empty, StreamBody, combinators::BoxBody};
use hyper::{
    Request, Response,
    body::{Body, Frame, Incoming},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, ConnectionError},
};
use iroh_util::connection_pool::{self, ConnectionPool, ConnectionRef, PoolConnectError};
use n0_error::{AnyError, Result, StdResultExt, anyerr, stack_error};
use n0_future::TryStreamExt;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_util::{
    future::FutureExt,
    sync::{CancellationToken, DropGuard},
};
use tracing::{Instrument, debug, error_span, warn};

pub use self::opts::{
    ErrorResponder, HttpProxyOpts, PoolOpts, ProxyMode, RequestHandler, RequestHandlerChain,
    StaticForwardProxy, StaticReverseProxy,
};
use crate::{
    ALPN, Authority, Deny,
    http3::{self, ContentReader, ContentWriter, RecvHalf, SendHalf, StopSignal, StopSignals},
    inc_by_delta,
    parse::{
        HttpRequest, X_FORWARDED_HOST, filter_hop_by_hop_request_headers, is_chunked,
        is_supported_upgrade, list_items, remove_connection_specific_fields, response_has_content,
        set_upgrade, strip_userinfo, upgrade_protocol,
    },
    proxy_status::{PROXY_STATUS, ProxyErrorType},
    util::{HEADER_SECTION_MAX_LENGTH, TrackedIo, forward_bidi},
    websocket,
};

pub(crate) mod metrics;
pub use self::metrics::DownstreamMetrics;
pub(crate) mod opts;

/// Time allowed to open a stream on a connection to an upstream proxy.
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Time a client has to pick a protocol and send a request head, hyper's default.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Proxy that accepts TCP connections and forwards them over iroh.
///
/// The downstream proxy is the client-facing component that receives incoming
/// TCP connections (typically HTTP requests) and routes them to upstream proxies
/// via iroh's peer-to-peer QUIC connections.
///
/// # Modes
///
/// - **TCP mode**: Blindly tunnels all traffic to a fixed upstream destination.
/// - **HTTP mode**: Parses HTTP requests to enable dynamic routing and supports
///   both forward proxy (absolute-form) and reverse proxy (origin-form) requests.
///
/// # Connection Pooling
///
/// Maintains a pool of iroh connections to upstream endpoints for efficiency.
/// Multiple requests to the same endpoint share a single QUIC connection.
#[derive(Clone, Debug)]
pub struct DownstreamProxy {
    pool: ConnectionPool,
    sessions: Sessions,
    metrics: Arc<DownstreamMetrics>,
    is_host_forwarded: bool,
    header_read_timeout: Duration,
    connections: Option<Arc<Semaphore>>,
}

impl DownstreamProxy {
    /// Creates a downstream proxy with the given endpoint and pool options.
    pub fn new(endpoint: Endpoint, pool_opts: PoolOpts) -> Self {
        let metrics = Arc::new(DownstreamMetrics::default());
        let sessions = Sessions::default();
        let opts: connection_pool::Options = pool_opts.into();

        // Opens the HTTP/3 session of each connection, and tracks open/close metrics.
        let pool_opts = opts.with_on_connected({
            let metrics = metrics.clone();
            let sessions = sessions.clone();
            // This conn clone is *not* protected by a pool guard, so by awaiting its close method
            // we don't keep the connection alive post-idle.
            move |_endpoint, unguarded_conn| {
                let metrics = metrics.clone();
                let sessions = sessions.clone();
                async move {
                    let session = Session::handshake(&unguarded_conn).await?;
                    let id = unguarded_conn.stable_id();
                    sessions.lock().insert(id, session);
                    metrics.iroh_connections_opened.inc();
                    tokio::spawn(async move {
                        let reason = unguarded_conn.closed().await;
                        sessions.lock().remove(&id);
                        match reason {
                            ConnectionError::LocallyClosed => {
                                metrics.iroh_connections_closed_idle.inc();
                            }
                            // It's always us that closes connections gracefully.
                            _ => {
                                metrics.iroh_connections_closed_error.inc();
                            }
                        }
                    });
                    Ok(())
                }
            }
        });

        let pool = ConnectionPool::new(endpoint, ALPN, pool_opts);
        Self {
            pool,
            sessions,
            metrics,
            is_host_forwarded: true,
            header_read_timeout: HEADER_READ_TIMEOUT,
            connections: None,
        }
    }

    #[cfg(all(test, feature = "upstream"))]
    pub(crate) fn with_header_read_timeout(mut self, timeout: Duration) -> Self {
        self.header_read_timeout = timeout;
        self
    }

    /// Sets whether [`Self::send_request`] sets `X-Forwarded-Host` or removes it, on by default.
    pub fn with_forwarded_host(mut self, is_enabled: bool) -> Self {
        self.is_host_forwarded = is_enabled;
        self
    }

    /// Sets how many client connections the listeners serve at once, unlimited by default.
    ///
    /// A connection beyond the cap waits in the listen backlog until another
    /// one closes. A CONNECT tunnel or WebSocket keeps its connection open
    /// until it ends. `None` removes the cap.
    pub fn with_max_connections(mut self, max: Option<NonZeroUsize>) -> Self {
        self.connections =
            max.map(|max| Arc::new(Semaphore::new(max.get().min(Semaphore::MAX_PERMITS))));
        self
    }

    /// Returns the downstream metrics tracker.
    pub fn metrics(&self) -> &Arc<DownstreamMetrics> {
        &self.metrics
    }

    /// Opens a CONNECT tunnel to the upstream proxy and returns the client streams.
    ///
    /// # Errors
    ///
    /// Fails if the upstream cannot be reached, or answers with a status other
    /// than 200 OK. [`ProxyError::response_status`] then holds that status.
    pub async fn create_tunnel(
        &self,
        destination: &EndpointAuthority,
    ) -> Result<TunnelClientStreams, ProxyError> {
        let authority = destination.authority.to_string();
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(authority)
            .body(())
            .map_err(|err| ProxyError::bad_request(anyerr!(err)))?;
        let mut stream = self
            .open_stream(destination.endpoint_id, request)
            .await
            .map_err(ProxyError::gateway_timeout)?;
        let response = recv_response(&mut stream.recv).await?;
        debug!(status=%response.status(), "response from upstream");
        if !response.status().is_success() {
            return Err(ProxyError::new(
                Some(response.status()),
                anyerr!("upstream gateway returned error response"),
            ));
        }
        Ok(TunnelClientStreams {
            send: TunnelSend(ContentWriter::new(stream.send)),
            recv: TunnelRecv(ContentReader::new(stream.recv)),
            conn: stream.conn,
        })
    }

    /// Accepts TCP connections from the listener and forwards each in a new task.
    ///
    /// Runs indefinitely until the listener errors or the task is cancelled.
    pub async fn forward_tcp_listener(&self, listener: TcpListener, mode: ProxyMode) -> Result<()> {
        let cancel_token = CancellationToken::new();
        let _cancel_guard = cancel_token.clone().drop_guard();
        let mut id = 0;
        loop {
            let permit = self.acquire_connection().await?;
            let (stream, addr) = listener.accept().await?;
            let span = error_span!("tcp-accept", id);
            let addr = SrcAddr::Tcp(addr);
            let cancel_token = cancel_token.child_token();
            self.spawn_forward_stream(addr, stream, mode.clone(), span, cancel_token, permit);
            id += 1;
        }
    }

    /// Accepts UDS connections from the Unix Domain Socket and forwards each in a new task.
    ///
    /// Runs indefinitely until the listener errors or the task is cancelled.
    #[cfg(unix)]
    pub async fn forward_uds_listener(
        &self,
        listener: tokio::net::UnixListener,
        mode: ProxyMode,
    ) -> Result<()> {
        let cancel_token = CancellationToken::new();
        let _cancel_guard = cancel_token.clone().drop_guard();
        let mut id = 0;
        loop {
            let permit = self.acquire_connection().await?;
            let (stream, addr) = listener.accept().await?;
            let addr = SrcAddr::Unix(addr.into());
            let span = error_span!("uds-accept", id);
            let cancel_token = cancel_token.child_token();
            self.spawn_forward_stream(addr, stream, mode.clone(), span, cancel_token, permit);
            id += 1;
        }
    }

    /// Waits for a free connection slot if connections are capped.
    async fn acquire_connection(&self) -> Result<Option<OwnedSemaphorePermit>> {
        let Some(connections) = &self.connections else {
            return Ok(None);
        };
        // A connection beyond the cap waits in the listen backlog and costs no task.
        // The kernel refuses clients once the backlog is full.
        let permit = connections.clone().acquire_owned().await.anyerr()?;
        Ok(Some(permit))
    }

    fn spawn_forward_stream(
        &self,
        client_addr: SrcAddr,
        stream: impl SplittableStream,
        mode: ProxyMode,
        span: tracing::Span,
        cancel_token: CancellationToken,
        permit: Option<OwnedSemaphorePermit>,
    ) {
        let this = self.clone();
        tokio::spawn(
            cancel_token
                .child_token()
                .run_until_cancelled_owned(async move {
                    debug!(%client_addr, "accepted connection");
                    let permit = permit.map(Arc::new);
                    if let Err(err) = this
                        .forward_stream(client_addr, stream, &mode, permit)
                        .await
                    {
                        warn!("failed to handle connection: {err:#}");
                    }
                })
                .instrument(span),
        );
    }

    /// Forwards a single TCP stream.
    ///
    /// For [`ProxyMode::Http`], this parses the first HTTP request from the stream, and then forwards or rejects according
    /// to the configured [`HttpProxyOpts`].
    /// For [`ProxyMode::Tcp`], this creates a CONNECT tunnel to the configured upstream and authority, and forwards the TCP
    /// stream without parsing anything.
    ///
    /// An upgraded connection outlives this call, so it holds a share of `permit` itself.
    async fn forward_stream(
        &self,
        src_addr: SrcAddr,
        mut stream: impl SplittableStream + 'static,
        mode: &ProxyMode,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<()> {
        match mode {
            ProxyMode::Tcp(destination) => {
                let outcome = RequestOutcome::accept(self.metrics.clone());
                self.metrics.requests_accepted_tcp.inc();
                let (tcp_recv, tcp_send) = stream.split();
                let mut conn = self.create_tunnel(destination).await?;
                debug!(endpoint_id=%conn.conn.remote_id().fmt_short(), "tunnel established");
                let metrics = &self.metrics;
                let mut tcp_recv =
                    TrackedIo::new(tcp_recv, inc_by_delta!(metrics, bytes_to_upstream));
                let mut tcp_send =
                    TrackedIo::new(tcp_send, inc_by_delta!(metrics, bytes_from_upstream));
                forward_bidi(&mut tcp_recv, &mut tcp_send, &mut conn.recv, &mut conn.send)
                    .await
                    .map_err(ProxyError::io)?;
                outcome.complete();
                Ok(())
            }
            ProxyMode::Http(opts) => {
                let io = TokioIo::new(stream);
                let service = service_fn(|req| {
                    let this = self.clone();
                    let opts = opts.clone();
                    let src_addr = src_addr.clone();
                    let permit = permit.clone();
                    async move {
                        let res = match this
                            .handle_hyper_request(src_addr, req, &opts, permit)
                            .await
                        {
                            Ok(res) => res,
                            Err(err) => {
                                warn!("error while forwarding HTTP/2 request: {err:#}");
                                opts.error_response(&err).await
                            }
                        };
                        Ok::<_, Infallible>(res)
                    }
                });
                let mut builder = auto::Builder::new(TokioExecutor::new());
                // Since hyper-util 0.1.22 this also bounds the protocol detection.
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(self.header_read_timeout);
                builder
                    .http2()
                    .initial_stream_window_size(1 << 20)
                    .initial_connection_window_size(1 << 20)
                    .max_concurrent_streams(1024)
                    .enable_connect_protocol();
                builder.serve_connection_with_upgrades(io, service).await?;
                Ok(())
            }
        }
    }

    /// Opens a request stream to `destination` and sends the head of `request`.
    async fn open_stream(
        &self,
        destination: EndpointId,
        request: Request<()>,
    ) -> Result<OpenStream, ProxyError> {
        let conn = self.pool.get_or_connect(destination).await.map_err(|err| {
            let error_type = match err {
                PoolConnectError::Timeout { .. } => ProxyErrorType::ConnectionTimeout,
                _ => ProxyErrorType::DestinationUnavailable,
            };
            ProxyError::with_cause(StatusCode::GATEWAY_TIMEOUT, error_type, anyerr!(err))
        })?;
        let terminated = |err: AnyError| {
            let error_type = ProxyErrorType::ConnectionTerminated;
            ProxyError::with_cause(StatusCode::BAD_GATEWAY, error_type, err)
        };
        let session = self.sessions.lock().get(&conn.stable_id()).cloned();
        let mut session =
            session.ok_or_else(|| terminated(anyerr!("connection has no session")))?;
        // The upstream limits concurrent streams, so opening one waits while all are in use.
        let stream = session
            .send_request
            .send_request(request)
            .timeout(OPEN_STREAM_TIMEOUT)
            .await
            .map_err(|_| {
                let error_type = ProxyErrorType::ConnectionTimeout;
                let err = anyerr!("timed out opening a stream");
                ProxyError::with_cause(StatusCode::GATEWAY_TIMEOUT, error_type, err)
            })?
            .map_err(|err| match err {
                StreamError::HeaderTooBig { .. } => {
                    let status = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;
                    let error_type = ProxyErrorType::HttpRequestError;
                    ProxyError::with_cause(status, error_type, anyerr!(err))
                }
                err => terminated(anyerr!(err)),
            })?;
        let stopped = session.signals.take(stream.id());
        let (send, recv) = stream.split();
        Ok(OpenStream {
            conn,
            send,
            recv,
            stopped,
        })
    }

    /// Sends `request` to `destination` over iroh and returns the upstream's response.
    ///
    /// Hop-by-hop headers are removed first, except a `Proxy-Authorization`
    /// for the upstream. The request target then becomes an absolute-form URI
    /// with the destination's authority. An `https` request URI keeps its
    /// scheme, and any other becomes `http`. The upstream's resolver must
    /// forward an `https` request to an origin with `Origin::with_tls`, or it
    /// gets 502 Bad Gateway.
    ///
    /// `X-Forwarded-Host` gets the original `Host`, or the URI authority if
    /// there is no `Host`. For HTTP/2 the URI authority comes first.
    /// [`Self::with_forwarded_host`] turns this off. The caller filters the
    /// client's other forwarded headers, and no `X-Forwarded-For` or `Via` is
    /// added.
    ///
    /// A WebSocket handshake, also as an HTTP/2 extended CONNECT, is joined
    /// with the upstream once the upstream accepts it. Other upgrades go out
    /// as ordinary requests. The join needs hyper's `OnUpgrade` extension. A
    /// hyper server sets it when upgrades are enabled. Use
    /// [`Self::create_tunnel`] for CONNECT tunnels.
    ///
    /// Refusals from the upstream, such as 403 Forbidden from its resolver,
    /// arrive as responses with an RFC 9209 `Proxy-Status`.
    /// [`HttpProxyOpts::with_proxy_status`] does not apply here, so the caller
    /// keeps or removes the header.
    ///
    /// # Errors
    ///
    /// Fails with 400 Bad Request on a plain CONNECT, or if the destination's
    /// authority is not a valid URI authority. A transfer coding other than a
    /// single `chunked` fails with 501 Not Implemented or 400 Bad Request, and
    /// an extended CONNECT for a protocol other than WebSocket with 501. Also
    /// fails if the destination cannot be reached or sends no valid response
    /// head. [`ProxyError::response_status`] gives the status for the client.
    pub async fn send_request<B>(
        &self,
        destination: &EndpointAuthority,
        request: Request<B>,
    ) -> Result<Response<ResponseBody>, ProxyError>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (mut request, body, upgrade, flags) = split_request(request)?;
        if flags.is_connect && !flags.is_h2_extended_connect {
            return Err(Deny::bad_request(anyerr!("CONNECT requests are not supported")).into());
        }
        let scheme = match request.uri.scheme() == Some(&Scheme::HTTPS) {
            true => Scheme::HTTPS,
            false => Scheme::HTTP,
        };
        request
            .set_absolute_authority(scheme, destination.authority.clone())
            .map_err(|err| {
                let error_type = ProxyErrorType::HttpRequestError;
                ProxyError::with_cause(StatusCode::BAD_REQUEST, error_type, err)
            })?;
        if !self.is_host_forwarded {
            request.headers.remove(X_FORWARDED_HOST);
        }
        self.forward_request(destination.endpoint_id, request, body, upgrade, flags, None)
            .await
    }

    async fn handle_hyper_request(
        &self,
        src_addr: SrcAddr,
        request: Request<Incoming>,
        opts: &HttpProxyOpts,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<Response<ResponseBody>, ProxyError> {
        // The headers, userinfo and path may hold credentials, so logs leave them out.
        let authority = request.uri().authority().map(strip_userinfo);
        debug!(method = %request.method(), ?authority, "incoming");
        // Handlers check `Host` and `Origin`, and the hop-by-hop filter would remove them.
        let is_end_to_end_named = list_items(request.headers(), header::CONNECTION)
            .any(|name| name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("origin"));
        if is_end_to_end_named {
            self.metrics.requests_denied.inc();
            return Err(Deny::bad_request(anyerr!("Connection names Host or Origin")).into());
        }
        let (mut request, body, upgrade, flags) = split_request(request).inspect_err(|_| {
            self.metrics.requests_denied.inc();
        })?;
        let destination = opts
            .request_handler
            .handle_request(src_addr, &mut request)
            .await
            .inspect_err(|_| {
                self.metrics.requests_denied.inc();
            })?;
        // A client sends `Proxy-Authorization` for this proxy, so it stays here.
        request.headers.remove(header::PROXY_AUTHORIZATION);

        let mut response = self
            .forward_request(destination, request, body, upgrade, flags, permit)
            .await?;
        if !opts.is_proxy_status_enabled {
            response.headers_mut().remove(PROXY_STATUS);
        }
        Ok(response)
    }

    /// Counts an accepted request in the metrics, and returns its outcome.
    fn accept_request(&self, flags: RequestFlags) -> RequestOutcome {
        let RequestFlags {
            original_version,
            is_connect,
            is_h2_extended_connect,
            is_upgrade,
        } = flags;
        let outcome = RequestOutcome::accept(self.metrics.clone());
        let metrics = &self.metrics;
        if original_version == Version::HTTP_2 {
            metrics.requests_accepted_h2.inc();
            if is_connect {
                if is_h2_extended_connect {
                    metrics.requests_accepted_h2_extended_connect.inc();
                } else {
                    metrics.requests_accepted_h2_connect.inc();
                }
            }
        } else {
            metrics.requests_accepted_h1.inc();
            if is_connect {
                metrics.requests_accepted_h1_connect.inc();
            }
            if is_upgrade {
                metrics.requests_accepted_h1_upgrade.inc();
            }
        }
        outcome
    }

    /// Sends `request` on a new stream to `destination` and reads the response.
    ///
    /// Counts the request as accepted, and any return before the response
    /// ends as failed. An upgrade holds the listener's connection `permit`
    /// until it ends.
    async fn forward_request<B>(
        &self,
        destination: EndpointId,
        request: HttpRequest,
        body: B,
        upgrade: Option<OnUpgrade>,
        flags: RequestFlags,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<Response<ResponseBody>, ProxyError>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let outcome = self.accept_request(flags);
        let RequestFlags {
            is_connect,
            is_h2_extended_connect,
            is_upgrade,
            ..
        } = flags;
        let metrics = &self.metrics;
        let method = request.method.clone();
        let authority = request.uri.authority().map(strip_userinfo);
        debug!(destination=%destination.fmt_short(), %method, ?authority, is_connect, is_h2_extended_connect, is_upgrade, "pipe request to upstream");
        let exchange = match upgrade {
            None => Exchange::Plain,
            Some(upgrade) if is_connect && !is_h2_extended_connect => Exchange::Tunnel(upgrade),
            Some(upgrade) => {
                // An HTTP/1 client checks the handshake of its own key.
                let accept = match is_h2_extended_connect {
                    true => None,
                    false => Some(websocket_accept(&request.headers)?),
                };
                Exchange::WebSocket(upgrade, accept)
            }
        };
        let request = exchange.to_h3_request(request)?;
        let OpenStream {
            conn,
            mut send,
            mut recv,
            stopped,
        } = self.open_stream(destination, request).await?;
        debug!(endpoint_id=%conn.remote_id().fmt_short(), "sent request to upstream");

        let (upgrade, accept) = match exchange {
            Exchange::Plain => {
                // The upload ends with the response, or with this future if it is dropped first.
                let upload = match body.is_end_stream() {
                    true => {
                        let finished = send.finish().await;
                        finished.map_err(|err| ProxyError::bad_gateway(anyerr!(err)))?;
                        None
                    }
                    false => Some(spawn_upload(body, send, stopped, metrics)),
                };
                let response = recv_response(&mut recv).await?;
                debug!(status = %response.status(), "received response header from upstream");
                let response =
                    response_to_hyper(response, &method, recv, upload, outcome, conn, metrics);
                return Ok(response);
            }
            Exchange::Tunnel(upgrade) => (upgrade, None),
            Exchange::WebSocket(upgrade, accept) => (upgrade, accept),
        };
        // A tunnel or WebSocket opens on a 2xx (RFC 9114 Section 4.4) and carries its bytes.
        let response = recv_response(&mut recv).await?;
        debug!(status = %response.status(), "read connect response");
        if !response.status().is_success() {
            send.finish().await.ok();
            let response = response_to_hyper(response, &method, recv, None, outcome, conn, metrics);
            return Ok(response);
        }
        let (mut parts, ()) = response.into_parts();
        match accept {
            Some(accept) => {
                parts.status = StatusCode::SWITCHING_PROTOCOLS;
                set_upgrade(&mut parts.headers, HeaderValue::from_static("websocket"));
                parts.headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
            }
            None => parts.status = StatusCode::OK,
        }
        let metrics = metrics.clone();
        spawn(async move {
            let _permit = permit;
            let _conn = conn;
            let upstream_recv = TrackedIo::new(
                ContentReader::new(recv),
                inc_by_delta!(metrics, bytes_from_upstream),
            );
            let upstream_send = TrackedIo::new(
                ContentWriter::new(send),
                inc_by_delta!(metrics, bytes_to_upstream),
            );
            forward_hyper_upgrade(upgrade, upstream_recv, upstream_send).await?;
            outcome.complete();
            Ok::<_, AnyError>(())
        });
        Ok(bodiless_response(parts.status, parts.headers))
    }
}

/// A request stream on a connection to an upstream proxy.
struct OpenStream {
    conn: ConnectionRef,
    send: ClientSend,
    recv: ClientRecv,
    stopped: StopSignal,
}

/// Reads the final response head from `recv`, failing with 502 Bad Gateway.
async fn recv_response(recv: &mut ClientRecv) -> Result<Response<()>, ProxyError> {
    let response = recv.recv_response().await;
    let response = response.map_err(|err| ProxyError::bad_gateway(anyerr!(err)))?;
    // HTTP/3 has no 101, and the upstream forwards no interim responses.
    if response.status().is_informational() {
        let status = response.status();
        let err = anyerr!("upstream sent {status} as a final response");
        return Err(ProxyError::protocol_error(err));
    }
    Ok(response)
}

/// The form a request takes toward the upstream proxy.
enum Exchange {
    /// A request with content.
    Plain,
    /// A CONNECT tunnel, joined with the client's upgrade.
    Tunnel(OnUpgrade),
    /// A WebSocket as an extended CONNECT (RFC 9220), with the accept for an HTTP/1 client.
    WebSocket(OnUpgrade, Option<HeaderValue>),
}

impl Exchange {
    /// Converts `request` to an HTTP/3 request head of this form.
    ///
    /// Fails with 400 Bad Request without the authority, or the scheme a
    /// request other than a tunnel needs.
    fn to_h3_request(&self, request: HttpRequest) -> Result<Request<()>, ProxyError> {
        let HttpRequest {
            mut headers,
            uri,
            method,
            ..
        } = request;
        // HTTP/3 carries the authority in the request target.
        headers.remove(header::HOST);
        remove_connection_specific_fields(&mut headers);
        let is_tunnel = matches!(self, Self::Tunnel(_));
        if uri.authority().is_none() || (!is_tunnel && uri.scheme().is_none()) {
            let err = anyerr!("request target lacks a scheme or authority");
            return Err(ProxyError::bad_request(err));
        }
        let mut builder = Request::builder().uri(uri);
        builder = match self {
            Self::Plain => builder.method(method),
            Self::Tunnel(_) => builder.method(Method::CONNECT),
            Self::WebSocket(..) => {
                headers.remove(header::SEC_WEBSOCKET_KEY);
                builder
                    .method(Method::CONNECT)
                    .extension(Protocol::WEBSOCKET)
            }
        };
        let mut request = builder
            .body(())
            .map_err(|err| ProxyError::bad_request(anyerr!(err)))?;
        *request.headers_mut() = headers;
        Ok(request)
    }
}

/// Returns the `Sec-WebSocket-Accept` for the key in `headers`, or 400 Bad Request without one.
fn websocket_accept(headers: &HeaderMap) -> Result<HeaderValue, ProxyError> {
    let key = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .ok_or_else(|| ProxyError::bad_request(anyerr!("WebSocket upgrade without a key")))?;
    websocket::accept(key.as_bytes()).map_err(ProxyError::bad_request)
}

/// The request stream halves on a connection to an upstream proxy.
type ClientSend = h3::client::RequestStream<http3::SendStream, Bytes>;
type ClientRecv = h3::client::RequestStream<http3::RecvStream, Bytes>;

/// An HTTP/3 session on a connection to an upstream proxy.
#[derive(derive_more::Debug, Clone)]
struct Session {
    #[debug(skip)]
    send_request: h3::client::SendRequest<http3::Opener, Bytes>,
    signals: StopSignals,
}

impl Session {
    /// Opens an HTTP/3 session on `conn`, and spawns the task driving it.
    async fn handshake(conn: &Connection) -> io::Result<Self> {
        let signals = StopSignals::default();
        let quic = http3::Connection::new(conn.clone(), signals.clone());
        let (mut driver, send_request) = h3::client::builder()
            .enable_extended_connect(true)
            .send_grease(false)
            .max_field_section_size(HEADER_SECTION_MAX_LENGTH)
            .build(quic)
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(
            async move {
                let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                debug!("HTTP/3 session ended: {err}");
            }
            .instrument(tracing::Span::current()),
        );
        Ok(Self {
            send_request,
            signals,
        })
    }
}

/// The HTTP/3 sessions on pooled connections, by stable connection id.
#[derive(Debug, Clone, Default)]
struct Sessions(Arc<Mutex<HashMap<usize, Session>>>);

impl Sessions {
    fn lock(&self) -> MutexGuard<'_, HashMap<usize, Session>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Splits `request` into the parts sent upstream, with HTTP/2 extended CONNECT as an upgrade.
///
/// Fails on a transfer coding other than a single `chunked`, and with 501 on
/// an extended CONNECT for a protocol other than WebSocket.
fn split_request<B: Body>(
    mut request: Request<B>,
) -> Result<(HttpRequest, B, Option<OnUpgrade>, RequestFlags), ProxyError> {
    // hyper removes only the chunked framing, so the marker would drop any other coding.
    is_chunked(request.headers()).map_err(|status| {
        let error_type = ProxyErrorType::HttpRequestError;
        let err = anyerr!("unsupported Transfer-Encoding");
        ProxyError::with_cause(status, error_type, err)
    })?;
    let original_version = request.version();
    let is_upgrade = upgrade_protocol(request.headers()).is_some();
    if !is_upgrade {
        request.headers_mut().remove(header::UPGRADE);
    }
    let is_connect = request.method() == Method::CONNECT;
    let is_h2_extended_connect = convert_h2_extended_connect_to_upgrade(&mut request)?;
    let upgrade = (is_connect || is_upgrade).then(|| hyper::upgrade::on(&mut request));
    let (parts, body) = request.into_parts();
    let mut request = HttpRequest::from_parts(parts);
    filter_hop_by_hop_request_headers(&mut request.headers, upgrade.is_some());
    if upgrade.is_none() {
        mark_body_framing(&mut request.headers, &body);
    }
    let flags = RequestFlags {
        original_version,
        is_connect,
        is_h2_extended_connect,
        is_upgrade,
    };
    Ok((request, body, upgrade, flags))
}

/// Adds the length of `body` to `headers` if they have no framing and it is known.
fn mark_body_framing(headers: &mut HeaderMap, body: &impl Body) {
    // The upstream frames a body of unknown length as chunked toward the origin.
    if headers.contains_key(header::CONTENT_LENGTH)
        || headers.contains_key(header::TRANSFER_ENCODING)
    {
        return;
    }
    if let Some(len) = body.size_hint().exact().filter(|len| *len > 0) {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    }
}

/// Turns an HTTP/2 extended CONNECT (RFC 8441) into an HTTP/1 upgrade, and returns whether it did.
fn convert_h2_extended_connect_to_upgrade<B>(request: &mut Request<B>) -> Result<bool, ProxyError> {
    if request.version() != Version::HTTP_2 {
        return Ok(false);
    }
    let Some(protocol) = request.extensions().get::<hyper::ext::Protocol>() else {
        return Ok(false);
    };
    // The bridge does the HTTP/1 handshake of WebSocket alone.
    let protocol = Some(protocol.as_str())
        .filter(|protocol| is_supported_upgrade(protocol))
        .and_then(|protocol| HeaderValue::from_str(protocol).ok())
        .ok_or_else(|| {
            let error_type = ProxyErrorType::HttpRequestError;
            let err = anyerr!("extended CONNECT to an unsupported protocol");
            ProxyError::with_cause(StatusCode::NOT_IMPLEMENTED, error_type, err)
        })?;
    debug!(
        ?protocol,
        "extended CONNECT request, converting to upgrade request"
    );
    *request.method_mut() = Method::GET;
    set_upgrade(request.headers_mut(), protocol);
    Ok(true)
}

trait SplittableStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {
    fn split<'a>(
        &'a mut self,
    ) -> (
        impl AsyncRead + Send + Unpin + 'a,
        impl AsyncWrite + Send + Unpin + 'a,
    );
}

impl SplittableStream for TcpStream {
    fn split<'a>(
        &'a mut self,
    ) -> (
        impl AsyncRead + Send + Unpin + 'a,
        impl AsyncWrite + Send + Unpin + 'a,
    ) {
        TcpStream::split(self)
    }
}

#[cfg(unix)]
impl SplittableStream for tokio::net::UnixStream {
    fn split<'a>(
        &'a mut self,
    ) -> (
        impl AsyncRead + Send + Unpin + 'a,
        impl AsyncWrite + Send + Unpin + 'a,
    ) {
        tokio::net::UnixStream::split(self)
    }
}

/// Source address for downstream client streams.
#[derive(derive_more::From, Debug, Clone, derive_more::Display)]
pub enum SrcAddr {
    /// A TCP source address.
    #[display("{_0}")]
    Tcp(SocketAddr),
    /// A Unix domain socket source address.
    #[cfg(unix)]
    #[display("Unix({_0:?})")]
    Unix(std::os::unix::net::SocketAddr),
}

/// Bidirectional streams for an established tunnel.
///
/// Returned by [`DownstreamProxy::create_tunnel`] after a successful CONNECT
/// handshake with the upstream proxy. Use these streams for bidirectional
/// data transfer through the tunnel.
pub struct TunnelClientStreams {
    /// Send stream toward the upstream proxy.
    pub send: TunnelSend,
    /// Receive stream from the upstream proxy.
    pub recv: TunnelRecv,
    /// Connection reference that keeps the QUIC connection alive.
    pub conn: ConnectionRef,
}

/// The sending half of a tunnel, finished on shutdown.
pub struct TunnelSend(ContentWriter<ClientSend>);

impl AsyncWrite for TunnelSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The receiving half of a tunnel.
pub struct TunnelRecv(ContentReader<ClientRecv>);

impl AsyncRead for TunnelRecv {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

/// Routing destination combining an iroh endpoint and target authority.
///
/// Specifies both the upstream proxy to connect to (via `endpoint_id`) and
/// the origin server to reach through that proxy (via `authority`).
#[derive(Debug, Clone)]
pub struct EndpointAuthority {
    /// Iroh endpoint identifier of the upstream proxy.
    pub endpoint_id: EndpointId,
    /// Authority the upstream proxy forwards to (host:port).
    pub authority: Authority,
}

impl EndpointAuthority {
    /// Creates a new endpoint-authority pair.
    pub fn new(endpoint_id: EndpointId, authority: Authority) -> Self {
        Self {
            endpoint_id,
            authority,
        }
    }

    /// Returns a short string representation for logging.
    pub fn fmt_short(&self) -> String {
        format!("{}->{}", self.endpoint_id.fmt_short(), self.authority)
    }
}

/// Error from downstream proxy operations.
#[stack_error(add_meta, derive)]
pub struct ProxyError {
    response_status: Option<StatusCode>,
    #[error(source)]
    source: AnyError,
}

impl From<Deny> for ProxyError {
    #[track_caller]
    fn from(value: Deny) -> Self {
        let status = value.status();
        let error_type = ProxyErrorType::from_refusal(status);
        ProxyError::with_cause(status, error_type, value.into_reason())
    }
}

impl From<io::Error> for ProxyError {
    fn from(value: io::Error) -> Self {
        Self::io(value)
    }
}

impl From<iroh::endpoint::WriteError> for ProxyError {
    fn from(value: iroh::endpoint::WriteError) -> Self {
        Self::io(anyerr!(value))
    }
}

impl ProxyError {
    /// Returns the HTTP status code to surface to the client, if any.
    pub fn response_status(&self) -> Option<StatusCode> {
        self.response_status
    }

    /// Creates an error answered with `status`, recording `error_type` for `Proxy-Status`.
    #[track_caller]
    fn with_cause(
        status: StatusCode,
        error_type: ProxyErrorType,
        source: impl Into<AnyError>,
    ) -> Self {
        // The derive makes every field of `ProxyError` an argument of the public
        // `new`, so the cause sits in the source.
        let cause = ProxyErrorCause::new(error_type, source.into());
        Self::new(Some(status), cause.into())
    }

    /// Returns the error type the proxy's `Proxy-Status` names.
    fn proxy_error_type(&self) -> ProxyErrorType {
        if let Some(cause) = self.source.downcast_ref::<ProxyErrorCause>() {
            return cause.error_type;
        }
        // Errors from `new` record no cause, so their status stands in for the cause.
        match self.response_status {
            Some(status) if status.is_client_error() => ProxyErrorType::from_refusal(status),
            Some(StatusCode::GATEWAY_TIMEOUT) => ProxyErrorType::DestinationUnavailable,
            Some(StatusCode::BAD_GATEWAY) | None => ProxyErrorType::ConnectionTerminated,
            Some(_) => ProxyErrorType::ProxyInternalError,
        }
    }

    /// Creates a 502 Bad Gateway for an upstream response breaking the protocol.
    #[track_caller]
    fn protocol_error(source: impl Into<AnyError>) -> Self {
        let error_type = ProxyErrorType::HttpProtocolError;
        Self::with_cause(StatusCode::BAD_GATEWAY, error_type, source)
    }

    /// Creates a 400 Bad Request for a request the proxy cannot forward.
    #[track_caller]
    fn bad_request(source: impl Into<AnyError>) -> Self {
        let error_type = ProxyErrorType::HttpRequestError;
        Self::with_cause(StatusCode::BAD_REQUEST, error_type, source)
    }

    fn gateway_timeout(source: impl Into<AnyError>) -> Self {
        Self::new(Some(StatusCode::GATEWAY_TIMEOUT), source.into())
    }

    fn bad_gateway(source: impl Into<AnyError>) -> Self {
        Self::new(Some(StatusCode::BAD_GATEWAY), source.into())
    }

    fn io(source: impl Into<AnyError>) -> Self {
        Self::new(None, source.into())
    }
}

/// The cause of a [`ProxyError`] the proxy creates itself.
#[stack_error(derive)]
#[error(transparent)]
struct ProxyErrorCause {
    error_type: ProxyErrorType,
    #[error(source)]
    source: AnyError,
}

/// Body of the responses the downstream proxy returns, as from [`DownstreamProxy::send_request`].
pub type ResponseBody = BoxBody<Bytes, io::Error>;

/// The version and kind of a forwarded request, for metrics, logs and upgrade handling.
#[derive(Debug, Clone, Copy)]
struct RequestFlags {
    original_version: Version,
    is_connect: bool,
    is_h2_extended_connect: bool,
    is_upgrade: bool,
}

/// A single accepted request, counted as failed unless completed first.
#[derive(Debug)]
struct RequestOutcome {
    metrics: Arc<DownstreamMetrics>,
    is_completed: bool,
}

impl RequestOutcome {
    /// Counts a request as accepted.
    fn accept(metrics: Arc<DownstreamMetrics>) -> Self {
        metrics.requests_accepted.inc();
        Self {
            metrics,
            is_completed: false,
        }
    }

    /// Counts the request as completed.
    fn complete(mut self) {
        self.is_completed = true;
        self.metrics.requests_completed.inc();
    }
}

impl Drop for RequestOutcome {
    fn drop(&mut self) {
        if !self.is_completed {
            self.metrics.requests_failed.inc();
        }
    }
}

/// Returns a hyper response with `status` and `headers`, and no body.
fn bodiless_response(status: StatusCode, headers: HeaderMap) -> Response<ResponseBody> {
    let mut hyper_response = Response::new(Empty::new().map_err(infallible_to_io).boxed());
    *hyper_response.status_mut() = status;
    *hyper_response.headers_mut() = headers;
    hyper_response
}

/// Converts the response to a `method` request for hyper, with its content read from `recv`.
///
/// `outcome` completes once the body is out. The body holds `upload` and
/// `conn` until it drops.
fn response_to_hyper(
    response: Response<()>,
    method: &Method,
    mut recv: ClientRecv,
    upload: Option<DropGuard>,
    outcome: RequestOutcome,
    conn: ConnectionRef,
    metrics: &Arc<DownstreamMetrics>,
) -> Response<ResponseBody> {
    let (parts, ()) = response.into_parts();
    // hyper sends no body for these, and drops it unread.
    if !response_has_content(method, parts.status) {
        outcome.complete();
        return bodiless_response(parts.status, parts.headers);
    }
    let mut remaining: Option<u64> = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse().ok());
    let mut outcome = Some(outcome);
    if let Some(outcome) = outcome.take_if(|_| remaining == Some(0)) {
        outcome.complete();
    }
    let metrics = metrics.clone();
    let stream = n0_future::stream::poll_fn(move |cx| {
        // This moves the guards into the stream, so they end when the body drops.
        let _guards = (&upload, &conn);
        let item = ready!(recv.poll_chunk(cx)).map_err(io::Error::other);
        let is_complete = match &item {
            Ok(None) => true,
            Err(_) => {
                outcome.take();
                false
            }
            // hyper drops a body unread once `Content-Length` bytes are out.
            Ok(Some(bytes)) => {
                metrics.bytes_from_upstream.inc_by(bytes.len() as u64);
                remaining.as_mut().is_some_and(|remaining| {
                    *remaining = remaining.saturating_sub(bytes.len() as u64);
                    *remaining == 0
                })
            }
        };
        if let Some(outcome) = outcome.take_if(|_| is_complete) {
            outcome.complete();
        }
        Poll::Ready(item.transpose())
    });
    let body = StreamBody::new(stream.map_ok(Frame::data)).boxed();
    bodiless_response(parts.status, parts.headers).map(|_| body)
}

/// Spawns the upload of `body` to `send`, cut off once the returned guard drops.
fn spawn_upload<B>(
    body: B,
    mut send: ClientSend,
    stopped: StopSignal,
    metrics: &Arc<DownstreamMetrics>,
) -> DropGuard
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let cancel = CancellationToken::new();
    let cancelled = cancel.clone().cancelled_owned();
    let metrics = metrics.clone();
    spawn(async move {
        // A body pending its next frame would hold the stream after the upstream answered.
        // A stream dropped unfinished resets, so a cut-off upload never looks complete.
        tokio::select! {
            result = forward_hyper_body(body, &mut send, &metrics) => result?,
            () = stopped => {
                debug!("upstream stopped reading the request body");
                return Ok(());
            }
            () = cancelled => return Err(anyerr!("request ended before its body")),
        };
        send.finish().await.anyerr()
    });
    cancel.drop_guard()
}

/// Sends the data frames of `body` on `send`, and leaves `send` open.
async fn forward_hyper_body<B>(
    body: B,
    send: &mut impl SendHalf,
    metrics: &DownstreamMetrics,
) -> Result<()>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut body = std::pin::pin!(body);
    // A `while let` would keep the frame's error alive across the write, and
    // the error need not be `Send`.
    loop {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|err| AnyError::from_std_box(err.into()))?;
        // TODO: Add support for trailers.
        if let Ok(data) = frame.into_data() {
            let len = data.len() as u64;
            send.send_chunk(data).await.anyerr()?;
            metrics.bytes_to_upstream.inc_by(len);
        }
    }
    Ok(())
}

async fn forward_hyper_upgrade(
    upgrade_fut: OnUpgrade,
    mut upstream_recv: impl AsyncRead + Send + Unpin,
    mut upstream_send: impl AsyncWrite + Send + Unpin,
) -> Result<()> {
    let upgraded = upgrade_fut.await.std_context("HTTP/1 upgrade failed")?;
    let upgraded = TokioIo::new(upgraded);
    // Split the upgraded connection for bidirectional copy
    let (mut client_read, mut client_write) = tokio::io::split(upgraded);
    forward_bidi(
        &mut client_read,
        &mut client_write,
        &mut upstream_recv,
        &mut upstream_send,
    )
    .await?;
    Ok(())
}

fn infallible_to_io(err: Infallible) -> io::Error {
    match err {}
}

fn spawn<F, T>(fut: F) -> tokio::task::JoinHandle<()>
where
    F: Future<Output = Result<T>> + Send + 'static,
{
    tokio::spawn(
        async move {
            if let Err(err) = fut.await {
                warn!("{err:#}")
            }
        }
        .instrument(tracing::Span::current()),
    )
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http::{Method, Request, header};
    use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
    use hyper::body::Frame;

    use super::split_request;

    fn streaming_body() -> BoxBody<Bytes, Infallible> {
        let frame = Ok(Frame::data(Bytes::from_static(b"hello")));
        StreamBody::new(n0_future::stream::iter([frame])).boxed()
    }

    #[test]
    fn test_split_request_marks_unframed_bodies() {
        let full = || Full::new(Bytes::from_static(b"hello")).boxed();
        for (method, extra, body, length, coding) in [
            (Method::GET, vec![], full(), Some("5"), None),
            (Method::GET, vec![], streaming_body(), None, None),
            (Method::POST, vec![], streaming_body(), None, None),
            (Method::GET, vec![], Empty::new().boxed(), None, None),
            (
                Method::POST,
                vec![(header::CONTENT_LENGTH, "4")],
                full(),
                Some("4"),
                None,
            ),
            (
                Method::GET,
                vec![
                    (header::CONNECTION, "upgrade"),
                    (header::UPGRADE, "websocket"),
                ],
                streaming_body(),
                None,
                None,
            ),
            (Method::CONNECT, vec![], streaming_body(), None, None),
        ] {
            let mut request = Request::builder().method(method.clone()).uri("/path");
            for (name, value) in extra {
                request = request.header(name, value);
            }
            let request = request.body(body).unwrap();
            let (request, ..) = split_request(request).unwrap();
            let header = |name| request.headers.get(name).and_then(|v| v.to_str().ok());
            assert_eq!(header(header::CONTENT_LENGTH), length, "{method}");
            assert_eq!(header(header::TRANSFER_ENCODING), coding, "{method}");
        }
    }
}
