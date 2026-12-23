use std::{
    convert::Infallible,
    fmt::{self, Debug, Display},
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll, ready},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Version, header, uri::Scheme};
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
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
    endpoint::{ConnectionError, RecvStream, SendStream},
};
use iroh_util::connection_pool::{self, ConnectionPool, ConnectionRef, PoolConnectError};
use n0_error::{AnyError, ErrorRef, Meta, Result, StackError, StdResultExt, anyerr, stack_error};
use n0_future::{Stream, TryStreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, oneshot},
};
use tokio_util::{
    future::FutureExt,
    io::ReaderStream,
    sync::{CancellationToken, DropGuard},
};
use tracing::{Instrument, debug, error_span, warn};

pub use self::opts::{
    EndpointResolver, EndpointResolverChain, ErrorResponder, HttpProxyOpts, ProxyMode,
    StaticForwardProxy, StaticReverseProxy,
};
use crate::{
    ALPN, Authority, Deny, inc_by_delta,
    parse::{
        HttpRequest, HttpRequestKind, HttpResponse, X_FORWARDED_HOST, answer_max_forwards,
        filter_hop_by_hop_request_headers, is_chunked, is_supported_upgrade, list_items,
        response_has_content, set_upgrade, strip_userinfo, upgrade_protocol,
    },
    proxy_status::{PROXY_STATUS, ProxyErrorType},
    util::{
        HEADER_SECTION_MAX_LENGTH, Prebuffered, SendGuard, StoppableRead, TrackedIo, forward_bidi,
    },
};

pub(crate) mod metrics;
pub use self::metrics::DownstreamMetrics;
pub(crate) mod opts;

/// Time allowed to open a stream on a connection to an upstream proxy.
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });

/// The GUID a WebSocket key is hashed with, per RFC 6455 Section 1.3.
const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The pseudonym of the downstream proxy in `Via`.
const VIA_PSEUDONYM: &str = "iroh-proxy";

/// Time a client has to pick a protocol and send a request head, hyper's default.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default time allowed to connect to an upstream proxy.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default time an idle connection to an upstream proxy stays open.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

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
/// # Requests and tunnels
///
/// Without a listener, [`Self::send_request`] forwards a single HTTP request,
/// as from an HTTP server the caller runs, and [`Self::open_tunnel`] opens a
/// CONNECT tunnel to an authority behind an upstream proxy.
///
/// # Connection Pooling
///
/// Maintains a pool of iroh connections to upstream endpoints for efficiency.
/// Multiple requests to the same endpoint share a single QUIC connection.
#[derive(Clone, Debug)]
pub struct DownstreamProxy {
    endpoint: Endpoint,
    // The pool is built on first use, so the builder methods spawn no task.
    pool: Arc<OnceLock<ConnectionPool>>,
    pool_options: connection_pool::Options,
    metrics: Arc<DownstreamMetrics>,
    is_host_forwarded: bool,
    header_read_timeout: Duration,
    response_head_timeout: Option<Duration>,
    connections: Option<Arc<Semaphore>>,
}

impl DownstreamProxy {
    /// Creates a downstream proxy connecting to upstream proxies from `endpoint`.
    pub fn new(endpoint: Endpoint) -> Self {
        let pool_options = connection_pool::Options {
            connect_timeout: CONNECT_TIMEOUT,
            idle_timeout: IDLE_TIMEOUT,
            ..Default::default()
        };
        Self {
            endpoint,
            pool: Arc::default(),
            pool_options,
            metrics: Arc::default(),
            is_host_forwarded: true,
            header_read_timeout: HEADER_READ_TIMEOUT,
            response_head_timeout: None,
            connections: None,
        }
    }

    /// Sets how long connecting to an upstream proxy may take, 10 s by default.
    ///
    /// `None` waits as long as the endpoint does.
    pub fn with_connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.pool_options.connect_timeout = timeout.unwrap_or(Duration::MAX);
        self.pool = Arc::default();
        self
    }

    /// Sets how long a connection to an upstream proxy may stay idle, 30 s by default.
    ///
    /// The connection closes once no request has used it for this long.
    /// `None` keeps idle connections open.
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.pool_options.idle_timeout = timeout.unwrap_or(Duration::MAX);
        self.pool = Arc::default();
        self
    }

    #[cfg(all(test, feature = "upstream"))]
    pub(crate) fn with_header_read_timeout(mut self, timeout: Duration) -> Self {
        self.header_read_timeout = timeout;
        self
    }

    /// Sets whether forwarded requests keep `X-Forwarded-Host`, on by default.
    ///
    /// With `false`, the proxy removes the header, in HTTP listeners after the
    /// resolver. With `true`, [`Self::send_request`] sets it.
    pub fn with_forwarded_host(mut self, is_enabled: bool) -> Self {
        self.is_host_forwarded = is_enabled;
        self
    }

    /// Sets how long the upstream may take to send a response head, unlimited by default.
    ///
    /// The timer starts once the request body is sent. A late response head
    /// fails the request with 504 Gateway Timeout. Tunnels have no such limit.
    pub fn with_response_head_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.response_head_timeout = timeout;
        self
    }

    /// Sets how many client connections the listeners serve at once, unlimited by default.
    ///
    /// A connection beyond the cap waits until another one closes. Each
    /// listener accepts a single such connection, and the rest wait in its
    /// listen backlog. A CONNECT tunnel or WebSocket keeps its connection open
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

    /// Opens a CONNECT tunnel through the upstream proxy to the destination's authority.
    ///
    /// # Errors
    ///
    /// Fails if the upstream cannot be reached, or answers with a status other
    /// than 200 OK. [`ProxyError::response_status`] then holds that status.
    pub async fn open_tunnel(&self, destination: &EndpointAuthority) -> Result<Tunnel, ProxyError> {
        let (conn, mut send, recv) = self.connect(destination.endpoint_id).await?;
        send.write_all(destination.authority.to_connect_request().as_bytes())
            .await
            .map_err(|err| ProxyError::io(anyerr!(err)))?;
        let mut recv = Prebuffered::new(recv, HEADER_SECTION_MAX_LENGTH);
        let response = read_response(&mut recv).await?;
        debug!(status=%response.status, "response from upstream");
        if response.status != StatusCode::OK {
            Err(ProxyError::new(
                Some(response.status),
                anyerr!("upstream gateway returned error response"),
            ))
        } else {
            let send = SendGuard::new(send);
            Ok(Tunnel { send, recv, conn })
        }
    }

    /// Accepts TCP connections from the listener and forwards each in a new task.
    ///
    /// Runs indefinitely until the listener errors or the task is cancelled.
    pub async fn forward_tcp_listener(&self, listener: TcpListener, mode: ProxyMode) -> Result<()> {
        let cancel_token = CancellationToken::new();
        let _cancel_guard = cancel_token.clone().drop_guard();
        let mut id = 0;
        loop {
            let (stream, addr) = listener.accept().await?;
            let permit = self.acquire_connection().await?;
            let span = error_span!("tcp-accept", id);
            let addr = ClientAddr::Tcp(addr);
            let cancel_token = cancel_token.child_token();
            self.spawn_forward_stream(addr, stream, mode.clone(), span, cancel_token, permit);
            id += 1;
        }
    }

    /// Accepts connections from the Unix domain socket listener and forwards each in a new task.
    ///
    /// Runs indefinitely until the listener errors or the task is cancelled.
    #[cfg(unix)]
    pub async fn forward_unix_listener(
        &self,
        listener: tokio::net::UnixListener,
        mode: ProxyMode,
    ) -> Result<()> {
        let cancel_token = CancellationToken::new();
        let _cancel_guard = cancel_token.clone().drop_guard();
        let mut id = 0;
        loop {
            let (stream, addr) = listener.accept().await?;
            let permit = self.acquire_connection().await?;
            let addr = ClientAddr::Unix(addr.into());
            let span = error_span!("unix-accept", id);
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
        // Listeners accept first, so an idle one holds no slot. A connection
        // beyond the cap waits here without a task, and later ones in the backlog.
        let permit = connections.clone().acquire_owned().await.anyerr()?;
        Ok(Some(permit))
    }

    fn spawn_forward_stream(
        &self,
        client_addr: ClientAddr,
        stream: impl SplittableStream,
        mode: ProxyMode,
        span: tracing::Span,
        cancel_token: CancellationToken,
        permit: Option<OwnedSemaphorePermit>,
    ) {
        let this = self.clone();
        let lease = ConnectionLease {
            _permit: permit.map(Arc::new),
            cancel: cancel_token.clone(),
        };
        tokio::spawn(
            cancel_token
                .child_token()
                .run_until_cancelled_owned(async move {
                    debug!(%client_addr, "accepted connection");
                    if let Err(err) = this.forward_stream(client_addr, stream, &mode, lease).await {
                        warn!("failed to handle connection: {err:#}");
                    }
                })
                .instrument(span),
        );
    }

    /// Forwards a single TCP stream.
    ///
    /// For [`ProxyMode::Http`], this parses the first HTTP request from the stream, and then forwards or denies according
    /// to the configured [`HttpProxyOpts`].
    /// For [`ProxyMode::Tcp`], this creates a CONNECT tunnel to the configured upstream and authority, and forwards the TCP
    /// stream without parsing anything.
    ///
    /// An upgraded connection outlives this call, so it holds a clone of `lease` itself.
    async fn forward_stream(
        &self,
        client_addr: ClientAddr,
        mut stream: impl SplittableStream + 'static,
        mode: &ProxyMode,
        lease: ConnectionLease,
    ) -> Result<()> {
        match mode {
            ProxyMode::Tcp(destination) => {
                let outcome = RequestOutcome::accept(self.metrics.clone());
                self.metrics.requests_accepted_tcp.inc();
                let (tcp_recv, tcp_send) = stream.split();
                let mut tunnel = self.open_tunnel(destination).await?;
                debug!(endpoint_id=%tunnel.conn.remote_id().fmt_short(), "tunnel established");
                let metrics = &self.metrics;
                // A quiet client would hold the tunnel after the upstream stops reading.
                let tcp_recv = StoppableRead::new(tcp_recv, tunnel.send.stopped());
                let mut tcp_recv =
                    TrackedIo::new(tcp_recv, inc_by_delta!(metrics, bytes_to_upstream));
                let mut tcp_send =
                    TrackedIo::new(tcp_send, inc_by_delta!(metrics, bytes_from_upstream));
                let (recv, send) = (&mut tunnel.recv, &mut tunnel.send);
                forward_bidi(&mut tcp_recv, &mut tcp_send, recv, send)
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
                    let client_addr = client_addr.clone();
                    let lease = lease.clone();
                    async move {
                        let res = match this
                            .handle_hyper_request(client_addr, req, &opts, lease)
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

    async fn connect(
        &self,
        destination: EndpointId,
    ) -> Result<(ConnectionRef, SendStream, RecvStream), ProxyError> {
        let pool = self
            .pool
            .get_or_init(|| build_pool(&self.endpoint, self.pool_options.clone(), &self.metrics));
        let conn = pool.get_or_connect(destination).await.map_err(|err| {
            let error_type = match err {
                PoolConnectError::Timeout { .. } => ProxyErrorType::ConnectionTimeout,
                PoolConnectError::TooManyConnections { .. } => {
                    ProxyErrorType::ConnectionLimitReached
                }
                _ => ProxyErrorType::DestinationUnavailable,
            };
            ProxyError::with_cause(error_type.gateway_status(), error_type, anyerr!(err))
        })?;
        // The upstream limits concurrent streams, so `open_bi` waits while all are in use.
        let (send, recv) = conn
            .open_bi()
            .timeout(OPEN_STREAM_TIMEOUT)
            .await
            .map_err(|_| {
                let error_type = ProxyErrorType::ConnectionLimitReached;
                let err = anyerr!("timed out waiting for a free stream");
                ProxyError::with_cause(StatusCode::SERVICE_UNAVAILABLE, error_type, err)
            })?
            .map_err(|err| {
                let error_type = ProxyErrorType::ConnectionTerminated;
                ProxyError::with_cause(StatusCode::BAD_GATEWAY, error_type, anyerr!(err))
            })?;
        Ok((conn, send, recv))
    }

    /// Sends `request` to `destination` over iroh and returns the upstream's response.
    ///
    /// Hop-by-hop headers are removed first, except a `Proxy-Authorization`
    /// for the upstream. The request target then becomes an absolute-form URI
    /// with the destination's authority. An `https` request URI keeps its
    /// scheme, and any other becomes `http`. The upstream's resolver must
    /// forward an `https` request to an origin with `Origin::with_tls`, or it
    /// gets 500 Internal Server Error.
    ///
    /// `X-Forwarded-Host` gets the original `Host`, or the URI authority
    /// without its userinfo if there is no `Host`. For HTTP/2 the URI
    /// authority comes first.
    /// [`Self::with_forwarded_host`] turns this off. The caller filters the
    /// client's other forwarded headers, and no `X-Forwarded-For` or `Via` is
    /// added.
    ///
    /// A WebSocket handshake, also as an HTTP/2 extended CONNECT, is joined
    /// with the upstream once the upstream accepts it. Other upgrades, and
    /// handshakes with a body, go out as ordinary requests. The join needs
    /// hyper's `OnUpgrade` extension. A hyper server sets it when upgrades are
    /// enabled. Use [`Self::open_tunnel`] for CONNECT tunnels.
    ///
    /// Denials from the upstream, such as 403 Forbidden from its resolver,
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
            .set_absolute_target(scheme, destination.authority.clone())
            .map_err(|err| {
                let error_type = ProxyErrorType::HttpRequestError;
                ProxyError::with_cause(StatusCode::BAD_REQUEST, error_type, err)
            })?;
        if !self.is_host_forwarded {
            request.headers.remove(X_FORWARDED_HOST);
        }
        let (destination, lease) = (destination.endpoint_id, ConnectionLease::default());
        self.forward_request(destination, request, body, upgrade, flags, lease)
            .await
    }

    async fn handle_hyper_request(
        &self,
        client_addr: ClientAddr,
        request: Request<Incoming>,
        opts: &HttpProxyOpts,
        lease: ConnectionLease,
    ) -> Result<Response<ResponseBody>, ProxyError> {
        // The headers, userinfo and path may hold credentials, so logs leave them out.
        let authority = request.uri().authority().map(strip_userinfo);
        debug!(method = %request.method(), ?authority, "incoming");
        // Resolvers check `Host` and `Origin`, and the hop-by-hop filter would remove them.
        let is_end_to_end_named = list_items(request.headers(), header::CONNECTION)
            .any(|name| name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("origin"));
        if is_end_to_end_named {
            self.metrics.requests_denied.inc();
            return Err(Deny::bad_request(anyerr!("Connection names Host or Origin")).into());
        }
        let (mut request, body, upgrade, flags) = split_request(request).inspect_err(|_| {
            self.metrics.requests_denied.inc();
        })?;
        // A forward proxy names itself in the responses it forwards (RFC 9110 Section 7.6.3).
        let is_forward = matches!(
            request.classify(),
            Ok(HttpRequestKind::Tunnel | HttpRequestKind::Absolute)
        );
        // A TRACE echoes the request as the client sent it, before the resolver rewrites it.
        let (method, uri) = (&request.method, &request.uri);
        let answer = answer_max_forwards(method, uri, request.version, &mut request.headers);
        let destination = opts
            .endpoint_resolver
            .resolve(client_addr, &mut request)
            .await
            .inspect_err(|_| {
                self.metrics.requests_denied.inc();
            })?;
        if let Some(answer) = answer {
            return Ok(answer.map(|body| Full::new(body).map_err(infallible_to_io).boxed()));
        }
        // A client sends `Proxy-Authorization` for this proxy, so it stays here.
        request.headers.remove(header::PROXY_AUTHORIZATION);
        if !self.is_host_forwarded {
            request.headers.remove(X_FORWARDED_HOST);
        }

        let mut response = self
            .forward_request(destination, request, body, upgrade, flags, lease)
            .await?;
        if !opts.is_proxy_status_enabled {
            response.headers_mut().remove(PROXY_STATUS);
        }
        if is_forward && let Ok(via) = HeaderValue::try_from(format!("HTTP/1.1 {VIA_PSEUDONYM}")) {
            response.headers_mut().append(header::VIA, via);
        }
        Ok(response)
    }

    /// Reads the upstream's response head, failing once `sent` resolves and the head timeout passes.
    async fn read_response_head(
        &self,
        recv: &mut Prebuffered<impl AsyncRead + Unpin>,
        sent: impl Future,
    ) -> Result<HttpResponse, ProxyError> {
        let Some(timeout) = self.response_head_timeout else {
            return read_response(recv).await;
        };
        let silence = async {
            sent.await;
            tokio::time::sleep(timeout).await;
        };
        tokio::select! {
            response = read_response(recv) => response,
            () = silence => {
                let error_type = ProxyErrorType::HttpResponseTimeout;
                let err = anyerr!("timed out waiting for the upstream's response head");
                Err(ProxyError::with_cause(StatusCode::GATEWAY_TIMEOUT, error_type, err))
            }
        }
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

    /// Writes `request` to a new stream to `destination` and reads the response.
    ///
    /// Counts the request as accepted, and any return before the response
    /// ends as failed. An upgrade holds `lease` until it ends, and is reset
    /// when the lease's listener stops.
    async fn forward_request<B>(
        &self,
        destination: EndpointId,
        mut request: HttpRequest,
        body: B,
        upgrade: Option<OnUpgrade>,
        flags: RequestFlags,
        lease: ConnectionLease,
    ) -> Result<Response<ResponseBody>, ProxyError>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let outcome = self.accept_request(flags);
        let RequestFlags {
            original_version,
            is_connect,
            is_h2_extended_connect,
            is_upgrade,
        } = flags;
        let metrics = &self.metrics;

        // We always forward as HTTP/1.1.
        request.version = Version::HTTP_11;
        if original_version == Version::HTTP_2 {
            join_cookies(&mut request.headers);
        }
        let websocket_accept = is_h2_extended_connect
            .then(|| set_websocket_key(&mut request.headers))
            .transpose()?;
        // Now we shouldn't mutate the request anymore.
        let request = request;

        let authority = request.uri.authority().map(strip_userinfo);
        debug!(destination=%destination.fmt_short(), method=%request.method, ?authority, is_connect, is_h2_extended_connect, is_upgrade, "pipe request to upstream");

        // Connect to upstream.
        let (conn, send, recv) = self.connect(destination).await?;
        debug!(endpoint_id=%conn.remote_id().fmt_short(), "connected to upstream");

        // We need to keep `conn` alive until the request is fully processed in both directions.
        // `conn` is a `ConnectionRef` guard handed out from the connection pool. Once it is dropped,
        // the connection is marked as idle, and will be closed after the idle timeout.
        let conn_guard = Arc::new(conn);

        // We want to track bytes written to/from upstream. And we store the `conn_guard` into the streams.
        // Once both streams are dropped, the request is fully done, and we can drop the conn ref safely.
        let send = SendGuard::new(send);
        let mut upstream_send = TrackedIo::new(send, inc_by_delta!(metrics, bytes_to_upstream))
            .with_guard(conn_guard.clone());
        let upstream_recv = TrackedIo::new(recv, inc_by_delta!(metrics, bytes_from_upstream))
            .with_guard(conn_guard.clone());
        // We need to prebuffer for reading the response before passing it on.
        let mut upstream_recv = Prebuffered::new(upstream_recv, HEADER_SECTION_MAX_LENGTH);

        // Send request headers.
        request.write(&mut upstream_send).await?;

        let response = if let Some(upgrade_fut) = upgrade {
            // For upgrade requests: First read the response to see if the upgrade was accepted.
            // Only then forward the request body as upgrade stream.
            let mut response = match is_connect && !is_h2_extended_connect {
                true => read_response(&mut upstream_recv).await?,
                false => {
                    let sent = std::future::ready(());
                    self.read_response_head(&mut upstream_recv, sent).await?
                }
            };
            debug!(status = %response.status, "read connect response");

            let is_ok = match is_h2_extended_connect {
                true => response.status == StatusCode::SWITCHING_PROTOCOLS,
                false => {
                    is_connect && response.status == StatusCode::OK
                        || is_upgrade && response.status == StatusCode::SWITCHING_PROTOCOLS
                }
            };
            if let Some(accept) = websocket_accept.as_ref().filter(|_| is_ok) {
                check_websocket_handshake(&request.headers, &response.headers, accept)?;
                response.status = StatusCode::OK;
                response.headers.remove(header::SEC_WEBSOCKET_ACCEPT);
            } else if is_h2_extended_connect && response.status.is_success() {
                // An extended CONNECT client reads any 2xx as an open tunnel.
                let err = anyerr!("origin answered the upgrade with {}", response.status);
                return Err(ProxyError::upgrade_failed(err));
            }
            let is_switch = is_ok && response.status == StatusCode::SWITCHING_PROTOCOLS;
            filter_hop_by_hop_request_headers(&mut response.headers, is_switch);

            if is_ok {
                spawn(async move {
                    let ConnectionLease { _permit, cancel } = lease;
                    let stopped = upstream_send.get_ref().stopped();
                    let forward =
                        forward_hyper_upgrade(upgrade_fut, upstream_recv, upstream_send, stopped);
                    let Some(result) = cancel.run_until_cancelled(forward).await else {
                        debug!("listener stopped, resetting the upgraded connection");
                        return Ok(());
                    };
                    result?;
                    outcome.complete();
                    Ok::<_, AnyError>(())
                });
                bodiless_response(response)
            } else {
                let (upload, _) = spawn_upload(body, upstream_send);
                response_to_hyper(response, &request.method, upstream_recv, upload, outcome)
            }
        } else {
            // For non-upgrade requests: Forward the body and read the response concurrently.
            // The upload ends with the response, or with this future if it is dropped first.
            let (upload, uploaded) = spawn_upload(body, upstream_send);
            let response = self.read_response_head(&mut upstream_recv, uploaded);
            let mut response = response.await?;
            filter_hop_by_hop_request_headers(&mut response.headers, false);
            debug!(
                status = %response.status,
                "received response header from upstream"
            );
            if response.status == StatusCode::SWITCHING_PROTOCOLS {
                let err = anyerr!("upstream switched protocols unasked");
                return Err(ProxyError::protocol_error(err));
            }
            response_to_hyper(response, &request.method, upstream_recv, upload, outcome)
        };

        Ok(response)
    }
}

/// Returns a pool of connections from `endpoint` to upstream proxies, counted in `metrics`.
fn build_pool(
    endpoint: &Endpoint,
    options: connection_pool::Options,
    metrics: &Arc<DownstreamMetrics>,
) -> ConnectionPool {
    // Track connection open/close metrics.
    let options = options.with_on_connected({
        let metrics = metrics.clone();
        // This conn clone is *not* protected by a pool guard, so by awaiting its close method
        // we don't keep the connection alive post-idle.
        move |_endpoint, unguarded_conn| {
            let metrics = metrics.clone();
            async move {
                metrics.iroh_connections_opened.inc();
                let metrics = metrics.clone();
                tokio::spawn(async move {
                    let reason = unguarded_conn.closed().await;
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
    ConnectionPool::new(endpoint.clone(), ALPN, options)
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
    // The headers of a direct request need not frame its body.
    let body = request.body();
    let has_body = !body.is_end_stream() && body.size_hint().exact() != Some(0);
    let is_upgrade = !has_body && upgrade_protocol(request.headers()).is_some();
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

/// Adds the framing of `body` to `headers` if they have none.
fn mark_body_framing(headers: &mut HeaderMap, body: &impl Body) {
    // The upstream frames a body by these headers, and a GET without them loses its body.
    if headers.contains_key(header::CONTENT_LENGTH)
        || headers.contains_key(header::TRANSFER_ENCODING)
    {
        return;
    }
    match body.size_hint().exact() {
        Some(0) => {}
        Some(len) => {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        }
        None if body.is_end_stream() => {}
        // The upstream reads a chunked body to the end of the stream.
        None => {
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }
    }
}

/// Joins the `cookie` fields of an HTTP/2 request for HTTP/1.1, per RFC 9113 Section 8.2.3.
fn join_cookies(headers: &mut http::HeaderMap) {
    let cookies: Vec<&[u8]> = headers
        .get_all(header::COOKIE)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    if cookies.len() < 2 {
        return;
    }
    if let Ok(joined) = HeaderValue::from_bytes(&cookies.join(&b"; "[..])) {
        headers.insert(header::COOKIE, joined);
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

/// Sets a new `Sec-WebSocket-Key` in `headers` and returns the `Sec-WebSocket-Accept` it needs.
fn set_websocket_key(headers: &mut http::HeaderMap) -> Result<HeaderValue, ProxyError> {
    let internal_error = |err: AnyError| {
        let error_type = ProxyErrorType::ProxyInternalError;
        ProxyError::with_cause(StatusCode::INTERNAL_SERVER_ERROR, error_type, err)
    };
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|err| internal_error(anyerr!("failed to make a WebSocket key: {err}")))?;
    let key = BASE64.encode(nonce);
    let mut sha1 = sha1_smol::Sha1::new();
    sha1.update(key.as_bytes());
    sha1.update(WEBSOCKET_GUID);
    let accept = BASE64.encode(sha1.digest().bytes());
    let key = HeaderValue::try_from(key).map_err(|err| internal_error(anyerr!(err)))?;
    headers.insert(header::SEC_WEBSOCKET_KEY, key);
    HeaderValue::try_from(accept).map_err(|err| internal_error(anyerr!(err)))
}

/// Checks that the origin's 101 completes the WebSocket handshake, per RFC 6455 Section 4.1.
///
/// `accept` must be the only `Sec-WebSocket-Accept`, and a selected protocol
/// one the request offered.
fn check_websocket_handshake(
    request: &http::HeaderMap,
    response: &http::HeaderMap,
    accept: &HeaderValue,
) -> Result<(), ProxyError> {
    let mut accepts = response.get_all(header::SEC_WEBSOCKET_ACCEPT).iter();
    let is_accepted = accepts.next() == Some(accept) && accepts.next().is_none();
    let mut selected = list_items(response, header::SEC_WEBSOCKET_PROTOCOL);
    let is_offered = match (selected.next(), selected.next()) {
        (None, _) => true,
        (Some(protocol), None) => {
            list_items(request, header::SEC_WEBSOCKET_PROTOCOL).any(|offered| offered == protocol)
        }
        (Some(_), Some(_)) => false,
    };
    match is_accepted && is_offered {
        true => Ok(()),
        false => {
            let err = anyerr!("origin did not complete the WebSocket handshake");
            Err(ProxyError::upgrade_failed(err))
        }
    }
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

/// Address of a client connected to a downstream proxy listener.
#[derive(derive_more::From, Debug, Clone, derive_more::Display)]
#[non_exhaustive]
pub enum ClientAddr {
    /// A TCP client address.
    #[display("{_0}")]
    Tcp(SocketAddr),
    /// A Unix domain socket client address.
    #[cfg(unix)]
    #[display("Unix({_0:?})")]
    Unix(std::os::unix::net::SocketAddr),
}

/// A CONNECT tunnel through an upstream proxy, open while this value lives.
///
/// [`DownstreamProxy::open_tunnel`] opens it. Reads and writes carry the
/// tunnel's bytes, and a shutdown ends the direction toward the origin.
/// A drop before a shutdown resets the tunnel, so a cut-off upload does not
/// arrive as complete.
#[derive(Debug)]
pub struct Tunnel {
    send: SendGuard,
    recv: Prebuffered<RecvStream>,
    /// The pooled connection, kept open while the tunnel lives.
    conn: ConnectionRef,
}

impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

/// Routing destination combining an iroh endpoint and target authority.
///
/// Specifies both the upstream proxy to connect to (via `endpoint_id`) and
/// the origin server to reach through that proxy (via `authority`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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

    /// Returns a short representation for logging.
    pub fn fmt_short(&self) -> impl Display {
        ShortEndpointAuthority {
            endpoint_id: self.endpoint_id,
            authority: &self.authority,
        }
    }
}

/// The short representation of an [`EndpointAuthority`].
#[derive(derive_more::Display)]
#[display("{}->{authority}", endpoint_id.fmt_short())]
struct ShortEndpointAuthority<'a> {
    endpoint_id: EndpointId,
    authority: &'a Authority,
}

/// Error from downstream proxy operations.
#[derive(derive_more::Debug, derive_more::Display)]
#[debug("{_0:?}")]
#[display("{_0}")]
pub struct ProxyError(ProxyErrorInner);

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.0)
    }
}

impl StackError for ProxyError {
    fn as_std(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }

    fn into_std(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync> {
        self
    }

    fn as_dyn(&self) -> &dyn StackError {
        self
    }

    fn meta(&self) -> Option<&Meta> {
        self.0.meta()
    }

    fn source(&self) -> Option<ErrorRef<'_>> {
        StackError::source(&self.0)
    }

    fn fmt_message(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt_message(f)
    }

    fn is_transparent(&self) -> bool {
        self.0.is_transparent()
    }
}

impl From<ProxyError> for AnyError {
    #[track_caller]
    fn from(value: ProxyError) -> Self {
        AnyError::from_stack(value)
    }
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

impl ProxyError {
    /// Returns the HTTP status code to surface to the client, if any.
    pub fn response_status(&self) -> Option<StatusCode> {
        self.0.response_status
    }

    #[track_caller]
    fn new(response_status: Option<StatusCode>, source: AnyError) -> Self {
        Self(ProxyErrorInner::new(response_status, source))
    }

    /// Creates an error answered with `status`, recording `error_type` for `Proxy-Status`.
    #[track_caller]
    fn with_cause(
        status: StatusCode,
        error_type: ProxyErrorType,
        source: impl Into<AnyError>,
    ) -> Self {
        let cause = ProxyErrorCause::new(error_type, source.into());
        Self::new(Some(status), cause.into())
    }

    /// Returns the error type the proxy's `Proxy-Status` names.
    fn proxy_error_type(&self) -> ProxyErrorType {
        if let Some(cause) = self.0.source.downcast_ref::<ProxyErrorCause>() {
            return cause.error_type;
        }
        // Errors from `new` record no cause, so their status stands in for the cause.
        match self.0.response_status {
            Some(status) if status.is_client_error() => ProxyErrorType::from_refusal(status),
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

    /// Creates a 502 Bad Gateway for an upgrade the origin did not complete.
    #[track_caller]
    fn upgrade_failed(source: impl Into<AnyError>) -> Self {
        let error_type = ProxyErrorType::HttpUpgradeFailed;
        Self::with_cause(StatusCode::BAD_GATEWAY, error_type, source)
    }

    fn bad_gateway(source: impl Into<AnyError>) -> Self {
        Self::new(Some(StatusCode::BAD_GATEWAY), source.into())
    }

    fn io(source: impl Into<AnyError>) -> Self {
        Self::new(None, source.into())
    }
}

/// The fields of a [`ProxyError`], private so that only the proxy creates one.
#[stack_error(add_meta, derive)]
#[error("ProxyError")]
struct ProxyErrorInner {
    response_status: Option<StatusCode>,
    #[error(source)]
    source: AnyError,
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

/// The connection slot a client holds on its listener, and the listener's cancellation.
#[derive(Debug, Clone, Default)]
struct ConnectionLease {
    _permit: Option<Arc<OwnedSemaphorePermit>>,
    cancel: CancellationToken,
}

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

/// Converts `response` for hyper, with no body.
fn bodiless_response(response: HttpResponse) -> Response<ResponseBody> {
    let mut hyper_response = Response::new(Empty::new().map_err(infallible_to_io).boxed());
    *hyper_response.status_mut() = response.status;
    *hyper_response.headers_mut() = response.headers;
    hyper_response
}

/// Converts the response to a `method` request for hyper, with `body` read while `upload` runs.
///
/// `outcome` completes once the body is out.
fn response_to_hyper<R>(
    response: HttpResponse,
    method: &Method,
    body: R,
    upload: DropGuard,
    outcome: RequestOutcome,
) -> Response<ResponseBody>
where
    R: AsyncRead + Send + Sync + Unpin + 'static,
{
    // hyper sends no body for these, and drops it unread.
    if !response_has_content(method, response.status) {
        outcome.complete();
        return bodiless_response(response);
    }
    let mut remaining: Option<u64> = response
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse().ok());
    let mut outcome = Some(outcome);
    if let Some(outcome) = outcome.take_if(|_| remaining == Some(0)) {
        outcome.complete();
    }
    let mut body = ReaderStream::new(body);
    let stream = n0_future::stream::poll_fn(move |cx| {
        // This moves `upload` into the stream, so the upload ends when the body drops.
        let _upload = &upload;
        let item = ready!(Pin::new(&mut body).poll_next(cx));
        let is_complete = match &item {
            None => true,
            Some(Err(_)) => {
                outcome.take();
                false
            }
            // hyper drops a body unread once `Content-Length` bytes are out.
            Some(Ok(bytes)) => remaining.as_mut().is_some_and(|remaining| {
                *remaining = remaining.saturating_sub(bytes.len() as u64);
                *remaining == 0
            }),
        };
        if let Some(outcome) = outcome.take_if(|_| is_complete) {
            outcome.complete();
        }
        Poll::Ready(item)
    });
    let body = StreamBody::new(stream.map_ok(Frame::data)).boxed();
    bodiless_response(response).map(|_| body)
}

/// Spawns the upload of `body` to `send`, cut off once the returned guard drops.
///
/// The returned receiver resolves once the upload ends.
fn spawn_upload<B, F, G>(
    body: B,
    mut send: TrackedIo<SendGuard, F, G>,
) -> (DropGuard, oneshot::Receiver<()>)
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    F: Fn(u64) + Unpin + Send + 'static,
    G: Unpin + Send + 'static,
{
    let cancel = CancellationToken::new();
    let cancelled = cancel.clone().cancelled_owned();
    let (uploaded_tx, uploaded) = oneshot::channel();
    spawn(async move {
        let _uploaded_tx = uploaded_tx;
        // A body pending its next frame would hold the stream after the upstream answered.
        let stopped = send.get_ref().stopped();
        let result = tokio::select! {
            result = forward_hyper_body(body, &mut send) => result,
            _ = stopped => {
                debug!("upstream stopped reading the request body");
                return Ok(());
            }
            () = cancelled => Err(anyerr!("request ended before its body")),
        };
        // A cut-off upload returns here, and dropping `send` resets the stream.
        result?;
        send.shutdown().await.anyerr()
    });
    (cancel.drop_guard(), uploaded)
}

/// Writes the data frames of `body` to `send`, and leaves `send` open.
async fn forward_hyper_body<B>(body: B, send: &mut (impl AsyncWrite + Unpin)) -> Result<()>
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
            send.write_all(&data).await.anyerr()?;
        }
    }
    Ok(())
}

async fn forward_hyper_upgrade(
    upgrade_fut: OnUpgrade,
    mut upstream_recv: impl AsyncRead + Send + Unpin,
    mut upstream_send: TrackedIo<SendGuard, impl Fn(u64) + Send + Unpin, impl Send + Unpin>,
    upstream_stopped: impl Future + Send,
) -> Result<()> {
    let upgraded = upgrade_fut.await.std_context("HTTP/1 upgrade failed")?;
    let upgraded = TokioIo::new(upgraded);
    // Split the upgraded connection for bidirectional copy
    let (client_read, mut client_write) = tokio::io::split(upgraded);
    // A quiet client would hold the tunnel after the upstream stops reading.
    let mut client_read = StoppableRead::new(client_read, upstream_stopped);
    let forwarded = forward_bidi(
        &mut client_read,
        &mut client_write,
        &mut upstream_recv,
        &mut upstream_send,
    )
    .await;
    forwarded?;
    Ok(())
}

async fn read_response(
    recv: &mut Prebuffered<impl AsyncRead + Unpin>,
) -> Result<HttpResponse, ProxyError> {
    HttpResponse::read(recv)
        .await
        .map_err(ProxyError::bad_gateway)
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
            (Method::GET, vec![], streaming_body(), None, Some("chunked")),
            (
                Method::POST,
                vec![],
                streaming_body(),
                None,
                Some("chunked"),
            ),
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
                Some("chunked"),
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
