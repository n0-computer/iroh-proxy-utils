use std::{
    error::Error,
    io,
    num::{NonZeroU32, NonZeroUsize},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version, header, uri::Scheme};
use http_body_util::{BodyExt, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response,
    body::{Frame, Incoming},
    ext::ReasonPhrase,
};
use hyper_util::{
    client::legacy::{
        Client, ResponseFuture,
        connect::{Connect, HttpConnector},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use iroh::{
    EndpointId,
    endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt},
    protocol::{AcceptError, ProtocolHandler},
};
use n0_error::{Result, StackResultExt, StdResultExt, anyerr, bail_any, ensure_any};
use n0_future::{
    Stream,
    stream::{self, StreamExt},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{Notify, Semaphore, oneshot},
};
use tokio_util::{future::FutureExt, sync::CancellationToken, task::TaskTracker};
use tower_service::Service;
use tracing::{Instrument, debug, error_span, instrument, warn};

use crate::{
    Authority,
    parse::{
        HttpProxyRequestKind, HttpRequest, HttpResponse, answer_max_forwards,
        filter_hop_by_hop_headers, filter_hop_by_hop_request_headers, is_chunked, list_items,
        lists_upgrade, response_has_content, set_upgrade, strip_userinfo, upgrade_protocol,
    },
    proxy_status::{PROXY_STATUS, ProxyErrorType, UPSTREAM_PROXY_NAME},
    util::{
        HEADER_SECTION_MAX_LENGTH, Prebuffered, SendGuard, StoppableRead, TrackedIo, forward_bidi,
    },
};

mod forwarded;
mod metrics;
mod resolver;
#[cfg(feature = "origin-tls")]
mod tls;
pub use forwarded::ForwardedHeaders;
use metrics::{ByteCounters, RequestOutcome};
pub use metrics::{OriginMetrics, OriginMetricsMap, UpstreamMetrics};
use resolver::DynOriginResolver;
pub use resolver::{AcceptAll, DenyAll, Origin, OriginResolver, Resolution};
#[cfg(feature = "origin-tls")]
pub use tls::OriginTls;

const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Time allowed to open a connection to an origin, DNS and TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 10 });

/// Time an idle pooled connection to an origin stays open.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Most idle pooled connections kept per origin.
const POOL_MAX_IDLE_PER_HOST: usize = 8;

/// Time allowed for a request head.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Default time an origin may take for a response head once it has the request.
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Default time a request body may stall between chunks, nginx's `client_body_timeout`.
const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(60);

/// Body of the requests sent to origins.
type RequestBody = UnsyncBoxBody<Bytes, io::Error>;

// Each stream can hold an origin socket, so this stays well below the common
// soft limit of 1024 file descriptors.
const DEFAULT_MAX_STREAMS: usize = 512;

/// Proxy that receives iroh streams and forwards them to origin servers.
///
/// The upstream proxy is the server-side component that accepts connections from
/// downstream proxies over iroh and forwards requests to actual TCP origin servers.
///
/// # Protocol Support
///
/// - **CONNECT tunnels**: Establishes TCP connections to the requested authority
///   and bidirectionally forwards data.
/// - **Absolute-form requests**: Forwards HTTP requests to origin servers with
///   hyper's pooled client, with hop-by-hop header filtering per RFC 9110. Remote
///   endpoints share the pooled connections, so origins must not authenticate a
///   connection (NTLM, Negotiate).
///
/// # TLS
///
/// Origins use plain HTTP unless the resolver returns one
/// [with TLS](Origin::with_tls). TLS to origins is off until
/// `with_origin_tls`, from the `origin-tls` feature, enables it. The proxy
/// answers 500 Internal Server Error for a TLS origin while TLS is off, and
/// for an `https` target forwarded to a plain origin.
///
/// # Timeouts
///
/// An origin has 60 s for the response head and no limit between body chunks,
/// so server-sent events stay open. See [`Self::with_response_head_timeout`]
/// and [`Self::with_response_body_timeout`]. An upload may stall for 60 s
/// between chunks unless [`Self::with_request_body_timeout`] sets another
/// limit. Tunnels and upgraded connections have no idle limit unless
/// [`Self::with_tunnel_idle_timeout`] sets one.
///
/// # Resolution
///
/// All requests pass through an [`OriginResolver`] before processing. Denied
/// requests receive the status of their [`Deny`](crate::Deny). Forwarded
/// headers such as `X-Forwarded-For` follow [`ForwardedHeaders`], set with
/// [`Self::with_forwarded_headers`].
///
/// Each error response the proxy generates carries an RFC 9209 `Proxy-Status`,
/// unless turned off with [`Self::with_proxy_status`].
///
/// # Usage
///
/// Implements [`ProtocolHandler`] for use with iroh's [`Router`](iroh::protocol::Router):
///
/// ```no_run
/// use iroh::{Endpoint, endpoint::presets, protocol::Router};
/// use iroh_proxy_utils::{
///     ALPN,
///     upstream::{AcceptAll, UpstreamProxy},
/// };
///
/// # async fn run() -> n0_error::Result {
/// let endpoint = Endpoint::bind(presets::N0).await?;
/// let proxy = UpstreamProxy::new(AcceptAll);
/// let router = Router::builder(endpoint).accept(ALPN, proxy).spawn();
/// # Ok(())
/// # }
/// ```
#[derive(derive_more::Debug)]
pub struct UpstreamProxy {
    #[debug("Arc<dyn OriginResolver>")]
    auth: Arc<DynOriginResolver<'static>>,
    conn_id: Arc<AtomicU64>,
    shutdown: CancellationToken,
    abort: CancellationToken,
    tasks: TaskTracker,
    http_client: OriginClient,
    metrics: Arc<UpstreamMetrics>,
    origin_metrics: Arc<OriginMetricsMap>,
    forwarded_headers: Arc<ForwardedHeaders>,
    is_proxy_status_enabled: bool,
    max_streams_per_connection: Option<NonZeroU32>,
    streams: Arc<Semaphore>,
}

impl ProtocolHandler for UpstreamProxy {
    #[instrument("accept", level="error", skip_all, fields(id=self.conn_id.fetch_add(1, Ordering::SeqCst)))]
    async fn accept(
        &self,
        connection: Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        debug!(remote_id=%connection.remote_id().fmt_short(), "accepted connection");
        self.metrics.iroh_connections_accepted.inc();
        if let Some(max) = self.max_streams_per_connection {
            connection.set_max_concurrent_bi_streams(VarInt::from_u32(max.get()));
        }
        let res = self
            .handle_connection(connection)
            .await
            .map_err(AcceptError::from_err);
        self.metrics.iroh_connections_closed.inc();
        res
    }

    async fn shutdown(&self) {
        self.shutdown.cancel();
        self.tasks.close();
        debug!("shutting down ({} pending tasks)", self.tasks.len());
        match self.tasks.wait().timeout(GRACEFUL_SHUTDOWN_TIMEOUT).await {
            Ok(_) => debug!("all streams closed cleanly"),
            Err(_) => {
                debug!(
                    remaining = self.tasks.len(),
                    "not all streams closed in time, abort"
                );
                self.abort.cancel();
                self.tasks.wait().await;
            }
        }
    }
}

impl UpstreamProxy {
    /// Creates a new upstream proxy with the provided resolver.
    pub fn new(resolver: impl OriginResolver + 'static) -> Self {
        Self {
            auth: DynOriginResolver::new_arc(resolver),
            conn_id: Default::default(),
            shutdown: CancellationToken::new(),
            abort: CancellationToken::new(),
            tasks: TaskTracker::new(),
            http_client: OriginClient {
                plain: pooled_client(TimedConnector::new(tcp_connector())),
                #[cfg(feature = "origin-tls")]
                tls: None,
                response_head_timeout: Some(RESPONSE_HEAD_TIMEOUT),
                response_body_timeout: None,
                request_body_timeout: Some(REQUEST_BODY_TIMEOUT),
                tunnel_idle_timeout: None,
            },
            metrics: Default::default(),
            origin_metrics: Default::default(),
            forwarded_headers: Default::default(),
            is_proxy_status_enabled: true,
            max_streams_per_connection: None,
            streams: Arc::new(Semaphore::new(DEFAULT_MAX_STREAMS)),
        }
    }

    /// Sets how long an origin may take for the response head after the request, 60 s by default.
    ///
    /// `None` waits forever, as a long poll may need.
    pub fn with_response_head_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.http_client.response_head_timeout = timeout;
        self
    }

    /// Sets how long an origin may stay silent between response body chunks, unlimited by default.
    ///
    /// The stream to the downstream is reset when the limit passes, as nginx's
    /// `proxy_read_timeout` does.
    pub fn with_response_body_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.http_client.response_body_timeout = timeout;
        self
    }

    /// Sets how long a request body may stall between chunks, 60 s by default.
    ///
    /// The upload is cut off when the limit passes, and answered with 408
    /// Request Timeout if no response has begun, as nginx's
    /// `client_body_timeout` does. `None` waits forever.
    pub fn with_request_body_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.http_client.request_body_timeout = timeout;
        self
    }

    /// Enables TLS for origins marked [with TLS](Origin::with_tls), off by default.
    #[cfg(feature = "origin-tls")]
    pub fn with_origin_tls(mut self, tls: OriginTls) -> Self {
        self.http_client.tls = Some(tls::TlsClients::new(tls));
        self
    }

    /// Sets the handling of forwarded headers, [`ForwardedHeaders::Replace`] by default.
    pub fn with_forwarded_headers(mut self, policy: ForwardedHeaders) -> Self {
        self.forwarded_headers = Arc::new(policy);
        self
    }

    /// Sets whether the proxy's own error responses carry a `Proxy-Status`, on by default.
    pub fn with_proxy_status(mut self, is_enabled: bool) -> Self {
        self.is_proxy_status_enabled = is_enabled;
        self
    }

    /// Sets how many requests a single connection may have open at once.
    ///
    /// Each open WebSocket, SSE stream or tunnel holds one, so sites serving
    /// them may want to raise this. The peer gets no stream credit beyond the
    /// limit, so a downstream proxy waits for a stream and answers `503
    /// Service Unavailable` after 10 s. A stream on credit from before the
    /// limit was set gets `503 Service Unavailable` at once. Unset, the
    /// endpoint's transport config applies.
    pub fn with_max_streams_per_connection(mut self, max: NonZeroU32) -> Self {
        self.max_streams_per_connection = Some(max);
        self
    }

    /// Sets how many requests all connections together may have open at once.
    ///
    /// A stream beyond the cap gets `503 Service Unavailable` at once. The cap
    /// also bounds concurrent DNS lookups under pass-through resolvers such as
    /// [`AcceptAll`]. Defaults to 512, and `None` removes the cap.
    pub fn with_max_streams(mut self, max: Option<NonZeroUsize>) -> Self {
        let max = max.map_or(Semaphore::MAX_PERMITS, NonZeroUsize::get);
        self.streams = Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS)));
        self
    }

    /// Sets how long tunnels and upgraded connections may stay idle, unlimited by default.
    ///
    /// Bytes in either direction count as traffic.
    pub fn with_tunnel_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.http_client.tunnel_idle_timeout = timeout;
        self
    }

    /// Returns the aggregate metrics of this upstream proxy.
    pub fn metrics(&self) -> &Arc<UpstreamMetrics> {
        &self.metrics
    }

    /// Returns the metrics of each origin this upstream proxy forwards to.
    pub fn origin_metrics(&self) -> &Arc<OriginMetricsMap> {
        &self.origin_metrics
    }

    /// Returns a future that resolves when this upstream proxy begins shutting down.
    pub fn on_shutdown(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.shutdown.clone().cancelled_owned()
    }

    async fn handle_connection(&self, connection: Connection) -> Result<()> {
        let remote_id = connection.remote_id();
        // The peer may still hold stream credit from before the limit was set.
        let connection_streams = self.max_streams_per_connection.map(|max| {
            let max = usize::try_from(max.get()).unwrap_or(Semaphore::MAX_PERMITS);
            Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS)))
        });
        let mut stream_id = 0;
        loop {
            let (mut send, recv) = match connection
                .accept_bi()
                .with_cancellation_token(&self.shutdown)
                .await
            {
                None => return Ok(()),
                Some(Ok(streams)) => streams,
                Some(Err(ConnectionError::ApplicationClosed(_))) => {
                    debug!("connection closed by downstream remote");
                    return Ok(());
                }
                Some(Err(err)) => {
                    return Err(err).std_context("failed to accept streams");
                }
            };
            // A stream is open for the downstream before it is accepted, so waiting
            // for a permit would leave its request hanging.
            let connection_permit = connection_streams
                .as_ref()
                .map(|streams| streams.clone().try_acquire_owned())
                .transpose();
            let Ok(connection_permit) = connection_permit else {
                debug!("connection stream limit reached, answering 503");
                self.refuse_stream(&mut send).await;
                continue;
            };
            let Ok(permit) = self.streams.clone().try_acquire_owned() else {
                debug!("stream cap reached, answering 503");
                self.refuse_stream(&mut send).await;
                continue;
            };
            let auth = self.auth.clone();
            let shutdown = self.shutdown.clone();
            let http_client = self.http_client.clone();
            let metrics = (self.metrics.clone(), self.origin_metrics.clone());
            let forwarded_headers = self.forwarded_headers.clone();
            let is_proxy_status_enabled = self.is_proxy_status_enabled;
            // Shutdown ends a task still running after the grace period.
            let abort = self.abort.clone();
            self.tasks.spawn(
                async move {
                    let _permits = (permit, connection_permit);
                    let downstream = DownstreamSend {
                        send: &mut send,
                        is_proxy_status_enabled,
                    };
                    let handled = Self::handle_remote_streams(
                        auth,
                        remote_id,
                        (downstream, recv),
                        http_client,
                        metrics,
                        &forwarded_headers,
                    );
                    // The stream finishes when dropped, so a cut-off response resets it.
                    let Some(result) = abort.run_until_cancelled(handled).await else {
                        send.reset(VarInt::from_u32(0)).ok();
                        debug!("aborted at shutdown");
                        return;
                    };
                    if let Err(err) = result {
                        if shutdown.is_cancelled() {
                            debug!("aborted at shutdown: {err:#}");
                        } else {
                            warn!("failed to handle streams: {err:#}");
                        }
                    }
                }
                .instrument(error_span!("stream", id=%stream_id)),
            );
            stream_id += 1;
        }
    }

    /// Answers a stream over a stream limit with `503 Service Unavailable`.
    async fn refuse_stream(&self, send: &mut SendStream) {
        let mut response = HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE);
        response
            .headers
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        let error = ProxyErrorType::ConnectionLimitReached;
        let downstream = DownstreamSend {
            send,
            is_proxy_status_enabled: self.is_proxy_status_enabled,
        };
        if let Err(err) = downstream.respond_and_finish(response, error).await {
            debug!("failed to refuse a stream: {err:#}");
        }
    }

    async fn handle_remote_streams(
        auth: Arc<DynOriginResolver<'static>>,
        remote_id: EndpointId,
        (downstream, downstream_recv): (DownstreamSend<'_>, RecvStream),
        http_client: OriginClient,
        (metrics, origin_metrics): (Arc<UpstreamMetrics>, Arc<OriginMetricsMap>),
        forwarded_headers: &ForwardedHeaders,
    ) -> Result<()> {
        let mut downstream_recv = Prebuffered::new(downstream_recv, HEADER_SECTION_MAX_LENGTH);
        let peeked = HttpRequest::peek(&mut downstream_recv)
            .timeout(REQUEST_HEAD_TIMEOUT)
            .await
            .std_context("timed out reading the request head")?;
        let (request_len, req) = match peeked {
            Ok(request) => request,
            Err(err) => {
                // A read error means the downstream is gone or sent no full head.
                let status = match err.downcast_ref::<io::Error>().map(io::Error::kind) {
                    Some(io::ErrorKind::OutOfMemory) => {
                        Some(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                    }
                    Some(_) => None,
                    None => Some(StatusCode::BAD_REQUEST),
                };
                if let Some(status) = status {
                    let error = ProxyErrorType::HttpRequestError;
                    downstream.refuse(status, error).await?;
                }
                return Err(err);
            }
        };
        downstream_recv.discard(request_len);

        // The headers, userinfo and path may hold credentials, so logs leave them out.
        let authority = req.uri.authority().map(strip_userinfo);
        debug!(method = %req.method, ?authority, "handle request");
        let mut req = match req.try_into_proxy_request() {
            Ok(req) => req,
            Err(err) => {
                debug!("bad request target: {err:#}");
                let error = ProxyErrorType::HttpRequestError;
                return downstream.refuse(StatusCode::BAD_REQUEST, error).await;
            }
        };
        let requested = req.authority.clone();
        let framing = match normalize_content_length(&mut req.headers) {
            Ok(()) => is_chunked(&req.headers).map(|_| ()),
            Err(err) => {
                debug!("bad request framing: {err:#}");
                Err(StatusCode::BAD_REQUEST)
            }
        };
        if let Err(status) = framing {
            debug!(%status, "refused request framing");
            let error = ProxyErrorType::HttpRequestError;
            return downstream.refuse(status, error).await;
        }
        let protocol = upgrade_protocol(&req.headers);
        filter_hop_by_hop_request_headers(&mut req.headers, protocol.is_some());

        let scheme = req.scheme().cloned().unwrap_or(Scheme::HTTP);
        if scheme != Scheme::HTTP && scheme != Scheme::HTTPS {
            debug!(%scheme, "unsupported scheme");
            let error = ProxyErrorType::HttpRequestError;
            return downstream.refuse(StatusCode::BAD_REQUEST, error).await;
        }
        // A proxy replaces `Host` with the target's authority (RFC 9112 Section 3.2.2).
        let host = HeaderValue::try_from(requested.to_uri_authority(&scheme)).anyerr()?;
        req.headers.insert(header::HOST, host);
        forwarded_headers
            .apply(remote_id, &mut req.headers)
            .anyerr()?;
        // A slow resolver would hold the stream after the downstream stops
        // reading. The proxy goes on with a finished resolution.
        let stopped = downstream.send.stopped();
        let resolved = tokio::select! {
            biased;
            resolved = auth.resolve(remote_id, &req) => resolved,
            _ = stopped => bail_any!("downstream stopped reading before the resolution"),
        };
        let mut resolved = match resolved {
            Ok(resolved) => {
                debug!("request resolved, continue");
                resolved
            }
            Err(deny) => {
                metrics.requests_denied.inc();
                let status = deny.status();
                debug!(%status, "request rejected, abort: {:#}", deny.reason());
                let error = ProxyErrorType::from_refusal(status);
                return downstream.refuse(status, error).await;
            }
        };

        if let HttpProxyRequestKind::Absolute { method, uri } = &req.kind
            && matches!(resolved, Resolution::Forward(_))
            && let Some(answer) =
                answer_max_forwards(method, uri, Version::HTTP_11, &mut req.headers)
        {
            resolved = Resolution::Respond(answer);
        }

        // Any return before `complete` counts the request as failed.
        let mut outcome = RequestOutcome::accept(metrics);
        let origin = match resolved {
            Resolution::Respond(response) => {
                let method = match &req.kind {
                    HttpProxyRequestKind::Tunnel { .. } => Method::CONNECT,
                    HttpProxyRequestKind::Absolute { method, .. } => method.clone(),
                };
                let status = response.status();
                // No protocol switch or tunnel follows a direct response.
                if status.is_informational() || (method == Method::CONNECT && status.is_success()) {
                    let error = ProxyErrorType::ProxyConfigurationError;
                    downstream
                        .refuse(StatusCode::INTERNAL_SERVER_ERROR, error)
                        .await?;
                    bail_any!("resolver answered {method} with {status} without a handoff");
                }
                write_bytes_response(&method, response, downstream.send).await?;
                downstream.send.finish().anyerr()?;
                outcome.complete();
                return Ok(());
            }
            Resolution::Forward(origin) => {
                req.set_target(origin.scheme(), origin.authority().clone())?;
                // `Proxy-Authorization` is for the resolver, never the origin.
                req.headers.remove(header::PROXY_AUTHORIZATION);
                origin
                    .set_headers(&mut req.headers, forwarded_headers)
                    .anyerr()?;
                origin
            }
        };
        // A pass-through resolver such as `AcceptAll` lets remotes fill the
        // per-origin metrics to their limit.
        let counters = outcome.set_origin(&origin_metrics, origin.authority().clone());
        counters.add_to_origin(request_len as u64);

        match req.kind {
            HttpProxyRequestKind::Tunnel { authority } => {
                debug!(%authority, "tunnel request: connecting to origin");
                match connect_origin(&authority).await {
                    Err(err) => {
                        warn!("failed to connect to origin server: {err:#}");
                        let error = ProxyErrorType::from_connect_error(&err);
                        downstream.refuse(error.gateway_status(), error).await
                    }
                    Ok(tcp_stream) => {
                        debug!(%authority, "connected to origin");
                        HttpResponse::with_reason(StatusCode::OK, "Connection Established")
                            .write(downstream.send)
                            .await
                            .context("failed to write CONNECT response to downstream")?;
                        let (origin_recv, mut origin_send) = tcp_stream.into_split();
                        // A quiet origin would hold the tunnel after the downstream stops reading.
                        let mut origin_recv =
                            StoppableRead::new(origin_recv, downstream.send.stopped());

                        let mut downstream_recv =
                            TrackedIo::new(&mut downstream_recv, |d| counters.add_to_origin(d));
                        let send = SendGuard::new(&mut *downstream.send);
                        let mut downstream_send =
                            TrackedIo::new(send, |d| counters.add_from_origin(d));

                        let res = forward_bidi_until_idle(
                            http_client.tunnel_idle_timeout,
                            &mut downstream_recv,
                            &mut downstream_send,
                            &mut origin_recv,
                            &mut origin_send,
                        )
                        .await;
                        if res.is_err() {
                            // A dropped write half sends FIN, so a cut-off tunnel resets the origin.
                            origin_send.as_ref().set_zero_linger().ok();
                            origin_send.forget();
                        }
                        let (to_origin, from_origin) = res?;
                        debug!(to_origin, from_origin, "finish");
                        outcome.complete();
                        Ok(())
                    }
                }
            }
            HttpProxyRequestKind::Absolute { method, uri } => {
                let refusal = match (scheme == Scheme::HTTPS, origin.scheme() == Scheme::HTTPS) {
                    (true, false) => Some("origin without TLS"),
                    (_, true) if !http_client.has_tls() => Some("origin TLS not enabled"),
                    _ => None,
                };
                if let Some(reason) = refusal {
                    let error = ProxyErrorType::ProxyConfigurationError;
                    downstream
                        .refuse(StatusCode::INTERNAL_SERVER_ERROR, error)
                        .await?;
                    return Err(anyerr!(
                        "{reason} for {}://{}",
                        origin.scheme(),
                        origin.authority()
                    ));
                }
                let authority = uri.authority().map(strip_userinfo);
                debug!(
                    ?authority,
                    ?protocol,
                    "origin request: connecting to origin"
                );
                let headers = req.headers;
                // The origin's response is due once hyper drops the request body.
                let (body_dropped_tx, body_dropped) = oneshot::channel::<()>();
                let is_stalled = Arc::new(AtomicBool::new(false));
                // An upgrade keeps the downstream stream for after the 101, so
                // its request has no body.
                let (body, upgrade) = match protocol {
                    Some(protocol) => {
                        drop(body_dropped_tx);
                        (RequestBody::default(), Some((protocol, downstream_recv)))
                    }
                    None => {
                        let counters = counters.clone();
                        let is_stalled = is_stalled.clone();
                        let timeout = http_client.request_body_timeout;
                        let body = recv_to_stream(downstream_recv, timeout).map(move |res| {
                            let _body_dropped_tx = &body_dropped_tx;
                            let bytes = res.inspect_err(|err| {
                                if err.kind() == io::ErrorKind::TimedOut {
                                    is_stalled.store(true, Ordering::Relaxed);
                                }
                            })?;
                            counters.add_to_origin(bytes.len() as u64);
                            Ok(Frame::data(bytes))
                        });
                        (StreamBody::new(body).boxed_unsync(), None)
                    }
                };
                let mut request = Request::new(body);
                *request.method_mut() = method;
                *request.uri_mut() = uri;
                *request.headers_mut() = headers;

                let silence = async {
                    body_dropped.await.ok();
                    match http_client.response_head_timeout {
                        Some(timeout) => tokio::time::sleep(timeout).await,
                        None => std::future::pending().await,
                    }
                };
                // A quiet origin would hold the request after the downstream stops reading.
                let stopped = downstream.send.stopped();
                let response = tokio::select! {
                    response = http_client.request(request) => response,
                    _ = stopped => bail_any!("downstream stopped reading before the response head"),
                    () = silence => {
                        let error = ProxyErrorType::HttpResponseTimeout;
                        downstream.refuse(StatusCode::GATEWAY_TIMEOUT, error).await?;
                        bail_any!("timed out waiting for the origin's response head");
                    }
                };
                let mut response = match response {
                    Ok(response) => response,
                    Err(err) if is_stalled.load(Ordering::Relaxed) => {
                        let error = ProxyErrorType::HttpRequestError;
                        downstream
                            .refuse(StatusCode::REQUEST_TIMEOUT, error)
                            .await?;
                        return Err(err).std_context("request body stalled");
                    }
                    Err(err) => {
                        let error = ProxyErrorType::from_client_error(&err);
                        downstream.refuse(error.gateway_status(), error).await?;
                        return Err(err).anyerr();
                    }
                };
                origin.map_locations(response.headers_mut(), &scheme, &requested);
                let res = forward_response(
                    response,
                    upgrade,
                    downstream,
                    http_client.response_body_timeout,
                    http_client.tunnel_idle_timeout,
                    &counters,
                )
                .await;
                if res.is_ok() {
                    outcome.complete();
                }
                res
            }
        }
    }
}

/// The pooled clients for origins, with the times an origin may stay silent.
#[derive(Debug, Clone)]
struct OriginClient {
    plain: Client<TimedConnector<HttpConnector>, RequestBody>,
    #[cfg(feature = "origin-tls")]
    tls: Option<tls::TlsClients>,
    response_head_timeout: Option<Duration>,
    response_body_timeout: Option<Duration>,
    request_body_timeout: Option<Duration>,
    tunnel_idle_timeout: Option<Duration>,
}

impl OriginClient {
    /// Returns whether TLS to origins is enabled.
    fn has_tls(&self) -> bool {
        #[cfg(feature = "origin-tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "origin-tls"))]
        return false;
    }

    /// Sends `request`, over TLS for an `https` target if TLS is enabled.
    fn request(&self, request: Request<RequestBody>) -> ResponseFuture {
        #[cfg(feature = "origin-tls")]
        if request.uri().scheme() == Some(&Scheme::HTTPS)
            && let Some(tls) = &self.tls
        {
            return tls.request(request);
        }
        // The plain client fails on an `https` target.
        self.plain.request(request)
    }
}

/// Returns a connector for TCP connections to origins.
fn tcp_connector() -> HttpConnector {
    let mut connector = HttpConnector::new();
    // This splits the time among a name's addresses, without DNS.
    connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
    connector.set_nodelay(true);
    connector
}

/// Returns a pooled client for origins, connecting with `connector`.
fn pooled_client<C>(connector: TimedConnector<C>) -> Client<TimedConnector<C>, RequestBody>
where
    TimedConnector<C>: Connect + Clone,
{
    Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
        .build(connector)
}

/// A connector failing a connection that takes longer than `timeout` to set up.
#[derive(Debug, Clone)]
struct TimedConnector<C> {
    inner: C,
    timeout: Duration,
}

impl<C> TimedConnector<C> {
    /// Returns `inner` failing after [`CONNECT_TIMEOUT`].
    fn new(inner: C) -> Self {
        Self {
            inner,
            timeout: CONNECT_TIMEOUT,
        }
    }
}

impl<C> Service<Uri> for TimedConnector<C>
where
    C: Service<Uri>,
    C::Response: Send + 'static,
    C::Error: Into<Box<dyn Error + Send + Sync>>,
    C::Future: Send + 'static,
{
    type Response = C::Response;
    type Error = Box<dyn Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<C::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connecting = self.inner.call(uri).timeout(self.timeout);
        Box::pin(async move {
            match connecting.await {
                Ok(connected) => connected.map_err(Into::into),
                Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut).into()),
            }
        })
    }
}

/// Runs [`forward_bidi`], failing once no bytes moved for `idle_timeout`.
async fn forward_bidi_until_idle(
    idle_timeout: Option<Duration>,
    downstream_recv: &mut (impl AsyncRead + Send + Unpin),
    downstream_send: &mut (impl AsyncWrite + Send + Unpin),
    origin_recv: &mut (impl AsyncRead + Send + Unpin),
    origin_send: &mut (impl AsyncWrite + Send + Unpin),
) -> Result<(u64, u64)> {
    let Some(idle_timeout) = idle_timeout else {
        return forward_bidi(downstream_recv, downstream_send, origin_recv, origin_send).await;
    };
    // Bytes in both directions pass the downstream side, so it alone is watched.
    let activity = Notify::new();
    let mut downstream_recv = TrackedIo::new(downstream_recv, |_| activity.notify_one());
    let mut downstream_send = TrackedIo::new(downstream_send, |_| activity.notify_one());
    let forward = forward_bidi(
        &mut downstream_recv,
        &mut downstream_send,
        origin_recv,
        origin_send,
    );
    let idle = async { while activity.notified().timeout(idle_timeout).await.is_ok() {} };
    tokio::select! {
        res = forward => res,
        () = idle => Err(anyerr!("no traffic for {idle_timeout:?}, closing")),
    }
}

/// Opens a TCP connection to `authority`, failing after [`CONNECT_TIMEOUT`].
async fn connect_origin(authority: &Authority) -> io::Result<TcpStream> {
    TcpStream::connect(authority.to_string())
        .timeout(CONNECT_TIMEOUT)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// Writes an in-memory HTTP response to `method` to the downstream stream.
///
/// Removes hop-by-hop headers and frames the response by its body.
async fn write_bytes_response(
    method: &Method,
    response: Response<Bytes>,
    send: &mut SendStream,
) -> Result<()> {
    let (parts, body) = response.into_parts();
    let mut head = HttpResponse::new(parts.status);
    head.headers = parts.headers;
    filter_hop_by_hop_headers(&mut head.headers);
    let has_content = response_has_content(method, parts.status);
    match has_content {
        true => head
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len())),
        false => head.headers.remove(header::CONTENT_LENGTH),
    };
    head.write(send).await.anyerr()?;
    if has_content {
        send.write_all(&body).await.anyerr()?;
    }
    Ok(())
}

/// Writes the origin's `response` downstream, and forwards `upgrade` over the connection on a 101.
///
/// Otherwise finishes the stream after the body, or resets it if the body fails.
async fn forward_response(
    mut response: Response<Incoming>,
    upgrade: Option<(HeaderValue, Prebuffered<RecvStream>)>,
    downstream: DownstreamSend<'_>,
    body_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    counters: &ByteCounters,
) -> Result<()> {
    let on_upgrade = hyper::upgrade::on(&mut response);
    let (parts, mut body) = response.into_parts();
    let reason = parts
        .extensions
        .get::<ReasonPhrase>()
        .map(|reason| String::from_utf8_lossy(reason.as_bytes()).into_owned());
    let mut head = HttpResponse {
        status: parts.status,
        reason,
        headers: parts.headers,
    };
    // hyper decodes only `chunked`, and frames by it over `Content-Length` (RFC 9112 Section 6.3).
    match is_chunked(&head.headers) {
        Ok(true) => {
            head.headers.remove(header::CONTENT_LENGTH);
        }
        Ok(false) => {}
        Err(_) => {
            let error = ProxyErrorType::HttpResponseTransferCoding;
            downstream.refuse(StatusCode::BAD_GATEWAY, error).await?;
            return Err(anyerr!("origin sent a transfer coding other than chunked"));
        }
    }
    let upgrade = upgrade.filter(|_| head.status == StatusCode::SWITCHING_PROTOCOLS);
    // The origin's 101 must name the requested protocol and list `upgrade` (RFC 9110 Section 7.8).
    if let Some((protocol, _)) = &upgrade {
        let mut switched = list_items(&head.headers, header::UPGRADE);
        let is_requested = switched.next().is_some_and(|switched| {
            switched
                .as_bytes()
                .eq_ignore_ascii_case(protocol.as_bytes())
        }) && switched.next().is_none();
        if !is_requested || !lists_upgrade(&head.headers) {
            let error = ProxyErrorType::HttpUpgradeFailed;
            downstream.refuse(StatusCode::BAD_GATEWAY, error).await?;
            return Err(anyerr!(
                "origin's 101 does not complete the requested upgrade"
            ));
        }
    }
    filter_hop_by_hop_headers(&mut head.headers);
    debug!(status = %head.status, "received response from origin");
    let send = downstream.send;
    let stopped = send.stopped();
    if let Some((protocol, recv)) = upgrade {
        let guard = SendGuard::new(&mut *send);
        let mut tracked = TrackedIo::new(guard, |d| counters.add_from_origin(d));
        set_upgrade(&mut head.headers, protocol);
        head.write(&mut tracked).await?;
        let upgraded = on_upgrade.await.std_context("origin upgrade failed")?;
        let (origin_recv, mut origin_send) = tokio::io::split(TokioIo::new(upgraded));
        let mut origin_recv = StoppableRead::new(origin_recv, stopped);
        let mut recv = TrackedIo::new(recv, |d| counters.add_to_origin(d));
        let forwarded = forward_bidi_until_idle(
            idle_timeout,
            &mut recv,
            &mut tracked,
            &mut origin_recv,
            &mut origin_send,
        )
        .await;
        let (to_origin, from_origin) = forwarded?;
        debug!(to_origin, from_origin, "upgrade connection finished");
        return Ok(());
    }
    let mut tracked = TrackedIo::new(&mut *send, |d| counters.add_from_origin(d));
    head.write(&mut tracked).await?;
    let forward = async {
        let mut total = 0;
        loop {
            let frame = match body_timeout {
                Some(timeout) => body
                    .frame()
                    .timeout(timeout)
                    .await
                    .std_context("timed out reading the origin's response body")?,
                None => body.frame().await,
            };
            let Some(frame) = frame else {
                break;
            };
            if let Ok(bytes) = frame.anyerr()?.into_data() {
                total += bytes.len();
                counters.add_from_origin(bytes.len() as u64);
                send.write_chunk(bytes).await.anyerr()?;
            }
        }
        Ok(total)
    };
    // A quiet origin would hold the body after the downstream stops reading.
    let result = tokio::select! {
        result = forward => result,
        _ = stopped => Err(anyerr!("downstream stopped reading the response")),
    };
    let total = finish_or_reset(send, result)?;
    debug!(response_body_len = total, "finish");
    Ok(())
}

/// Finishes `send` after `result`, or resets it so a cut-off body does not arrive as complete.
fn finish_or_reset<T>(send: &mut SendStream, result: Result<T>) -> Result<T> {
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

/// The send stream to a downstream proxy, and whether its error responses carry a `Proxy-Status`.
struct DownstreamSend<'a> {
    send: &'a mut SendStream,
    is_proxy_status_enabled: bool,
}

impl DownstreamSend<'_> {
    /// Writes a bodiless `status` with the `Proxy-Status` of `error`, then finishes the stream.
    async fn refuse(self, status: StatusCode, error: ProxyErrorType) -> Result<()> {
        let response = HttpResponse::new(status);
        self.respond_and_finish(response, error).await
    }

    /// Writes a bodiless `response` with the `Proxy-Status` of `error`, then finishes the stream.
    async fn respond_and_finish(
        self,
        mut response: HttpResponse,
        error: ProxyErrorType,
    ) -> Result<()> {
        if self.is_proxy_status_enabled {
            response
                .headers
                .insert(PROXY_STATUS, error.header_value(UPSTREAM_PROXY_NAME));
        }
        response
            .no_body()
            .write(self.send)
            .await
            .inspect_err(|err| warn!("failed to write response to downstream: {err:#}"))
            .ok();
        self.send.finish().anyerr()?;
        Ok(())
    }
}

/// Collapses `Content-Length` to a single value per RFC 9112 Section 6.3.
///
/// Fails on ambiguous framing: conflicting or invalid values, or a length
/// next to `Transfer-Encoding`.
fn normalize_content_length(headers: &mut HeaderMap<HeaderValue>) -> Result<()> {
    let mut length = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        let value = value.to_str().std_context("invalid Content-Length")?;
        for part in value.split(',').map(str::trim) {
            ensure_any!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                "invalid Content-Length"
            );
            let part: u64 = part.parse().std_context("invalid Content-Length")?;
            ensure_any!(
                length.is_none_or(|length| length == part),
                "conflicting Content-Length values"
            );
            length = Some(part);
        }
    }
    let Some(length) = length else {
        return Ok(());
    };
    ensure_any!(
        !headers.contains_key(header::TRANSFER_ENCODING),
        "Content-Length with Transfer-Encoding"
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    Ok(())
}

/// Converts a [`Prebuffered`] recv stream into a stream of [`Bytes`].
///
/// A read that stalls for `stall_timeout` fails.
fn recv_to_stream(
    recv: Prebuffered<RecvStream>,
    stall_timeout: Option<Duration>,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    let (init, recv) = recv.into_parts();
    let state = (Some(init), recv, stall_timeout);
    stream::unfold(state, async |(mut init, mut recv, stall_timeout)| {
        let item = match init.take() {
            Some(init) => Ok(init),
            None => {
                let read = async { recv.read_chunk(8192).await.map_err(io::Error::from) };
                let chunk = match stall_timeout {
                    Some(timeout) => read
                        .timeout(timeout)
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
                    None => read.await,
                };
                chunk.transpose()?
            }
        };
        Some((item, (None, recv, stall_timeout)))
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{AcceptAll, UpstreamProxy};

    #[test]
    fn test_request_bodies_may_stall_for_60_s_by_default() {
        let proxy = UpstreamProxy::new(AcceptAll);
        let timeout = proxy.http_client.request_body_timeout;
        assert_eq!(timeout, Some(Duration::from_secs(60)));
        let proxy = proxy.with_request_body_timeout(None);
        assert_eq!(proxy.http_client.request_body_timeout, None);
    }
}
