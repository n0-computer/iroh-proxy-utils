use std::{
    error::Error,
    io,
    pin::Pin,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header, uri::Scheme};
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
    endpoint::{Connection, ConnectionError, RecvStream, SendStream},
    protocol::{AcceptError, ProtocolHandler},
};
use n0_error::{Result, StackResultExt, StdResultExt, anyerr, bail_any, ensure_any};
use n0_future::{
    Stream,
    stream::{self, StreamExt},
};
use tokio::{net::TcpStream, sync::oneshot};
use tokio_util::{future::FutureExt, sync::CancellationToken, task::TaskTracker};
use tower_service::Service;
use tracing::{Instrument, debug, error_span, instrument, warn};

use crate::{
    Authority, HttpResponse,
    parse::{HttpProxyRequestKind, HttpRequest},
    proxy_status::{PROXY_STATUS, ProxyErrorType, UPSTREAM_PROXY_NAME},
    util::{
        HEADER_SECTION_MAX_LENGTH, Prebuffered, TrackedRead, TrackedWrite, finish_or_reset,
        forward_bidi,
    },
};

mod forwarded;
mod metrics;
mod resolver;
#[cfg(feature = "origin-tls")]
mod tls;
pub use forwarded::ForwardedHeaders;
pub use metrics::*;
pub use resolver::*;
#[cfg(feature = "origin-tls")]
pub use tls::OriginTls;

const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Time allowed to open a connection to an origin, DNS and TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time an idle pooled connection to an origin stays open.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Most idle pooled connections kept per origin.
const POOL_MAX_IDLE_PER_HOST: usize = 8;

/// Time allowed for a request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Default time an origin may take for a response head once it has the request.
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Supported HTTP upgrade protocols. Only these will be forwarded with upgrade support.
const SUPPORTED_UPGRADE_PROTOCOLS: &[&str] = &["websocket"];

/// Hop-by-hop headers that MUST NOT be forwarded by proxies per RFC 9110 Section 7.6.1.
///
/// `Keep-Alive` and `Proxy-Connection` are the legacy ones RFC 9110 names.
const HOP_BY_HOP_HEADERS: [HeaderName; 9] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// Body of the requests sent to origins.
type RequestBody = UnsyncBoxBody<Bytes, io::Error>;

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
/// Origins are plain HTTP unless the resolver returns one
/// [with TLS](Origin::with_tls), and TLS is off until
/// `with_origin_tls` of the `origin-tls` feature enables it. A TLS
/// origin while TLS is off, or an `https` target forwarded to a plain origin,
/// answers 502 Bad Gateway.
///
/// # Timeouts
///
/// An origin has 60 s for the response head and no limit between body chunks,
/// so server-sent events stay open. See [`Self::with_response_head_timeout`]
/// and [`Self::with_response_body_timeout`]. Uploads have no limit unless
/// [`Self::with_request_body_timeout`] sets one.
///
/// # Resolution
///
/// All requests pass through an [`OriginResolver`] before processing. Rejected
/// requests receive the status of their [`Rejection`]. Forwarded headers such
/// as `X-Forwarded-For` follow [`ForwardedHeaders`], set with
/// [`Self::with_forwarded_headers`].
///
/// Each error response the proxy generates carries an RFC 9209 `Proxy-Status`,
/// unless turned off with [`Self::with_proxy_status`].
///
/// # Usage
///
/// Implements [`ProtocolHandler`] for use with iroh's [`Router`](iroh::protocol::Router):
///
/// ```ignore
/// let proxy = UpstreamProxy::new(AcceptAll)?;
/// let router = Router::builder(endpoint)
///     .accept(ALPN, proxy)
///     .spawn();
/// ```
#[derive(derive_more::Debug)]
pub struct UpstreamProxy {
    #[debug("Arc<dyn OriginResolver>")]
    auth: Arc<DynOriginResolver<'static>>,
    conn_id: Arc<AtomicU64>,
    shutdown: CancellationToken,
    tasks: TaskTracker,
    http_client: OriginClient,
    metrics: Arc<UpstreamMetrics>,
    forwarded_headers: Arc<ForwardedHeaders>,
    is_proxy_status_enabled: bool,
}

impl ProtocolHandler for UpstreamProxy {
    #[instrument("accept", level="error", skip_all, fields(id=self.conn_id.fetch_add(1, Ordering::SeqCst)))]
    async fn accept(
        &self,
        connection: Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        debug!(remote_id=%connection.remote_id().fmt_short(), "accepted connection");
        self.metrics.connections_accepted.inc();
        let res = self
            .handle_connection(connection)
            .await
            .map_err(AcceptError::from_err);
        self.metrics.connections_completed.inc();
        res
    }

    async fn shutdown(&self) {
        self.shutdown.cancel();
        self.tasks.close();
        debug!("shutting down ({} pending tasks)", self.tasks.len());
        match self.tasks.wait().timeout(GRACEFUL_SHUTDOWN_TIMEOUT).await {
            Ok(_) => debug!("all streams closed cleanly"),
            Err(_) => debug!(
                remaining = self.tasks.len(),
                "not all streams closed in time, abort"
            ),
        }
    }
}

impl UpstreamProxy {
    /// Creates a new upstream proxy with the provided resolver.
    pub fn new(auth: impl OriginResolver + 'static) -> Result<Self> {
        Ok(Self {
            auth: DynOriginResolver::new_arc(auth),
            conn_id: Default::default(),
            shutdown: CancellationToken::new(),
            tasks: TaskTracker::new(),
            http_client: OriginClient {
                plain: pooled_client(TimedConnector::new(tcp_connector())),
                #[cfg(feature = "origin-tls")]
                tls: None,
                head_timeout: Some(RESPONSE_HEAD_TIMEOUT),
                body_timeout: None,
                request_body_timeout: None,
            },
            metrics: Default::default(),
            forwarded_headers: Default::default(),
            is_proxy_status_enabled: true,
        })
    }

    /// Sets how long an origin may take for the response head after the request, 60 s by default.
    ///
    /// `None` waits forever, as a long poll may need.
    pub fn with_response_head_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.http_client.head_timeout = timeout;
        self
    }

    /// Sets how long an origin may stay silent between response body chunks, unlimited by default.
    ///
    /// The stream to the downstream is reset when the limit passes, as nginx's
    /// `proxy_read_timeout` does.
    pub fn with_response_body_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.http_client.body_timeout = timeout;
        self
    }

    /// Sets how long a request body may stall between chunks, unlimited by default.
    ///
    /// The upload is cut off when the limit passes, and answered with 408
    /// Request Timeout if no response has begun, as nginx's
    /// `client_body_timeout` does.
    pub fn with_request_body_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.http_client.request_body_timeout = timeout;
        self
    }

    /// Enables TLS to origins [with TLS](Origin::with_tls), off by default.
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

    /// Returns the metrics tracker for this upstream proxy.
    pub fn metrics(&self) -> Arc<UpstreamMetrics> {
        self.metrics.clone()
    }

    /// Returns a future that resolves when this upstream proxy begins shutting down.
    pub fn on_shutdown(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.shutdown.clone().cancelled_owned()
    }

    async fn handle_connection(&self, connection: Connection) -> Result<()> {
        let remote_id = connection.remote_id();
        let mut stream_id = 0;
        loop {
            let streams = match connection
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
            let auth = self.auth.clone();
            let shutdown = self.shutdown.clone();
            let http_client = self.http_client.clone();
            let metrics = self.metrics.clone();
            let forwarded_headers = self.forwarded_headers.clone();
            let is_proxy_status_enabled = self.is_proxy_status_enabled;
            self.tasks.spawn(
                // We don't actually shutdown the stream task. If it didn't end by the time we stop waiting at shutdown,
                // the connection will be closed, which causes the task to finish.
                async move {
                    if let Err(err) = Self::handle_remote_streams(
                        auth,
                        remote_id,
                        streams,
                        http_client,
                        metrics,
                        &forwarded_headers,
                        is_proxy_status_enabled,
                    )
                    .await
                    {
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

    async fn handle_remote_streams(
        auth: Arc<DynOriginResolver<'static>>,
        remote_id: EndpointId,
        (mut downstream_send, downstream_recv): (SendStream, RecvStream),
        http_client: OriginClient,
        metrics: Arc<UpstreamMetrics>,
        forwarded_headers: &ForwardedHeaders,
        is_proxy_status_enabled: bool,
    ) -> Result<()> {
        let mut downstream_recv = Prebuffered::new(downstream_recv, HEADER_SECTION_MAX_LENGTH);
        let peeked = HttpRequest::peek(&mut downstream_recv)
            .timeout(HEAD_TIMEOUT)
            .await
            .std_context("Timed out reading the request head")?;
        let (request_len, req) = match peeked {
            Ok(request) => request,
            Err(err) => {
                let is_too_large = err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|err| err.kind() == io::ErrorKind::OutOfMemory);
                if is_too_large {
                    let response = HttpResponse::new(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
                    let error = ProxyErrorType::HttpRequestError;
                    respond_and_finish(
                        &mut downstream_send,
                        response,
                        error,
                        is_proxy_status_enabled,
                    )
                    .await?;
                }
                return Err(err);
            }
        };
        downstream_recv.discard(request_len);

        debug!(?req, "handle request");
        let mut req = req
            .try_into_proxy_request()
            .context("Received origin-form request but expected proxy request")?;
        if let Err(err) = content_length(&mut req.headers) {
            debug!("bad request framing: {err:#}");
            let response = HttpResponse::new(StatusCode::BAD_REQUEST);
            let error = ProxyErrorType::HttpRequestError;
            return respond_and_finish(
                &mut downstream_send,
                response,
                error,
                is_proxy_status_enabled,
            )
            .await;
        }

        let scheme = match &req.kind {
            HttpProxyRequestKind::Absolute { target, .. } => target.scheme().cloned(),
            HttpProxyRequestKind::Tunnel { .. } => None,
        }
        .unwrap_or(Scheme::HTTP);
        if scheme != Scheme::HTTP && scheme != Scheme::HTTPS {
            debug!(%scheme, "unsupported scheme");
            let response = HttpResponse::new(StatusCode::BAD_REQUEST);
            let error = ProxyErrorType::HttpRequestError;
            return respond_and_finish(
                &mut downstream_send,
                response,
                error,
                is_proxy_status_enabled,
            )
            .await;
        }
        let requested = req.kind.authority()?;
        // A proxy replaces `Host` with the target's authority (RFC 9112 Section 3.2.2).
        let host = HeaderValue::try_from(requested.to_uri_authority(&scheme)).anyerr()?;
        req.headers.insert(header::HOST, host);
        forwarded_headers
            .apply(remote_id, &mut req.headers)
            .anyerr()?;
        let resolved = match auth.resolve(remote_id, &req).await {
            Ok(resolved) => {
                metrics.requests_accepted.inc();
                debug!("request resolved, continue");
                resolved
            }
            Err(reason) => {
                metrics.requests_denied.inc();
                debug!(?reason, "request rejected, abort");
                let response = HttpResponse::new(reason.status());
                let error = ProxyErrorType::from_refusal(reason.status());
                return respond_and_finish(
                    &mut downstream_send,
                    response,
                    error,
                    is_proxy_status_enabled,
                )
                .await;
            }
        };

        let origin = match resolved {
            Resolution::Respond(response) => {
                let method = match &req.kind {
                    HttpProxyRequestKind::Tunnel { .. } => Method::CONNECT,
                    HttpProxyRequestKind::Absolute { method, .. } => method.clone(),
                };
                let status = response.status();
                // No protocol switch or tunnel follows a direct response.
                if status.is_informational() || (method == Method::CONNECT && status.is_success()) {
                    let response = HttpResponse::new(StatusCode::INTERNAL_SERVER_ERROR);
                    let error = ProxyErrorType::ProxyConfigurationError;
                    respond_and_finish(
                        &mut downstream_send,
                        response,
                        error,
                        is_proxy_status_enabled,
                    )
                    .await?;
                    metrics.requests_failed.inc();
                    bail_any!("Resolver answered {method} with {status} without a handoff");
                }
                write_bytes_response(&method, response, &mut downstream_send).await?;
                downstream_send.finish().anyerr()?;
                metrics.requests_completed.inc();
                return Ok(());
            }
            Resolution::Forward(origin) => {
                req.set_target(origin.scheme(), origin.authority().clone())?;
                origin.set_headers(&mut req.headers).anyerr()?;
                origin
            }
        };
        // Per-target metrics are keyed by the resolved origin. A pass-through
        // resolver such as `AcceptAll` lets remotes fill the map to its limit.
        let req_metrics = metrics.get_or_insert(origin.authority().clone());
        req_metrics.requests_accepted.inc();
        req_metrics.bytes_to_origin.inc_by(request_len as u64);

        match req.kind {
            HttpProxyRequestKind::Tunnel { target: authority } => {
                debug!(%authority, "tunnel request: connecting to origin");
                match connect_origin(&authority).await {
                    Err(err) => {
                        warn!("Failed to connect to origin server: {err:#}");
                        metrics.requests_failed.inc();
                        req_metrics.requests_failed.inc();
                        let error = ProxyErrorType::from_connect_error(&err);
                        error_response_and_finish(downstream_send, error, is_proxy_status_enabled)
                            .await?;
                        Ok(())
                    }
                    Ok(tcp_stream) => {
                        debug!(%authority, "connected to origin");
                        HttpResponse::with_reason(StatusCode::OK, "Connection Established")
                            .write(&mut downstream_send, true)
                            .await
                            .context("Failed to write CONNECT response to downstream")?;
                        let (mut origin_recv, mut origin_send) = tcp_stream.into_split();

                        let mut downstream_recv = TrackedRead::new(&mut downstream_recv, |d| {
                            req_metrics.bytes_to_origin.inc_by(d);
                        });
                        let mut downstream_send = TrackedWrite::new(&mut downstream_send, |d| {
                            req_metrics.bytes_from_origin.inc_by(d);
                        });

                        match forward_bidi(
                            &mut downstream_recv,
                            &mut downstream_send,
                            &mut origin_recv,
                            &mut origin_send,
                        )
                        .await
                        {
                            Ok((to_origin, from_origin)) => {
                                metrics.requests_completed.inc();
                                req_metrics.requests_completed.inc();
                                debug!(to_origin, from_origin, "finish");
                                Ok(())
                            }
                            Err(err) => {
                                metrics.requests_failed.inc();
                                req_metrics.requests_failed.inc();
                                Err(err)
                            }
                        }
                    }
                }
            }
            HttpProxyRequestKind::Absolute { method, target } => {
                let refusal = match (scheme == Scheme::HTTPS, origin.scheme() == Scheme::HTTPS) {
                    (true, false) => Some("Origin Without TLS"),
                    (_, true) if !http_client.has_tls() => Some("Origin TLS Not Enabled"),
                    _ => None,
                };
                if let Some(reason) = refusal {
                    let response = HttpResponse::with_reason(StatusCode::BAD_GATEWAY, reason);
                    let error = ProxyErrorType::ProxyConfigurationError;
                    respond_and_finish(
                        &mut downstream_send,
                        response,
                        error,
                        is_proxy_status_enabled,
                    )
                    .await?;
                    metrics.requests_failed.inc();
                    req_metrics.requests_failed.inc();
                    return Err(anyerr!(
                        "{reason} for {}://{}",
                        origin.scheme(),
                        origin.authority()
                    ));
                }
                let protocol = req
                    .headers
                    .get(header::UPGRADE)
                    .filter(|value| {
                        value.to_str().is_ok_and(|proto| {
                            SUPPORTED_UPGRADE_PROTOCOLS
                                .iter()
                                .any(|p| p.eq_ignore_ascii_case(proto))
                        })
                    })
                    .cloned();
                debug!(%target, ?protocol, "origin request: connecting to origin");
                let mut headers = req.headers;
                let is_chunked = headers.contains_key(header::TRANSFER_ENCODING);
                filter_hop_by_hop_headers(&mut headers);
                // hyper drops the body of a GET without a framing header.
                if is_chunked {
                    headers.insert(
                        header::TRANSFER_ENCODING,
                        HeaderValue::from_static("chunked"),
                    );
                }
                // The origin's response is due once hyper drops the request body.
                let (sent, is_sent) = oneshot::channel::<()>();
                let is_stalled = Arc::new(AtomicBool::new(false));
                // An upgrade keeps the downstream stream for after the 101, so
                // its request has no body.
                let (body, upgrade) = match protocol {
                    Some(protocol) => {
                        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                        headers.insert(header::UPGRADE, protocol.clone());
                        drop(sent);
                        (RequestBody::default(), Some((protocol, downstream_recv)))
                    }
                    None => {
                        let req_metrics = req_metrics.clone();
                        let is_stalled = is_stalled.clone();
                        let timeout = http_client.request_body_timeout;
                        let body = recv_to_stream(downstream_recv, timeout).map(move |res| {
                            let _sent = &sent;
                            let bytes = res.inspect_err(|err| {
                                if err.kind() == io::ErrorKind::TimedOut {
                                    is_stalled.store(true, Ordering::Relaxed);
                                }
                            })?;
                            req_metrics.bytes_to_origin.inc_by(bytes.len() as u64);
                            Ok(Frame::data(bytes))
                        });
                        (StreamBody::new(body).boxed_unsync(), None)
                    }
                };
                let mut request = Request::new(body);
                *request.method_mut() = method;
                *request.uri_mut() = target;
                *request.headers_mut() = headers;

                let silence = async {
                    is_sent.await.ok();
                    match http_client.head_timeout {
                        Some(timeout) => tokio::time::sleep(timeout).await,
                        None => std::future::pending().await,
                    }
                };
                let response = tokio::select! {
                    response = http_client.request(request) => response,
                    () = silence => {
                        let response = HttpResponse::new(StatusCode::GATEWAY_TIMEOUT);
                        let error = ProxyErrorType::HttpResponseTimeout;
                        respond_and_finish(
                            &mut downstream_send,
                            response,
                            error,
                            is_proxy_status_enabled,
                        )
                        .await?;
                        metrics.requests_failed.inc();
                        req_metrics.requests_failed.inc();
                        bail_any!("Timed out waiting for the origin's response head");
                    }
                };
                let mut response = match response {
                    Ok(response) => response,
                    Err(err) if is_stalled.load(Ordering::Relaxed) => {
                        let response = HttpResponse::new(StatusCode::REQUEST_TIMEOUT);
                        let error = ProxyErrorType::HttpRequestError;
                        respond_and_finish(
                            &mut downstream_send,
                            response,
                            error,
                            is_proxy_status_enabled,
                        )
                        .await?;
                        metrics.requests_failed.inc();
                        req_metrics.requests_failed.inc();
                        return Err(err).std_context("Request body stalled");
                    }
                    Err(err) => {
                        let error = ProxyErrorType::from_client_error(&err);
                        error_response_and_finish(downstream_send, error, is_proxy_status_enabled)
                            .await?;
                        metrics.requests_failed.inc();
                        req_metrics.requests_failed.inc();
                        return Err(err).anyerr();
                    }
                };
                rewrite_redirect(
                    response.headers_mut(),
                    origin.authority(),
                    &scheme,
                    &requested,
                );
                let res = forward_response(
                    response,
                    upgrade,
                    &mut downstream_send,
                    http_client.body_timeout,
                    &req_metrics,
                    is_proxy_status_enabled,
                )
                .await;
                match res {
                    Ok(()) => {
                        metrics.requests_completed.inc();
                        req_metrics.requests_completed.inc();
                        Ok(())
                    }
                    Err(err) => {
                        metrics.requests_failed.inc();
                        req_metrics.requests_failed.inc();
                        Err(err)
                    }
                }
            }
        }
    }
}

/// The pooled clients for origins, with the time an origin may stay silent while a response is due.
#[derive(Debug, Clone)]
struct OriginClient {
    plain: Client<TimedConnector<HttpConnector>, RequestBody>,
    #[cfg(feature = "origin-tls")]
    tls: Option<tls::TlsClients>,
    head_timeout: Option<Duration>,
    body_timeout: Option<Duration>,
    request_body_timeout: Option<Duration>,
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
    response: http::Response<bytes::Bytes>,
    send: &mut SendStream,
) -> Result<()> {
    let (mut parts, body) = response.into_parts();
    filter_hop_by_hop_headers(&mut parts.headers);
    // These responses have no content (RFC 9110 Section 6.4.1).
    let has_content = method != Method::HEAD
        && parts.status != StatusCode::NO_CONTENT
        && parts.status != StatusCode::NOT_MODIFIED;
    match has_content {
        true => parts
            .headers
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from(body.len())),
        false => parts.headers.remove(http::header::CONTENT_LENGTH),
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        parts.status.as_u16(),
        parts.status.canonical_reason().unwrap_or("")
    );
    for (name, value) in parts.headers.iter() {
        head.push_str(name.as_str());
        head.push_str(": ");
        head.push_str(value.to_str().unwrap_or_default());
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    send.write_all(head.as_bytes()).await.anyerr()?;
    if has_content {
        send.write_all(&body).await.anyerr()?;
    }
    Ok(())
}

/// Writes the origin's `response` to `send`, and forwards `upgrade` over the connection on a 101.
///
/// Otherwise finishes `send` after the body, or resets it if the body fails.
async fn forward_response(
    mut response: Response<Incoming>,
    upgrade: Option<(HeaderValue, Prebuffered<RecvStream>)>,
    send: &mut SendStream,
    body_timeout: Option<Duration>,
    req_metrics: &TargetMetrics,
    is_proxy_status_enabled: bool,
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
    if head.headers.contains_key(header::TRANSFER_ENCODING) {
        let is_chunked = head
            .headers
            .get_all(header::TRANSFER_ENCODING)
            .iter()
            .all(|coding| coding.as_bytes().eq_ignore_ascii_case(b"chunked"));
        if !is_chunked {
            let response =
                HttpResponse::with_reason(StatusCode::BAD_GATEWAY, "Bad Transfer-Encoding");
            let error = ProxyErrorType::HttpProtocolError;
            respond_and_finish(send, response, error, is_proxy_status_enabled).await?;
            return Err(anyerr!("Origin sent a transfer coding other than chunked"));
        }
        head.headers.remove(header::CONTENT_LENGTH);
    }
    filter_hop_by_hop_headers(&mut head.headers);
    debug!(?head, "received response from origin");
    let mut tracked = TrackedWrite::new(&mut *send, |d| {
        req_metrics.bytes_from_origin.inc_by(d);
    });
    if let Some((protocol, recv)) =
        upgrade.filter(|_| head.status == StatusCode::SWITCHING_PROTOCOLS)
    {
        head.headers
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        head.headers.insert(header::UPGRADE, protocol);
        head.write(&mut tracked, true).await?;
        let upgraded = on_upgrade.await.std_context("Origin upgrade failed")?;
        let (mut origin_recv, mut origin_send) = tokio::io::split(TokioIo::new(upgraded));
        let mut recv = TrackedRead::new(recv, |d| {
            req_metrics.bytes_to_origin.inc_by(d);
        });
        let (to_origin, from_origin) =
            forward_bidi(&mut recv, &mut tracked, &mut origin_recv, &mut origin_send).await?;
        debug!(to_origin, from_origin, "upgrade connection finished");
        return Ok(());
    }
    head.write(&mut tracked, true).await?;
    let result = async {
        let mut total = 0;
        loop {
            let frame = match body_timeout {
                Some(timeout) => body
                    .frame()
                    .timeout(timeout)
                    .await
                    .std_context("Timed out reading the origin's response body")?,
                None => body.frame().await,
            };
            let Some(frame) = frame else {
                break;
            };
            if let Ok(bytes) = frame.anyerr()?.into_data() {
                total += bytes.len();
                req_metrics.bytes_from_origin.inc_by(bytes.len() as u64);
                send.write_chunk(bytes).await.anyerr()?;
            }
        }
        Ok(total)
    }
    .await;
    let total = finish_or_reset(send, result)?;
    debug!(response_body_len = total, "finish");
    Ok(())
}

async fn error_response_and_finish(
    mut send: SendStream,
    error: ProxyErrorType,
    is_proxy_status_enabled: bool,
) -> Result<()> {
    let response = HttpResponse::with_reason(StatusCode::BAD_GATEWAY, "Origin Is Unreachable");
    respond_and_finish(&mut send, response, error, is_proxy_status_enabled).await
}

/// Writes `response` with no body and a `Proxy-Status` for `error` if on, then finishes `send`.
async fn respond_and_finish(
    send: &mut SendStream,
    mut response: HttpResponse,
    error: ProxyErrorType,
    is_proxy_status_enabled: bool,
) -> Result<()> {
    if is_proxy_status_enabled {
        response
            .headers
            .insert(PROXY_STATUS, error.header_value(UPSTREAM_PROXY_NAME));
    }
    response
        .no_body()
        .write(send, true)
        .await
        .inspect_err(|err| warn!("Failed to write response to downstream: {err:#}"))
        .ok();
    send.finish().anyerr()?;
    Ok(())
}

/// Returns the length `Content-Length` gives, collapsed to a single value per RFC 9112 Section 6.3.
///
/// Fails on ambiguous framing: conflicting or invalid values, or one next to
/// `Transfer-Encoding`.
fn content_length(headers: &mut HeaderMap<HeaderValue>) -> Result<Option<u64>> {
    let mut length = None;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        let value = value.to_str().std_context("Invalid Content-Length")?;
        for part in value.split(',').map(str::trim) {
            ensure_any!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                "Invalid Content-Length"
            );
            let part: u64 = part.parse().std_context("Invalid Content-Length")?;
            ensure_any!(
                length.is_none_or(|length| length == part),
                "Conflicting Content-Length values"
            );
            length = Some(part);
        }
    }
    let Some(length) = length else {
        return Ok(None);
    };
    ensure_any!(
        !headers.contains_key(header::TRANSFER_ENCODING),
        "Content-Length with Transfer-Encoding"
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    Ok(Some(length))
}

/// Removes the hop-by-hop headers and those `Connection` lists, per RFC 9110 Section 7.6.1.
fn filter_hop_by_hop_headers(headers: &mut HeaderMap<HeaderValue>) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .collect();
    for name in HOP_BY_HOP_HEADERS.iter().chain(&listed) {
        headers.remove(name);
    }
}

/// Maps a `Location` naming `origin` back to `requested`, as nginx's `proxy_redirect default` does.
///
/// Both `http` and `https` URLs of the origin map to `scheme` URLs of the
/// authority the downstream proxy asked for.
fn rewrite_redirect(
    headers: &mut HeaderMap<HeaderValue>,
    origin: &Authority,
    scheme: &Scheme,
    requested: &Authority,
) {
    let Some(location) = headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
    else {
        return;
    };
    let (location, fragment) = match location.split_once('#') {
        Some((location, fragment)) => (location, format!("#{fragment}")),
        None => (location, String::new()),
    };
    let Ok(uri) = Uri::from_str(location) else {
        return;
    };
    let is_web = uri.scheme() == Some(&Scheme::HTTP) || uri.scheme() == Some(&Scheme::HTTPS);
    let names_origin = is_web
        && Authority::from_absolute_uri(&uri).is_ok_and(|authority| {
            authority.host.eq_ignore_ascii_case(&origin.host) && authority.port == origin.port
        });
    if !names_origin {
        return;
    }
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let mapped = format!(
        "{scheme}://{}{path}{fragment}",
        requested.to_uri_authority(scheme)
    );
    if let Ok(mapped) = HeaderValue::try_from(mapped) {
        headers.insert(header::LOCATION, mapped);
    }
}

// Converts a [`Prebuffered`] recv stream into a stream of [`Bytes`], failing a read stalled for `stall_timeout`.
fn recv_to_stream(
    recv: Prebuffered<RecvStream>,
    stall_timeout: Option<Duration>,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    let (init, recv) = recv.into_parts();
    let state = (Some(init), recv, stall_timeout);
    stream::unfold(state, async |(mut init, mut recv, stall_timeout)| {
        let item: io::Result<Bytes> = if let Some(init) = init.take() {
            Ok(init)
        } else {
            let chunk = match stall_timeout {
                Some(timeout) => match recv.read_chunk(8192).timeout(timeout).await {
                    Ok(chunk) => chunk,
                    Err(_) => {
                        let stalled = Err(io::ErrorKind::TimedOut.into());
                        return Some((stalled, (None, recv, stall_timeout)));
                    }
                },
                None => recv.read_chunk(8192).await,
            };
            match chunk {
                Err(err) => Err(err.into()),
                Ok(None) => {
                    return None;
                }
                Ok(Some(chunk)) => Ok(chunk),
            }
        };
        Some((item, (None, recv, stall_timeout)))
    })
}
