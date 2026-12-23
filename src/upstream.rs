use std::{
    error::Error,
    io,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use h3::{
    error::ConnectionError as H3ConnectionError, ext::Protocol, quic::ConnectionErrorIncoming,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, uri::Scheme};
use http_body_util::{BodyExt, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response,
    body::{Frame, Incoming},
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
    endpoint::{Connection, VarInt},
    protocol::{AcceptError, ProtocolHandler},
};
use n0_error::{AnyError, Result, StdResultExt, anyerr, bail_any, ensure_any};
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
    http3::{self, ContentReader, ContentWriter, RecvHalf, StopSignal, StopSignals},
    parse::{
        HttpProxyRequestKind, HttpRequest, filter_hop_by_hop_headers,
        filter_hop_by_hop_request_headers, has_connection_specific_fields, is_chunked,
        join_cookies, list_items, response_has_content, set_upgrade, strip_userinfo,
    },
    proxy_status::{PROXY_STATUS, ProxyErrorType, UPSTREAM_PROXY_NAME},
    util::{HEADER_SECTION_MAX_LENGTH, StoppableRead, TrackedIo, forward_bidi},
    websocket,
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
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Default time an origin may take for a response head once it has the request.
const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Body of the requests sent to origins.
type RequestBody = UnsyncBoxBody<Bytes, io::Error>;

/// The request stream halves on a connection from a downstream proxy.
type ServerSend = h3::server::RequestStream<http3::SendStream, Bytes>;
type ServerRecv = h3::server::RequestStream<http3::RecvStream, Bytes>;
type RequestResolver = h3::server::RequestResolver<http3::Connection, Bytes>;

// Each stream can hold an origin socket, so this stays well below the common
// soft limit of 1024 file descriptors.
const DEFAULT_MAX_TOTAL_STREAMS: usize = 512;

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
/// answers 502 Bad Gateway for a TLS origin while TLS is off, and for an
/// `https` target forwarded to a plain origin.
///
/// # Timeouts
///
/// An origin has 60 s for the response head and no limit between body chunks,
/// so server-sent events stay open. See [`Self::with_response_head_timeout`]
/// and [`Self::with_response_body_timeout`]. Uploads have no limit unless
/// [`Self::with_request_body_timeout`] sets one. Tunnels and upgraded
/// connections have no idle limit unless [`Self::with_tunnel_idle_timeout`]
/// sets one.
///
/// # Resolution
///
/// All requests pass through an [`OriginResolver`] before processing. Rejected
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
/// ```ignore
/// let proxy = UpstreamProxy::new(AcceptAll);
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
    abort: CancellationToken,
    tasks: TaskTracker,
    http_client: OriginClient,
    metrics: Arc<UpstreamMetrics>,
    forwarded_headers: Arc<ForwardedHeaders>,
    is_proxy_status_enabled: bool,
    max_concurrent_streams: Option<u32>,
    streams: Arc<Semaphore>,
}

impl ProtocolHandler for UpstreamProxy {
    #[instrument("accept", level="error", skip_all, fields(id=self.conn_id.fetch_add(1, Ordering::SeqCst)))]
    async fn accept(
        &self,
        connection: Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        debug!(remote_id=%connection.remote_id().fmt_short(), "accepted connection");
        self.metrics.connections_accepted.inc();
        if let Some(count) = self.max_concurrent_streams {
            connection.set_max_concurrent_bi_streams(VarInt::from_u32(count));
        }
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
                request_body_timeout: None,
                tunnel_idle_timeout: None,
            },
            metrics: Default::default(),
            forwarded_headers: Default::default(),
            is_proxy_status_enabled: true,
            max_concurrent_streams: None,
            streams: Arc::new(Semaphore::new(DEFAULT_MAX_TOTAL_STREAMS)),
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

    /// Sets how long a request body may stall between chunks, unlimited by default.
    ///
    /// The upload is cut off when the limit passes, and answered with 408
    /// Request Timeout if no response has begun, as nginx's
    /// `client_body_timeout` does.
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
    /// limit, so a downstream proxy waits for a stream and answers `504
    /// Gateway Timeout` after 10 s. A stream on credit from before the limit
    /// was set gets `503 Service Unavailable` at once. Unset, the endpoint's
    /// transport config applies.
    pub fn with_max_concurrent_streams(mut self, count: u32) -> Self {
        self.max_concurrent_streams = Some(count);
        self
    }

    /// Sets how many requests all connections together may have open at once.
    ///
    /// A stream beyond the cap gets `503 Service Unavailable` at once. The cap
    /// also bounds concurrent DNS lookups under pass-through resolvers such as
    /// [`AcceptAll`]. Defaults to 512, and `None` removes the cap.
    pub fn with_max_total_streams(mut self, max: Option<NonZeroUsize>) -> Self {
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
        // The peer may still hold stream credit from before the limit was set.
        let connection_streams = self.max_concurrent_streams.map(|count| {
            let count = usize::try_from(count).unwrap_or(Semaphore::MAX_PERMITS);
            Arc::new(Semaphore::new(count.min(Semaphore::MAX_PERMITS)))
        });
        let signals = StopSignals::default();
        let quic = http3::Connection::new(connection, signals.clone());
        let mut h3 = h3::server::builder()
            .enable_extended_connect(true)
            .send_grease(false)
            .max_field_section_size(HEADER_SECTION_MAX_LENGTH)
            .build(quic)
            .await
            .std_context("failed to open an HTTP/3 session")?;
        let mut stream_id = 0;
        let mut is_closing = false;
        loop {
            // h3 closes the connection with the session, so the session outlives its requests.
            let token = match is_closing {
                false => &self.shutdown,
                true => &self.abort,
            };
            let resolver = match h3.accept().with_cancellation_token(token).await {
                None if is_closing => return Ok(()),
                None => {
                    // A GOAWAY lets the downstream finish its requests and send no more.
                    h3.shutdown(0).await.ok();
                    is_closing = true;
                    continue;
                }
                Some(Ok(Some(resolver))) => resolver,
                Some(Ok(None)) => return Ok(()),
                Some(Err(H3ConnectionError::Remote {
                    0: ConnectionErrorIncoming::ApplicationClose { .. },
                    ..
                })) => {
                    debug!("connection closed by downstream remote");
                    return Ok(());
                }
                Some(Err(err)) => {
                    return Err(err).std_context("failed to accept requests");
                }
            };
            let incoming = IncomingRequest {
                resolver,
                signals: signals.clone(),
                is_proxy_status_enabled: self.is_proxy_status_enabled,
            };
            // A stream is open for the downstream before it is accepted, so waiting
            // for a permit would leave its request hanging.
            let connection_permit = connection_streams
                .as_ref()
                .map(|streams| streams.clone().try_acquire_owned())
                .transpose();
            let Ok(connection_permit) = connection_permit else {
                debug!("connection stream limit reached, answering 503");
                self.spawn_refusal(incoming);
                continue;
            };
            let Ok(permit) = self.streams.clone().try_acquire_owned() else {
                debug!("stream cap reached, answering 503");
                self.spawn_refusal(incoming);
                continue;
            };
            let auth = self.auth.clone();
            let shutdown = self.shutdown.clone();
            let http_client = self.http_client.clone();
            let metrics = self.metrics.clone();
            let forwarded_headers = self.forwarded_headers.clone();
            // Shutdown ends a task still running after the grace period.
            let abort = self.abort.clone();
            self.tasks.spawn(
                async move {
                    let _permits = (permit, connection_permit);
                    let handled = Self::handle_request(
                        auth,
                        remote_id,
                        incoming,
                        http_client,
                        metrics,
                        &forwarded_headers,
                    );
                    // An aborted task drops its streams, and the glue resets them.
                    let Some(result) = abort.run_until_cancelled(handled).await else {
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

    /// Answers a request over a stream limit with `503 Service Unavailable`.
    fn spawn_refusal(&self, incoming: IncomingRequest) {
        let abort = self.abort.clone();
        self.tasks.spawn(async move {
            let refused = async {
                let (_request, mut downstream, _recv, _stopped) = incoming.resolve().await?;
                let mut response = Response::new(());
                *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                let error = ProxyErrorType::ConnectionLimitReached;
                downstream.respond_and_finish(response, error).await
            };
            if let Some(Err(err)) = abort.run_until_cancelled(refused).await {
                debug!("failed to refuse a stream: {err:#}");
            }
        });
    }

    async fn handle_request(
        auth: Arc<DynOriginResolver<'static>>,
        remote_id: EndpointId,
        incoming: IncomingRequest,
        http_client: OriginClient,
        metrics: Arc<UpstreamMetrics>,
        forwarded_headers: &ForwardedHeaders,
    ) -> Result<()> {
        let (request, mut downstream, downstream_recv, mut stopped) = incoming.resolve().await?;
        let (parts, ()) = request.into_parts();
        let protocol = parts.extensions.get::<Protocol>().copied();
        let mut req = HttpRequest::from_parts(parts);

        // The headers, userinfo and path may hold credentials, so logs leave them out.
        let authority = req.uri.authority().map(strip_userinfo);
        debug!(method = %req.method, ?authority, ?protocol, "handle request");
        // These make an HTTP/3 request malformed (RFC 9114 Section 4.2).
        if has_connection_specific_fields(&req.headers) {
            debug!("request with connection-specific fields");
            let error = ProxyErrorType::HttpRequestError;
            return downstream.refuse(StatusCode::BAD_REQUEST, error).await;
        }
        // A WebSocket's extended CONNECT is an HTTP/1.1 upgrade toward the origin (RFC 9220).
        let accept = match protocol {
            None => None,
            Some(protocol) if protocol == Protocol::WEBSOCKET => {
                req.method = Method::GET;
                set_upgrade(&mut req.headers, HeaderValue::from_static("websocket"));
                Some(websocket::set_key(&mut req.headers)?)
            }
            Some(protocol) => {
                debug!(?protocol, "unsupported extended CONNECT");
                let error = ProxyErrorType::HttpRequestError;
                return downstream.refuse(StatusCode::NOT_IMPLEMENTED, error).await;
            }
        };
        let target = req.try_into_proxy_request().and_then(|req| {
            let requested = req.kind.authority()?;
            Ok((req, requested))
        });
        let (mut req, requested) = match target {
            Ok(target) => target,
            Err(err) => {
                debug!("bad request target: {err:#}");
                let error = ProxyErrorType::HttpRequestError;
                return downstream.refuse(StatusCode::BAD_REQUEST, error).await;
            }
        };
        if let Err(err) = normalize_content_length(&mut req.headers) {
            debug!("bad request framing: {err:#}");
            let error = ProxyErrorType::HttpRequestError;
            return downstream.refuse(StatusCode::BAD_REQUEST, error).await;
        }
        filter_hop_by_hop_request_headers(&mut req.headers, accept.is_some());
        join_cookies(&mut req.headers);

        let scheme = req.kind.scheme().cloned().unwrap_or(Scheme::HTTP);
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
        let resolved = match auth.resolve(remote_id, &req).await {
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
                let is_handoff = status.is_informational()
                    || ((method == Method::CONNECT || accept.is_some()) && status.is_success());
                if is_handoff {
                    let error = ProxyErrorType::ProxyConfigurationError;
                    downstream
                        .refuse(StatusCode::INTERNAL_SERVER_ERROR, error)
                        .await?;
                    bail_any!("resolver answered {method} with {status} without a handoff");
                }
                send_bytes_response(&method, response, &mut downstream.send).await?;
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
        let req_metrics = outcome.set_origin(origin.authority().clone());

        match req.kind {
            HttpProxyRequestKind::Tunnel { target: authority } => {
                debug!(%authority, "tunnel request: connecting to origin");
                match connect_origin(&authority).await {
                    Err(err) => {
                        warn!("failed to connect to origin server: {err:#}");
                        let error = ProxyErrorType::from_connect_error(&err);
                        downstream.refuse(StatusCode::BAD_GATEWAY, error).await
                    }
                    Ok(tcp_stream) => {
                        debug!(%authority, "connected to origin");
                        let mut send = downstream.send;
                        send.send_response(Response::new(()))
                            .await
                            .std_context("failed to send the CONNECT response")?;
                        let (origin_recv, mut origin_send) = tcp_stream.into_split();
                        // A quiet origin would hold the tunnel after the downstream stops reading.
                        let mut origin_recv = StoppableRead::new(origin_recv, stopped);

                        let mut downstream_recv =
                            TrackedIo::new(ContentReader::new(downstream_recv), |d| {
                                req_metrics.bytes_to_origin.inc_by(d);
                            });
                        let mut downstream_send = TrackedIo::new(ContentWriter::new(send), |d| {
                            req_metrics.bytes_from_origin.inc_by(d);
                        });

                        let res = forward_bidi_until_idle(
                            http_client.tunnel_idle_timeout,
                            &mut downstream_recv,
                            &mut downstream_send,
                            &mut origin_recv,
                            &mut origin_send,
                        )
                        .await;
                        let (to_origin, from_origin) = res?;
                        debug!(to_origin, from_origin, "finish");
                        outcome.complete();
                        Ok(())
                    }
                }
            }
            HttpProxyRequestKind::Absolute { method, target } => {
                let refusal = match (scheme == Scheme::HTTPS, origin.scheme() == Scheme::HTTPS) {
                    (true, false) => Some("origin without TLS"),
                    (_, true) if !http_client.has_tls() => Some("origin TLS not enabled"),
                    _ => None,
                };
                if let Some(reason) = refusal {
                    let error = ProxyErrorType::ProxyConfigurationError;
                    downstream.refuse(StatusCode::BAD_GATEWAY, error).await?;
                    return Err(anyerr!(
                        "{reason} for {}://{}",
                        origin.scheme(),
                        origin.authority()
                    ));
                }
                let authority = target.authority().map(strip_userinfo);
                let is_websocket = accept.is_some();
                debug!(
                    ?authority,
                    is_websocket, "origin request: connecting to origin"
                );
                let mut headers = req.headers;
                // The origin's response is due once hyper drops the request body.
                let (body_dropped_tx, body_dropped) = oneshot::channel::<()>();
                let is_stalled = Arc::new(AtomicBool::new(false));
                let stall_timeout = http_client.request_body_timeout;
                // A WebSocket keeps the downstream stream for after the handshake, so
                // its request has no body.
                let (body, upgrade) = match accept {
                    Some(accept) => {
                        drop(body_dropped_tx);
                        let upgrade = (accept, headers.clone(), downstream_recv);
                        (RequestBody::default(), Some(upgrade))
                    }
                    None => {
                        let mut recv = downstream_recv;
                        // hyper drops an unframed GET or HEAD body unless it is marked chunked.
                        let is_unmarked = matches!(method, Method::GET | Method::HEAD)
                            && !headers.contains_key(header::CONTENT_LENGTH);
                        let first = match is_unmarked {
                            true => recv_chunk(&mut recv, stall_timeout).await,
                            false => Ok(None),
                        };
                        let first = match first {
                            Ok(first) => first,
                            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                                let error = ProxyErrorType::HttpRequestError;
                                downstream
                                    .refuse(StatusCode::REQUEST_TIMEOUT, error)
                                    .await?;
                                return Err(err).std_context("request body stalled");
                            }
                            Err(err) => {
                                return Err(err).std_context("failed to receive the request body");
                            }
                        };
                        if first.is_some() {
                            let chunked = HeaderValue::from_static("chunked");
                            headers.insert(header::TRANSFER_ENCODING, chunked);
                        }
                        let req_metrics = req_metrics.clone();
                        let is_stalled = is_stalled.clone();
                        let body = recv_to_stream(recv, first, stall_timeout).map(move |res| {
                            let _body_dropped_tx = &body_dropped_tx;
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
                    body_dropped.await.ok();
                    match http_client.response_head_timeout {
                        Some(timeout) => tokio::time::sleep(timeout).await,
                        None => std::future::pending().await,
                    }
                };
                // A quiet origin would hold the request after the downstream stops reading.
                let response = tokio::select! {
                    response = http_client.request(request) => response,
                    () = &mut stopped => bail_any!("downstream stopped before the response head"),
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
                        downstream.refuse(StatusCode::BAD_GATEWAY, error).await?;
                        return Err(err).anyerr();
                    }
                };
                origin.map_locations(response.headers_mut(), &scheme, &requested);
                let res = forward_response(
                    response,
                    upgrade,
                    downstream,
                    stopped,
                    http_client.response_body_timeout,
                    http_client.tunnel_idle_timeout,
                    &req_metrics,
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

/// A request from a downstream proxy, before its head arrives.
struct IncomingRequest {
    resolver: RequestResolver,
    signals: StopSignals,
    is_proxy_status_enabled: bool,
}

impl IncomingRequest {
    /// Receives the request head within [`REQUEST_HEAD_TIMEOUT`], and splits the stream.
    ///
    /// h3 answers a head over the size limit with 431 itself.
    async fn resolve(self) -> Result<(Request<()>, Responder, ServerRecv, StopSignal)> {
        let resolved = self
            .resolver
            .resolve_request()
            .timeout(REQUEST_HEAD_TIMEOUT)
            .await
            .std_context("timed out reading the request head")?;
        let (request, stream) = resolved.std_context("failed to read the request head")?;
        let stopped = self.signals.take(stream.id());
        let (send, recv) = stream.split();
        let responder = Responder {
            send,
            is_proxy_status_enabled: self.is_proxy_status_enabled,
        };
        Ok((request, responder, recv, stopped))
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

/// Sends an in-memory HTTP response to `method` downstream, then finishes the stream.
///
/// Removes hop-by-hop headers and frames the response by its body.
async fn send_bytes_response(
    method: &Method,
    response: Response<Bytes>,
    send: &mut ServerSend,
) -> Result<()> {
    let (parts, body) = response.into_parts();
    let mut head = Response::new(());
    *head.status_mut() = parts.status;
    *head.headers_mut() = parts.headers;
    let headers = head.headers_mut();
    filter_hop_by_hop_headers(headers);
    let has_content = response_has_content(method, parts.status);
    match has_content {
        true => headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len())),
        false => headers.remove(header::CONTENT_LENGTH),
    };
    send.send_response(head)
        .await
        .std_context("failed to send the response head")?;
    if has_content && !body.is_empty() {
        send.send_data(body)
            .await
            .std_context("failed to send the response body")?;
    }
    send.finish()
        .await
        .std_context("failed to finish the response")?;
    Ok(())
}

/// Sends the origin's `response` downstream, and forwards a WebSocket `upgrade` on a 101.
///
/// Otherwise finishes the stream after the body, or resets it if the body fails.
async fn forward_response(
    mut response: Response<Incoming>,
    upgrade: Option<(HeaderValue, HeaderMap, ServerRecv)>,
    mut downstream: Responder,
    mut stopped: StopSignal,
    body_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    req_metrics: &OriginMetrics,
) -> Result<()> {
    let on_upgrade = hyper::upgrade::on(&mut response);
    let (parts, mut body) = response.into_parts();
    let (status, mut headers) = (parts.status, parts.headers);
    // hyper decodes only `chunked`, and frames by it over `Content-Length` (RFC 9112 Section 6.3).
    match is_chunked(&headers) {
        Ok(true) => {
            headers.remove(header::CONTENT_LENGTH);
        }
        Ok(false) => {}
        Err(_) => {
            let error = ProxyErrorType::HttpProtocolError;
            downstream.refuse(StatusCode::BAD_GATEWAY, error).await?;
            return Err(anyerr!("origin sent a transfer coding other than chunked"));
        }
    }
    let is_switch = status == StatusCode::SWITCHING_PROTOCOLS;
    let handshake = match &upgrade {
        // The origin's 101 must name the requested protocol (RFC 9110 Section 7.8).
        Some((accept, request_headers, _)) if is_switch => {
            let mut switched = list_items(&headers, header::UPGRADE);
            let is_websocket = switched
                .next()
                .is_some_and(|protocol| protocol.eq_ignore_ascii_case("websocket"))
                && switched.next().is_none();
            match is_websocket {
                true => websocket::check_handshake(request_headers, &headers, accept),
                false => Err(anyerr!(
                    "origin switched to another protocol than requested"
                )),
            }
        }
        // Over HTTP/3, a 2xx would open the WebSocket without the origin's handshake.
        Some(_) if status.is_success() => Err(anyerr!("origin answered a WebSocket with {status}")),
        // HTTP/3 has no protocol switch (RFC 9114 Section 4.5).
        None if status.is_informational() => Err(anyerr!("origin answered with {status}")),
        _ => Ok(()),
    };
    if let Err(err) = handshake {
        let error = ProxyErrorType::HttpProtocolError;
        downstream.refuse(StatusCode::BAD_GATEWAY, error).await?;
        return Err(err);
    }
    filter_hop_by_hop_headers(&mut headers);
    debug!(%status, "received response from origin");
    let mut send = downstream.send;
    if let Some((_, _, recv)) = upgrade.filter(|_| is_switch) {
        // The extended CONNECT opens with a 200, and each hop checks its own handshake.
        headers.remove(header::SEC_WEBSOCKET_ACCEPT);
        let mut head = Response::new(());
        *head.headers_mut() = headers;
        send.send_response(head)
            .await
            .std_context("failed to send the response head")?;
        let upgraded = on_upgrade.await.std_context("origin upgrade failed")?;
        let (origin_recv, mut origin_send) = tokio::io::split(TokioIo::new(upgraded));
        let mut origin_recv = StoppableRead::new(origin_recv, stopped);
        let mut recv = TrackedIo::new(ContentReader::new(recv), |d| {
            req_metrics.bytes_to_origin.inc_by(d);
        });
        let mut send = TrackedIo::new(ContentWriter::new(send), |d| {
            req_metrics.bytes_from_origin.inc_by(d);
        });
        let (to_origin, from_origin) = forward_bidi_until_idle(
            idle_timeout,
            &mut recv,
            &mut send,
            &mut origin_recv,
            &mut origin_send,
        )
        .await?;
        debug!(to_origin, from_origin, "upgrade connection finished");
        return Ok(());
    }
    let mut head = Response::new(());
    *head.status_mut() = status;
    *head.headers_mut() = headers;
    send.send_response(head)
        .await
        .std_context("failed to send the response head")?;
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
                req_metrics.bytes_from_origin.inc_by(bytes.len() as u64);
                send.send_data(bytes)
                    .await
                    .std_context("failed to send the response body")?;
            }
        }
        send.finish()
            .await
            .std_context("failed to finish the response")?;
        Ok::<_, AnyError>(total)
    };
    // A quiet origin would hold the body after the downstream stops reading.
    let total = tokio::select! {
        result = forward => result?,
        () = &mut stopped => bail_any!("downstream stopped reading the response"),
    };
    debug!(response_body_len = total, "finish");
    Ok(())
}

/// A downstream's response stream, and whether its error responses carry a `Proxy-Status`.
struct Responder {
    send: ServerSend,
    is_proxy_status_enabled: bool,
}

impl Responder {
    /// Sends a bodiless `status` with the `Proxy-Status` of `error`, then finishes the stream.
    async fn refuse(&mut self, status: StatusCode, error: ProxyErrorType) -> Result<()> {
        let mut response = Response::new(());
        *response.status_mut() = status;
        self.respond_and_finish(response, error).await
    }

    /// Sends a bodiless `response` with the `Proxy-Status` of `error`, then finishes the stream.
    async fn respond_and_finish(
        &mut self,
        mut response: Response<()>,
        error: ProxyErrorType,
    ) -> Result<()> {
        let headers = response.headers_mut();
        if self.is_proxy_status_enabled {
            headers.insert(PROXY_STATUS, error.header_value(UPSTREAM_PROXY_NAME));
        }
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        self.send
            .send_response(response)
            .await
            .std_context("failed to send a response")?;
        self.send
            .finish()
            .await
            .std_context("failed to finish a response")?;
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

/// Receives the next chunk of request content, failing once it stalls for `stall_timeout`.
async fn recv_chunk(
    recv: &mut ServerRecv,
    stall_timeout: Option<Duration>,
) -> io::Result<Option<Bytes>> {
    let chunk = std::future::poll_fn(|cx| recv.poll_chunk(cx));
    let chunk = match stall_timeout {
        Some(timeout) => chunk
            .timeout(timeout)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?,
        None => chunk.await,
    };
    chunk.map_err(io::Error::other)
}

/// Converts the request content on `recv` into a stream of [`Bytes`], starting with `first`.
///
/// A read that stalls for `stall_timeout` fails.
fn recv_to_stream(
    recv: ServerRecv,
    first: Option<Bytes>,
    stall_timeout: Option<Duration>,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    let state = (first, recv, stall_timeout);
    stream::unfold(state, async |(mut first, mut recv, stall_timeout)| {
        let item = match first.take() {
            Some(first) => Ok(first),
            None => recv_chunk(&mut recv, stall_timeout).await.transpose()?,
        };
        Some((item, (None, recv, stall_timeout)))
    })
}
