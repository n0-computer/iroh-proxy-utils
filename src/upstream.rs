use std::{
    io,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header, uri::Scheme,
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
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::{future::FutureExt, sync::CancellationToken, task::TaskTracker};
use tracing::{Instrument, debug, error_span, instrument, warn};

use crate::{
    Authority, HttpResponse,
    parse::{HttpProxyRequestKind, HttpRequest},
    util::{
        HEADER_SECTION_MAX_LENGTH, Prebuffered, TrackedRead, TrackedWrite, finish_or_reset,
        forward_bidi,
    },
};

mod forwarded;
mod metrics;
mod resolver;
pub use forwarded::ForwardedHeaders;
pub use metrics::*;
pub use resolver::*;

const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Time allowed to open a TCP connection to an origin.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time allowed for a request head, and for the response head to an upgrade request.
const HEAD_TIMEOUT: Duration = Duration::from_secs(60);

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

/// Proxy that receives iroh streams and forwards them to origin servers.
///
/// The upstream proxy is the server-side component that accepts connections from
/// downstream proxies over iroh and forwards requests to actual TCP origin servers.
///
/// # Protocol Support
///
/// - **CONNECT tunnels**: Establishes TCP connections to the requested authority
///   and bidirectionally forwards data.
/// - **Absolute-form requests**: Forwards HTTP requests to origin servers using
///   reqwest, with hop-by-hop header filtering per RFC 9110.
///
/// # Resolution
///
/// All requests pass through an [`OriginResolver`] before processing. Rejected
/// requests receive the status of their [`Rejection`]. Forwarded headers such
/// as `X-Forwarded-For` follow [`ForwardedHeaders`], set with
/// [`Self::with_forwarded_headers`].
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
    http_client: reqwest::Client,
    metrics: Arc<UpstreamMetrics>,
    forwarded_headers: Arc<ForwardedHeaders>,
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
            // Redirects are the client's to follow, so they are passed on.
            http_client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(CONNECT_TIMEOUT)
                // Proxy settings from the environment would send the traffic
                // of remote endpoints, cookies included, to that proxy.
                .no_proxy()
                .build()
                .anyerr()?,
            metrics: Default::default(),
            forwarded_headers: Default::default(),
        })
    }

    /// Sets the handling of forwarded headers, [`ForwardedHeaders::Replace`] by default.
    pub fn with_forwarded_headers(mut self, policy: ForwardedHeaders) -> Self {
        self.forwarded_headers = Arc::new(policy);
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
            let (send, recv) = match connection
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
            self.tasks.spawn(
                // We don't actually shutdown the stream task. If it didn't end by the time we stop waiting at shutdown,
                // the connection will be closed, which causes the task to finish.
                async move {
                    if let Err(err) = Self::handle_remote_streams(
                        auth,
                        remote_id,
                        send,
                        recv,
                        http_client,
                        metrics,
                        &forwarded_headers,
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
        mut downstream_send: SendStream,
        downstream_recv: RecvStream,
        http_client: reqwest::Client,
        metrics: Arc<UpstreamMetrics>,
        forwarded_headers: &ForwardedHeaders,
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
                    respond_and_finish(&mut downstream_send, response).await?;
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
            return respond_and_finish(&mut downstream_send, response).await;
        }

        let requested = req.kind.authority()?;
        let scheme = match &req.kind {
            HttpProxyRequestKind::Absolute { target, .. } => target.scheme().cloned(),
            HttpProxyRequestKind::Tunnel { .. } => None,
        }
        .unwrap_or(Scheme::HTTP);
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
                return respond_and_finish(&mut downstream_send, response).await;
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
                    HttpResponse::new(StatusCode::INTERNAL_SERVER_ERROR)
                        .no_body()
                        .write(&mut downstream_send, true)
                        .await
                        .ok();
                    downstream_send.finish().anyerr()?;
                    metrics.requests_failed.inc();
                    bail_any!("Resolver answered {method} with {status} without a handoff");
                }
                write_bytes_response(&method, response, &mut downstream_send).await?;
                downstream_send.finish().anyerr()?;
                metrics.requests_completed.inc();
                return Ok(());
            }
            Resolution::Forward(origin) => {
                req.set_target_authority(origin.authority().clone())?;
                origin.set_headers(&scheme, &mut req.headers).anyerr()?;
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
                        error_response_and_finish(downstream_send).await?;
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
                // Check if this is an upgrade request we should handle specially
                let upgrade_protocol = req
                    .headers
                    .get(http::header::UPGRADE)
                    .filter(|value| {
                        value.to_str().is_ok_and(|proto| {
                            SUPPORTED_UPGRADE_PROTOCOLS
                                .iter()
                                .any(|p| p.eq_ignore_ascii_case(proto))
                        })
                    })
                    .cloned();

                if let Some(protocol) = upgrade_protocol {
                    debug!(%target, ?protocol, "upgrade request: connecting to origin");
                    let mut headers = req.headers;
                    filter_hop_by_hop_headers(&mut headers);
                    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                    headers.insert(header::UPGRADE, protocol);
                    // Request came in absolute-form over the tunnel; convert to origin-form for the origin.
                    let authority = Authority::from_absolute_uri(&target)?;
                    let origin_form_uri = absolute_target_to_origin_form(&target)?;
                    let request = HttpRequest {
                        version: Version::HTTP_11,
                        headers,
                        uri: origin_form_uri,
                        method,
                    };
                    match Self::handle_upgrade_request(
                        authority,
                        &scheme,
                        &requested,
                        request,
                        downstream_recv,
                        downstream_send,
                        req_metrics.clone(),
                    )
                    .await
                    {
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
                } else {
                    debug!(%target, "origin request: connecting to origin");
                    let body = {
                        let req_metrics = req_metrics.clone();
                        let body = recv_to_stream(downstream_recv);
                        let body = body.inspect(move |res| {
                            if let Ok(bytes) = res {
                                req_metrics.bytes_to_origin.inc_by(bytes.len() as u64);
                            }
                        });
                        reqwest::Body::wrap_stream(body)
                    };

                    // Filter hop-by-hop headers before forwarding to upstream per RFC 9110.
                    let mut headers = req.headers;
                    filter_hop_by_hop_headers(&mut headers);

                    // Forward the request to the upstream server.
                    let mut response = match http_client
                        .request(method, target.to_string())
                        .headers(headers)
                        .body(body)
                        .send()
                        .await
                    {
                        Ok(response) => response,
                        Err(err) => {
                            error_response_and_finish(downstream_send).await?;
                            metrics.requests_failed.inc();
                            req_metrics.requests_failed.inc();
                            return Err(err).anyerr();
                        }
                    };
                    filter_hop_by_hop_headers(response.headers_mut());
                    rewrite_redirect(
                        response.headers_mut(),
                        origin.authority(),
                        &scheme,
                        &requested,
                    );
                    debug!(?response, "received response from origin");
                    let res = forward_reqwest_response(
                        response,
                        &mut downstream_send,
                        req_metrics.clone(),
                    )
                    .await;
                    match res {
                        Ok(total) => {
                            debug!(response_body_len=%total, "finish");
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

    /// Handle HTTP upgrade requests (e.g., WebSocket) by connecting directly to origin.
    ///
    /// This bypasses reqwest since it doesn't support HTTP upgrades. We send the
    /// request manually over TCP, and if we get 101 Switching Protocols, we pipe
    /// the connection bidirectionally. The request URI should be in origin-form
    /// (path + query only); `authority` is used for the TCP connection.
    async fn handle_upgrade_request(
        authority: Authority,
        scheme: &Scheme,
        requested: &Authority,
        request: HttpRequest,
        mut downstream_recv: Prebuffered<RecvStream>,
        mut downstream_send: SendStream,
        req_metrics: Arc<TargetMetrics>,
    ) -> Result<()> {
        // Connect to origin
        let origin = match connect_origin(&authority).await {
            Ok(stream) => stream,
            Err(err) => {
                warn!("Failed to connect to origin for upgrade: {err:#}");
                error_response_and_finish(downstream_send).await?;
                return Err(err).anyerr();
            }
        };
        let (origin_recv, mut origin_send) = origin.into_split();

        let mut downstream_recv = TrackedRead::new(&mut downstream_recv, |d| {
            req_metrics.bytes_to_origin.inc_by(d);
        });
        let mut downstream_send = TrackedWrite::new(&mut downstream_send, |d| {
            req_metrics.bytes_from_origin.inc_by(d);
        });

        // Send the HTTP request to origin
        request.write(&mut origin_send).await?;

        // Read and forward the response from origin (expect 101 Switching Protocols)
        let mut origin_recv = Prebuffered::new(origin_recv, HEADER_SECTION_MAX_LENGTH);
        // Interim responses other than 101 precede the final one (RFC 9110 Section 15.2).
        let final_head = async {
            loop {
                let response = HttpResponse::read(&mut origin_recv).await?;
                if !response.status.is_informational()
                    || response.status == StatusCode::SWITCHING_PROTOCOLS
                {
                    return Ok::<_, n0_error::AnyError>(response);
                }
            }
        };
        let mut response = final_head
            .timeout(HEAD_TIMEOUT)
            .await
            .std_context("Timed out reading the upgrade response head")??;
        debug!(?response, "upgrade response from origin");

        if response.status != StatusCode::SWITCHING_PROTOCOLS {
            // Only a body with a known length is forwarded, others become empty.
            let length = content_length(&mut response.headers)
                .ok()
                .flatten()
                .unwrap_or(0);
            filter_hop_by_hop_headers(&mut response.headers);
            rewrite_redirect(&mut response.headers, &authority, scheme, requested);
            response
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
            response.write(&mut downstream_send, true).await?;
            let copied =
                tokio::io::copy(&mut (&mut origin_recv).take(length), &mut downstream_send).await;
            let result = match copied {
                Ok(copied) if copied < length => {
                    Err(anyerr!("Origin cut off the refused upgrade's body"))
                }
                copied => copied.map(|_| ()).anyerr(),
            };
            return finish_or_reset(downstream_send.into_inner(), result);
        }
        response.write(&mut downstream_send, true).await?;

        // Pipe bidirectionally after successful upgrade
        let (to_origin, from_origin) = forward_bidi(
            &mut downstream_recv,
            &mut downstream_send,
            &mut origin_recv,
            &mut origin_send,
        )
        .await?;
        debug!(to_origin, from_origin, "upgrade connection finished");
        Ok(())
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

async fn forward_reqwest_response(
    response: reqwest::Response,
    send: &mut SendStream,
    req_metrics: Arc<TargetMetrics>,
) -> Result<usize> {
    let mut send = TrackedWrite::new(send, |d| {
        req_metrics.bytes_from_origin.inc_by(d);
    });
    write_response(&response, &mut send).await?;
    let send = send.into_inner();
    let mut body = response.bytes_stream();
    let result = async {
        let mut total = 0;
        while let Some(bytes) = body.next().await {
            let bytes = bytes.anyerr()?;
            total += bytes.len();
            req_metrics.bytes_from_origin.inc_by(bytes.len() as u64);
            send.write_chunk(bytes).await.anyerr()?;
        }
        Ok(total)
    }
    .await;
    finish_or_reset(send, result)
}

async fn error_response_and_finish(mut send: SendStream) -> Result<(), n0_error::AnyError> {
    let response = HttpResponse::with_reason(StatusCode::BAD_GATEWAY, "Origin Is Unreachable");
    respond_and_finish(&mut send, response).await
}

/// Writes `response` without a body and finishes the stream.
async fn respond_and_finish(send: &mut SendStream, response: HttpResponse) -> Result<()> {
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

async fn write_response(
    res: &reqwest::Response,
    send: &mut (impl AsyncWrite + Unpin),
) -> Result<()> {
    let status_line = format!(
        "{:?} {} {}\r\n",
        res.version(),
        res.status().as_u16(),
        // TODO: get reason phrase as returned from upstream.
        res.status().canonical_reason().unwrap_or_default()
    );
    send.write_all(status_line.as_bytes()).await.anyerr()?;

    for (name, value) in res.headers().iter() {
        send.write_all(name.as_str().as_bytes()).await.anyerr()?;
        send.write_all(b": ").await.anyerr()?;
        send.write_all(value.as_bytes()).await.anyerr()?;
        send.write_all(b"\r\n").await.anyerr()?;
    }
    send.write_all(b"\r\n").await.anyerr()?;
    Ok(())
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

/// Converts an absolute-form request target to origin-form (path and optional query only).
/// Per RFC 9110, requests to an origin server use origin-form.
fn absolute_target_to_origin_form(target: &Uri) -> Result<Uri> {
    let path_and_query = target.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    Uri::from_str(path_and_query).std_context("invalid path_and_query")
}

// Converts a [`Prebuffered`] recv stream into a stream of [`Bytes`].
fn recv_to_stream(
    recv: Prebuffered<RecvStream>,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    let (init, recv) = recv.into_parts();
    stream::unfold((Some(init), recv), async |(mut init, mut recv)| {
        let item: io::Result<Bytes> = if let Some(init) = init.take() {
            Ok(init)
        } else {
            match recv.read_chunk(8192).await {
                Err(err) => Err(err.into()),
                Ok(None) => {
                    return None;
                }
                Ok(Some(chunk)) => Ok(chunk),
            }
        };
        Some((item, (None, recv)))
    })
}
