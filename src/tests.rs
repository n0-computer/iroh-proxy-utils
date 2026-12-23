use std::{
    collections::HashMap,
    net::{Ipv6Addr, SocketAddr},
    num::{NonZeroU32, NonZeroUsize},
    str::FromStr,
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};

use http::{StatusCode, Uri, uri::Scheme};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioExecutor;
use iroh::{
    Endpoint, EndpointId,
    address_lookup::MemoryLookup,
    endpoint::{
        BindError, Connection, QuicTransportConfig, RecvStream, SendStream, VarInt, presets,
    },
    protocol::Router,
};
use n0_error::{AnyError, Result, StdResultExt, stack_error};
use n0_future::task::AbortOnDropHandle;
use n0_tracing_test::traced_test;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};
use tokio_util::time::FutureExt;
use tracing::debug;

use crate::{
    ALPN, Authority, Deny, HttpProxyRequest, HttpProxyRequestKind, HttpRequest,
    downstream::{
        ClientAddr, DownstreamMetrics, DownstreamProxy, EndpointAuthority, EndpointResolver,
        HttpProxyOpts, ProxyMode,
        opts::{EndpointResolverChain, StaticForwardProxy, StaticReverseProxy},
    },
    parse::HttpResponse,
    upstream::{
        AcceptAll, DenyAll, ForwardedHeaders, Origin, OriginMetricsMap, OriginResolver, Resolution,
        UpstreamMetrics, UpstreamProxy,
    },
    util::{Prebuffered, SendGuard, forward_bidi},
};

const IROH_DESTINATION_HEADER: &str = "Iroh-Destination";

// -- Test helpers --

async fn bind_endpoint() -> Result<Endpoint, BindError> {
    bind_endpoint_with_transport(QuicTransportConfig::default()).await
}

async fn bind_endpoint_with_transport(
    transport: QuicTransportConfig,
) -> Result<Endpoint, BindError> {
    static ADDRESS_LOOKUP: OnceLock<MemoryLookup> = OnceLock::new();
    let address_lookup = ADDRESS_LOOKUP.get_or_init(MemoryLookup::default);
    let endpoint = Endpoint::builder(presets::Minimal)
        .address_lookup(address_lookup.clone())
        .transport_config(transport)
        .bind()
        .await?;
    address_lookup.add_endpoint_info(endpoint.addr());
    Ok(endpoint)
}

fn reverse_mode(upstream_id: EndpointId, origin_addr: SocketAddr) -> ProxyMode {
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    ProxyMode::Http(HttpProxyOpts::new(StaticReverseProxy::new(destination)))
}

async fn spawn_router(upstream: UpstreamProxy) -> Result<Router> {
    let router = Router::builder(bind_endpoint().await?)
        .accept(ALPN, upstream)
        .spawn();
    Ok(router)
}

/// Spawns an upstream iroh proxy that accepts all requests.
async fn spawn_upstream_proxy() -> Result<(Router, EndpointId)> {
    let (router, id, ..) = spawn_upstream_proxy_with_auth(AcceptAll).await?;
    Ok((router, id))
}

/// Spawns an upstream iroh proxy with a custom origin resolver.
async fn spawn_upstream_proxy_with_auth(
    auth: impl OriginResolver + 'static,
) -> Result<(
    Router,
    EndpointId,
    Arc<UpstreamMetrics>,
    Arc<OriginMetricsMap>,
)> {
    let upstream_proxy = UpstreamProxy::new(auth);
    let metrics = upstream_proxy.metrics().clone();
    let origin_metrics = upstream_proxy.origin_metrics().clone();
    let router = spawn_router(upstream_proxy).await?;
    let endpoint_id = router.endpoint().id();
    debug!(endpoint_id=%endpoint_id.fmt_short(), "spawned upstream proxy");
    Ok((router, endpoint_id, metrics, origin_metrics))
}

/// Spawns a downstream proxy with given mode and returns (addr, endpoint_id, task).
async fn spawn_downstream_proxy(
    mode: ProxyMode,
) -> Result<(SocketAddr, EndpointId, AbortOnDropHandle<Result>)> {
    let (tcp_addr, endpoint_id, _metrics, task) = spawn_downstream_proxy_with_metrics(mode).await?;
    Ok((tcp_addr, endpoint_id, task))
}

async fn spawn_downstream_proxy_with_metrics(
    mode: ProxyMode,
) -> Result<(
    SocketAddr,
    EndpointId,
    Arc<DownstreamMetrics>,
    AbortOnDropHandle<Result>,
)> {
    let endpoint = bind_endpoint().await?;
    let endpoint_id = endpoint.id();
    let proxy = DownstreamProxy::new(endpoint);
    let metrics = proxy.metrics().clone();
    let listener = TcpListener::bind("localhost:0").await?;
    let tcp_addr = listener.local_addr()?;
    debug!(endpoint_id=%endpoint_id.fmt_short(), %tcp_addr, "spawned downstream proxy");
    let task = tokio::spawn(async move { proxy.forward_tcp_listener(listener, mode).await });
    Ok((tcp_addr, endpoint_id, metrics, AbortOnDropHandle::new(task)))
}

/// Spawns a simple HTTP origin server that echoes back "{label} {method} {path}".
async fn spawn_origin_server(label: &'static str) -> Result<(SocketAddr, AbortOnDropHandle<()>)> {
    let listener = TcpListener::bind("localhost:0").await?;
    let tcp_addr = listener.local_addr()?;
    debug!(%label, %tcp_addr, "spawned origin server");
    let task = tokio::spawn(async move { origin_server::run(listener, label).await });
    Ok((tcp_addr, AbortOnDropHandle::new(task)))
}

/// Spawns a simple HTTP origin server that echoes back "{label} {method} {path}: {body}".
async fn spawn_origin_server_echo_body(
    label: &'static str,
) -> Result<(SocketAddr, AbortOnDropHandle<()>)> {
    let listener = TcpListener::bind("localhost:0").await?;
    let tcp_addr = listener.local_addr()?;
    debug!(%label, %tcp_addr, "spawned origin server");
    let task = tokio::spawn(async move { origin_server::run_echo_body(listener, label).await });
    Ok((tcp_addr, AbortOnDropHandle::new(task)))
}

/// Spawns an origin answering its first request with `response(addr, request)`, then keeping the connection for `linger`.
async fn spawn_canned_origin(
    response: impl FnOnce(SocketAddr, &str) -> String + Send + 'static,
    linger: Duration,
) -> Result<(SocketAddr, AbortOnDropHandle<()>)> {
    let listener = TcpListener::bind("localhost:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let response = response(addr, &String::from_utf8_lossy(&buf[..n]));
        stream.write_all(response.as_bytes()).await.unwrap();
        tokio::time::sleep(linger).await;
    });
    Ok((addr, AbortOnDropHandle::new(task)))
}

/// Spawns a simple TCP echo server.
async fn spawn_echo_server() -> Result<(SocketAddr, AbortOnDropHandle<()>)> {
    let listener = TcpListener::bind("localhost:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    Ok((addr, AbortOnDropHandle::new(task)))
}

/// Spawns an HTTP server with WebSocket support on /ws endpoint.
async fn spawn_websocket_origin(
    label: &'static str,
) -> Result<(SocketAddr, AbortOnDropHandle<()>)> {
    let listener = TcpListener::bind("localhost:0").await?;
    let tcp_addr = listener.local_addr()?;
    debug!(%label, %tcp_addr, "spawned websocket origin server");
    let task =
        tokio::spawn(async move { origin_server::run_with_websocket(listener, label).await });
    Ok((tcp_addr, AbortOnDropHandle::new(task)))
}

#[stack_error(derive, from_sources)]
enum ConnectError {
    Io(#[error(source)] std::io::Error),
    ReadResponse(#[error(source)] AnyError),
    Status(StatusCode),
}

async fn create_http_connect_tunnel(
    proxy_addr: SocketAddr,
    origin_addr: impl std::fmt::Display,
    destination_header: Option<EndpointId>,
) -> Result<tokio::io::Join<impl AsyncRead + Unpin, impl AsyncWrite + Unpin>, ConnectError> {
    let stream = TcpStream::connect(proxy_addr).await?;
    let (recv, mut send) = stream.into_split();
    let request = {
        let mut request = format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n");
        if let Some(destination) = destination_header {
            request.push_str(&format!("{IROH_DESTINATION_HEADER}: {destination}\r\n"));
        }
        request.push_str("\r\n");
        request
    };
    send.write_all(request.as_bytes()).await?;
    let mut recv = Prebuffered::new(recv, 8192);
    let proxy_response = HttpResponse::read(&mut recv).await?;
    if proxy_response.status != StatusCode::OK {
        Err(ConnectError::Status(proxy_response.status))
    } else {
        Ok(tokio::io::join(recv, send))
    }
}

/// Reads HTTP response and returns (status_code, body).
async fn read_http_response(
    stream: &mut (impl AsyncRead + Unpin + Send),
) -> Result<(u16, Vec<u8>)> {
    let mut prebuf = Prebuffered::new(stream, 8192);
    let response = HttpResponse::read(&mut prebuf)
        .timeout(Duration::from_secs(3))
        .await
        .anyerr()??;
    debug!("RESPONSE {:?}", response);

    // Read body based on Content-Length if present
    let content_length = response
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        prebuf
            .read_exact(&mut body)
            .timeout(Duration::from_secs(3))
            .await
            .anyerr()??;
    }
    Ok((response.status.as_u16(), body))
}

fn proxied_client(proxy_addr: SocketAddr) -> Result<reqwest::Client> {
    let proxy = reqwest::Proxy::http(format!("http://{proxy_addr}")).anyerr()?;
    reqwest::Client::builder().proxy(proxy).build().anyerr()
}

/// Opens an HTTP/2 connection to `addr`, driven until the returned task drops.
async fn h2_handshake<B>(
    addr: SocketAddr,
) -> Result<(
    hyper::client::conn::http2::SendRequest<B>,
    AbortOnDropHandle<hyper::Result<()>>,
)>
where
    B: hyper::body::Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = hyper_util::rt::TokioIo::new(TcpStream::connect(addr).await?);
    let (sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .anyerr()?;
    Ok((sender, AbortOnDropHandle::new(tokio::spawn(conn))))
}

fn websocket_request(uri: &str, host: SocketAddr) -> Result<http::Request<Empty<bytes::Bytes>>> {
    http::Request::get(uri)
        .header("Host", host.to_string())
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header(
            "Sec-WebSocket-Key",
            fastwebsockets::handshake::generate_key(),
        )
        .header("Sec-WebSocket-Version", "13")
        .body(Empty::new())
        .anyerr()
}

// -- Test resolvers --

/// Extracts the endpoint id from Iroh-Destination header.
struct HeaderResolver;

impl EndpointResolver for HeaderResolver {
    async fn resolve(
        &self,
        client_addr: ClientAddr,
        req: &mut HttpRequest,
    ) -> Result<EndpointId, Deny> {
        let header = req
            .headers
            .get(IROH_DESTINATION_HEADER)
            .ok_or_else(|| Deny::bad_request("missing iroh-destination header"))?;
        let header_str = header
            .to_str()
            .std_context("invalid iroh-destination header")
            .map_err(Deny::bad_request)?;
        let destination = EndpointId::from_str(header_str).map_err(Deny::bad_request);
        req.append_forwarded_for_if_tcp(client_addr)?;
        destination
    }
}

/// Routes based on subdomain in Host header.
struct SubdomainRouter {
    routes: HashMap<String, EndpointAuthority>,
}

impl EndpointResolver for SubdomainRouter {
    async fn resolve(
        &self,
        _client_addr: ClientAddr,
        req: &mut HttpRequest,
    ) -> Result<EndpointId, Deny> {
        let host = req
            .header_str(http::header::HOST)
            .ok_or_else(|| Deny::bad_request("missing host header"))?;
        let subdomain = host
            .split('.')
            .next()
            .ok_or_else(|| Deny::bad_request("invalid host header"))?;
        let destination = self
            .routes
            .get(subdomain)
            .cloned()
            .ok_or_else(|| Deny::new(StatusCode::NOT_FOUND, "unknown subdomain"))?;
        req.set_absolute_target(Scheme::HTTP, destination.authority)
            .map_err(|err| Deny::new(StatusCode::INTERNAL_SERVER_ERROR, err))?;
        Ok(destination.endpoint_id)
    }
}

/// Origin resolver that allows only specific endpoint IDs.
struct AllowEndpoints(Vec<EndpointId>);

impl OriginResolver for AllowEndpoints {
    async fn resolve(
        &self,
        remote_id: EndpointId,
        req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        if self.0.contains(&remote_id) {
            Ok(Origin::new(req.authority().clone()).into())
        } else {
            Err(Deny::forbidden("endpoint not allowed"))
        }
    }
}

/// Origin resolver that allows only specific target authorities.
struct AllowAuthorities(Vec<String>);

impl OriginResolver for AllowAuthorities {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        let authority = req.authority();
        let allowed = self.0.contains(&authority.to_string());
        debug!(?allowed, %authority, list=?self.0, "AllowAuthorities::resolve");
        if allowed {
            Ok(Origin::new(authority.clone()).into())
        } else {
            Err(Deny::forbidden("authority not allowed"))
        }
    }
}

/// Origin resolver that sends every request to one origin.
struct Remap(Origin);

impl OriginResolver for Remap {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        _req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        Ok(self.0.clone().into())
    }
}

/// Origin resolver that forwards every request to its target after a delay.
struct AcceptLater(Duration);

impl OriginResolver for AcceptLater {
    async fn resolve(
        &self,
        remote_id: EndpointId,
        req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        tokio::time::sleep(self.0).await;
        AcceptAll.resolve(remote_id, req).await
    }
}

/// Origin resolver that answers every request with an empty 200 OK.
struct RespondDirectly;

impl OriginResolver for RespondDirectly {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        _req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        Ok(Resolution::Respond(
            http::Response::new(bytes::Bytes::new()),
        ))
    }
}

/// Origin resolver that answers with the sorted names of the request's headers.
struct EchoHeaders;

impl OriginResolver for EchoHeaders {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        let mut names: Vec<_> = req.headers.keys().map(|name| name.as_str()).collect();
        names.sort();
        let body = bytes::Bytes::from(names.join(","));
        Ok(Resolution::Respond(http::Response::new(body)))
    }
}

/// Origin resolver that never resolves, holding a strong count of its `Weak` meanwhile.
struct Stall(Weak<()>);

impl OriginResolver for Stall {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        _req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        let _held = self.0.upgrade();
        std::future::pending().await
    }
}

/// Origin resolver that rejects every request as malformed.
struct RejectAsBadRequest;

impl OriginResolver for RejectAsBadRequest {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        _req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        Err(Deny::bad_request("rejected as malformed"))
    }
}

/// Origin resolver that rejects every request with `status`.
struct DenyWith(StatusCode);

impl OriginResolver for DenyWith {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        _req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        Err(Deny::new(self.0, "denied"))
    }
}

/// Origin resolver that answers every request with `status` and a body framed wrong.
struct RespondWith(StatusCode);

impl OriginResolver for RespondWith {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        _req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        let response = http::Response::builder()
            .status(self.0)
            .header(http::header::CONTENT_LENGTH, "99")
            .header(http::header::TRANSFER_ENCODING, "chunked")
            .header(http::header::CONNECTION, "x-hop")
            .header("x-hop", "1")
            .header("x-kept", "1")
            .body(bytes::Bytes::from_static(b"denied"))
            .map_err(|_| Deny::bad_request("invalid response"))?;
        Ok(Resolution::Respond(response))
    }
}

/// Origin resolver that answers every request with its target as the body.
struct RespondWithTarget;

impl OriginResolver for RespondWithTarget {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        req: &HttpProxyRequest,
    ) -> Result<Resolution, Deny> {
        let target = match req.kind() {
            HttpProxyRequestKind::Tunnel { authority } => authority.to_string(),
            HttpProxyRequestKind::Absolute { uri, .. } => uri.to_string(),
        };
        let response = http::Response::new(bytes::Bytes::from(target));
        Ok(Resolution::Respond(response))
    }
}

/// Endpoint resolver that adds `x-missed` and passes every request on.
struct TagAndMiss;

impl EndpointResolver for TagAndMiss {
    async fn resolve(
        &self,
        _client_addr: ClientAddr,
        req: &mut HttpRequest,
    ) -> Result<EndpointId, Deny> {
        req.headers
            .insert("x-missed", http::HeaderValue::from_static("1"));
        Err(Deny::no_match("never routes"))
    }
}

/// Endpoint resolver that routes every request to its destination.
struct RouteTo(EndpointAuthority);

impl EndpointResolver for RouteTo {
    async fn resolve(
        &self,
        _client_addr: ClientAddr,
        req: &mut HttpRequest,
    ) -> Result<EndpointId, Deny> {
        req.set_absolute_target(Scheme::HTTP, self.0.authority.clone())?;
        Ok(self.0.endpoint_id)
    }
}

// -- Tests --

/// TCP mode: downstream proxy tunnels raw TCP to a fixed upstream destination.
#[tokio::test]
#[traced_test]
async fn test_tcp_mode() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (echo_addr, _echo_task) = spawn_echo_server().await?;

    let destination = EndpointAuthority::new(upstream_id, Authority::from(echo_addr));
    let mode = ProxyMode::Tcp(destination);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Connect and send data through the tunnel
    let mut stream = TcpStream::connect(proxy_addr).await?;
    stream.write_all(b"hello tcp").await?;
    stream.shutdown().await?;

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    assert_eq!(buf, b"hello tcp");

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// HTTP forward proxy with absolute-form requests (e.g. GET http://host/path).
#[tokio::test]
#[traced_test]
async fn test_http_forward_absolute_form() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Use reqwest with proxy - it uses absolute-form for HTTP
    let client = proxied_client(proxy_addr)?;
    let res = client
        .get(format!("http://{origin_addr}/test/path"))
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["via"], "HTTP/1.1 iroh-proxy");
    let text = res.text().await.anyerr()?;
    assert_eq!(text, "origin GET /test/path");

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_trace_echoes_the_request_as_the_client_sent_it() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let (proxy_addr, _, _proxy_task) =
        spawn_downstream_proxy(reverse_mode(upstream_id, origin_addr)).await?;
    let mut stream = TcpStream::connect(proxy_addr).await?;
    stream
        .write_all(
            b"TRACE /path HTTP/1.1\r\nHost: localhost\r\nMax-Forwards: 0\r\n\
              Connection: close\r\n\r\n",
        )
        .await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);
    let echo = String::from_utf8_lossy(&body);
    assert!(echo.starts_with("TRACE /path HTTP/1.1\r\n"), "{echo}");
    assert!(!echo.contains(&origin_addr.to_string()), "{echo}");
    assert!(!echo.contains("x-forwarded-host"), "{echo}");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_proxies_answer_trace_and_options_at_max_forwards_zero() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_headers(listener)));
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    let client = proxied_client(proxy_addr)?;
    let url = format!("http://{origin_addr}/");
    let send = |method, max_forwards: &'static str| {
        client
            .request(method, &url)
            .header("max-forwards", max_forwards)
            .header("authorization", "secret")
            .send()
    };

    let res = send(http::Method::OPTIONS, "0").await.anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!res.headers().contains_key("via"));
    assert_eq!(res.text().await.anyerr()?, "");
    let res = send(http::Method::OPTIONS, "1").await.anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["via"], "HTTP/1.1 iroh-proxy");
    assert_eq!(res.text().await.anyerr()?, "");
    let res = send(http::Method::OPTIONS, "5").await.anyerr()?;
    assert!(res.text().await.anyerr()?.contains("max-forwards: 3\n"));

    let res = send(http::Method::TRACE, "0").await.anyerr()?;
    assert_eq!(res.headers()["content-type"], "message/http");
    let echo = res.text().await.anyerr()?;
    assert!(echo.starts_with(&format!("TRACE {url} HTTP/1.1\r\n")));
    assert!(echo.contains("max-forwards: 0\r\n"));
    assert!(!echo.contains("secret"));

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// An upstream answering every stream with a fixed response.
#[derive(Debug, Clone)]
struct CannedUpstream(&'static str);

impl iroh::protocol::ProtocolHandler for CannedUpstream {
    async fn accept(&self, connection: Connection) -> Result<(), iroh::protocol::AcceptError> {
        while let Ok((mut send, recv)) = connection.accept_bi().await {
            let mut recv = Prebuffered::new(recv, 8192);
            HttpRequest::peek(&mut recv).await.ok();
            send.write_all(self.0.as_bytes()).await.ok();
            send.finish().ok();
        }
        Ok(())
    }
}

#[tokio::test]
#[traced_test]
async fn test_downstream_drops_hop_by_hop_headers_of_upstream_responses() -> Result {
    let response = "HTTP/1.1 200 OK\r\nConnection: x-hop\r\nX-Hop: 1\r\n\
                    Keep-Alive: timeout=5\r\nProxy-Authenticate: Basic\r\n\
                    X-End: 1\r\nContent-Length: 2\r\n\r\nok";
    let router = Router::builder(bind_endpoint().await?)
        .accept(ALPN, CannedUpstream(response))
        .spawn();
    let forward = StaticForwardProxy::new(router.endpoint().id());
    let mode = ProxyMode::Http(HttpProxyOpts::new(forward));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let client = proxied_client(proxy_addr)?;
    let res = client.get("http://site.example/").send().await.anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["x-end"], "1");
    for name in ["x-hop", "keep-alive", "proxy-authenticate"] {
        assert!(!res.headers().contains_key(name), "{name}");
    }
    assert_eq!(res.text().await.anyerr()?, "ok");

    router.shutdown().await.anyerr()?;
    Ok(())
}

/// HTTP forward proxy with CONNECT method for tunneling.
#[tokio::test]
#[traced_test]
async fn test_http_forward_connect() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, origin_task) = spawn_origin_server("origin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, proxy_task) = spawn_downstream_proxy(mode).await?;

    let mut stream = create_http_connect_tunnel(proxy_addr, origin_addr, None).await?;

    // Now send HTTP request through the tunnel
    stream
        .write_all(b"GET /tunnel/test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"origin GET /tunnel/test");
    proxy_task.abort();
    upstream_router.shutdown().await.anyerr()?;
    origin_task.abort();
    Ok(())
}

/// HTTP reverse proxy with origin-form requests (e.g. GET /path).
#[tokio::test]
#[traced_test]
async fn test_http_reverse_simple() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, proxy_task) = spawn_downstream_proxy(mode).await?;

    // Direct request to reverse proxy (no proxy config - sends origin-form)
    let client = reqwest::Client::new();
    let res = client
        .get(format!("http://{proxy_addr}/reverse/path"))
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!res.headers().contains_key("via"));
    let text = res.text().await.anyerr()?;
    assert_eq!(text, "origin GET /reverse/path");

    drop(proxy_task);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_http_reverse_refuses_foreign_hosts_and_origins() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let cases = [
        ("Host: attacker.example:1234\r\n".to_owned(), 421),
        (
            format!("Host: {proxy_addr}\r\nOrigin: http://attacker.example\r\n"),
            403,
        ),
        (format!("Host: {proxy_addr}\r\nOrigin: null\r\n"), 403),
        (
            format!("Host: {proxy_addr}\r\nOrigin: http://{proxy_addr}\r\n"),
            200,
        ),
        (
            "Host: app.localhost:1234\r\nOrigin: http://localhost:3000\r\n".to_owned(),
            200,
        ),
    ];
    for (headers, expected) in cases {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!("GET / HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let (status, _body) = read_http_response(&mut stream).await?;
        assert_eq!(status, expected, "{headers}");
    }

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_http_reverse_accepts_allowed_hosts() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let resolver = StaticReverseProxy::new(destination.clone());
    let mode = ProxyMode::Http(HttpProxyOpts::new(resolver));
    let (default_addr, _, _default_task) = spawn_downstream_proxy(mode).await?;
    let resolver = StaticReverseProxy::new(destination).with_allowed_hosts(["NAS.local", "proxy"]);
    let mode = ProxyMode::Http(HttpProxyOpts::new(resolver));
    let (allowed_addr, _, _allowed_task) = spawn_downstream_proxy(mode).await?;

    let cases = [
        (default_addr, "Host: nas.local:8080\r\n", 421),
        (
            default_addr,
            "Host: localhost\r\nOrigin: http://nas.local:8080\r\n",
            403,
        ),
        (allowed_addr, "Host: nas.local:8080\r\n", 200),
        (allowed_addr, "Host: NAS.LOCAL.\r\n", 200),
        (
            allowed_addr,
            "Host: proxy:8080\r\nOrigin: http://proxy:8080\r\n",
            200,
        ),
        (
            allowed_addr,
            "Host: localhost\r\nOrigin: http://nas.local:8080\r\n",
            200,
        ),
        (allowed_addr, "Host: other.local\r\n", 421),
        (
            allowed_addr,
            "Host: nas.local\r\nOrigin: http://attacker.example\r\n",
            403,
        ),
        (allowed_addr, "Host: nas.local\r\nOrigin: null\r\n", 403),
    ];
    for (proxy_addr, headers, expected) in cases {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!("GET / HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let (status, _body) = read_http_response(&mut stream).await?;
        assert_eq!(status, expected, "{headers}");
    }

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_http_reverse_refuses_ambiguous_hosts_and_origins() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let cases = [
        ("1.1", String::new(), 400),
        ("1.0", String::new(), 400),
        ("1.1", "Host: localhost:abc\r\n".to_owned(), 400),
        ("1.1", "Host: user@localhost\r\n".to_owned(), 400),
        ("1.1", "Host: \r\n".to_owned(), 400),
        (
            "1.1",
            "Host: localhost\r\nHost: localhost\r\n".to_owned(),
            400,
        ),
        (
            "1.1",
            "Host: localhost\r\nHost: attacker.example\r\n".to_owned(),
            400,
        ),
        (
            "1.1",
            "Host: localhost\r\nConnection: host\r\n".to_owned(),
            400,
        ),
        (
            "1.1",
            format!(
                "Host: {proxy_addr}\r\nOrigin: http://attacker.example\r\nConnection: origin\r\n"
            ),
            400,
        ),
        (
            "1.1",
            format!(
                "Host: {proxy_addr}\r\nOrigin: http://localhost\r\nOrigin: http://attacker.example\r\n"
            ),
            403,
        ),
        ("1.0", "Host: localhost\r\n".to_owned(), 200),
    ];
    for (version, headers, expected) in cases {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!("GET / HTTP/{version}\r\n{headers}Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let (status, _body) = read_http_response(&mut stream).await?;
        assert_eq!(status, expected, "{request}");
    }

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_http_reverse_checks_the_h2_authority() -> Result {
    use bytes::Bytes;
    use hyper::Request;

    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_headers(listener)));
    let upstream =
        UpstreamProxy::new(AcceptAll).with_forwarded_headers(ForwardedHeaders::PassThrough);
    let router = spawn_router(upstream).await?;
    let mode = reverse_mode(router.endpoint().id(), origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    let (mut sender, _conn_task) = h2_handshake(proxy_addr).await?;

    let authority = format!("localhost:{}", proxy_addr.port());
    let upper = authority.to_ascii_uppercase();
    for (host, expected) in [
        (None, StatusCode::OK),
        (Some(upper.as_str()), StatusCode::OK),
        (Some("attacker.example"), StatusCode::BAD_REQUEST),
        (Some("localhost:1"), StatusCode::BAD_REQUEST),
    ] {
        let mut request = Request::get(format!("http://{authority}/"));
        if let Some(host) = host {
            request = request.header(http::header::HOST, host);
        }
        let request = request.body(Empty::<Bytes>::new()).anyerr()?;
        let response = sender.send_request(request).await.anyerr()?;
        assert_eq!(response.status(), expected, "{host:?}");
        if expected == StatusCode::OK {
            let body = response.into_body().collect().await.anyerr()?.to_bytes();
            let expected = format!("x-forwarded-host: {authority}\n");
            assert!(
                String::from_utf8_lossy(&body).contains(&expected),
                "{host:?}"
            );
        }
    }

    router.shutdown().await.anyerr()?;
    Ok(())
}

/// HTTP forward proxy with dynamic routing via Iroh-Destination header.
#[tokio::test]
#[traced_test]
async fn test_http_forward_absolute_dynamic() -> Result {
    // Two upstreams with differently labeled origins
    let (upstream1_router, upstream1_id) = spawn_upstream_proxy().await?;
    let (origin1_addr, _origin1_task) = spawn_origin_server("alpha").await?;

    let (upstream2_router, upstream2_id) = spawn_upstream_proxy().await?;
    let (origin2_addr, _origin2_task) = spawn_origin_server("beta").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(HeaderResolver));
    let (proxy_addr, _, proxy_task) = spawn_downstream_proxy(mode).await?;

    // Request routed to upstream1 -> origin1 (alpha)
    let mut stream1 = TcpStream::connect(proxy_addr).await?;
    let req1 = format!(
        "GET http://{origin1_addr}/path1 HTTP/1.1\r\n\
             Host: {origin1_addr}\r\n\
             {IROH_DESTINATION_HEADER}: {upstream1_id}\r\n\
             Connection: close\r\n\r\n"
    );
    stream1.write_all(req1.as_bytes()).await?;
    let (status1, body1) = read_http_response(&mut stream1).await?;
    assert_eq!(status1, 200);
    assert_eq!(body1, b"alpha GET /path1");

    // Request routed to upstream2 -> origin2 (beta)
    let mut stream2 = TcpStream::connect(proxy_addr).await?;
    let req2 = format!(
        "GET http://{origin2_addr}/path2 HTTP/1.1\r\n\
             Host: {origin2_addr}\r\n\
             {IROH_DESTINATION_HEADER}: {upstream2_id}\r\n\
             Connection: close\r\n\r\n"
    );
    stream2.write_all(req2.as_bytes()).await?;
    let (status2, body2) = read_http_response(&mut stream2).await?;
    assert_eq!(status2, 200);
    assert_eq!(body2, b"beta GET /path2");

    drop(proxy_task);
    upstream1_router.shutdown().await.anyerr()?;
    upstream2_router.shutdown().await.anyerr()?;
    Ok(())
}

/// HTTP reverse proxy with dynamic subdomain-based routing.
/// Note: Uses manual TCP to control Host header precisely (reqwest may override it).
#[tokio::test]
#[traced_test]
async fn test_http_reverse_dynamic() -> Result {
    // Two separate upstream proxies with labeled origin servers
    let (upstream1_router, upstream1_id) = spawn_upstream_proxy().await?;
    let (origin1_addr, _origin1_task) = spawn_origin_server("server1").await?;

    let (upstream2_router, upstream2_id) = spawn_upstream_proxy().await?;
    let (origin2_addr, _origin2_task) = spawn_origin_server("server2").await?;

    let mut routes = HashMap::new();
    routes.insert(
        "proxy1".to_string(),
        EndpointAuthority::new(upstream1_id, Authority::from(origin1_addr)),
    );
    routes.insert(
        "proxy2".to_string(),
        EndpointAuthority::new(upstream2_id, Authority::from(origin2_addr)),
    );

    let mode = ProxyMode::Http(HttpProxyOpts::new(SubdomainRouter { routes }));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Request with Host: proxy1.example.com -> should hit server1
    let mut stream1 = TcpStream::connect(proxy_addr).await?;
    stream1
        .write_all(b"GET /path HTTP/1.1\r\nHost: proxy1.example.com\r\nConnection: close\r\n\r\n")
        .await?;
    let (status1, body1) = read_http_response(&mut stream1).await?;
    assert_eq!(status1, 200);
    assert_eq!(body1, b"server1 GET /path");

    // Request with Host: proxy2.example.com -> should hit server2
    let mut stream2 = TcpStream::connect(proxy_addr).await?;
    stream2
        .write_all(b"GET /path HTTP/1.1\r\nHost: proxy2.example.com\r\nConnection: close\r\n\r\n")
        .await?;
    let (status2, body2) = read_http_response(&mut stream2).await?;
    assert_eq!(status2, 200);
    assert_eq!(body2, b"server2 GET /path");

    upstream1_router.shutdown().await.anyerr()?;
    upstream2_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Upstream proxy auth by endpoint ID: allows authorized, rejects unauthorized.
#[tokio::test]
#[traced_test]
async fn test_upstream_auth_endpoint() -> Result {
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    // First spawn downstream to get its endpoint ID
    let mode_placeholder = ProxyMode::Http(HttpProxyOpts::new(HeaderResolver));
    let (proxy_addr, downstream_id, proxy_task) = spawn_downstream_proxy(mode_placeholder).await?;

    // Upstream that only allows this specific downstream
    let (upstream_router, upstream_id, ..) =
        spawn_upstream_proxy_with_auth(AllowEndpoints(vec![downstream_id])).await?;

    // Authorized request should succeed
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let req = format!(
        "GET http://{origin_addr}/test HTTP/1.1\r\n\
         Host: {origin_addr}\r\n\
         {IROH_DESTINATION_HEADER}: {upstream_id}\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"origin GET /test");

    // Spawn another downstream (different endpoint ID) - should be rejected
    let (proxy_addr2, _, proxy_task2) = spawn_downstream_proxy(ProxyMode::Http(
        HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)),
    ))
    .await?;

    let mut stream2 = TcpStream::connect(proxy_addr2).await?;
    let req2 = format!(
        "GET http://{origin_addr}/fail HTTP/1.1\r\n\
         Host: {origin_addr}\r\n\
         {IROH_DESTINATION_HEADER}: {upstream_id}\r\n\
         Connection: close\r\n\r\n"
    );
    stream2.write_all(req2.as_bytes()).await?;

    // Should fail (error status or connection closed)
    let (status, body) = read_http_response(&mut stream2).await?;
    assert_eq!(status, 403);
    assert!(body.is_empty());

    drop(proxy_task);
    drop(proxy_task2);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Upstream proxy auth by target authority: allows specific origins, rejects others.
#[tokio::test]
#[traced_test]
async fn test_upstream_auth_authority() -> Result {
    // Two origins - one allowed, one not
    let (allowed_addr, _allowed_task) = spawn_origin_server("allowed").await?;
    let (denied_addr, _denied_task) = spawn_origin_server("denied").await?;

    // Upstream that only allows connections to allowed_addr
    let (upstream_router, upstream_id, ..) =
        spawn_upstream_proxy_with_auth(AllowAuthorities(vec![allowed_addr.to_string()])).await?;

    // Downstream forward proxy using CONNECT
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // CONNECT to allowed origin should succeed
    let mut stream = create_http_connect_tunnel(proxy_addr, allowed_addr, None).await?;
    stream
        .write_all(b"GET /check HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await?;
    let (upstream_status, body) = read_http_response(&mut stream).await?;
    assert_eq!(upstream_status, 200);
    assert_eq!(body, b"allowed GET /check");

    // CONNECT to denied origin should fail
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let connect = format!("CONNECT {denied_addr} HTTP/1.1\r\nHost: {denied_addr}\r\n\r\n");
    stream.write_all(connect.as_bytes()).await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.is_empty());

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

// -- Edge case tests --

#[tokio::test]
#[traced_test]
async fn test_resolver_chain_stops_at_a_denial() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_headers(listener)));
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let resolver = EndpointResolverChain::default()
        .push(TagAndMiss)
        .push(StaticReverseProxy::new(destination.clone()))
        .push(RouteTo(destination));
    let (proxy_addr, _, _proxy_task) =
        spawn_downstream_proxy(ProxyMode::Http(HttpProxyOpts::new(resolver))).await?;
    for (origin, expected) in [("Origin: http://attacker.example\r\n", 403), ("", 200)] {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{origin}\r\n");
        stream.write_all(request.as_bytes()).await?;
        let (status, body) = read_http_response(&mut stream).await?;
        assert_eq!(status, expected, "{origin}");
        assert!(!String::from_utf8_lossy(&body).contains("x-missed"));
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_forwards_upgrade_request_with_body() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let mut stream = TcpStream::connect(proxy_addr).await?;
    let request = format!(
        "POST /upload HTTP/1.1\r\nHost: {proxy_addr}\r\nConnection: Upgrade\r\n\
         Upgrade: h2c\r\nContent-Length: 1\r\n\r\nx"
    );
    stream.write_all(request.as_bytes()).await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"origin POST /upload: x");

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_unsupported_upgrades_are_ordinary_requests() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    for upgrade in ["foo", "websocket, foo", "websocket\r\nUpgrade: foo"] {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!(
            "POST http://{origin_addr}/up HTTP/1.1\r\nHost: {origin_addr}\r\n\
             Connection: upgrade\r\nUpgrade: {upgrade}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let (status, body) = read_http_response(&mut stream).await?;
        assert_eq!(status, 200, "{upgrade}");
        assert_eq!(body, b"origin POST /up: ", "{upgrade}");
    }
    for upgrade in [
        "Connection: upgrade\r\nUpgrade: websocket\r\n",
        "Upgrade: websocket\r\n",
        "Connection: upgrade\r\nUpgrade: websocket, foo\r\n",
    ] {
        let head = format!(
            "POST http://{origin_addr}/up HTTP/1.1\r\nHost: {origin_addr}\r\n{upgrade}\
             Content-Length: 5\r\n\r\nhello"
        );
        let (response, body) = send_raw_to_upstream(upstream_id, &head).await?;
        assert_eq!(response.status, StatusCode::OK, "{upgrade}");
        assert_eq!(body, b"origin POST /up: hello", "{upgrade}");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// POST request with body is forwarded correctly through absolute-form proxy.
#[tokio::test]
#[traced_test]
async fn test_http_forward_post_with_body() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let client = proxied_client(proxy_addr)?;
    let res = client
        .post(format!("http://{origin_addr}/upload"))
        .body("hello request body")
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    let text = res.text().await.anyerr()?;
    assert_eq!(text, "origin POST /upload: hello request body");

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// POST request with body through reverse proxy.
#[tokio::test]
#[traced_test]
async fn test_http_reverse_post_with_body() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;

    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, proxy_task) = spawn_downstream_proxy(mode).await?;

    let client = reqwest::Client::new();
    let res = client
        .post(format!("http://{proxy_addr}/data"))
        .body("post body content")
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    let text = res.text().await.anyerr()?;
    assert_eq!(text, "origin POST /data: post body content");

    let res = client
        .post(format!("http://{proxy_addr}/data"))
        .body("post body content 2")
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    let text = res.text().await.anyerr()?;
    assert_eq!(text, "origin POST /data: post body content 2");

    drop(proxy_task);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Sends a GET for `/` on `origin_addr` with `extra` headers and returns the status.
async fn get_with_headers(
    proxy_addr: SocketAddr,
    origin_addr: SocketAddr,
    extra: &str,
) -> Result<u16> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let req = format!(
        "GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n{extra}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let (status, _) = read_http_response(&mut stream).await?;
    Ok(status)
}

/// Request heads up to 90 headers and 12 KiB pass, larger ones get 431.
#[tokio::test]
#[traced_test]
async fn test_request_head_limits() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let many: String = (0..90).map(|i| format!("x-h{i}: {i}\r\n")).collect();
    assert_eq!(get_with_headers(proxy_addr, origin_addr, &many).await?, 200);
    let large = format!("cookie: {}\r\n", "a".repeat(12 * 1024));
    assert_eq!(
        get_with_headers(proxy_addr, origin_addr, &large).await?,
        200
    );
    let too_large = format!("cookie: {}\r\n", "a".repeat(20 * 1024));
    assert_eq!(
        get_with_headers(proxy_addr, origin_addr, &too_large).await?,
        431
    );

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
async fn test_request_peek_parses_a_buffered_head() -> Result {
    let head = "GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n";
    for max_len in [8192, head.len()] {
        let mut reader = Prebuffered::new(head.as_bytes(), max_len);
        HttpRequest::peek(&mut reader).await?;
        assert_eq!(HttpRequest::peek(&mut reader).await?.0, head.len());
    }
    Ok(())
}

/// Writes `head` on a new stream to the upstream proxy and returns the response and its body.
async fn send_raw_to_upstream(
    upstream_id: EndpointId,
    head: &str,
) -> Result<(HttpResponse, Vec<u8>)> {
    let endpoint = bind_endpoint().await?;
    let exchange = async {
        let connection = endpoint.connect(upstream_id, ALPN).await.anyerr()?;
        let (mut send, recv) = connection.open_bi().await.anyerr()?;
        send.write_all(head.as_bytes()).await.anyerr()?;
        send.finish().anyerr()?;
        let mut recv = Prebuffered::new(recv, 8192);
        let response = HttpResponse::read(&mut recv).await?;
        let mut body = Vec::new();
        recv.read_to_end(&mut body).await?;
        Ok((response, body))
    };
    let exchanged = exchange.await;
    endpoint.close().await;
    exchanged
}

/// A refused upgrade forwards its body, of any framing, and its mapped `Location`.
#[tokio::test]
#[traced_test]
async fn test_refused_upgrades_forward_their_response() -> Result {
    let site = Authority::new("site.example", 80)?;
    for (body, linger) in [
        ("Content-Length: 6\r\n\r\ndenied", Duration::from_secs(10)),
        (
            "Transfer-Encoding: chunked\r\n\r\n6\r\ndenied\r\n0\r\n\r\n",
            Duration::from_secs(10),
        ),
        ("\r\ndenied", Duration::ZERO),
    ] {
        let (origin_addr, _origin_task) = spawn_canned_origin(
            move |addr, _| {
                format!("HTTP/1.1 403 Forbidden\r\nLocation: http://{addr}/login\r\n{body}")
            },
            linger,
        )
        .await?;
        let origin = Origin::from(origin_addr);
        let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(Remap(origin)).await?;
        let head = format!(
            "GET http://{site}/ws HTTP/1.1\r\nHost: {site}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
        let (response, received) = send_raw_to_upstream(upstream_id, &head)
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()??;
        assert_eq!(response.status, StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers.get(http::header::LOCATION).unwrap(),
            "http://site.example/login"
        );
        assert!(
            !response
                .headers
                .contains_key(http::header::TRANSFER_ENCODING)
        );
        assert_eq!(received, b"denied");
        router.shutdown().await.anyerr()?;
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upgrade_skips_interim_responses() -> Result {
    let (origin_addr, _origin_task) = spawn_canned_origin(
        |_, _| {
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n\
             HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
                .to_owned()
        },
        Duration::ZERO,
    )
    .await?;
    let (router, upstream_id) = spawn_upstream_proxy().await?;
    let head = format!(
        "GET http://{origin_addr}/ws HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    let (response, _) = send_raw_to_upstream(upstream_id, &head)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()??;
    assert_eq!(response.status, StatusCode::SWITCHING_PROTOCOLS);
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_failed_refused_upgrade_body_resets_the_stream() -> Result {
    let (origin_addr, _origin_task) = spawn_canned_origin(
        |_, _| "HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\npartial".to_owned(),
        Duration::ZERO,
    )
    .await?;
    let (router, upstream_id) = spawn_upstream_proxy().await?;
    // The origin closes with most of this head unread, so the kernel resets the connection.
    let filler = "a".repeat(8 * 1024);
    let head = format!(
        "GET http://{origin_addr}/ws HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: upgrade\r\nUpgrade: websocket\r\nCookie: {filler}\r\n\r\n"
    );
    let result = send_raw_to_upstream(upstream_id, &head)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?;
    assert!(result.is_err());
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// The request target reaches the origin byte for byte.
#[tokio::test]
#[traced_test]
async fn test_origin_receives_the_exact_request_target() -> Result {
    let target = "/a/%2e%2e/b/../c/{x}?q='x";
    let (origin_addr, _origin_task) = spawn_canned_origin(
        |_, request| {
            let line = request.lines().next().unwrap_or_default();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{line}",
                line.len()
            )
        },
        Duration::from_secs(10),
    )
    .await?;
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let head = format!("GET http://{origin_addr}{target} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (response, received) = send_raw_to_upstream(upstream_id, &head).await?;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(received, format!("GET {target} HTTP/1.1").as_bytes());
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_refuses_schemes_other_than_http() -> Result {
    let listener = TcpListener::bind("localhost:0").await?;
    let port = listener.local_addr()?.port();
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    for scheme in ["ftp", "ws"] {
        let head =
            format!("GET {scheme}://localhost:{port}/ HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        let (response, _) = send_raw_to_upstream(upstream_id, &head).await?;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{scheme}");
    }
    let accepted = listener.accept().timeout(Duration::from_millis(200)).await;
    assert!(accepted.is_err(), "the origin got a connection");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_request_body_timeout_cuts_stalled_uploads_only() -> Result {
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let proxy =
        UpstreamProxy::new(AcceptAll).with_request_body_timeout(Some(Duration::from_millis(300)));
    let router = spawn_router(proxy).await?;
    let endpoint = bind_endpoint().await?;
    let connection = endpoint
        .connect(router.endpoint().id(), ALPN)
        .await
        .anyerr()?;
    let head = format!(
        "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );

    let (mut send, recv) = connection.open_bi().await.anyerr()?;
    send.write_all(head.as_bytes()).await.anyerr()?;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        send.write_all(b"x").await.anyerr()?;
    }
    send.finish().anyerr()?;
    let mut recv = Prebuffered::new(recv, 8192);
    let response = HttpResponse::read(&mut recv).await?;
    assert_eq!(response.status, StatusCode::OK);
    let mut body = Vec::new();
    recv.read_to_end(&mut body).await?;
    assert_eq!(body, b"origin POST /upload: xxxxx");

    let (mut send, recv) = connection.open_bi().await.anyerr()?;
    send.write_all(head.as_bytes()).await.anyerr()?;
    send.write_all(b"x").await.anyerr()?;
    let mut recv = Prebuffered::new(recv, 8192);
    let response = HttpResponse::read(&mut recv)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()??;
    assert_eq!(response.status, StatusCode::REQUEST_TIMEOUT);
    drop(send);
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// A chunked response drops its `Content-Length`, other transfer codings get 502.
#[tokio::test]
#[traced_test]
async fn test_upstream_checks_origin_transfer_codings() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    for (framing, expected) in [
        (
            "Transfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            StatusCode::OK,
        ),
        (
            "Transfer-Encoding: gzip\r\n\r\nhello",
            StatusCode::BAD_GATEWAY,
        ),
        (
            "Transfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            StatusCode::BAD_GATEWAY,
        ),
        (
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            StatusCode::BAD_GATEWAY,
        ),
    ] {
        let (origin_addr, _origin_task) = spawn_canned_origin(
            move |_, _| format!("HTTP/1.1 200 OK\r\n{framing}"),
            Duration::ZERO,
        )
        .await?;
        let head = format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
        let (response, body) = send_raw_to_upstream(upstream_id, &head).await?;
        assert_eq!(response.status, expected, "{framing}");
        assert_eq!(response.reason(), expected.canonical_reason().unwrap());
        if expected == StatusCode::OK {
            assert!(!response.headers.contains_key(http::header::CONTENT_LENGTH));
            assert_eq!(body, b"hello");
        }
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// A chunked GET request reaches the origin with its body.
#[tokio::test]
#[traced_test]
async fn test_chunked_get_reaches_the_origin_with_its_body() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let head = format!(
        "GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\nTransfer-Encoding: chunked\r\n\r\nhello"
    );
    let (response, body) = send_raw_to_upstream(upstream_id, &head).await?;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(body, b"origin GET /: hello");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_proxies_refuse_request_transfer_codings() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    for (codings, expected) in [
        ("Transfer-Encoding: chunked\r\n", StatusCode::OK),
        (
            "Transfer-Encoding: gzip, chunked\r\n",
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "Transfer-Encoding: chunked, chunked\r\n",
            StatusCode::BAD_REQUEST,
        ),
        (
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let head =
            format!("POST http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n{codings}\r\n");
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!("{head}5\r\nhello\r\n0\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let (status, body) = read_http_response(&mut stream).await?;
        assert_eq!(status, expected.as_u16(), "downstream {codings}");
        let (response, upstream_body) =
            send_raw_to_upstream(upstream_id, &format!("{head}hello")).await?;
        assert_eq!(response.status, expected, "upstream {codings}");
        if expected == StatusCode::OK {
            assert_eq!(body, b"origin POST /: hello");
            assert_eq!(upstream_body, b"origin POST /: hello");
        }
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_logs_leave_out_credentials() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            if stream.read(&mut buf).await.unwrap_or(0) == 0 {
                continue;
            }
            let response = "HTTP/1.1 200 OK\r\nSet-Cookie: id=origin-secret\r\n\
                            Content-Length: 0\r\n\r\n";
            stream.write_all(response.as_bytes()).await.ok();
        }
    }));
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    for request in [
        format!(
            "GET http://{origin_addr}/path?token=query-secret HTTP/1.1\r\nHost: {origin_addr}\r\n\
             Authorization: Bearer header-secret\r\nCookie: id=cookie-secret\r\n\
             Proxy-Authorization: Basic proxy-secret\r\n\r\n"
        ),
        format!(
            "GET http://user:userinfo-secret@{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n"
        ),
    ] {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        stream.write_all(request.as_bytes()).await?;
        read_http_response(&mut stream).await?;
    }
    upstream_router.shutdown().await.anyerr()?;
    let logs = n0_tracing_test::internal::global_buf()
        .lock()
        .expect("poisoned")
        .clone();
    let logs = String::from_utf8_lossy(&logs);
    let proxy_logs: Vec<&str> = logs
        .lines()
        .filter(|line| !line.contains("iroh_proxy_utils::tests"))
        .collect();
    assert!(
        proxy_logs
            .iter()
            .any(|line| line.contains("received response from origin"))
    );
    assert!(
        proxy_logs.iter().all(|line| !line.contains("-secret")),
        "{logs}"
    );
    Ok(())
}

/// Ambiguous `Content-Length` framing gets 400, identical duplicates pass.
#[tokio::test]
#[traced_test]
async fn test_upstream_checks_content_length() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    for (framing, expected) in [
        ("Content-Length: 5\r\n", StatusCode::OK),
        ("Content-Length: 5\r\nContent-Length: 5\r\n", StatusCode::OK),
        ("Content-Length: 5, 5\r\n", StatusCode::OK),
        (
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            StatusCode::BAD_REQUEST,
        ),
        ("Content-Length: +5\r\n", StatusCode::BAD_REQUEST),
        (
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let head = format!(
            "POST http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n{framing}\r\nhello"
        );
        let (response, _) = send_raw_to_upstream(upstream_id, &head).await?;
        assert_eq!(response.status, expected, "{framing}");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[test]
fn test_authority_refuses_invalid_ports() -> Result {
    let from_absolute_uri = |uri: &str| Authority::from_absolute_uri(&Uri::from_str(uri).anyerr()?);
    for uri in ["http://host:abc/", "http://host:65536/", "http://[::1]:1x/"] {
        assert!(from_absolute_uri(uri).is_err(), "{uri}");
    }
    assert!(Authority::from_str("host:65536").is_err());
    for (uri, port) in [
        ("http://host/", 80),
        ("http://host:/", 80),
        ("https://[::1]/", 443),
        ("http://[::1]:8080/", 8080),
        ("http://user:pw@host:81/", 81),
    ] {
        assert_eq!(from_absolute_uri(uri)?.port(), port, "{uri}");
    }
    Ok(())
}

/// Origin-form request to forward-only proxy returns 400.
#[test]
fn test_authority_checks_its_host() -> Result {
    for host in [
        "site example",
        "site\r\nexample",
        "site:80",
        "",
        "[::1",
        "a..b",
        "2130706433",
        "0x7f.1",
        "127.1",
        "127.0.0.01",
        "site.0x1f",
    ] {
        assert!(Authority::new(host, 80).is_err(), "{host:?}");
    }
    for authority in ["a!b:80", "[::1:80"] {
        assert!(Authority::from_str(authority).is_err(), "{authority}");
    }
    for (host, expected) in [
        ("site.example", "site.example"),
        ("1.example", "1.example"),
        ("site.1a", "site.1a"),
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.1.", "127.0.0.1."),
        ("[::1]", "[::1]"),
        ("::1", "[::1]"),
        ("[0::1]", "[::1]"),
        ("[0:0::1]", "[::1]"),
    ] {
        assert_eq!(Authority::new(host, 80)?.host(), expected);
    }
    assert_eq!(Authority::from_str("[::1]:8080")?.host(), "[::1]");
    Ok(())
}

/// Returns the `Proxy-Status` of `response`, if any.
fn proxy_status(response: &HttpResponse) -> Option<&str> {
    response
        .headers
        .get("proxy-status")
        .and_then(|value| value.to_str().ok())
}

async fn send_raw_to_downstream(proxy_addr: SocketAddr, head: &str) -> Result<HttpResponse> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    stream.write_all(head.as_bytes()).await?;
    let response = HttpResponse::read(&mut Prebuffered::new(stream, 8192))
        .timeout(Duration::from_secs(15))
        .await
        .anyerr()??;
    Ok(response)
}

#[tokio::test]
#[traced_test]
async fn test_upstream_answers_with_a_status_and_proxy_status() -> Result {
    let canned = |response: &'static str| {
        spawn_canned_origin(move |_, _| response.to_owned(), Duration::from_secs(10))
    };
    let (silent_addr, _silent_task) = canned("").await?;
    let (forbidden_addr, _forbidden_task) =
        canned("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await?;
    let (unavailable_addr, _unavailable_task) = canned(concat!(
        "HTTP/1.1 503 Service Unavailable\r\n",
        "Proxy-Status: origin-cache; error=connection_refused\r\n",
        "Content-Length: 0\r\n\r\n",
    ))
    .await?;
    let (closed_addr, _closed_task) =
        spawn_canned_origin(|_, _| String::new(), Duration::ZERO).await?;
    let (garbage_addr, _garbage_task) = canned("NOT HTTP\r\n\r\n").await?;
    let (coded_addr, _coded_task) =
        canned("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n").await?;
    let (switching_addr, _switching_task) = canned(concat!(
        "HTTP/1.1 101 Switching Protocols\r\n",
        "Connection: upgrade\r\nUpgrade: h2c\r\n\r\n",
    ))
    .await?;
    let (plain_addr, _plain_task) = spawn_origin_server("plain").await?;
    let get = |addr: &dyn std::fmt::Display| {
        format!("GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\n\r\n")
    };
    let connect = |addr: &str| format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
    let site = GET_REQUEST.to_owned();
    let tunnel = connect("site.example:443");
    let refused = connect("127.0.0.1:1");
    let refused_get = get(&"127.0.0.1:1");
    let ports = [
        "GET http://127.0.0.1:abc/",
        "GET http://127.0.0.1:65536/",
        "CONNECT 127.0.0.1:65536",
        "CONNECT 127.0.0.1:abc",
    ]
    .map(|target| format!("{target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
    let https = "GET https://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n".to_owned();
    let silent = get(&silent_addr);
    let forbidden = get(&forbidden_addr);
    let unavailable = get(&unavailable_addr);
    let closed = get(&closed_addr);
    let garbage = get(&garbage_addr);
    let coded = get(&coded_addr);
    let upgrade = format!(
        "GET http://{switching_addr}/ HTTP/1.1\r\nHost: {switching_addr}\r\n\
         Connection: upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    let malformed = "NOT VALID HTTP\r\n\r\n".to_owned();
    let accept = || UpstreamProxy::new(AcceptAll);
    let deny = |status| UpstreamProxy::new(DenyWith(StatusCode::from_u16(status).unwrap()));
    let deny_all = || UpstreamProxy::new(DenyAll);
    let quiet_deny_all = deny_all().with_proxy_status(false);
    let quiet_accept = accept().with_proxy_status(false);
    let slow = accept().with_response_head_timeout(Some(Duration::from_millis(100)));
    let plain = UpstreamProxy::new(Remap(Origin::from(plain_addr)));
    let direct = UpstreamProxy::new(RespondDirectly);
    let own = |error| Some(format!("iroh-proxy-upstream; error={error}"));
    let origin_status = Some("origin-cache; error=connection_refused".to_owned());
    let cases = [
        (deny_all(), &site, 403, own("http_request_denied")),
        (quiet_deny_all, &site, 403, None),
        (deny(400), &tunnel, 400, own("http_request_error")),
        (deny(401), &tunnel, 401, own("http_request_denied")),
        (deny(503), &tunnel, 503, own("proxy_internal_error")),
        (deny(200), &tunnel, 500, own("proxy_internal_error")),
        (accept(), &refused, 502, own("connection_refused")),
        (accept(), &refused_get, 502, own("connection_refused")),
        (accept(), &ports[0], 400, own("http_request_error")),
        (accept(), &ports[1], 400, own("http_request_error")),
        (accept(), &ports[2], 400, own("http_request_error")),
        (accept(), &ports[3], 400, own("http_request_error")),
        (accept(), &malformed, 400, own("http_request_error")),
        (accept(), &closed, 502, own("connection_terminated")),
        (accept(), &garbage, 502, own("http_protocol_error")),
        (accept(), &coded, 502, own("http_response_transfer_coding")),
        (accept(), &upgrade, 502, own("http_upgrade_failed")),
        (accept(), &https, 500, own("proxy_configuration_error")),
        (plain, &https, 500, own("proxy_configuration_error")),
        (slow, &silent, 504, own("http_response_timeout")),
        (direct, &site, 200, None),
        (accept(), &forbidden, 403, None),
        (quiet_accept, &unavailable, 503, origin_status),
    ];
    for (i, (proxy, head, status, expected)) in cases.into_iter().enumerate() {
        let router = spawn_router(proxy).await?;
        let (response, _) = send_raw_to_upstream(router.endpoint().id(), head).await?;
        assert_eq!(response.status.as_u16(), status, "case {i}");
        let reason = response.status.canonical_reason();
        assert_eq!(Some(response.reason()), reason, "case {i}");
        assert_eq!(proxy_status(&response), expected.as_deref(), "case {i}");
        router.shutdown().await.anyerr()?;
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_answers_with_a_status_and_proxy_status() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (denying_router, denying_id, ..) = spawn_upstream_proxy_with_auth(DenyAll).await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let forward = || HttpProxyOpts::new(StaticForwardProxy::new(upstream_id));
    let reverse = || HttpProxyOpts::new(StaticReverseProxy::new(destination.clone()));
    let denying = || HttpProxyOpts::new(StaticForwardProxy::new(denying_id));
    let routes = HashMap::new();
    let subdomains = HttpProxyOpts::new(SubdomainRouter { routes });
    let quiet_subdomains = subdomains.clone().with_proxy_status(false);
    let by_header = HttpProxyOpts::new(HeaderResolver);
    let empty_chain = HttpProxyOpts::new(EndpointResolverChain::default());
    let unknown_id = iroh::SecretKey::generate().public();
    let unknown = HttpProxyOpts::new(StaticForwardProxy::new(unknown_id));
    let absolute = format!("GET http://{origin_addr}/path HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let origin_form = "GET /path HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n";
    let refused = "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n";
    let connect = "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let own = |error| Some(format!("iroh-proxy-downstream; error={error}"));
    let up = |error| Some(format!("iroh-proxy-upstream; error={error}"));
    let cases = [
        (forward(), "NOT VALID HTTP\r\n\r\n", 400, None),
        (forward(), origin_form, 400, own("http_request_error")),
        (forward(), refused, 502, up("connection_refused")),
        (reverse(), absolute.as_str(), 400, own("http_request_error")),
        (reverse(), connect, 400, own("http_request_error")),
        (by_header, GET_REQUEST, 400, own("http_request_error")),
        (empty_chain, GET_REQUEST, 500, own("proxy_internal_error")),
        (subdomains, origin_form, 404, own("http_request_denied")),
        (quiet_subdomains, origin_form, 404, None),
        (denying(), GET_REQUEST, 403, up("http_request_denied")),
        (denying().with_proxy_status(false), GET_REQUEST, 403, None),
        (unknown, GET_REQUEST, 502, own("destination_unavailable")),
    ];
    for (i, (opts, head, status, expected)) in cases.into_iter().enumerate() {
        let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(ProxyMode::Http(opts)).await?;
        let response = send_raw_to_downstream(proxy_addr, head).await?;
        assert_eq!(response.status.as_u16(), status, "case {i}");
        assert_eq!(proxy_status(&response), expected.as_deref(), "case {i}");
    }
    upstream_router.shutdown().await.anyerr()?;
    denying_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_answers_503_without_a_free_stream() -> Result {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .build();
    let router = Router::builder(bind_endpoint_with_transport(transport).await?)
        .accept(ALPN, UpstreamProxy::new(AcceptAll))
        .spawn();
    let upstream_id = router.endpoint().id();
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    let _tunnel = create_http_connect_tunnel(proxy_addr, echo_addr, None).await?;
    let head = format!("GET http://{echo_addr}/ HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    let response = send_raw_to_downstream(proxy_addr, &head).await?;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    let retry_after = response.headers.get(http::header::RETRY_AFTER);
    assert_eq!(retry_after.and_then(|value| value.to_str().ok()), Some("1"));
    assert_eq!(
        proxy_status(&response),
        Some("iroh-proxy-downstream; error=connection_limit_reached")
    );
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_raises_streams_per_connection() -> Result {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .build();
    let upstream =
        UpstreamProxy::new(AcceptAll).with_max_streams_per_connection(NonZeroU32::new(2).unwrap());
    let router = Router::builder(bind_endpoint_with_transport(transport).await?)
        .accept(ALPN, upstream)
        .spawn();
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let destination = EndpointAuthority::new(router.endpoint().id(), Authority::from(echo_addr));

    let _first = proxy.open_tunnel(&destination).await?;
    proxy
        .open_tunnel(&destination)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()??;

    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_caps_streams() -> Result {
    let upstream = UpstreamProxy::new(AcceptAll).with_max_streams(NonZeroUsize::new(1));
    let router = spawn_router(upstream).await?;
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let destination = EndpointAuthority::new(router.endpoint().id(), Authority::from(echo_addr));
    let first_proxy = DownstreamProxy::new(bind_endpoint().await?);
    let second_proxy = DownstreamProxy::new(bind_endpoint().await?);

    let first = first_proxy.open_tunnel(&destination).await?;
    let refused = second_proxy.open_tunnel(&destination).await;
    assert_eq!(
        refused.err().and_then(|err| err.response_status()),
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );
    let head = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    let (response, _) = send_raw_to_upstream(router.endpoint().id(), &head).await?;
    assert_eq!(
        proxy_status(&response),
        Some("iroh-proxy-upstream; error=connection_limit_reached")
    );
    drop(first);
    let reopened = async {
        while second_proxy.open_tunnel(&destination).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    reopened.timeout(Duration::from_secs(5)).await.anyerr()?;

    router.shutdown().await.anyerr()?;
    Ok(())
}

/// Writes a CONNECT to `target` on a new stream, and returns the stream and the response status.
async fn raw_connect(
    connection: &Connection,
    target: SocketAddr,
) -> Result<(SendStream, Prebuffered<RecvStream>, StatusCode)> {
    let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let (mut send, recv) = connection.open_bi().await.anyerr()?;
    send.write_all(head.as_bytes()).await.anyerr()?;
    let mut recv = Prebuffered::new(recv, 8192);
    let status = HttpResponse::read(&mut recv).await?.status;
    Ok((send, recv, status))
}

/// Opens a CONNECT tunnel to `target`, retrying for 5 s while the upstream refuses it.
async fn connect_raw_tunnel(
    connection: &Connection,
    target: SocketAddr,
) -> Result<(SendStream, Prebuffered<RecvStream>)> {
    let open = async {
        loop {
            let (send, recv, status) = raw_connect(connection, target).await?;
            if status == StatusCode::OK {
                return Ok((send, recv));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    open.timeout(Duration::from_secs(5)).await.anyerr()?
}

#[tokio::test]
#[traced_test]
async fn test_upstream_drops_responses_the_downstream_stops() -> Result {
    let upstream = UpstreamProxy::new(AcceptAll).with_max_streams(NonZeroUsize::new(1));
    let router = spawn_router(upstream).await?;
    let upstream_id = router.endpoint().id();
    let listener = TcpListener::bind("localhost:0").await?;
    let quiet_addr = listener.local_addr()?;
    let (closed_tx, closed_rx) = oneshot::channel();
    let _quiet_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        assert!(stream.read(&mut buf).await.unwrap() > 0);
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                    Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
        stream.write_all(head.as_bytes()).await.unwrap();
        while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        closed_tx.send(()).ok();
    }));
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let endpoint = bind_endpoint().await?;
    let connection = endpoint.connect(upstream_id, ALPN).await.anyerr()?;
    let (mut send, recv) = connection.open_bi().await.anyerr()?;
    let head = format!("GET http://{quiet_addr}/events HTTP/1.1\r\nHost: {quiet_addr}\r\n\r\n");
    send.write_all(head.as_bytes()).await.anyerr()?;
    send.finish().anyerr()?;
    let mut recv = Prebuffered::new(recv, 8192);
    assert_eq!(HttpResponse::read(&mut recv).await?.status, StatusCode::OK);
    drop(recv);
    closed_rx
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    let head = format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let reused = async {
        loop {
            let (response, _) = send_raw_to_upstream(upstream_id, &head).await?;
            if response.status == StatusCode::OK {
                return Ok::<_, AnyError>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    reused.timeout(Duration::from_secs(5)).await.anyerr()??;
    drop(connection);
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_drops_requests_the_downstream_stops_before_the_head() -> Result {
    let upstream = UpstreamProxy::new(AcceptAll)
        .with_max_streams(NonZeroUsize::new(1))
        .with_response_head_timeout(None);
    let router = spawn_router(upstream).await?;
    let upstream_id = router.endpoint().id();
    let listener = TcpListener::bind("localhost:0").await?;
    let silent_addr = listener.local_addr()?;
    let (received_tx, received_rx) = oneshot::channel();
    let (closed_tx, closed_rx) = oneshot::channel();
    let _silent_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        assert!(stream.read(&mut buf).await.unwrap() > 0);
        received_tx.send(()).ok();
        while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        closed_tx.send(()).ok();
    }));
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let endpoint = bind_endpoint().await?;
    let connection = endpoint.connect(upstream_id, ALPN).await.anyerr()?;
    let (mut send, recv) = connection.open_bi().await.anyerr()?;
    let head = format!("GET http://{silent_addr}/poll HTTP/1.1\r\nHost: {silent_addr}\r\n\r\n");
    send.write_all(head.as_bytes()).await.anyerr()?;
    send.finish().anyerr()?;
    received_rx
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    drop(recv);
    closed_rx
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    let head = format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (response, _) = send_raw_to_upstream(upstream_id, &head).await?;
    assert_eq!(response.status, StatusCode::OK);
    drop(connection);
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_ends_tunnels_the_downstream_stops() -> Result {
    let upstream = UpstreamProxy::new(AcceptAll).with_max_streams(NonZeroUsize::new(1));
    let router = spawn_router(upstream).await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let replying_addr = listener.local_addr()?;
    let _replying_task = AbortOnDropHandle::new(tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            stream.write_all(&request).await.unwrap();
        }
    }));
    let listener = TcpListener::bind("localhost:0").await?;
    let quiet_addr = listener.local_addr()?;
    let _quiet_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    }));
    let endpoint = bind_endpoint().await?;
    let connection = endpoint
        .connect(router.endpoint().id(), ALPN)
        .await
        .anyerr()?;

    let (mut send, mut recv) = connect_raw_tunnel(&connection, replying_addr).await?;
    send.write_all(b"ping").await.anyerr()?;
    send.finish().anyerr()?;
    let mut reply = Vec::new();
    recv.read_to_end(&mut reply).await?;
    assert_eq!(reply, b"ping");

    let quiet = connect_raw_tunnel(&connection, quiet_addr).await?;
    drop(quiet);
    connect_raw_tunnel(&connection, replying_addr).await?;

    drop(connection);
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_shutdown_drops_stuck_streams() -> Result {
    let held = Arc::new(());
    let upstream = UpstreamProxy::new(Stall(Arc::downgrade(&held)));
    let router = spawn_router(upstream).await?;
    let endpoint = bind_endpoint().await?;
    let connection = endpoint
        .connect(router.endpoint().id(), ALPN)
        .await
        .anyerr()?;
    let (mut send, _recv) = connection.open_bi().await.anyerr()?;
    send.write_all(b"GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n")
        .await
        .anyerr()?;
    let stalled = async {
        while Arc::strong_count(&held) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    stalled.timeout(Duration::from_secs(5)).await.anyerr()?;
    router
        .shutdown()
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    assert_eq!(Arc::strong_count(&held), 1);
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_drops_resolvers_of_closed_connections() -> Result {
    let held = Arc::new(());
    let upstream = UpstreamProxy::new(Stall(Arc::downgrade(&held)));
    let router = spawn_router(upstream).await?;
    let endpoint = bind_endpoint().await?;
    let connection = endpoint
        .connect(router.endpoint().id(), ALPN)
        .await
        .anyerr()?;
    let (mut send, _recv) = connection.open_bi().await.anyerr()?;
    send.write_all(b"GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n")
        .await
        .anyerr()?;
    let held_by = |count| {
        let held = &held;
        async move {
            while Arc::strong_count(held) != count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };
    held_by(2).timeout(Duration::from_secs(5)).await.anyerr()?;
    connection.close(0u32.into(), b"done");
    held_by(1).timeout(Duration::from_secs(5)).await.anyerr()?;
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_shutdown_resets_cut_off_streams() -> Result {
    let (router, upstream_id) = spawn_upstream_proxy().await?;
    let (early_addr, _early_task) = spawn_canned_origin(
        |_, _| "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned(),
        Duration::from_secs(30),
    )
    .await?;
    let (chunked_addr, _chunked_task) = spawn_canned_origin(
        |_, _| "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".to_owned(),
        Duration::from_secs(30),
    )
    .await?;
    let (quiet_addr, _quiet_task) =
        spawn_canned_origin(|_, _| "pong".to_owned(), Duration::from_secs(30)).await?;
    let endpoint = bind_endpoint().await?;
    let connection = endpoint.connect(upstream_id, ALPN).await.anyerr()?;

    let (mut upload, upload_recv) = connection.open_bi().await.anyerr()?;
    let head = format!(
        "POST http://{early_addr}/ HTTP/1.1\r\nHost: {early_addr}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    upload.write_all(head.as_bytes()).await.anyerr()?;
    let mut upload_recv = Prebuffered::new(upload_recv, 8192);
    assert_eq!(
        HttpResponse::read(&mut upload_recv).await?.status,
        StatusCode::OK
    );

    let (mut send, recv) = connection.open_bi().await.anyerr()?;
    let head = format!("GET http://{chunked_addr}/ HTTP/1.1\r\nHost: {chunked_addr}\r\n\r\n");
    send.write_all(head.as_bytes()).await.anyerr()?;
    send.finish().anyerr()?;
    let mut download = Prebuffered::new(recv, 8192);
    assert_eq!(
        HttpResponse::read(&mut download).await?.status,
        StatusCode::OK
    );
    let mut buf = [0u8; 5];
    download.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"hello");

    let (mut tunnel_send, mut tunnel_recv) = connect_raw_tunnel(&connection, quiet_addr).await?;
    tunnel_send.write_all(b"ping").await.anyerr()?;
    let mut buf = [0u8; 4];
    tunnel_recv.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"pong");

    router.shutdown().await.anyerr()?;
    for mut recv in [download, tunnel_recv] {
        let rest = recv
            .read_to_end(&mut Vec::new())
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()?;
        assert!(rest.is_err(), "{rest:?}");
    }
    drop(upload);
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_enforces_lowered_streams_per_connection() -> Result {
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(3))
        .build();
    let upstream = UpstreamProxy::new(AcceptAll).with_max_streams_per_connection(NonZeroU32::MIN);
    let router = Router::builder(bind_endpoint_with_transport(transport).await?)
        .accept(ALPN, upstream)
        .spawn();
    let upstream_id = router.endpoint().id();
    let endpoint = bind_endpoint().await?;
    let connection = endpoint.connect(upstream_id, ALPN).await.anyerr()?;
    let held = connect_raw_tunnel(&connection, echo_addr).await?;
    let (_, _, status) = raw_connect(&connection, echo_addr).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let other = bind_endpoint().await?;
    let other_connection = other.connect(upstream_id, ALPN).await.anyerr()?;
    connect_raw_tunnel(&other_connection, echo_addr).await?;
    drop(held);
    connection.close(VarInt::from_u32(0), b"done");
    let reconnected = endpoint.connect(upstream_id, ALPN).await.anyerr()?;
    connect_raw_tunnel(&reconnected, echo_addr).await?;
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_dropped_tunnels_reset_and_shut_down_tunnels_finish() -> Result {
    let router = spawn_router(UpstreamProxy::new(AcceptAll)).await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let (ends_tx, mut ends) = mpsc::channel(1);
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut upload = Vec::new();
            let ended = stream.read_to_end(&mut upload).await;
            ends_tx.send((ended.is_ok(), upload)).await.ok();
        }
    }));
    let destination = EndpointAuthority::new(router.endpoint().id(), Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);

    let mut tunnel = proxy.open_tunnel(&destination).await?;
    tunnel.write_all(b"partial").await?;
    drop(tunnel);
    let ended = ends.recv().timeout(Duration::from_secs(5)).await.anyerr()?;
    assert!(ended.is_some_and(|(is_clean, _)| !is_clean));

    let mut tunnel = proxy.open_tunnel(&destination).await?;
    tunnel.write_all(b"complete").await?;
    tunnel.shutdown().await?;
    let ended = ends.recv().timeout(Duration::from_secs(5)).await.anyerr()?;
    assert_eq!(ended, Some((true, b"complete".to_vec())));

    router.shutdown().await.anyerr()?;
    Ok(())
}

/// An upstream handing each stream it accepts to a channel.
#[derive(Debug, Clone)]
struct StreamSink(mpsc::Sender<RecvStream>);

impl iroh::protocol::ProtocolHandler for StreamSink {
    async fn accept(&self, connection: Connection) -> Result<(), iroh::protocol::AcceptError> {
        while let Ok((_send, recv)) = connection.accept_bi().await {
            self.0.send(recv).await.ok();
        }
        Ok(())
    }
}

/// A reader failing on every read.
struct FailingRead;

impl AsyncRead for FailingRead {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
    }
}

#[tokio::test]
#[traced_test]
async fn test_failed_copies_keep_the_direction_that_finished() -> Result {
    let (streams_tx, mut streams) = mpsc::channel(1);
    let router = Router::builder(bind_endpoint().await?)
        .accept(ALPN, StreamSink(streams_tx))
        .spawn();
    let endpoint = bind_endpoint().await?;
    let connection = endpoint
        .connect(router.endpoint().id(), ALPN)
        .await
        .anyerr()?;
    let (send, _recv) = connection.open_bi().await.anyerr()?;
    let mut send = SendGuard::new(send);
    let mut sink = tokio::io::sink();
    let forwarded = forward_bidi(&mut &b"hello"[..], &mut sink, &mut FailingRead, &mut send).await;
    assert!(forwarded.is_err());
    drop(send);
    let mut recv = streams
        .recv()
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    let received = recv.read_to_end(1024).await.anyerr()?;
    assert_eq!(received, b"hello");
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_closes_idle_tunnels() -> Result {
    let upstream =
        UpstreamProxy::new(AcceptAll).with_tunnel_idle_timeout(Some(Duration::from_millis(100)));
    let router = spawn_router(upstream).await?;
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let destination = EndpointAuthority::new(router.endpoint().id(), Authority::from(echo_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);

    let mut tunnel = proxy.open_tunnel(&destination).await?;
    tunnel.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    tunnel.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"ping");
    let read = tunnel
        .read(&mut buf)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?;
    assert!(matches!(read, Ok(0) | Err(_)));

    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_resets_tunnels_the_origin_cuts_off() -> Result {
    let router = spawn_router(UpstreamProxy::new(AcceptAll)).await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.set_zero_linger().unwrap();
    }));
    let endpoint = bind_endpoint().await?;
    let connection = endpoint
        .connect(router.endpoint().id(), ALPN)
        .await
        .anyerr()?;

    let (mut send, mut recv) = connect_raw_tunnel(&connection, origin_addr).await?;
    send.write_all(b"ping").await.anyerr()?;
    let mut reply = Vec::new();
    let read = recv
        .read_to_end(&mut reply)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?;
    assert!(read.is_err());

    drop(connection);
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// Spawns a listener for `mode` whose clients have `timeout` for a request head.
async fn spawn_downstream_proxy_with_header_read_timeout(
    mode: ProxyMode,
    timeout: Duration,
) -> Result<(SocketAddr, AbortOnDropHandle<Result>)> {
    let proxy = DownstreamProxy::new(bind_endpoint().await?).with_header_read_timeout(timeout);
    let listener = TcpListener::bind("localhost:0").await?;
    let proxy_addr = listener.local_addr()?;
    let task = tokio::spawn(async move { proxy.forward_tcp_listener(listener, mode).await });
    Ok((proxy_addr, AbortOnDropHandle::new(task)))
}

#[tokio::test]
#[traced_test]
async fn test_listener_closes_clients_without_a_request_head() -> Result {
    let destination =
        EndpointAuthority::new(bind_endpoint().await?.id(), Authority::new("localhost", 1)?);
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticReverseProxy::new(destination)));
    let timeout = Duration::from_millis(200);
    let (proxy_addr, _proxy_task) =
        spawn_downstream_proxy_with_header_read_timeout(mode, timeout).await?;
    for sent in [&b""[..], b"PRI * HTTP/2", b"GET / HTTP/1.1\r\nHost: lo"] {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        stream.write_all(sent).await?;
        let mut received = Vec::new();
        let closed = stream
            .read_to_end(&mut received)
            .timeout(Duration::from_secs(5))
            .await;
        assert!(closed.is_ok(), "{}", String::from_utf8_lossy(sent));
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_listener_keeps_long_streams() -> Result {
    use bytes::Bytes;
    use hyper::Request;

    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let interval = Duration::from_millis(100);
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(origin_server::run_slow_stream(
        listener, 8, interval,
    )));
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let mode = reverse_mode(upstream_id, origin_addr);
    let timeout = Duration::from_millis(300);
    let (proxy_addr, _proxy_task) =
        spawn_downstream_proxy_with_header_read_timeout(mode, timeout).await?;

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://{proxy_addr}/"))
        .send()
        .await
        .anyerr()?;
    assert_eq!(response.bytes().await.anyerr()?.as_ref(), b"xxxxxxxx");

    let (mut sender, _conn_task) = h2_handshake(proxy_addr).await?;
    for _ in 0..2 {
        let request = Request::get(format!("http://{proxy_addr}/"))
            .body(Empty::<Bytes>::new())
            .anyerr()?;
        let response = sender.send_request(request).await.anyerr()?;
        let body = response.into_body().collect().await.anyerr()?.to_bytes();
        assert_eq!(body.as_ref(), b"xxxxxxxx");
    }

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Multiple concurrent requests through the same proxy.
#[tokio::test]
#[traced_test]
async fn test_listener_caps_connections() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(echo_addr));
    let proxy =
        DownstreamProxy::new(bind_endpoint().await?).with_max_connections(NonZeroUsize::new(1));
    let listener = TcpListener::bind("localhost:0").await?;
    let proxy_addr = listener.local_addr()?;
    let _proxy_task = AbortOnDropHandle::new(tokio::spawn(async move {
        proxy
            .forward_tcp_listener(listener, ProxyMode::Tcp(destination))
            .await
    }));

    let mut first = TcpStream::connect(proxy_addr).await?;
    first.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    first.read_exact(&mut buf).await?;
    let mut second = TcpStream::connect(proxy_addr).await?;
    second.write_all(b"pong").await?;
    let waiting = second
        .read_exact(&mut buf)
        .timeout(Duration::from_millis(300))
        .await;
    assert!(waiting.is_err());
    drop(first);
    second
        .read_exact(&mut buf)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()??;
    assert_eq!(&buf, b"pong");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_listener_caps_upgraded_connections() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let proxy =
        DownstreamProxy::new(bind_endpoint().await?).with_max_connections(NonZeroUsize::new(1));
    let listener = TcpListener::bind("localhost:0").await?;
    let proxy_addr = listener.local_addr()?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let _proxy_task = AbortOnDropHandle::new(tokio::spawn(async move {
        proxy.forward_tcp_listener(listener, mode).await
    }));

    let mut first = create_http_connect_tunnel(proxy_addr, echo_addr, None).await?;
    first.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    first.read_exact(&mut buf).await?;
    let waiting = create_http_connect_tunnel(proxy_addr, echo_addr, None)
        .timeout(Duration::from_millis(300))
        .await;
    assert!(waiting.is_err());
    drop(first);
    create_http_connect_tunnel(proxy_addr, echo_addr, None)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()??;
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

async fn spawn_listener(
    proxy: DownstreamProxy,
    mode: ProxyMode,
) -> Result<(SocketAddr, AbortOnDropHandle<Result>)> {
    let listener = TcpListener::bind("localhost:0").await?;
    let proxy_addr = listener.local_addr()?;
    let task = tokio::spawn(async move { proxy.forward_tcp_listener(listener, mode).await });
    Ok((proxy_addr, AbortOnDropHandle::new(task)))
}

#[tokio::test]
#[traced_test]
async fn test_stopped_listener_ends_its_upgraded_connections() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let proxy =
        DownstreamProxy::new(bind_endpoint().await?).with_max_connections(NonZeroUsize::new(1));
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, proxy_task) = spawn_listener(proxy.clone(), mode.clone()).await?;

    let mut tunnel = create_http_connect_tunnel(proxy_addr, echo_addr, None).await?;
    tunnel.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    tunnel.read_exact(&mut buf).await?;
    drop(proxy_task);
    let read = tunnel
        .read(&mut buf)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?;
    assert!(matches!(read, Ok(0) | Err(_)));
    let (proxy_addr, _proxy_task) = spawn_listener(proxy, mode).await?;
    let status = get_with_headers(proxy_addr, origin_addr, "")
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()??;
    assert_eq!(status, 200);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_stopped_listener_resets_its_tunnels() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let (events_tx, mut events) = mpsc::channel(1);
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 7];
            stream.read_exact(&mut buf).await.ok();
            events_tx.send("received").await.ok();
            let ended = stream.read_to_end(&mut Vec::new()).await;
            let event = if ended.is_ok() { "finished" } else { "reset" };
            events_tx.send(event).await.ok();
        }
    }));
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let forward = StaticForwardProxy::new(upstream_id);
    for (mode, is_http) in [
        (ProxyMode::Http(HttpProxyOpts::new(forward)), true),
        (ProxyMode::Tcp(destination), false),
    ] {
        let proxy = DownstreamProxy::new(bind_endpoint().await?);
        let (proxy_addr, proxy_task) = spawn_listener(proxy, mode).await?;
        let mut stream = open_tunnel(proxy_addr, origin_addr, is_http).await?;
        stream.write_all(b"partial").await?;
        let event = events
            .recv()
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()?;
        assert_eq!(event, Some("received"));
        drop(proxy_task);
        let event = events
            .recv()
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()?;
        assert_eq!(event, Some("reset"), "is_http: {is_http}");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

async fn open_tunnel(
    proxy_addr: SocketAddr,
    target: SocketAddr,
    is_http: bool,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    if is_http {
        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        assert_eq!(read_http_response(&mut stream).await?.0, 200);
    }
    Ok(stream)
}

#[tokio::test]
#[traced_test]
async fn test_idle_listener_leaves_the_connection_slot_free() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let proxy =
        DownstreamProxy::new(bind_endpoint().await?).with_max_connections(NonZeroUsize::new(1));
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (_idle_addr, _idle_task) = spawn_listener(proxy.clone(), mode.clone()).await?;
    let (proxy_addr, _proxy_task) = spawn_listener(proxy, mode).await?;
    let status = get_with_headers(proxy_addr, origin_addr, "")
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()??;
    assert_eq!(status, 200);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_idle_tunnels_free_their_connection_slot() -> Result {
    let upstream =
        UpstreamProxy::new(AcceptAll).with_tunnel_idle_timeout(Some(Duration::from_millis(300)));
    let router = spawn_router(upstream).await?;
    let upstream_id = router.endpoint().id();
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let tcp = ProxyMode::Tcp(EndpointAuthority::new(
        upstream_id,
        Authority::from(echo_addr),
    ));
    let http = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    for (mode, is_http) in [(tcp, false), (http, true)] {
        let proxy =
            DownstreamProxy::new(bind_endpoint().await?).with_max_connections(NonZeroUsize::new(1));
        let (proxy_addr, _proxy_task) = spawn_listener(proxy, mode).await?;
        let mut first = open_tunnel(proxy_addr, echo_addr, is_http).await?;
        let read = first
            .read(&mut [0u8; 1])
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()?;
        assert!(matches!(read, Ok(0) | Err(_)), "{is_http}");
        let second = async {
            let mut second = open_tunnel(proxy_addr, echo_addr, is_http).await?;
            second.write_all(b"ping").await?;
            second.read_exact(&mut [0u8; 4]).await?;
            Ok::<_, AnyError>(())
        };
        second.timeout(Duration::from_secs(5)).await.anyerr()??;
    }
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_tunnel_clients_send_after_the_origin_half_closes() -> Result {
    let (router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let (received_tx, mut received_rx) = mpsc::channel(1);
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            stream.shutdown().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            received_tx.send(received).await.unwrap();
        }
    }));
    let tcp = ProxyMode::Tcp(EndpointAuthority::new(
        upstream_id,
        Authority::from(origin_addr),
    ));
    let http = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    for (mode, is_http) in [(tcp, false), (http, true)] {
        let proxy = DownstreamProxy::new(bind_endpoint().await?);
        let (proxy_addr, _proxy_task) = spawn_listener(proxy, mode).await?;
        let mut stream = open_tunnel(proxy_addr, origin_addr, is_http).await?;
        let read = stream
            .read(&mut [0u8; 1])
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()??;
        assert_eq!(read, 0, "{is_http}");
        stream.write_all(b"late").await?;
        stream.shutdown().await?;
        let received = received_rx
            .recv()
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()?;
        assert_eq!(received.as_deref(), Some(&b"late"[..]), "{is_http}");
    }
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_concurrent_requests() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let client = proxied_client(proxy_addr)?;

    // Spawn multiple concurrent requests
    let mut handles = Vec::new();
    for i in 0..10 {
        let client = client.clone();
        let url = format!("http://{origin_addr}/request/{i}");
        handles.push(tokio::spawn(async move {
            let res = client.get(&url).send().await?;
            let text = res.text().await?;
            Ok::<_, reqwest::Error>(text)
        }));
    }

    // Verify all requests completed successfully
    for (i, handle) in handles.into_iter().enumerate() {
        let text = handle.await.anyerr()?.anyerr()?;
        assert_eq!(text, format!("origin GET /request/{i}"));
    }

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Large request body is forwarded correctly.
#[tokio::test]
#[traced_test]
async fn test_large_request_body() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let client = proxied_client(proxy_addr)?;

    // 1MB body
    let body = "x".repeat(1024 * 1024);
    let res = client
        .post(format!("http://{origin_addr}/large"))
        .body(body.clone())
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    let text = res.text().await.anyerr()?;
    assert_eq!(text, format!("origin POST /large: {body}"));

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Both forward and reverse modes enabled - routes correctly based on request form.
#[tokio::test]
#[traced_test]
async fn test_forward_and_reverse_combined() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (forward_origin_addr, _forward_origin_task) = spawn_origin_server("forward").await?;
    let (reverse_origin_addr, _reverse_origin_task) = spawn_origin_server("reverse").await?;

    let reverse_destination =
        EndpointAuthority::new(upstream_id, Authority::from(reverse_origin_addr));
    let chains = [
        EndpointResolverChain::default()
            .push(StaticForwardProxy::new(upstream_id))
            .push(StaticReverseProxy::new(reverse_destination.clone())),
        EndpointResolverChain::default()
            .push(StaticReverseProxy::new(reverse_destination))
            .push(StaticForwardProxy::new(upstream_id)),
    ];
    for resolver in chains {
        let mode = ProxyMode::Http(HttpProxyOpts::new(resolver));
        let (proxy_addr, _, proxy_task) = spawn_downstream_proxy(mode).await?;

        // Absolute-form request should go to forward origin
        let client = proxied_client(proxy_addr)?;
        let res = client
            .get(format!("http://{forward_origin_addr}/forward-path"))
            .send()
            .await
            .anyerr()?;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.text().await.anyerr()?, "forward GET /forward-path");

        // Origin-form request should go to reverse origin
        let client = reqwest::Client::new();
        let res = client
            .get(format!("http://{proxy_addr}/reverse-path"))
            .send()
            .await
            .anyerr()?;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.text().await.anyerr()?, "reverse GET /reverse-path");

        drop(proxy_task);
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Tests HTTP/2 CONNECT requests over a single connection.
///
/// Note: This test uses absolute-form requests (GET) instead of CONNECT because hyper's
/// HTTP/2 client doesn't support CONNECT with non-empty body directly. The CONNECT method
/// in HTTP/2 requires the extended CONNECT protocol (RFC 8441) for streaming body data.
/// The HTTP/1.1 CONNECT tests (test_http_forward_connect, test_upstream_auth_authority)
/// verify CONNECT functionality.
#[tokio::test]
#[traced_test]
async fn h2_multiple_connect_requests_single_connection() -> Result<()> {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Request;

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let opts = HttpProxyOpts::new(StaticForwardProxy::new(upstream_id));
    let (proxy_addr, _, proxy_task) = spawn_downstream_proxy(ProxyMode::Http(opts)).await?;

    let (mut sender, conn_task) = h2_handshake(proxy_addr).await?;

    // Test multiple requests over a single HTTP/2 connection
    let req1 = Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{}/path1", origin_addr))
        .body(Full::new(Bytes::new()))
        .anyerr()?;
    let res1 = sender.send_request(req1).await.anyerr()?;
    assert_eq!(res1.status(), StatusCode::OK);
    let body1 = res1.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(body1.as_ref(), b"origin GET /path1");

    let req2 = Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{}/path2", origin_addr))
        .body(Full::new(Bytes::new()))
        .anyerr()?;
    let res2 = sender.send_request(req2).await.anyerr()?;
    assert_eq!(res2.status(), StatusCode::OK);
    let body2 = res2.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(body2.as_ref(), b"origin GET /path2");

    drop(proxy_task);
    conn_task.abort();
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// HTTP/2 reverse proxy using reqwest with h2 prior knowledge.
#[tokio::test]
#[traced_test]
async fn h2_reqwest_reverse() -> Result<()> {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .anyerr()?;
    let res = client
        .get(format!("http://{proxy_addr}/reverse/path"))
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    let text = res.text().await.anyerr()?;
    assert_eq!(text, "origin GET /reverse/path");

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// HTTP/2 forward proxy (absolute-form) using reqwest with h2 prior knowledge.
#[tokio::test]
#[traced_test]
async fn h2_reqwest_forward() -> Result<()> {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .proxy(reqwest::Proxy::http(format!("http://{proxy_addr}")).anyerr()?)
        .build()
        .anyerr()?;
    let res = client
        .get(format!("http://{origin_addr}/test/path"))
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    let text = res.text().await.anyerr()?;
    assert_eq!(text, "origin GET /test/path");

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

// -- WebSocket tests --

/// A simple executor for fastwebsockets that spawns tasks on tokio.
struct SpawnExecutor;

impl<Fut> hyper::rt::Executor<Fut> for SpawnExecutor
where
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    fn execute(&self, fut: Fut) {
        tokio::spawn(fut);
    }
}

/// WebSocket through HTTP/1.1 forward proxy using CONNECT tunnel.
#[tokio::test]
#[traced_test]
async fn test_websocket_http1_forward_connect() -> Result {
    use fastwebsockets::{FragmentCollector, Frame, OpCode, Payload, handshake};

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_websocket_origin("wsorigin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Connect and send CONNECT request manually to get raw stream
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let connect_req = format!(
        "CONNECT {origin_addr} HTTP/1.1\r\n\
         Host: {origin_addr}\r\n\r\n"
    );
    stream.write_all(connect_req.as_bytes()).await?;

    // Read the 200 OK response
    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await?;
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "Expected 200 OK, got: {response}"
    );

    // Now perform WebSocket handshake through the tunnel
    let req = websocket_request("/ws", origin_addr)?;

    let (ws, _) = handshake::client(&SpawnExecutor, req, stream)
        .await
        .anyerr()?;
    let mut ws = FragmentCollector::new(ws);

    // Send a text message
    ws.write_frame(Frame::text(Payload::Borrowed(b"hello websocket")))
        .await
        .anyerr()?;

    // Receive the echoed message
    let frame = ws.read_frame().await.anyerr()?;
    assert_eq!(frame.opcode, OpCode::Text);
    assert_eq!(&*frame.payload, b"hello websocket");

    // Send another message to verify the connection is stable
    ws.write_frame(Frame::text(Payload::Borrowed(b"second message")))
        .await
        .anyerr()?;

    let frame = ws.read_frame().await.anyerr()?;
    assert_eq!(frame.opcode, OpCode::Text);
    assert_eq!(&*frame.payload, b"second message");

    // Close the WebSocket
    ws.write_frame(Frame::close_raw(vec![].into()))
        .await
        .anyerr()?;

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// WebSocket through HTTP/1.1 forward proxy using absolute-form request with upgrade.
/// This tests the upstream's ability to handle HTTP upgrade for absolute-form requests.
#[tokio::test]
#[traced_test]
async fn test_websocket_http1_forward_absolute() -> Result {
    use fastwebsockets::{FragmentCollector, Frame, OpCode, Payload, handshake};

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_websocket_origin("wsorigin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Connect to proxy and send absolute-form request with upgrade headers
    let stream = TcpStream::connect(proxy_addr).await?;

    // Perform WebSocket handshake using absolute-form URI
    let req = websocket_request(&format!("http://{}/ws", origin_addr), origin_addr)?;

    let (ws, _) = handshake::client(&SpawnExecutor, req, stream)
        .await
        .anyerr()?;
    let mut ws = FragmentCollector::new(ws);

    // Send a text message
    ws.write_frame(Frame::text(Payload::Borrowed(b"hello absolute-form ws")))
        .await
        .anyerr()?;

    // Receive the echoed message
    let frame = ws.read_frame().await.anyerr()?;
    assert_eq!(frame.opcode, OpCode::Text);
    assert_eq!(&*frame.payload, b"hello absolute-form ws");

    // Send another message to verify the connection is stable
    ws.write_frame(Frame::text(Payload::Borrowed(b"second message")))
        .await
        .anyerr()?;

    let frame = ws.read_frame().await.anyerr()?;
    assert_eq!(frame.opcode, OpCode::Text);
    assert_eq!(&*frame.payload, b"second message");

    // Close the WebSocket
    ws.write_frame(Frame::close_raw(vec![].into()))
        .await
        .anyerr()?;

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// WebSocket through HTTP/1.1 reverse proxy (upgrade passthrough).
#[tokio::test]
#[traced_test]
async fn test_websocket_http1_reverse() -> Result {
    use fastwebsockets::{FragmentCollector, Frame, OpCode, Payload, handshake};

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_websocket_origin("wsorigin").await?;

    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Connect directly to the reverse proxy
    let stream = TcpStream::connect(proxy_addr).await?;

    // Perform WebSocket handshake
    let req = websocket_request("/ws", proxy_addr)?;

    let (ws, _) = handshake::client(&SpawnExecutor, req, stream)
        .await
        .anyerr()?;
    let mut ws = FragmentCollector::new(ws);

    // Send and receive messages
    ws.write_frame(Frame::text(Payload::Borrowed(b"reverse proxy ws")))
        .await
        .anyerr()?;

    let frame = ws.read_frame().await.anyerr()?;
    assert_eq!(frame.opcode, OpCode::Text);
    assert_eq!(&*frame.payload, b"reverse proxy ws");

    ws.write_frame(Frame::close_raw(vec![].into()))
        .await
        .anyerr()?;

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// WebSocket through HTTP/2 forward proxy using CONNECT tunnel.
/// HTTP/2 clients establish a CONNECT tunnel first, then do HTTP/1.1 WebSocket
/// upgrade inside the tunnel.
#[tokio::test]
#[traced_test]
async fn test_websocket_h2_forward_connect() -> Result {
    use bytes::Bytes;
    use fastwebsockets::{FragmentCollector, Frame, OpCode, Payload, handshake};
    use hyper::Request;
    use hyper_util::rt::TokioIo;

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_websocket_origin("wsorigin").await?;

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Establish HTTP/2 connection to the proxy
    let (mut sender, conn_task) = h2_handshake(proxy_addr).await?;

    // Send CONNECT request to establish tunnel
    let connect_req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("{origin_addr}"))
        .body(Empty::<Bytes>::new())
        .anyerr()?;

    let res = sender.send_request(connect_req).await.anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);

    // Get the upgraded connection (tunnel)
    let upgraded = hyper::upgrade::on(res).await.anyerr()?;

    // Perform WebSocket handshake through the HTTP/2 tunnel
    // hyper::upgrade::Upgraded implements hyper's Read/Write, so we use TokioIo to get tokio traits
    let req = websocket_request("/ws", origin_addr)?;

    let (ws, _) = handshake::client(&SpawnExecutor, req, TokioIo::new(upgraded))
        .await
        .anyerr()?;
    let mut ws = FragmentCollector::new(ws);

    // Test WebSocket echo
    ws.write_frame(Frame::text(Payload::Borrowed(b"h2 websocket test")))
        .await
        .anyerr()?;

    let frame = ws.read_frame().await.anyerr()?;
    assert_eq!(frame.opcode, OpCode::Text);
    assert_eq!(&*frame.payload, b"h2 websocket test");

    // Send multiple messages to verify stability
    for i in 0..3 {
        let msg = format!("message {i}");
        ws.write_frame(Frame::text(Payload::Owned(msg.as_bytes().to_vec())))
            .await
            .anyerr()?;

        let frame = ws.read_frame().await.anyerr()?;
        assert_eq!(frame.opcode, OpCode::Text);
        assert_eq!(&*frame.payload, msg.as_bytes());
    }

    ws.write_frame(Frame::close_raw(vec![].into()))
        .await
        .anyerr()?;

    conn_task.abort();
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// WebSocket through HTTP/2 reverse proxy using extended CONNECT (RFC 8441).
#[tokio::test]
#[traced_test]
async fn test_h2_extended_connect_refused_by_origin() -> Result {
    use bytes::Bytes;
    use hyper::Request;

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let (mut sender, _conn_task) = h2_handshake(proxy_addr).await?;
    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://{proxy_addr}/ws"))
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .anyerr()?;
    let res = sender.send_request(req).await.anyerr()?;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        res.headers().get("proxy-status").unwrap(),
        "iroh-proxy-downstream; error=http_upgrade_failed"
    );

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Returns the `Sec-WebSocket-Accept` for the key in `request`, per RFC 6455 Section 4.2.2.
fn websocket_accept(request: &str) -> String {
    use base64::Engine;
    let key = request
        .lines()
        .find_map(|line| line.strip_prefix("sec-websocket-key: "))
        .unwrap_or_default();
    let mut sha1 = sha1_smol::Sha1::new();
    sha1.update(key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(sha1.digest().bytes())
}

/// Sends an HTTP/2 WebSocket request for `protocol` to a reverse proxy for `origin_addr`.
async fn send_h2_websocket_request(
    upstream_id: EndpointId,
    origin_addr: SocketAddr,
    protocol: &'static str,
) -> Result<http::Response<hyper::body::Incoming>> {
    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    let (mut sender, _conn_task) = h2_handshake(proxy_addr).await?;
    let request = hyper::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://{proxy_addr}/ws"))
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", "chat, superchat")
        .extension(hyper::ext::Protocol::from_static(protocol))
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .anyerr()?;
    let response = sender.send_request(request).await.anyerr()?;
    Ok(response)
}

/// The handshake fields an origin answers a WebSocket request with.
type OriginHandshake = fn(&str) -> String;

#[tokio::test]
#[traced_test]
async fn test_h2_websockets_check_the_origin_handshake() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let cases: [(OriginHandshake, StatusCode, Option<&str>); 5] = [
        (
            |_| "Sec-WebSocket-Accept: wrong\r\n".to_owned(),
            StatusCode::BAD_GATEWAY,
            None,
        ),
        (|_| String::new(), StatusCode::BAD_GATEWAY, None),
        (
            |request| {
                let accept = websocket_accept(request);
                format!("Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: other\r\n")
            },
            StatusCode::BAD_GATEWAY,
            None,
        ),
        (
            |request| format!("Sec-WebSocket-Accept: {}\r\n", websocket_accept(request)),
            StatusCode::OK,
            None,
        ),
        (
            |request| {
                let accept = websocket_accept(request);
                format!("Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: chat\r\n")
            },
            StatusCode::OK,
            Some("chat"),
        ),
    ];
    for (handshake, status, protocol) in cases {
        let (origin_addr, _origin_task) = spawn_canned_origin(
            move |_, request| {
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
                     Upgrade: websocket\r\n{}\r\n",
                    handshake(request)
                )
            },
            Duration::from_secs(1),
        )
        .await?;
        let response = send_h2_websocket_request(upstream_id, origin_addr, "websocket").await?;
        assert_eq!(response.status(), status, "{protocol:?}");
        let headers = response.headers();
        let selected = headers.get("sec-websocket-protocol");
        assert_eq!(selected.and_then(|value| value.to_str().ok()), protocol);
        let failed = "iroh-proxy-downstream; error=http_upgrade_failed";
        let expected = (status == StatusCode::BAD_GATEWAY).then_some(failed);
        let proxy_status = headers.get("proxy-status");
        assert_eq!(proxy_status.and_then(|value| value.to_str().ok()), expected);
        for name in ["sec-websocket-accept", "upgrade", "connection"] {
            assert!(!headers.contains_key(name), "{name}");
        }
    }
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let response = send_h2_websocket_request(upstream_id, origin_addr, "foo").await?;
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_websocket_upgrades_check_the_switched_protocol() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    for (upgrade, status) in [
        ("Upgrade: WebSocket\r\n", StatusCode::OK),
        ("Upgrade: h2c\r\n", StatusCode::BAD_GATEWAY),
        ("Upgrade: websocket, h2c\r\n", StatusCode::BAD_GATEWAY),
        ("", StatusCode::BAD_GATEWAY),
    ] {
        let (origin_addr, _origin_task) = spawn_canned_origin(
            move |_, request| {
                let accept = websocket_accept(request);
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
                     {upgrade}Sec-WebSocket-Accept: {accept}\r\n\r\n"
                )
            },
            Duration::from_secs(1),
        )
        .await?;
        let response = send_h2_websocket_request(upstream_id, origin_addr, "websocket").await?;
        assert_eq!(response.status(), status, "{upgrade}");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_websocket_upgrades_check_the_connection_option() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    for (connection, status) in [
        ("Connection: keep-alive, Upgrade\r\n", StatusCode::OK),
        ("Connection: keep-alive\r\n", StatusCode::BAD_GATEWAY),
        ("", StatusCode::BAD_GATEWAY),
    ] {
        let (origin_addr, _origin_task) = spawn_canned_origin(
            move |_, request| {
                let accept = websocket_accept(request);
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n{connection}\
                     Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                )
            },
            Duration::from_secs(1),
        )
        .await?;
        let response = send_h2_websocket_request(upstream_id, origin_addr, "websocket").await?;
        assert_eq!(response.status(), status, "{connection}");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_joins_h2_cookies() -> Result {
    use bytes::Bytes;
    use hyper::Request;

    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
    }));
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let (mut sender, _conn_task) = h2_handshake(proxy_addr).await?;
    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/"))
        .header(http::header::COOKIE, "a=1")
        .header(http::header::COOKIE, "b=2")
        .body(Empty::<Bytes>::new())
        .anyerr()?;
    let res = sender.send_request(req).await.anyerr()?;
    let body = res.into_body().collect().await.anyerr()?.to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("cookie: a=1; b=2\r\n"));

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_websocket_h2_reverse() -> Result {
    use bytes::Bytes;
    use fastwebsockets::{FragmentCollector, Frame, OpCode};
    use hyper::Request;
    use hyper_util::rt::TokioIo;

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_websocket_origin("wsorigin").await?;

    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Establish HTTP/2 connection to the reverse proxy
    let (mut sender, conn_task) = h2_handshake(proxy_addr).await?;

    // Build extended CONNECT request with :protocol pseudo-header
    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://{}/ws", proxy_addr))
        .header("Sec-WebSocket-Version", "13")
        .extension(hyper::ext::Protocol::from_static("websocket"))
        .body(Empty::<Bytes>::new())
        .anyerr()?;

    let res = sender.send_request(req).await.anyerr()?;
    debug!("HTTP/2 extended CONNECT response status: {}", res.status());
    // Per RFC 8441, HTTP/2 extended CONNECT returns 200 OK (not 101)
    assert_eq!(res.status(), http::StatusCode::OK);
    assert!(!res.headers().contains_key("sec-websocket-accept"));

    // Upgrade to WebSocket
    let upgraded = hyper::upgrade::on(res).await.anyerr()?;
    debug!("client upgraded");
    let mut ws = FragmentCollector::new(fastwebsockets::WebSocket::after_handshake(
        TokioIo::new(upgraded),
        fastwebsockets::Role::Client,
    ));

    // Send and receive message
    ws.write_frame(Frame::text(fastwebsockets::Payload::Borrowed(
        b"hello h2 extended connect",
    )))
    .await
    .anyerr()?;
    debug!("written");
    let frame = ws.read_frame().await.anyerr()?;
    debug!("read");
    assert_eq!(frame.opcode, OpCode::Text);
    assert_eq!(frame.payload.as_ref(), b"hello h2 extended connect");

    ws.write_frame(Frame::close_raw(vec![].into()))
        .await
        .anyerr()?;

    conn_task.abort();
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

// -- Bug exposure tests --

/// BUG: Hop-by-hop headers are forwarded to upstream when they shouldn't be.
/// Per RFC 9110 Section 7.6.1, headers like Connection, Proxy-Authorization,
/// Transfer-Encoding should NOT be forwarded.
#[tokio::test]
#[traced_test]
async fn test_hop_by_hop_headers_not_forwarded() -> Result {
    // Spawn an origin server that echoes back all received headers
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let request = String::from_utf8_lossy(&buf[..n]);

        // Echo back the received headers in the response body
        let body = request.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    let _origin_task = AbortOnDropHandle::new(origin_task);

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    // Send request with hop-by-hop headers that should NOT be forwarded
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let req = format!(
        "GET http://{origin_addr}/test HTTP/1.1\r\n\
         Host: {origin_addr}\r\n\
         Connection: keep-alive\r\n\
         Proxy-Authorization: Basic secret\r\n\
         Proxy-Connection: keep-alive\r\n\
         Keep-Alive: timeout=5\r\n\
         \r\n"
    );
    stream.write_all(req.as_bytes()).await?;

    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);

    let body_str = String::from_utf8_lossy(&body);
    debug!("Origin received: {}", body_str);

    // These hop-by-hop headers should NOT appear in what origin received
    assert!(
        !body_str.to_lowercase().contains("proxy-authorization"),
        "Proxy-Authorization header was forwarded but shouldn't be"
    );
    assert!(
        !body_str.to_lowercase().contains("keep-alive:"),
        "Keep-Alive header was forwarded but shouldn't be"
    );
    assert!(
        !body_str.to_lowercase().contains("proxy-connection"),
        "Proxy-Connection header was forwarded but shouldn't be"
    );

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// BUG: Response hop-by-hop headers from origin are forwarded to client.
/// The proxy should filter these out in responses as well.
#[tokio::test]
#[traced_test]
async fn test_response_hop_by_hop_headers_filtered() -> Result {
    let response = "HTTP/1.1 200 OK\r\n\
        Content-Length: 2\r\n\
        Connection: upgrade\r\n\
        Upgrade: h2c\r\n\
        Keep-Alive: timeout=5\r\n\
        Proxy-Authenticate: Basic\r\n\
        \r\nOK";
    let (origin_addr, _origin_task) =
        spawn_canned_origin(move |_, _| response.to_owned(), Duration::ZERO).await?;

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let mut stream = TcpStream::connect(proxy_addr).await?;
    let req = format!(
        "GET http://{origin_addr}/test HTTP/1.1\r\n\
         Host: {origin_addr}\r\n\
         Connection: close\r\n\
         \r\n"
    );
    stream.write_all(req.as_bytes()).await?;

    // Read raw response to check headers
    let mut response_buf = vec![0u8; 4096];
    let n = stream.read(&mut response_buf).await?;
    let response_str = String::from_utf8_lossy(&response_buf[..n]);
    debug!("Client received response: {}", response_str);

    // These hop-by-hop headers should NOT be forwarded to client
    let response_lower = response_str.to_lowercase();
    assert!(
        !response_lower.contains("proxy-authenticate"),
        "Proxy-Authenticate response header was forwarded but shouldn't be"
    );
    assert!(
        !response_lower.contains("keep-alive:"),
        "Keep-Alive response header was forwarded but shouldn't be"
    );
    assert!(
        !response_lower.contains("upgrade"),
        "Upgrade response header was forwarded but shouldn't be"
    );

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

// -- UDS tests --

/// Spawns a downstream proxy listening on a Unix Domain Socket.
#[cfg(unix)]
async fn spawn_downstream_proxy_uds(
    mode: ProxyMode,
) -> Result<(std::path::PathBuf, EndpointId, AbortOnDropHandle<Result>)> {
    let endpoint = bind_endpoint().await?;
    let endpoint_id = endpoint.id();
    let proxy = DownstreamProxy::new(endpoint);

    // Create a temp file path for the socket
    let socket_path = std::env::temp_dir().join(format!("iroh-{}.sock", endpoint_id.fmt_short()));
    // Remove if it exists from a previous run
    let _ = std::fs::remove_file(&socket_path);

    let listener = tokio::net::UnixListener::bind(&socket_path)?;
    debug!(endpoint_id=%endpoint_id.fmt_short(), ?socket_path, "spawned downstream UDS proxy");
    let task = tokio::spawn(async move { proxy.forward_unix_listener(listener, mode).await });
    Ok((socket_path, endpoint_id, AbortOnDropHandle::new(task)))
}

/// HTTP/1.1 reverse proxy through Unix Domain Socket.
#[cfg(unix)]
#[tokio::test]
#[traced_test]
async fn test_uds_http1_reverse() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let mode = reverse_mode(upstream_id, origin_addr);
    let (socket_path, _, proxy_task) = spawn_downstream_proxy_uds(mode).await?;

    // Connect via Unix socket
    let mut stream = tokio::net::UnixStream::connect(&socket_path).await?;

    // Send HTTP/1.1 request
    stream
        .write_all(b"GET /uds/path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;

    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"origin GET /uds/path");

    drop(proxy_task);
    let _ = std::fs::remove_file(&socket_path);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// HTTP/2 reverse proxy through Unix Domain Socket.
#[cfg(unix)]
#[tokio::test]
#[traced_test]
async fn test_uds_http2_reverse() -> Result<()> {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Request;
    use hyper_util::rt::TokioIo;

    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;

    let mode = reverse_mode(upstream_id, origin_addr);
    let (socket_path, _, proxy_task) = spawn_downstream_proxy_uds(mode).await?;

    // Connect via Unix socket and perform HTTP/2 handshake
    let stream = tokio::net::UnixStream::connect(&socket_path).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .anyerr()?;
    let conn_task = tokio::spawn(conn);

    // Send multiple requests over the HTTP/2 connection
    let req1 = Request::builder()
        .method(http::Method::GET)
        .uri("http://localhost/uds/h2/path1")
        .body(Full::new(Bytes::new()))
        .anyerr()?;
    let res1 = sender.send_request(req1).await.anyerr()?;
    assert_eq!(res1.status(), http::StatusCode::OK);
    let body1 = res1.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(body1.as_ref(), b"origin GET /uds/h2/path1");

    let req2 = Request::builder()
        .method(http::Method::GET)
        .uri("http://localhost/uds/h2/path2")
        .body(Full::new(Bytes::new()))
        .anyerr()?;
    let res2 = sender.send_request(req2).await.anyerr()?;
    assert_eq!(res2.status(), http::StatusCode::OK);
    let body2 = res2.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(body2.as_ref(), b"origin GET /uds/h2/path2");

    conn_task.abort();
    drop(proxy_task);
    let _ = std::fs::remove_file(&socket_path);
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// `send_request` forwards an origin-form request with its body to the destination.
#[tokio::test]
#[traced_test]
async fn test_send_request() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    for _ in 0..2 {
        let request = http::Request::post("/send/path")
            .body(http_body_util::Full::new(bytes::Bytes::from_static(
                b"hello",
            )))
            .anyerr()?;
        let response = proxy.send_request(&destination, request).await.anyerr()?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.anyerr()?.to_bytes();
        assert_eq!(&body[..], b"origin POST /send/path: hello");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// `send_request` takes bodies whose error is a boxed error, as hyper's client does.
/// Returns a chunked POST to `/upload` with a body streaming what `rx` receives.
fn channel_upload(
    rx: mpsc::Receiver<bytes::Bytes>,
) -> Result<http::Request<impl hyper::body::Body<Data = bytes::Bytes, Error = std::io::Error>>> {
    let frames = n0_future::stream::unfold(rx, |mut rx| async move {
        let bytes = rx.recv().await?;
        Some((Ok::<_, std::io::Error>(hyper::body::Frame::data(bytes)), rx))
    });
    http::Request::post("/upload")
        .header(http::header::TRANSFER_ENCODING, "chunked")
        .body(http_body_util::StreamBody::new(frames))
        .anyerr()
}

#[tokio::test]
#[traced_test]
async fn test_uploads_end_with_early_responses() -> Result {
    let (direct_router, direct_id, ..) = spawn_upstream_proxy_with_auth(RespondDirectly).await?;
    let (deny_router, deny_id, ..) = spawn_upstream_proxy_with_auth(DenyAll).await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    for (upstream_id, expected) in [
        (direct_id, StatusCode::OK),
        (deny_id, StatusCode::FORBIDDEN),
    ] {
        let destination =
            EndpointAuthority::new(upstream_id, "site.example:80".parse::<Authority>()?);
        let (tx, rx) = mpsc::channel(1);
        let response = proxy
            .send_request(&destination, channel_upload(rx)?)
            .await
            .anyerr()?;
        assert_eq!(response.status(), expected);
        tx.closed().timeout(Duration::from_secs(5)).await.anyerr()?;
        drop(response);
    }
    direct_router.shutdown().await.anyerr()?;
    deny_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_uploads_end_with_cancelled_requests() -> Result {
    let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(Stall(Weak::new())).await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let destination = EndpointAuthority::new(upstream_id, "site.example:80".parse::<Authority>()?);
    let (tx, rx) = mpsc::channel(1);
    let sent = proxy
        .send_request(&destination, channel_upload(rx)?)
        .timeout(Duration::from_millis(200))
        .await;
    assert!(sent.is_err());
    tx.closed().timeout(Duration::from_secs(5)).await.anyerr()?;
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_uploads_stream_beside_their_response() -> Result {
    let (router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_stream(listener)));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let (tx, rx) = mpsc::channel(1);
    let response = proxy
        .send_request(&destination, channel_upload(rx)?)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    for chunk in [&b"ping"[..], b"pong"] {
        tx.send(bytes::Bytes::from_static(chunk)).await.anyerr()?;
        let mut echoed = Vec::new();
        while echoed.len() < chunk.len() {
            let frame = http_body_util::BodyExt::frame(&mut body)
                .timeout(Duration::from_secs(5))
                .await
                .anyerr()?;
            let Some(frame) = frame else {
                n0_error::bail_any!("response ended before the upload");
            };
            if let Ok(data) = frame.anyerr()?.into_data() {
                echoed.extend_from_slice(&data);
            }
        }
        assert_eq!(echoed, chunk);
    }
    drop(tx);
    let end = http_body_util::BodyExt::frame(&mut body)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?;
    assert!(end.is_none());
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_send_request_with_boxed_error_body() -> Result {
    type BoxError = Box<dyn std::error::Error + Send + Sync>;
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let body = http_body_util::BodyExt::map_err(
        http_body_util::Full::new(bytes::Bytes::from_static(b"boxed")),
        |never| -> BoxError { match never {} },
    );
    let body = http_body_util::combinators::BoxBody::new(body);
    let request = http::Request::post("/boxed").body(body).anyerr()?;
    let response = proxy.send_request(&destination, request).await.anyerr()?;
    let body = response.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(&body[..], b"origin POST /boxed: boxed");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_filters_hop_by_hop_headers() -> Result {
    let (upstream_router, upstream_id, ..) = spawn_upstream_proxy_with_auth(EchoHeaders).await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::new("site", 80)?);

    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let request = "GET http://site/ HTTP/1.1\r\nHost: site\r\nConnection: x-hop\r\n\
                   X-Hop: 1\r\nProxy-Authorization: Basic secret\r\n\r\n";
    stream.write_all(request.as_bytes()).await?;
    let (_status, body) = read_http_response(&mut stream).await?;
    assert_eq!(body, b"forwarded,host,via,x-forwarded-for");

    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let request = http::Request::get("/")
        .header(http::header::CONNECTION, "x-hop")
        .header("x-hop", "1")
        .header(http::header::PROXY_AUTHORIZATION, "Bearer token")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .anyerr()?;
    let response = proxy.send_request(&destination, request).await.anyerr()?;
    let body = response.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(
        &body[..],
        b"forwarded,host,proxy-authorization,x-forwarded-for"
    );

    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_listeners_remove_the_forwarded_host_when_off() -> Result {
    let upstream =
        UpstreamProxy::new(EchoHeaders).with_forwarded_headers(ForwardedHeaders::PassThrough);
    let router = spawn_router(upstream).await?;
    let site = EndpointAuthority::new(router.endpoint().id(), Authority::new("site", 80)?);
    let proxy = DownstreamProxy::new(bind_endpoint().await?).with_forwarded_host(false);
    let listener = TcpListener::bind("localhost:0").await?;
    let proxy_addr = listener.local_addr()?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticReverseProxy::new(site)));
    let _proxy_task = AbortOnDropHandle::new(tokio::spawn(async move {
        proxy.forward_tcp_listener(listener, mode).await
    }));
    let mut stream = TcpStream::connect(proxy_addr).await?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Host: client\r\n\r\n")
        .await?;
    let (_status, body) = read_http_response(&mut stream).await?;
    assert_eq!(body, b"host,via,x-forwarded-for");
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_resolvers_set_headers_a_client_names_in_connection() -> Result {
    let upstream =
        UpstreamProxy::new(EchoHeaders).with_forwarded_headers(ForwardedHeaders::PassThrough);
    let router = spawn_router(upstream).await?;
    let upstream_id = router.endpoint().id();
    let site = EndpointAuthority::new(upstream_id, Authority::new("site", 80)?);
    for (resolver, request, expected) in [
        (
            HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)),
            "GET http://site/ HTTP/1.1\r\nHost: site\r\nConnection: via, x-forwarded-for\r\n\r\n",
            &b"host,via,x-forwarded-for"[..],
        ),
        (
            HttpProxyOpts::new(StaticReverseProxy::new(site)),
            "GET / HTTP/1.1\r\nHost: localhost\r\n\
             Connection: via, x-forwarded-for, x-forwarded-host\r\n\r\n",
            &b"host,via,x-forwarded-for,x-forwarded-host"[..],
        ),
    ] {
        let (proxy_addr, _, _proxy_task) =
            spawn_downstream_proxy(ProxyMode::Http(resolver)).await?;
        let mut stream = TcpStream::connect(proxy_addr).await?;
        stream.write_all(request.as_bytes()).await?;
        let (_status, body) = read_http_response(&mut stream).await?;
        assert_eq!(body, expected, "{request}");
    }
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_send_request_sets_a_forwarded_host_named_in_connection() -> Result {
    let request = http::Request::get("/")
        .header(http::header::HOST, "visitor.example")
        .header(http::header::CONNECTION, "x-forwarded-host")
        .body(http_body_util::Empty::new())
        .anyerr()?;
    let host = forwarded_host_at_origin(true, request).await?;
    assert_eq!(host.as_deref(), Some("visitor.example"));
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_upstream_sets_headers_a_remote_names_in_connection() -> Result {
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_headers(listener)));
    let public = Authority::new("public.example", 443)?;
    let origin = Origin::from(origin_addr)
        .with_host(http::HeaderValue::from_static("public.example"))
        .with_public_url(Scheme::HTTPS, public)
        .with_header(
            http::HeaderName::from_static("x-trusted"),
            http::HeaderValue::from_static("1"),
        );
    let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(Remap(origin)).await?;
    let head = "GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\nConnection: host, \
                forwarded, x-forwarded-for, x-forwarded-host, x-forwarded-proto, x-trusted\r\n\r\n";
    let (response, body) = send_raw_to_upstream(upstream_id, head).await?;
    assert_eq!(response.status, StatusCode::OK);
    let headers: HashMap<_, _> = String::from_utf8_lossy(&body)
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    assert_eq!(headers["host"], "public.example");
    assert_eq!(headers["x-forwarded-host"], "public.example");
    assert_eq!(headers["x-forwarded-proto"], "https");
    assert_eq!(headers["x-trusted"], "1");
    assert!(headers.contains_key("x-forwarded-for"));
    assert!(headers["forwarded"].starts_with("for="));
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_chunked_get_through_the_downstream_keeps_its_body() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let request = format!(
        "GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\
         Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"origin GET /: hello");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_unasked_protocol_switch_gets_502() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_canned_origin(
        |_, _| {
            "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
                .to_owned()
        },
        Duration::from_secs(1),
    )
    .await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let request = http::Request::get("/").body(Empty::new()).anyerr()?;
    let refused = proxy.send_request(&destination, request).await;
    assert_eq!(
        refused.err().and_then(|err| err.response_status()),
        Some(StatusCode::BAD_GATEWAY)
    );
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// A response body the origin cuts off ends in an error at the client.
#[tokio::test]
#[traced_test]
async fn test_cut_off_response_body_is_an_error() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_canned_origin(
        |_, _| "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".to_owned(),
        Duration::from_millis(200),
    )
    .await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let request = http::Request::get("/").body(Empty::new()).anyerr()?;
    let response = proxy.send_request(&destination, request).await.anyerr()?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.into_body().collect().await.is_err());
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_response_body_timeout_cuts_silent_origins() -> Result {
    for (timeout, is_cut) in [(None, false), (Some(Duration::from_millis(100)), true)] {
        let (origin_addr, _origin_task) = spawn_canned_origin(
            |_, _| "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".to_owned(),
            Duration::from_secs(10),
        )
        .await?;
        let proxy = UpstreamProxy::new(AcceptAll).with_response_body_timeout(timeout);
        let router = spawn_router(proxy).await?;
        let head = format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
        let read = send_raw_to_upstream(router.endpoint().id(), &head)
            .timeout(Duration::from_secs(1))
            .await;
        assert_eq!(read.is_ok_and(|res| res.is_err()), is_cut, "{timeout:?}");
        router.shutdown().await.anyerr()?;
    }
    Ok(())
}

/// A request body the client cuts off does not reach the origin as complete.
#[tokio::test]
#[traced_test]
async fn test_cut_off_request_body_never_completes() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let (received_tx, received_rx) = tokio::sync::oneshot::channel();
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.ok();
        received_tx.send(received).ok();
    }));
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let frames = n0_future::stream::unfold(0, async |step| match step {
        0 => Some((
            Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
                b"hello",
            ))),
            1,
        )),
        1 => {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Some((Err(std::io::Error::other("cut off")), 2))
        }
        _ => None,
    });
    let request = http::Request::post("/")
        .body(http_body_util::StreamBody::new(frames))
        .anyerr()?;
    proxy
        .send_request(&destination, request)
        .timeout(Duration::from_secs(5))
        .await
        .ok();
    let received = received_rx
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    let received = String::from_utf8_lossy(&received);
    assert!(received.contains("hello"), "{received}");
    assert!(!received.ends_with("0\r\n\r\n"), "{received}");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_cancelled_request_body_never_completes() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let (received_tx, received_rx) = oneshot::channel();
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        stream
            .read_to_end(&mut received)
            .timeout(Duration::from_secs(1))
            .await
            .ok();
        received_tx.send(received).ok();
    }));
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let (tx, rx) = mpsc::channel(1);
    tx.send(bytes::Bytes::from_static(b"hello"))
        .await
        .anyerr()?;
    let sent = proxy
        .send_request(&destination, channel_upload(rx)?)
        .timeout(Duration::from_millis(300))
        .await;
    assert!(sent.is_err());
    let received = received_rx
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .anyerr()?;
    let received = String::from_utf8_lossy(&received);
    assert!(received.contains("hello"), "{received}");
    assert!(!received.ends_with("0\r\n\r\n"), "{received}");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_send_request_times_out_after_the_request() -> Result {
    let upstream = UpstreamProxy::new(AcceptAll).with_response_head_timeout(None);
    let router = spawn_router(upstream).await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let silent = Authority::from(listener.local_addr()?);
    let _silent_task = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut accepted = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            accepted.push(stream);
        }
    }));
    let (echo_addr, _echo_task) = spawn_origin_server_echo_body("origin").await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?)
        .with_response_head_timeout(Some(Duration::from_millis(200)));

    let destination = EndpointAuthority::new(router.endpoint().id(), silent);
    let request = http::Request::get("/")
        .body(Empty::<bytes::Bytes>::new())
        .anyerr()?;
    let err = proxy
        .send_request(&destination, request)
        .timeout(Duration::from_secs(5))
        .await
        .anyerr()?
        .err()
        .map(|err| err.response_status());
    assert_eq!(err, Some(Some(StatusCode::GATEWAY_TIMEOUT)));

    let destination = EndpointAuthority::new(router.endpoint().id(), Authority::from(echo_addr));
    let (tx, rx) = mpsc::channel(1);
    let upload = tokio::spawn(async move {
        tx.send(bytes::Bytes::from_static(b"hello")).await.ok();
        tokio::time::sleep(Duration::from_millis(400)).await;
    });
    let response = proxy
        .send_request(&destination, channel_upload(rx)?)
        .await?;
    upload.await.anyerr()?;
    assert_eq!(response.status(), StatusCode::OK);
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_response_head_timeout_spares_tunnels() -> Result {
    let upstream = UpstreamProxy::new(AcceptLater(Duration::from_millis(400)));
    let router = spawn_router(upstream).await?;
    let (echo_addr, _echo_task) = spawn_echo_server().await?;
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?)
        .with_response_head_timeout(Some(Duration::from_millis(100)));
    let forward = StaticForwardProxy::new(router.endpoint().id());
    let mode = ProxyMode::Http(HttpProxyOpts::new(forward));
    let listener = TcpListener::bind("localhost:0").await?;
    let proxy_addr = listener.local_addr()?;
    let _proxy_task = AbortOnDropHandle::new(tokio::spawn(async move {
        proxy.forward_tcp_listener(listener, mode).await
    }));

    let mut tunnel = create_http_connect_tunnel(proxy_addr, echo_addr, None).await?;
    tunnel.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    tunnel.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"ping");
    drop(tunnel);

    let client = proxied_client(proxy_addr)?;
    let res = client
        .get(format!("http://{origin_addr}/"))
        .send()
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_send_request_forwards_bodies_without_framing() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let full = || http_body_util::Full::new(bytes::Bytes::from_static(b"hello")).boxed();
    let streaming = || {
        let frame = Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
            b"hello",
        )));
        http_body_util::StreamBody::new(n0_future::stream::iter([frame])).boxed()
    };
    let empty = || http_body_util::Empty::new().boxed();
    for (method, body, expected) in [
        (http::Method::GET, full(), "origin GET /body: hello"),
        (http::Method::POST, streaming(), "origin POST /body: hello"),
        (http::Method::GET, streaming(), "origin GET /body: hello"),
        (http::Method::GET, empty(), "origin GET /body: "),
    ] {
        let request = http::Request::builder()
            .method(method)
            .uri("/body")
            .body(body)
            .anyerr()?;
        let response = proxy.send_request(&destination, request).await.anyerr()?;
        let body = response.into_body().collect().await.anyerr()?.to_bytes();
        assert_eq!(&body[..], expected.as_bytes());
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_send_request_forwards_bodies_with_upgrade_headers() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let (origin_addr, _origin_task) = spawn_origin_server_echo_body("origin").await?;
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let full = http_body_util::Full::new(bytes::Bytes::from_static(b"hello")).boxed();
    let frame = Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
        b"hello",
    )));
    let streaming = http_body_util::StreamBody::new(n0_future::stream::iter([frame])).boxed();
    for body in [full, streaming] {
        let request = http::Request::post("/body")
            .header(http::header::CONNECTION, "upgrade")
            .header(http::header::UPGRADE, "websocket")
            .body(body)
            .anyerr()?;
        let response = proxy
            .send_request(&destination, request)
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()?
            .anyerr()?;
        let body = response.into_body().collect().await.anyerr()?.to_bytes();
        assert_eq!(&body[..], b"origin POST /body: hello");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_send_request_keeps_an_https_scheme() -> Result {
    let (upstream_router, upstream_id, ..) =
        spawn_upstream_proxy_with_auth(RespondWithTarget).await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    for (port, uri, target) in [
        (443, "https://visitor.example/a", "https://site.example/a"),
        (
            8443,
            "https://visitor.example/a",
            "https://site.example:8443/a",
        ),
        (443, "/a", "http://site.example:443/a"),
        (80, "http://visitor.example/a", "http://site.example/a"),
    ] {
        let authority = Authority::new("site.example", port)?;
        let destination = EndpointAuthority::new(upstream_id, authority);
        let request = http::Request::get(uri).body(Empty::new()).anyerr()?;
        let response = proxy.send_request(&destination, request).await.anyerr()?;
        let body = response.into_body().collect().await.anyerr()?.to_bytes();
        assert_eq!(&body[..], target.as_bytes(), "{uri}");
    }
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// Redirects from the origin reach the client instead of being followed upstream.
#[tokio::test]
#[traced_test]
async fn test_redirects_are_passed_on() -> Result {
    let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(origin_server::run_redirect(listener)));
    let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let request = http::Request::get("/moved").body(Empty::new()).anyerr()?;
    let response = proxy.send_request(&destination, request).await.anyerr()?;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[http::header::LOCATION], "/landed");
    upstream_router.shutdown().await.anyerr()?;
    Ok(())
}

/// A remapped request reaches the origin with the `Host` the resolver chose.
#[tokio::test]
#[traced_test]
async fn test_remapped_requests_get_the_origin_host() -> Result {
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_host(listener)));
    let origin = Authority::from(origin_addr);
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let site = Authority::new("site.example", 80)?;
    let public = http::HeaderValue::from_static("public.example");
    for (origin, expected) in [
        (Origin::new(origin.clone()), origin_addr.to_string()),
        (
            Origin::new(origin.clone()).with_preserved_host(),
            "site.example".to_owned(),
        ),
        (
            Origin::new(origin).with_host(public),
            "public.example".to_owned(),
        ),
    ] {
        let target = origin.authority().clone();
        let (router, upstream_id, _, origin_metrics) =
            spawn_upstream_proxy_with_auth(Remap(origin)).await?;
        let destination = EndpointAuthority::new(upstream_id, site.clone());
        let request = http::Request::get("/").body(Empty::new()).anyerr()?;
        let response = proxy.send_request(&destination, request).await.anyerr()?;
        let body = response.into_body().collect().await.anyerr()?.to_bytes();
        assert_eq!(&body[..], expected.as_bytes());
        assert!(origin_metrics.origin(&site).is_none());
        let accepted = origin_metrics
            .origin(&target)
            .map(|m| m.requests_accepted.get());
        assert_eq!(accepted, Some(u64::from(cfg!(feature = "metrics"))));
        router.shutdown().await.anyerr()?;
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_preserved_host_is_the_request_target() -> Result {
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_host(listener)));
    let origin = Authority::from(origin_addr);
    let (router, upstream_id, ..) =
        spawn_upstream_proxy_with_auth(Remap(Origin::new(origin).with_preserved_host())).await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;
    let mut stream = TcpStream::connect(proxy_addr).await?;
    stream
        .write_all(
            b"GET http://site.example/ HTTP/1.1\r\nHost: admin.internal\r\n\
              Host: site.example\r\nConnection: close\r\n\r\n",
        )
        .await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"site.example");
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_origin_at_an_address_receives_the_requested_host() -> Result {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task = AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_host(listener)));
    let origin = Origin::from(origin_addr).with_preserved_host();
    let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(Remap(origin)).await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let site = Authority::new("site.example", 80)?;
    let destination = EndpointAuthority::new(upstream_id, site);
    let request = http::Request::get("/").body(Empty::new()).anyerr()?;
    let response = proxy.send_request(&destination, request).await.anyerr()?;
    let body = response.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(&body[..], b"site.example");
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// Redirects to the origin's authority are mapped back to the requested authority.
#[tokio::test]
#[traced_test]
async fn test_redirects_to_the_origin_are_mapped_back() -> Result {
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_redirect_to_host(listener)));
    let origin = Origin::from(origin_addr);
    let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(Remap(origin)).await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let site = Authority::new("site.example", 80)?;
    let destination = EndpointAuthority::new(upstream_id, site);
    for path in ["/moved", "/moved/https"] {
        let request = http::Request::get(path).body(Empty::new()).anyerr()?;
        let response = proxy.send_request(&destination, request).await.anyerr()?;
        assert_eq!(
            response.headers()[http::header::LOCATION],
            "http://site.example/landed?a#b"
        );
    }
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_redirects_to_the_origin_map_to_the_public_url() -> Result {
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_redirect_to_host(listener)));
    let public = Authority::new("public.example", 443)?;
    let origin = Origin::from(origin_addr).with_public_url(Scheme::HTTPS, public);
    let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(Remap(origin)).await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let site = Authority::new("site.example", 80)?;
    let destination = EndpointAuthority::new(upstream_id, site);
    for path in ["/moved", "/moved/https"] {
        let request = http::Request::get(path).body(Empty::new()).anyerr()?;
        let response = proxy.send_request(&destination, request).await.anyerr()?;
        assert_eq!(
            response.headers()[http::header::LOCATION],
            "https://public.example/landed?a#b"
        );
    }
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[test]
fn test_locations_map_to_the_public_url_or_its_path() -> Result {
    let origin = Origin::new(Authority::new("localhost", 3000)?)
        .with_public_url(Scheme::HTTPS, Authority::new("public.example", 443)?);
    let relative = origin.clone().with_relative_redirects();
    let requested = Authority::new("site.example", 80)?;
    let map = |origin: &Origin, location: &'static str| {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::LOCATION, location.parse().unwrap());
        headers.insert(http::header::CONTENT_LOCATION, location.parse().unwrap());
        origin.map_locations(&mut headers, &Scheme::HTTP, &requested);
        assert_eq!(
            headers[http::header::LOCATION],
            headers[http::header::CONTENT_LOCATION]
        );
        headers[http::header::LOCATION].to_str().unwrap().to_owned()
    };
    for (location, public, path) in [
        (
            "http://localhost:3000/a?b#c",
            "https://public.example/a?b#c",
            "/a?b#c",
        ),
        ("https://LOCALHOST:3000", "https://public.example/", "/"),
        ("http://public.example/a", "https://public.example/a", "/a"),
        (
            "https://public.example:443/a",
            "https://public.example/a",
            "/a",
        ),
    ] {
        assert_eq!(map(&origin, location), public, "{location}");
        assert_eq!(map(&relative, location), path, "{location}");
    }
    for location in [
        "http://localhost:3001/a",
        "https://public.example:8443/a",
        "https://other.example/a",
        "ftp://localhost:3000/a",
        "/a",
    ] {
        assert_eq!(map(&origin, location), location);
        assert_eq!(map(&relative, location), location);
    }
    let private = Origin::new(origin.authority().clone());
    let location = "https://localhost:3000/a";
    assert_eq!(map(&private, location), "http://site.example/a");
    assert_eq!(map(&private.with_relative_redirects(), location), "/a");
    Ok(())
}

#[test]
fn test_relative_redirects_stay_on_the_origin() -> Result {
    let origin = Origin::new(Authority::new("localhost", 3000)?)
        .with_public_url(Scheme::HTTPS, Authority::new("public.example", 443)?);
    let base = reqwest::Url::parse("https://public.example/base/").anyerr()?;
    for (location, path, query, fragment) in [
        (
            "http://localhost:3000//evil.example/x",
            "//evil.example/x",
            None,
            None,
        ),
        (
            "http://localhost:3000/\\evil.example",
            "//evil.example",
            None,
            None,
        ),
        (
            "http://localhost:3000//evil.example?a=b",
            "//evil.example",
            Some("a=b"),
            None,
        ),
        (
            "http://localhost:3000//evil.example#c",
            "//evil.example",
            None,
            Some("c"),
        ),
        ("http://localhost:3000/a?b#c", "/a", Some("b"), Some("c")),
    ] {
        for origin in [origin.clone(), origin.clone().with_relative_redirects()] {
            let names = [http::header::LOCATION, http::header::CONTENT_LOCATION];
            let mut headers = http::HeaderMap::new();
            for name in &names {
                headers.insert(name, location.parse().anyerr()?);
            }
            let requested = Authority::new("site.example", 80)?;
            origin.map_locations(&mut headers, &Scheme::HTTP, &requested);
            for name in &names {
                let mapped = headers[name].to_str().anyerr()?;
                let url = base.join(mapped).anyerr()?;
                assert_eq!(url.host_str(), Some("public.example"), "{mapped}");
                assert_eq!(url.path(), path, "{mapped}");
                assert_eq!(url.query(), query, "{mapped}");
                assert_eq!(url.fragment(), fragment, "{mapped}");
            }
        }
    }
    Ok(())
}

/// A rejection reaches the client with its status.
#[tokio::test]
#[traced_test]
async fn test_rejections_answer_with_their_status() -> Result {
    let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(RejectAsBadRequest).await?;
    let proxy = DownstreamProxy::new(bind_endpoint().await?);
    let site = Authority::new("site.example", 80)?;
    let destination = EndpointAuthority::new(upstream_id, site);
    let request = http::Request::get("/").body(Empty::new()).anyerr()?;
    let response = proxy.send_request(&destination, request).await.anyerr()?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    router.shutdown().await.anyerr()?;
    Ok(())
}

/// Returns the headers an origin gets for a request with forwarded headers, under `policy`.
async fn forwarded_headers_at_origin(
    policy: impl FnOnce(EndpointId) -> ForwardedHeaders,
    origin: impl FnOnce(Origin) -> Origin,
    downstream: impl FnOnce(DownstreamProxy) -> DownstreamProxy,
) -> Result<(EndpointId, HashMap<String, String>)> {
    let request = http::Request::get("/")
        .header(http::header::HOST, "visitor.example")
        .header("x-forwarded-for", "127.0.0.1")
        .header("x-forwarded-proto", "http")
        .header("x-real-ip", "127.0.0.1")
        .header("forwarded", "for=127.0.0.1")
        .body(http_body_util::Empty::new())
        .anyerr()?;
    headers_at_origin(policy, origin, downstream, request).await
}

/// Returns the `X-Forwarded-Host` an origin gets for `request`, with the option at `is_enabled`.
async fn forwarded_host_at_origin(
    is_enabled: bool,
    request: http::Request<http_body_util::Empty<bytes::Bytes>>,
) -> Result<Option<String>> {
    let (_, mut headers) = headers_at_origin(
        |_| ForwardedHeaders::PassThrough,
        |origin| origin,
        |proxy| proxy.with_forwarded_host(is_enabled),
        request,
    )
    .await?;
    Ok(headers.remove("x-forwarded-host"))
}

/// Returns the headers an origin gets for `request` sent with `send_request`, under `policy`.
async fn headers_at_origin(
    policy: impl FnOnce(EndpointId) -> ForwardedHeaders,
    origin: impl FnOnce(Origin) -> Origin,
    downstream: impl FnOnce(DownstreamProxy) -> DownstreamProxy,
    request: http::Request<http_body_util::Empty<bytes::Bytes>>,
) -> Result<(EndpointId, HashMap<String, String>)> {
    let listener = TcpListener::bind("localhost:0").await?;
    let origin_addr = listener.local_addr()?;
    let _origin_task =
        AbortOnDropHandle::new(tokio::spawn(origin_server::run_echo_headers(listener)));
    let endpoint = bind_endpoint().await?;
    let downstream_id = endpoint.id();
    let proxy = downstream(DownstreamProxy::new(endpoint));
    let origin = origin(Origin::from(origin_addr));
    let upstream = UpstreamProxy::new(Remap(origin)).with_forwarded_headers(policy(downstream_id));
    let router = spawn_router(upstream).await?;
    let site = Authority::new("site.example", 80)?;
    let destination = EndpointAuthority::new(router.endpoint().id(), site);
    let response = proxy.send_request(&destination, request).await.anyerr()?;
    let body = response.into_body().collect().await.anyerr()?.to_bytes();
    let headers = String::from_utf8_lossy(&body)
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    router.shutdown().await.anyerr()?;
    Ok((downstream_id, headers))
}

fn assert_endpoint_ip(value: &str, endpoint_id: EndpointId) -> Result {
    let octets = value.parse::<Ipv6Addr>().anyerr()?.octets();
    assert_eq!(octets[..8], [1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(octets[8..], endpoint_id.as_bytes()[..8]);
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_forwarded_headers_are_replaced_by_default() -> Result {
    let proto = http::HeaderName::from_static("x-forwarded-proto");
    let https = http::HeaderValue::from_static("https");
    let (id, headers) = forwarded_headers_at_origin(
        |_| ForwardedHeaders::default(),
        |origin| origin.with_header(proto, https),
        |proxy| proxy,
    )
    .await?;
    assert_endpoint_ip(&headers["x-forwarded-for"], id)?;
    assert_eq!(headers["forwarded"], format!("for=\"_{id}\""));
    assert_eq!(headers["x-forwarded-proto"], "https");
    assert!(!headers.contains_key("x-forwarded-host"));
    assert!(!headers.contains_key("x-real-ip"));
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_public_url_sets_forwarded_host_and_proto() -> Result {
    let public = Authority::new("public.example", 8443)?;
    let (_, headers) = forwarded_headers_at_origin(
        |_| ForwardedHeaders::PassThrough,
        |origin| origin.with_public_url(Scheme::HTTPS, public),
        |proxy| proxy,
    )
    .await?;
    assert_eq!(headers["x-forwarded-host"], "public.example:8443");
    assert_eq!(headers["x-forwarded-proto"], "https");
    assert_eq!(headers["x-forwarded-for"], "127.0.0.1");
    assert_eq!(
        headers["forwarded"],
        "for=127.0.0.1, host=\"public.example:8443\";proto=https"
    );
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_public_url_joins_the_element_of_the_address() -> Result {
    let public = Authority::new("public.example", 443)?;
    let (id, headers) = forwarded_headers_at_origin(
        |_| ForwardedHeaders::default(),
        |origin| origin.with_public_url(Scheme::HTTPS, public),
        |proxy| proxy,
    )
    .await?;
    assert_eq!(
        headers["forwarded"],
        format!("for=\"_{id}\";host=public.example;proto=https")
    );
    assert_eq!(headers["x-forwarded-host"], "public.example");
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_forwarded_headers_pass_through() -> Result {
    let (_, headers) = forwarded_headers_at_origin(
        |_| ForwardedHeaders::PassThrough,
        |origin| origin,
        |proxy| proxy,
    )
    .await?;
    assert_eq!(headers["x-forwarded-for"], "127.0.0.1");
    assert_eq!(headers["forwarded"], "for=127.0.0.1");
    assert_eq!(headers["x-forwarded-proto"], "http");
    assert_eq!(headers["x-forwarded-host"], "visitor.example");
    assert_eq!(headers["x-real-ip"], "127.0.0.1");
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_trusted_endpoints_keep_forwarded_headers() -> Result {
    let (id, headers) = forwarded_headers_at_origin(
        |id| ForwardedHeaders::Trust([id].into()),
        |origin| origin,
        |proxy| proxy,
    )
    .await?;
    let (client, peer) = headers["x-forwarded-for"]
        .split_once(", ")
        .expect("endpoint address appended");
    assert_eq!(client, "127.0.0.1");
    assert_endpoint_ip(peer, id)?;
    assert_eq!(
        headers["forwarded"],
        format!("for=127.0.0.1, for=\"_{id}\"")
    );
    assert_eq!(headers["x-forwarded-proto"], "http");
    assert_eq!(headers["x-forwarded-host"], "visitor.example");
    assert_eq!(headers["x-real-ip"], "127.0.0.1");
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_forwards_the_h1_host_if_on() -> Result {
    for (is_enabled, host) in [(true, Some("visitor.example")), (false, None)] {
        let (_, headers) = forwarded_headers_at_origin(
            |_| ForwardedHeaders::PassThrough,
            |origin| origin,
            |proxy| proxy.with_forwarded_host(is_enabled),
        )
        .await?;
        assert_eq!(headers.get("x-forwarded-host").map(String::as_str), host);
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_forwards_the_h2_authority_as_host() -> Result {
    let request = http::Request::get("http://visitor.example/")
        .version(http::Version::HTTP_2)
        .body(http_body_util::Empty::new())
        .anyerr()?;
    let host = forwarded_host_at_origin(true, request).await?;
    assert_eq!(host.as_deref(), Some("visitor.example"));
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_forwards_the_uri_authority_without_userinfo() -> Result {
    for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
        let request = http::Request::get("http://demo:sample@visitor.example:8080/path")
            .version(version)
            .body(http_body_util::Empty::new())
            .anyerr()?;
        let host = forwarded_host_at_origin(true, request).await?;
        assert_eq!(host.as_deref(), Some("visitor.example:8080"), "{version:?}");
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_downstream_replaces_a_client_forwarded_host() -> Result {
    for (is_enabled, expected) in [(true, Some("visitor.example")), (false, None)] {
        for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
            let request = match version {
                http::Version::HTTP_2 => http::Request::get("http://visitor.example/"),
                _ => http::Request::get("/").header(http::header::HOST, "visitor.example"),
            }
            .version(version)
            .header("x-forwarded-host", "chosen.example")
            .body(http_body_util::Empty::new())
            .anyerr()?;
            let host = forwarded_host_at_origin(is_enabled, request).await?;
            assert_eq!(host.as_deref(), expected, "{version:?}");
        }
    }
    Ok(())
}

#[test]
fn test_absolute_authority_forwards_the_h2_authority_as_host() -> Result {
    let (parts, ()) = http::Request::get("https://visitor.example/path")
        .version(http::Version::HTTP_2)
        .header("x-forwarded-host", "chosen.example")
        .body(())
        .anyerr()?
        .into_parts();
    let mut req = HttpRequest::from_parts(parts);
    req.set_absolute_target(Scheme::HTTP, Authority::new("example.com", 80)?)?;
    assert_eq!(req.headers["x-forwarded-host"], "visitor.example");
    assert_eq!(req.headers[http::header::HOST], "example.com");
    Ok(())
}

/// The default port stays out of the rewritten target and `Host`.
#[test]
fn test_absolute_authority_omits_default_port() -> Result {
    for (port, target, host) in [
        (80, "http://example.com/path", "example.com"),
        (8080, "http://example.com:8080/path", "example.com:8080"),
    ] {
        let (parts, ()) = http::Request::get("/path").body(()).anyerr()?.into_parts();
        let mut req = HttpRequest::from_parts(parts);
        req.set_absolute_target(Scheme::HTTP, Authority::new("example.com", port)?)?;
        assert_eq!(req.uri.to_string(), target);
        assert_eq!(req.headers[http::header::HOST], host);
    }
    Ok(())
}

#[tokio::test]
async fn test_request_head_keeps_the_target_byte_for_byte() -> Result {
    for (target, written) in [
        ("http://example.com/a/%2e%2e/b/../c/{x}?q='x", None),
        ("http://example.com/path?", None),
        ("/path?", None),
        ("example.com:443", None),
        ("http://example.com", Some("http://example.com/")),
    ] {
        let (parts, ()) = http::Request::get(target).body(()).anyerr()?.into_parts();
        let mut head = Vec::new();
        HttpRequest::from_parts(parts).write(&mut head).await?;
        let written = written.unwrap_or(target);
        assert_eq!(head, format!("GET {written} HTTP/1.1\r\n\r\n").as_bytes());
    }
    Ok(())
}

#[test]
fn test_forwarded_for_omits_the_port() -> Result {
    for (client_addr, value) in [
        ("192.0.2.1:4242", "192.0.2.1"),
        ("[2001:db8::1]:4242", "2001:db8::1"),
    ] {
        let (parts, ()) = http::Request::get("/").body(()).anyerr()?.into_parts();
        let mut req = HttpRequest::from_parts(parts);
        req.append_forwarded_for(client_addr.parse().anyerr()?)
            .anyerr()?;
        assert_eq!(req.headers["x-forwarded-for"], value);
    }
    Ok(())
}

#[test]
fn test_set_target_keeps_the_origin_port() -> Result {
    let request = HttpRequest::parse(b"GET https://allowed/path HTTP/1.1\r\n\r\n")?;
    let mut req = request
        .expect("a complete request")
        .try_into_proxy_request()?;
    assert_eq!(req.authority().port(), 443);
    req.set_target(Scheme::HTTPS, Authority::new("10.0.0.5", 80)?)?;
    assert_eq!(req.authority().port(), 80);
    let HttpProxyRequestKind::Absolute { uri, .. } = req.kind() else {
        n0_error::bail_any!("not an absolute-form request");
    };
    assert_eq!(*uri, Uri::from_static("https://10.0.0.5:80/path"));
    Ok(())
}

#[tokio::test]
async fn test_accept_all_forwards_to_the_target() -> Result {
    let head = b"GET http://site.example:8080/ HTTP/1.1\r\nHost: site.example:8080\r\n\r\n";
    let request = HttpRequest::parse(head)?
        .unwrap()
        .try_into_proxy_request()?;
    let remote_id = iroh::SecretKey::from_bytes(&[1; 32]).public();
    let Resolution::Forward(origin) = AcceptAll.resolve(remote_id, &request).await.unwrap() else {
        panic!("AcceptAll answered directly");
    };
    assert_eq!(origin.authority(), &Authority::new("site.example", 8080)?);
    Ok(())
}

#[test]
fn test_downstream_proxy_builds_its_pool_on_first_use() -> Result {
    let runtime = tokio::runtime::Runtime::new()?;
    let endpoint = runtime.block_on(bind_endpoint())?;
    let proxy = DownstreamProxy::new(endpoint)
        .with_connect_timeout(Some(Duration::from_secs(5)))
        .with_idle_timeout(Some(Duration::from_secs(5)));
    runtime.block_on(async move {
        let (router, upstream_id) = spawn_upstream_proxy().await?;
        let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
        let destination = EndpointAuthority::new(upstream_id, Authority::from(origin_addr));
        let request = http::Request::get("/").body(Empty::new()).anyerr()?;
        let response = proxy.send_request(&destination, request).await.anyerr()?;
        assert_eq!(response.status(), StatusCode::OK);
        router.shutdown().await.anyerr()?;
        Ok(())
    })
}

#[tokio::test]
#[traced_test]
async fn test_counters_count_only_with_the_metrics_feature() -> Result {
    let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
    let (router, upstream_id, upstream_metrics, _) =
        spawn_upstream_proxy_with_auth(AcceptAll).await?;
    let mode = reverse_mode(upstream_id, origin_addr);
    let (proxy_addr, _, downstream_metrics, _proxy_task) =
        spawn_downstream_proxy_with_metrics(mode).await?;
    let res = reqwest::get(format!("http://{proxy_addr}/"))
        .await
        .anyerr()?;
    assert_eq!(res.status(), StatusCode::OK);
    let expected = u64::from(cfg!(feature = "metrics"));
    assert_eq!(downstream_metrics.requests_accepted.get(), expected);
    assert_eq!(upstream_metrics.requests_accepted.get(), expected);
    router.shutdown().await.anyerr()?;
    Ok(())
}

#[cfg(feature = "origin-tls")]
mod tls {
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    };
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::upstream::OriginTls;

    /// Origin resolver that sends every request to one origin, over TLS for an `https` target.
    struct RemapByScheme(Authority);

    impl OriginResolver for RemapByScheme {
        async fn resolve(
            &self,
            _remote_id: EndpointId,
            req: &HttpProxyRequest,
        ) -> Result<Resolution, Deny> {
            let origin = Origin::new(self.0.clone());
            let is_https = req.scheme() == Some(&http::uri::Scheme::HTTPS);
            match is_https {
                true => Ok(origin.with_tls().into()),
                false => Ok(origin.into()),
            }
        }
    }

    /// Spawns a TLS origin at `localhost` with a self-signed certificate, answering with the request line.
    async fn spawn_tls_origin()
    -> Result<(Authority, CertificateDer<'static>, AbortOnDropHandle<()>)> {
        let key = rcgen::generate_simple_self_signed(["localhost".to_owned()]).anyerr()?;
        let cert = key.cert.der().clone();
        let private_key = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
        let config = ServerConfig::builder_with_provider(iroh::tls::default_provider())
            .with_safe_default_protocol_versions()
            .anyerr()?
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], private_key.into())
            .anyerr()?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("localhost:0").await?;
        let authority = Authority::new("localhost", listener.local_addr()?.port())?;
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or_default();
                let request = String::from_utf8_lossy(&buf[..n]);
                let line = request.lines().next().unwrap_or_default();
                let length = line.len();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{line}");
                stream.write_all(response.as_bytes()).await.ok();
            }
        });
        Ok((authority, cert, AbortOnDropHandle::new(task)))
    }

    /// Sends a request for `site.example` through `proxy`, and returns the status and body.
    async fn get_through_upstream(proxy: UpstreamProxy) -> Result<(StatusCode, Vec<u8>)> {
        let router = spawn_router(proxy).await?;
        let head = "GET http://site.example/tls HTTP/1.1\r\nHost: site.example\r\n\r\n";
        let (response, body) = send_raw_to_upstream(router.endpoint().id(), head)
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()??;
        router.shutdown().await.anyerr()?;
        Ok((response.status, body))
    }

    #[tokio::test]
    #[traced_test]
    async fn test_tls_origin_with_a_trusted_certificate_receives_the_request() -> Result {
        let (origin, cert, _origin_task) = spawn_tls_origin().await?;
        let mut roots = RootCertStore::empty();
        roots.add(cert).anyerr()?;
        let config = ClientConfig::builder_with_provider(iroh::tls::default_provider())
            .with_safe_default_protocol_versions()
            .anyerr()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let proxy = UpstreamProxy::new(Remap(Origin::new(origin).with_tls()))
            .with_origin_tls(OriginTls::from(Arc::new(config)));
        let (status, body) = get_through_upstream(proxy).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"GET /tls HTTP/1.1");
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_send_request_reaches_a_tls_origin_with_an_https_uri() -> Result {
        let (origin, cert, _origin_task) = spawn_tls_origin().await?;
        let mut roots = RootCertStore::empty();
        roots.add(cert).anyerr()?;
        let config = ClientConfig::builder_with_provider(iroh::tls::default_provider())
            .with_safe_default_protocol_versions()
            .anyerr()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let proxy = UpstreamProxy::new(RemapByScheme(origin))
            .with_origin_tls(OriginTls::from(Arc::new(config)));
        let router = spawn_router(proxy).await?;
        let downstream = DownstreamProxy::new(bind_endpoint().await?);
        let site = Authority::new("site.example", 443)?;
        let destination = EndpointAuthority::new(router.endpoint().id(), site);
        for (uri, status, body) in [
            (
                "https://site.example/tls",
                StatusCode::OK,
                &b"GET /tls HTTP/1.1"[..],
            ),
            ("/tls", StatusCode::BAD_GATEWAY, b""),
        ] {
            let request = http::Request::get(uri).body(Empty::new()).anyerr()?;
            let response = downstream
                .send_request(&destination, request)
                .await
                .anyerr()?;
            assert_eq!(response.status(), status, "{uri}");
            let received = response.into_body().collect().await.anyerr()?.to_bytes();
            assert_eq!(&received[..], body, "{uri}");
        }
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_tls_origin_needs_origin_tls() -> Result {
        let (origin, _, _origin_task) = spawn_tls_origin().await?;
        let proxy = UpstreamProxy::new(Remap(Origin::new(origin).with_tls()));
        let (status, _) = get_through_upstream(proxy).await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_plain_origin_stays_plain_with_origin_tls() -> Result {
        let (origin_addr, _origin_task) = spawn_origin_server("plain").await?;
        let proxy = UpstreamProxy::new(Remap(Origin::from(origin_addr)))
            .with_origin_tls(OriginTls::platform()?);
        let (status, body) = get_through_upstream(proxy).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"plain GET /tls");
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_self_signed_loopback_origin_needs_the_danger_option() -> Result {
        let (origin, _, _origin_task) = spawn_tls_origin().await?;
        let platform = OriginTls::platform()?;
        for (tls, expected) in [
            (platform.clone(), StatusCode::BAD_GATEWAY),
            (
                platform.danger_accept_invalid_loopback_certs(),
                StatusCode::OK,
            ),
        ] {
            let origin = Origin::new(origin.clone()).with_tls();
            let proxy = UpstreamProxy::new(Remap(origin)).with_origin_tls(tls);
            let (status, _) = get_through_upstream(proxy).await?;
            assert_eq!(status, expected);
        }
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_proxy_status_on_tls_failures() -> Result {
        let (tls_origin, _, _tls_task) = spawn_tls_origin().await?;
        let (plain_addr, _plain_task) = spawn_origin_server("plain").await?;
        let listener = TcpListener::bind("localhost:0").await?;
        let silent_origin = Authority::new("localhost", listener.local_addr()?.port())?;
        let _silent_task = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut accepted = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted.push(stream);
            }
        }));
        let platform = OriginTls::platform()?;
        for (origin, tls, status, expected) in [
            (
                Origin::new(tls_origin.clone()),
                Some(platform.clone()),
                StatusCode::BAD_GATEWAY,
                "tls_certificate_error",
            ),
            (
                Origin::from(plain_addr),
                Some(platform.clone()),
                StatusCode::BAD_GATEWAY,
                "tls_protocol_error",
            ),
            (
                Origin::new(silent_origin),
                Some(platform),
                StatusCode::GATEWAY_TIMEOUT,
                "connection_timeout",
            ),
            (
                Origin::new(tls_origin),
                None,
                StatusCode::INTERNAL_SERVER_ERROR,
                "proxy_configuration_error",
            ),
        ] {
            let proxy = UpstreamProxy::new(Remap(origin.with_tls()));
            let proxy = match tls {
                Some(tls) => proxy.with_origin_tls(tls),
                None => proxy,
            };
            let router = spawn_router(proxy).await?;
            let head = "GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n";
            let (response, _) = send_raw_to_upstream(router.endpoint().id(), head).await?;
            assert_eq!(response.status, status, "{expected}");
            let status = format!("iroh-proxy-upstream; error={expected}");
            assert_eq!(proxy_status(&response), Some(status.as_str()));
            router.shutdown().await.anyerr()?;
        }
        Ok(())
    }
}

const GET_REQUEST: &str = "GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n";
const HEAD_REQUEST: &str = "HEAD http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n";
const CONNECT_REQUEST: &str = "CONNECT site.example:80 HTTP/1.1\r\nHost: site.example:80\r\n\r\n";

#[tokio::test]
#[traced_test]
async fn test_direct_responses_are_framed_by_their_body() -> Result {
    for (head, status, length, body) in [
        (
            GET_REQUEST,
            StatusCode::FORBIDDEN,
            Some("6"),
            &b"denied"[..],
        ),
        (CONNECT_REQUEST, StatusCode::FORBIDDEN, Some("6"), b"denied"),
        (HEAD_REQUEST, StatusCode::OK, None, b""),
        (GET_REQUEST, StatusCode::NO_CONTENT, None, b""),
        (GET_REQUEST, StatusCode::NOT_MODIFIED, None, b""),
    ] {
        let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(RespondWith(status)).await?;
        let (response, received) = send_raw_to_upstream(upstream_id, head).await?;
        assert_eq!(response.status, status, "{head}");
        let header = |name| response.headers.get(name).and_then(|v| v.to_str().ok());
        assert_eq!(
            header(http::header::CONTENT_LENGTH.as_str()),
            length,
            "{head}"
        );
        assert_eq!(received, body, "{head}");
        assert_eq!(header("x-kept"), Some("1"));
        for name in ["transfer-encoding", "connection", "x-hop"] {
            assert_eq!(header(name), None, "{name}");
        }
        router.shutdown().await.anyerr()?;
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_direct_responses_claiming_a_handoff_get_500() -> Result {
    for (head, status) in [
        (CONNECT_REQUEST, StatusCode::OK),
        (GET_REQUEST, StatusCode::SWITCHING_PROTOCOLS),
    ] {
        let (router, upstream_id, ..) = spawn_upstream_proxy_with_auth(RespondWith(status)).await?;
        let (response, received) = send_raw_to_upstream(upstream_id, head).await?;
        assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR, "{head}");
        assert!(received.is_empty());
        router.shutdown().await.anyerr()?;
    }
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_listener_forwards_the_body_of_a_refused_connect() -> Result {
    let (router, upstream_id, ..) =
        spawn_upstream_proxy_with_auth(RespondWith(StatusCode::FORBIDDEN)).await?;
    let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
    let (proxy_addr, _, _proxy_task) = spawn_downstream_proxy(mode).await?;

    let mut stream = TcpStream::connect(proxy_addr).await?;
    stream.write_all(CONNECT_REQUEST.as_bytes()).await?;
    let (status, body) = read_http_response(&mut stream).await?;
    assert_eq!(status, StatusCode::FORBIDDEN.as_u16());
    assert_eq!(body, b"denied");

    let (mut sender, _conn_task) = h2_handshake(proxy_addr).await?;
    let request = hyper::Request::builder()
        .method(http::Method::CONNECT)
        .uri("site.example:80")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .anyerr()?;
    let response = sender.send_request(request).await.anyerr()?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response.into_body().collect().await.anyerr()?.to_bytes();
    assert_eq!(&body[..], b"denied");
    router.shutdown().await.anyerr()?;
    Ok(())
}

mod origin_server {
    use std::{convert::Infallible, error::Error};

    use fastwebsockets::{FragmentCollector, Frame, OpCode, Payload, WebSocketError};
    use http::HeaderValue;
    use http_body_util::{BodyExt, Empty, Full};
    use hyper::{
        Request, Response,
        body::{Body, Bytes, Incoming},
        server::conn::http1,
        service::service_fn,
    };
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;
    use tracing::debug;

    /// Serves each connection to `listener` with `handler`, with upgrades.
    async fn serve<F, Fut, B, E>(listener: TcpListener, handler: F)
    where
        F: Fn(Request<Incoming>) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Result<Response<B>, E>> + Send + 'static,
        B: Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn Error + Send + Sync>>,
        E: Into<Box<dyn Error + Send + Sync>>,
    {
        while let Ok((stream, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::task::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(handler))
                    .with_upgrades()
                    .await;
            });
        }
    }

    /// Returns "{label} {METHOD} {PATH}" as response body.
    pub(super) async fn run(listener: TcpListener, label: &'static str) {
        serve(listener, move |req| async move {
            debug!("origin {label}: {req:?}");
            let body = format!("{label} {} {}", req.method(), req.uri().path());
            let len = body.len();
            let mut res = Response::new(Full::new(Bytes::from(body)));
            res.headers_mut().insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&len.to_string()).unwrap(),
            );
            Ok::<_, Infallible>(res)
        })
        .await
    }

    /// Returns the request's `Host` as response body.
    pub(super) async fn run_echo_host(listener: TcpListener) {
        serve(listener, |req| async move {
            let host = req.headers()[http::header::HOST].as_bytes().to_vec();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(host))))
        })
        .await
    }

    /// Returns the request's headers as `name: value` lines.
    pub(super) async fn run_echo_headers(listener: TcpListener) {
        serve(listener, |req| async move {
            let lines: String = req
                .headers()
                .iter()
                .map(|(name, value)| format!("{name}: {}\n", value.to_str().unwrap()))
                .collect();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(lines))))
        })
        .await
    }

    /// Redirects every request to `/landed?a#b` on the request's `Host`, by https for `.../https`.
    pub(super) async fn run_redirect_to_host(listener: TcpListener) {
        serve(listener, |req| async move {
            let host = req.headers()[http::header::HOST].to_str().unwrap();
            let scheme = match req.uri().path().ends_with("/https") {
                true => "https",
                false => "http",
            };
            let location = format!("{scheme}://{host}/landed?a#b");
            let mut res = Response::new(Empty::<Bytes>::new());
            *res.status_mut() = http::StatusCode::FOUND;
            res.headers_mut().insert(
                http::header::LOCATION,
                HeaderValue::from_str(&location).unwrap(),
            );
            Ok::<_, Infallible>(res)
        })
        .await
    }

    /// Redirects every request to `/landed`.
    pub(super) async fn run_redirect(listener: TcpListener) {
        serve(listener, |_req| async {
            let mut res = Response::new(Empty::<Bytes>::new());
            *res.status_mut() = http::StatusCode::FOUND;
            res.headers_mut()
                .insert(http::header::LOCATION, HeaderValue::from_static("/landed"));
            Ok::<_, Infallible>(res)
        })
        .await
    }

    /// Answers every request with `count` bytes, one each `interval`.
    pub(super) async fn run_slow_stream(
        listener: TcpListener,
        count: usize,
        interval: std::time::Duration,
    ) {
        serve(listener, move |_req| async move {
            let chunks = n0_future::stream::unfold(0, move |sent| async move {
                if sent == count {
                    return None;
                }
                tokio::time::sleep(interval).await;
                let frame = hyper::body::Frame::data(Bytes::from_static(b"x"));
                Some((Ok::<_, Infallible>(frame), sent + 1))
            });
            Ok::<_, Infallible>(Response::new(http_body_util::StreamBody::new(chunks)))
        })
        .await
    }

    /// Streams each request's body back as the response body.
    pub(super) async fn run_echo_stream(listener: TcpListener) {
        serve(listener, |req: Request<Incoming>| async move {
            Ok::<_, Infallible>(Response::new(req.into_body()))
        })
        .await
    }

    /// Returns "{label} {METHOD} {PATH}: {BODY}" as response body.
    pub(super) async fn run_echo_body(listener: TcpListener, label: &'static str) {
        serve(listener, move |req| async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let body_bytes = req.collect().await.unwrap().to_bytes();
            let body_str = String::from_utf8_lossy(&body_bytes);
            let response = format!("{label} {method} {path}: {body_str}");
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(response))))
        })
        .await
    }

    /// WebSocket echo server that echoes text messages back.
    /// Routes:
    /// - `/ws` - WebSocket upgrade endpoint that echoes text messages
    /// - Other paths - Returns normal HTTP response
    pub(super) async fn run_with_websocket(listener: TcpListener, label: &'static str) {
        serve(listener, move |mut req| async move {
            debug!("origin {label}: {req:?}");
            let path = req.uri().path().to_string();

            // Check if this is a WebSocket upgrade request to /ws
            if path == "/ws" && fastwebsockets::upgrade::is_upgrade_request(&req) {
                let (response, fut) = fastwebsockets::upgrade::upgrade(&mut req).unwrap();
                tokio::spawn(async move {
                    if let Err(e) = handle_websocket(fut).await {
                        debug!("WebSocket error: {e:?}");
                    }
                });
                return Ok(response.map(|_| Empty::new().map_err(|e| match e {}).boxed()));
            }

            // Normal HTTP response
            let body = format!("{label} {} {path}", req.method());
            let len = body.len();
            let mut res =
                Response::new(Full::new(Bytes::from(body)).map_err(|e| match e {}).boxed());
            res.headers_mut().insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&len.to_string()).unwrap(),
            );
            Ok::<_, WebSocketError>(res)
        })
        .await
    }

    async fn handle_websocket(
        fut: fastwebsockets::upgrade::UpgradeFut,
    ) -> Result<(), WebSocketError> {
        let ws = fut.await?;
        let mut ws = FragmentCollector::new(ws);

        loop {
            let frame = ws.read_frame().await?;
            match frame.opcode {
                OpCode::Close => break,
                OpCode::Text => {
                    // Echo text messages back
                    let payload = frame.payload.to_vec();
                    ws.write_frame(Frame::text(Payload::Owned(payload))).await?;
                }
                OpCode::Binary => {
                    // Echo binary messages back too
                    let payload = frame.payload.to_vec();
                    ws.write_frame(Frame::binary(Payload::Owned(payload)))
                        .await?;
                }
                _ => {}
            }
        }

        Ok(())
    }
}

#[cfg(feature = "metrics")]
mod metrics {
    use bytes::Bytes;

    use super::*;

    struct RejectAll;

    impl EndpointResolver for RejectAll {
        async fn resolve(
            &self,
            _client_addr: ClientAddr,
            _req: &mut HttpRequest,
        ) -> Result<EndpointId, Deny> {
            Err(Deny::bad_request("denied by RejectAll"))
        }
    }

    #[tokio::test]
    #[traced_test]
    async fn http_metrics_track_requests() -> Result {
        let (origin_addr, origin_task) = spawn_origin_server_echo_body("origin").await?;
        let (upstream_router, upstream_id, upstream_metrics, origin_metrics) =
            spawn_upstream_proxy_with_auth(AcceptAll).await?;
        let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
        let (proxy_addr, _, downstream_metrics, proxy_task) =
            spawn_downstream_proxy_with_metrics(mode).await?;
        let client = proxied_client(proxy_addr)?;
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(1);
        let body = reqwest::Body::wrap_stream(tokio_stream::wrappers::ReceiverStream::new(rx));

        // we spawn a separate task to ensure active_requests is 1 if the body is not yet terminated.
        // need to do this in a task to not deadlock, because post.send().await waits for the response.
        let body_task = tokio::task::spawn({
            let downstream_metrics = downstream_metrics.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                tx.send(Ok(Bytes::from("hello"))).await.unwrap();
                assert_eq!(downstream_metrics.active_requests(), 1);
                drop(tx);
            }
        });
        let res = client
            .post(format!("http://{origin_addr}/upload"))
            .body(body)
            .send()
            .await
            .anyerr()?;
        body_task.await.expect("task panicked");
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.bytes().await.anyerr()?;
        assert_eq!(body.as_ref(), b"origin POST /upload: hello");
        assert_eq!(downstream_metrics.active_requests(), 0);
        assert_eq!(downstream_metrics.requests_accepted.get(), 1);
        assert_eq!(downstream_metrics.requests_accepted_h1.get(), 1);
        assert_eq!(downstream_metrics.requests_completed.get(), 1);
        assert_eq!(downstream_metrics.requests_denied.get(), 0);
        assert!(downstream_metrics.bytes_to_upstream.get() > 0);
        assert!(downstream_metrics.bytes_from_upstream.get() > 0);
        assert_eq!(downstream_metrics.iroh_connections_opened.get(), 1);
        assert_eq!(downstream_metrics.iroh_connections_closed_error.get(), 0);
        assert_eq!(downstream_metrics.iroh_connections_closed_idle.get(), 0);
        assert_eq!(downstream_metrics.active_iroh_connections(), 1);
        drop(origin_task);
        drop(proxy_task);
        upstream_router.shutdown().await.anyerr()?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(downstream_metrics.iroh_connections_closed_error.get(), 1);

        let origin_metrics = origin_metrics
            .origin(&Authority::from(origin_addr))
            .expect("exists");

        let from_upstream = downstream_metrics.bytes_from_upstream.get();
        assert_eq!(origin_metrics.bytes_from_origin.get(), from_upstream);
        assert_eq!(upstream_metrics.bytes_from_origin.get(), from_upstream);
        let to_upstream = downstream_metrics.bytes_to_upstream.get();
        assert_eq!(origin_metrics.bytes_to_origin.get(), to_upstream);
        assert_eq!(upstream_metrics.bytes_to_origin.get(), to_upstream);
        assert_eq!(upstream_metrics.requests_completed.get(), 1);
        assert_eq!(origin_metrics.requests_completed.get(), 1);

        debug!("downstream metrics: {downstream_metrics:#?}");
        Ok(())
    }

    /// Waits for `metrics` to count `completed` and `failed` requests, with none active.
    async fn wait_for_counts(metrics: &DownstreamMetrics, completed: u64, failed: u64) -> Result {
        let counts = || {
            (
                metrics.requests_completed.get(),
                metrics.requests_failed.get(),
                metrics.active_requests(),
            )
        };
        let wait = async {
            while counts() != (completed, failed, 0) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        wait.timeout(Duration::from_secs(5))
            .await
            .map_err(|_| n0_error::anyerr!("unsettled metrics {:?}", counts()))
    }

    #[tokio::test]
    #[traced_test]
    async fn downstream_settles_each_request_once() -> Result {
        let (upstream_router, upstream_id) = spawn_upstream_proxy().await?;
        let (origin_addr, _origin_task) = spawn_origin_server("origin").await?;
        let listener = TcpListener::bind("localhost:0").await?;
        let slow_addr = listener.local_addr()?;
        let _slow_task = AbortOnDropHandle::new(tokio::spawn(origin_server::run_slow_stream(
            listener,
            100,
            Duration::from_millis(50),
        )));
        let (echo_addr, _echo_task) = spawn_echo_server().await?;
        let (ws_addr, _ws_task) = spawn_websocket_origin("wsorigin").await?;
        let mode = ProxyMode::Http(HttpProxyOpts::new(StaticForwardProxy::new(upstream_id)));
        let (proxy_addr, _, metrics, _proxy_task) =
            spawn_downstream_proxy_with_metrics(mode).await?;
        let client = proxied_client(proxy_addr)?;

        let res = client
            .get(format!("http://{origin_addr}/"))
            .send()
            .await
            .anyerr()?;
        res.bytes().await.anyerr()?;
        wait_for_counts(&metrics, 1, 0).await?;

        let res = client
            .head(format!("http://{origin_addr}/"))
            .send()
            .await
            .anyerr()?;
        assert_eq!(res.status(), StatusCode::OK);
        wait_for_counts(&metrics, 2, 0).await?;

        let mut res = client
            .get(format!("http://{slow_addr}/"))
            .send()
            .await
            .anyerr()?;
        res.chunk().await.anyerr()?;
        drop(res);
        wait_for_counts(&metrics, 2, 1).await?;

        let mut stream = TcpStream::connect(proxy_addr).await?;
        let head = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        stream.write_all(head.as_bytes()).await?;
        let response = HttpResponse::read(&mut Prebuffered::new(&mut stream, 8192)).await?;
        assert_eq!(response.status, StatusCode::OK);
        stream.write_all(b"ping").await?;
        stream.shutdown().await?;
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await?;
        assert_eq!(echoed, b"ping");
        wait_for_counts(&metrics, 3, 1).await?;

        let stream = TcpStream::connect(proxy_addr).await?;
        let req = websocket_request(&format!("http://{ws_addr}/ws"), ws_addr)?;
        let (mut ws, _) = fastwebsockets::handshake::client(&SpawnExecutor, req, stream)
            .await
            .anyerr()?;
        ws.write_frame(fastwebsockets::Frame::close_raw(vec![].into()))
            .await
            .anyerr()?;
        while ws.read_frame().await.is_ok() {}
        drop(ws);
        wait_for_counts(&metrics, 4, 1).await?;
        assert_eq!(metrics.requests_accepted.get(), 5);

        let endpoint = bind_endpoint().await?;
        let proxy =
            DownstreamProxy::new(endpoint).with_connect_timeout(Some(Duration::from_millis(300)));
        let unknown = EndpointAuthority::new(
            iroh::SecretKey::generate().public(),
            "site.example:80".parse::<Authority>()?,
        );
        let request = http::Request::get("/")
            .body(http_body_util::Empty::<Bytes>::new())
            .anyerr()?;
        assert!(proxy.send_request(&unknown, request).await.is_err());
        wait_for_counts(proxy.metrics(), 0, 1).await?;

        upstream_router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Origin resolver answering every request directly after 200 ms.
    struct RespondLater;

    impl OriginResolver for RespondLater {
        async fn resolve(
            &self,
            _remote_id: EndpointId,
            _req: &HttpProxyRequest,
        ) -> Result<Resolution, Deny> {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(Resolution::Respond(http::Response::new(
                Bytes::from_static(b"late"),
            )))
        }
    }

    /// Waits for `metrics` to show no active requests.
    async fn wait_for_no_active(metrics: &UpstreamMetrics) -> Result {
        let wait = async {
            while metrics.active_requests() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        wait.timeout(Duration::from_secs(5)).await.anyerr()
    }

    #[tokio::test]
    #[traced_test]
    async fn upstream_settles_each_request_once() -> Result {
        let (router, upstream_id, metrics, origin_metrics) =
            spawn_upstream_proxy_with_auth(AcceptAll).await?;
        let (echo_addr, _echo_task) = spawn_echo_server().await?;
        let closed_addr = TcpListener::bind("localhost:0").await?.local_addr()?;

        let head = format!("CONNECT {closed_addr} HTTP/1.1\r\nHost: {closed_addr}\r\n\r\n");
        let (response, _) = send_raw_to_upstream(upstream_id, &head).await?;
        assert_eq!(response.status, StatusCode::BAD_GATEWAY);
        wait_for_no_active(&metrics).await?;
        let closed = Authority::from(closed_addr);
        let closed_metrics = origin_metrics
            .origin(&closed)
            .ok_or_else(|| n0_error::anyerr!("no metrics for the target"))?;
        assert_eq!(closed_metrics.requests_failed.get(), 1);

        let head = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        let (response, _) = send_raw_to_upstream(upstream_id, &head).await?;
        assert_eq!(response.status, StatusCode::OK);
        wait_for_no_active(&metrics).await?;
        let echo = Authority::from(echo_addr);
        let echo_metrics = origin_metrics
            .origin(&echo)
            .ok_or_else(|| n0_error::anyerr!("no metrics for the target"))?;
        assert_eq!(echo_metrics.requests_failed.get(), 0);
        assert_eq!(echo_metrics.active_requests(), 0);
        assert_eq!(metrics.requests_accepted.get(), 2);
        let mut origins = Vec::new();
        origin_metrics.for_each_origin(|origin, _| origins.push(origin.clone()));
        assert_eq!(origins.len(), 2);
        router.shutdown().await.anyerr()?;

        let (router, upstream_id, metrics, _) =
            spawn_upstream_proxy_with_auth(RespondLater).await?;
        let endpoint = bind_endpoint().await?;
        let connection = endpoint.connect(upstream_id, ALPN).await.anyerr()?;
        let (mut send, recv) = connection.open_bi().await.anyerr()?;
        send.write_all(b"GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n")
            .await
            .anyerr()?;
        send.finish().anyerr()?;
        drop(recv);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(metrics.requests_accepted.get(), 0);
        wait_for_no_active(&metrics).await?;
        router.shutdown().await.anyerr()?;

        let (router, upstream_id, metrics, _) = spawn_upstream_proxy_with_auth(DenyAll).await?;
        let head = "GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n\r\n";
        let (response, _) = send_raw_to_upstream(upstream_id, head).await?;
        assert_eq!(response.status, StatusCode::FORBIDDEN);
        assert_eq!(metrics.requests_denied.get(), 1);
        assert_eq!(metrics.requests_accepted.get(), 0);
        assert_eq!(metrics.active_requests(), 0);
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn http_metrics_deny_behavior() -> Result {
        let mode = ProxyMode::Http(HttpProxyOpts::new(RejectAll));
        let (proxy_addr, _, metrics, proxy_task) =
            spawn_downstream_proxy_with_metrics(mode).await?;
        let client = proxied_client(proxy_addr)?;
        let res = client
            .get("http://example.com/denied")
            .send()
            .await
            .anyerr()?;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(metrics.requests_denied.get(), 1);
        assert_eq!(metrics.requests_completed.get(), 0);
        assert_eq!(metrics.requests_failed.get(), 0);
        assert_eq!(metrics.active_requests(), 0);

        drop(proxy_task);
        Ok(())
    }
}
