use std::{net::IpAddr, str::FromStr, sync::Arc, time::Duration};

use dynosaur::dynosaur;
use http::{
    HeaderValue, Method, StatusCode, Uri,
    header::{self, InvalidHeaderValue},
    uri::Authority,
};
use http_body_util::BodyExt;
use iroh::EndpointId;
use iroh_util::connection_pool;
use n0_error::{AnyError, Result};

use crate::{
    downstream::{EndpointAuthority, ProxyError, ResponseBody, SrcAddr, infallible_to_io},
    parse::{HttpRequest, parse_port},
    proxy_status::{DOWNSTREAM_PROXY_NAME, PROXY_STATUS},
};

/// The pseudonym of the downstream proxy in `Via`.
const VIA_PSEUDONYM: &str = "iroh-proxy";

/// Configuration for the upstream connection pool.
///
/// Controls timeouts for establishing new connections and keeping idle
/// connections alive.
#[derive(Debug, Clone)]
pub struct PoolOpts {
    /// Maximum time to wait when establishing a new connection.
    pub connect_timeout: Duration,
    /// How long to keep idle connections open before closing them.
    pub idle_timeout: Duration,
}

impl Default for PoolOpts {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(5),
        }
    }
}

impl From<PoolOpts> for connection_pool::Options {
    fn from(opts: PoolOpts) -> Self {
        connection_pool::Options {
            connect_timeout: opts.connect_timeout,
            idle_timeout: opts.idle_timeout,
            ..Default::default()
        }
    }
}

/// Operating mode for the downstream proxy.
#[derive(derive_more::Debug, Clone)]
pub enum ProxyMode {
    /// TCP tunneling mode.
    ///
    /// All incoming connections are tunneled to a fixed upstream endpoint and
    /// authority without any HTTP parsing. Suitable for non-HTTP protocols or
    /// when dynamic routing is not needed.
    Tcp(EndpointAuthority),
    /// HTTP-aware proxy mode.
    ///
    /// Parses HTTP requests to enable dynamic routing based on request content.
    /// Supports both HTTP/1.1 and HTTP/2, including CONNECT tunneling.
    Http(HttpProxyOpts),
}

/// Configuration for HTTP proxy mode.
///
/// Specifies how requests are routed and how errors are reported to clients.
#[derive(derive_more::Debug, Clone)]
pub struct HttpProxyOpts {
    #[debug("DynRequestHandler")]
    pub(crate) request_handler: Arc<DynRequestHandler<'static>>,
    #[debug("{:?}", error_responder.as_ref().map(|_| "DynErrorResponder"))]
    error_responder: Option<Arc<DynErrorResponder<'static>>>,
    pub(crate) is_proxy_status_enabled: bool,
}

impl HttpProxyOpts {
    /// Creates HTTP proxy options with the given request handler.
    pub fn new(request_handler: impl RequestHandler + 'static) -> Self {
        Self {
            request_handler: DynRequestHandler::new_arc(request_handler),
            error_responder: None,
            is_proxy_status_enabled: true,
        }
    }

    /// Sets a custom error response generator.
    ///
    /// When proxy errors occur, this responder generates the HTTP response
    /// sent to the client. If not set, a minimal empty response is used.
    pub fn with_error_responder(mut self, responder: impl ErrorResponder + 'static) -> Self {
        self.error_responder = Some(DynErrorResponder::new_arc(responder));
        self
    }

    /// Sets whether the proxy adds `Proxy-Status` to its error responses, on by default.
    ///
    /// The upstream's `Proxy-Status` is kept when on and removed when off.
    pub fn with_proxy_status(mut self, is_enabled: bool) -> Self {
        self.is_proxy_status_enabled = is_enabled;
        self
    }

    /// Returns the response to `err`, with a `Proxy-Status` if enabled and the responder set none.
    pub(crate) async fn error_response(&self, err: &ProxyError) -> hyper::Response<ResponseBody> {
        let error_responder: &DynErrorResponder = match self.error_responder.as_ref() {
            Some(responder) => responder.as_ref(),
            None => DynErrorResponder::from_ref(&DefaultErrorResponder),
        };
        let status = err.response_status().unwrap_or(StatusCode::BAD_GATEWAY);
        let mut response = error_responder.error_response(status).await;
        if self.is_proxy_status_enabled {
            response
                .headers_mut()
                .entry(PROXY_STATUS)
                .or_insert_with(|| err.proxy_error_type().header_value(DOWNSTREAM_PROXY_NAME));
        }
        response
    }
}

#[dynosaur(DynErrorResponder = dyn(box) ErrorResponder)]
/// Generates HTTP error responses for proxy failures.
///
/// Implement this trait to customize error pages shown to clients when
/// proxy operations fail. The proxy adds an RFC 9209 `Proxy-Status` to the
/// response unless it carries one or [`HttpProxyOpts::with_proxy_status`] is off.
pub trait ErrorResponder: Send + Sync {
    /// Generates an HTTP response for the given error status code.
    fn error_response<'a>(
        &'a self,
        status: StatusCode,
    ) -> impl Future<Output = hyper::Response<ResponseBody>> + Send + 'a;
}

pub(crate) struct DefaultErrorResponder;
impl ErrorResponder for DefaultErrorResponder {
    async fn error_response(&self, status: StatusCode) -> hyper::Response<ResponseBody> {
        let body = http_body_util::Empty::new().map_err(infallible_to_io);
        let mut res = hyper::Response::new(body.boxed());
        *res.status_mut() = status;
        res.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        res
    }
}

#[dynosaur(DynRequestHandler = dyn(box) RequestHandler)]
/// Routes HTTP requests to upstream iroh endpoints.
///
/// Implement this trait to control how requests are routed. The handler
/// receives the client address and request, and may modify the request
/// (e.g., adding headers) before returning the destination endpoint.
pub trait RequestHandler: Send + Sync {
    /// Determines the upstream endpoint for this request.
    ///
    /// May modify `req` to add proxy headers or transform the request.
    /// Return [`Deny`] to reject the request with an error response, or
    /// [`Deny::no_match`] for a request this handler does not route, so a
    /// [`RequestHandlerChain`] tries its next handler. `req` arrives without
    /// hop-by-hop headers, except `Proxy-Authorization` and those kept for an
    /// upgrade or a chunked body.
    fn handle_request(
        &self,
        src_addr: SrcAddr,
        req: &mut HttpRequest,
    ) -> impl Future<Output = Result<EndpointId, Deny>> + Send;
}

/// Forward proxy handler that routes all requests to a fixed endpoint.
///
/// Validates that requests use proper forward-proxy form, and answers any other
/// with [`Deny::no_match`]:
/// - CONNECT requests must use authority-form (`host:port`)
/// - Other requests must use absolute-form (`http://host/path`)
///
/// Adds `X-Forwarded-For` and `Via` headers to forwarded requests.
pub struct StaticForwardProxy(pub EndpointId);

impl RequestHandler for StaticForwardProxy {
    async fn handle_request(
        &self,
        src_addr: SrcAddr,
        req: &mut HttpRequest,
    ) -> Result<EndpointId, Deny> {
        if req.method == Method::CONNECT {
            if req.uri.authority().is_none()
                || req.uri.scheme().is_some()
                || req.uri.path_and_query().is_some()
            {
                return Err(Deny::no_match("invalid request target for CONNECT request"));
            }
        } else {
            if req.uri.authority().is_none() || req.uri.scheme().is_none() {
                return Err(Deny::no_match("missing absolute-form request target"));
            }
        }
        req.set_forwarded_for_if_tcp(src_addr)?
            .set_via(VIA_PSEUDONYM)?;
        Ok(self.0)
    }
}

/// Reverse proxy handler that routes all requests to a fixed backend.
///
/// Validates that requests use origin-form (`/path`) and rejects:
/// - CONNECT requests (not supported in reverse proxy mode)
/// - Absolute-form requests in HTTP/1.x (forward proxy requests)
/// - A request without a single valid `Host`, with 400, or for HTTP/2 a `Host`
///   other than the authority
/// - A `Host` with a DNS name other than `localhost` or an
///   [allowed host](Self::with_allowed_hosts), with 421, against DNS rebinding
/// - An `Origin` of another site, with 403, against cross-site requests
///
/// The first two get [`Deny::no_match`], so a chain tries its next handler.
///
/// `Origin: null` counts as another site. Sandboxed pages send it, and so do
/// form posts from pages with `Referrer-Policy: no-referrer`.
///
/// Transforms requests to absolute-form for forwarding to the upstream proxy,
/// and adds `X-Forwarded-For` and `Via` headers.
pub struct StaticReverseProxy {
    destination: EndpointAuthority,
    allowed_hosts: Vec<String>,
}

impl StaticReverseProxy {
    /// Creates a handler routing every request to `destination`.
    pub fn new(destination: EndpointAuthority) -> Self {
        Self {
            destination,
            allowed_hosts: Vec::new(),
        }
    }

    /// Sets the hosts accepted besides local names and loopback, none by default.
    ///
    /// The `Host` and the `Origin` check both accept them. Hosts compare
    /// case-insensitively, without the port and a trailing dot.
    pub fn with_allowed_hosts(
        mut self,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_hosts = hosts
            .into_iter()
            .map(|host| normalize_host(&host.into()))
            .collect();
        self
    }
}

impl RequestHandler for StaticReverseProxy {
    async fn handle_request(
        &self,
        src_addr: SrcAddr,
        req: &mut HttpRequest,
    ) -> Result<EndpointId, Deny> {
        if req.method == Method::CONNECT {
            return Err(Deny::no_match("CONNECT requests are not supported"));
        }
        if req.version < http::Version::HTTP_2 && req.uri.scheme().is_some() {
            return Err(Deny::no_match(
                "Absolute-form request targets are not supported",
            ));
        }
        check_local_request(req, &self.allowed_hosts)?;
        req.set_forwarded_for_if_tcp(src_addr)?
            .set_via(VIA_PSEUDONYM)?
            .set_absolute_http_authority(self.destination.authority.clone())
            .map_err(|err| Deny::new(StatusCode::INTERNAL_SERVER_ERROR, err))?;
        Ok(self.destination.endpoint_id)
    }
}

/// Refuses a request a web page sent through DNS rebinding or from another site.
///
/// `allowed_hosts` pass both checks, and must be normalized.
fn check_local_request(req: &HttpRequest, allowed_hosts: &[String]) -> Result<(), Deny> {
    let authority = local_request_authority(req)?;
    let is_allowed_host = |host: &str| allowed_hosts.contains(&normalize_host(host));
    // A rebinding page sends its own DNS name, while IP literals need no lookup.
    if !is_local_name(authority.host())
        && parse_ip(authority.host()).is_none()
        && !is_allowed_host(authority.host())
    {
        return Err(Deny::new(
            StatusCode::MISDIRECTED_REQUEST,
            "Host is not a local name",
        ));
    }
    for origin in req.headers.get_all(header::ORIGIN) {
        let origin = origin
            .to_str()
            .ok()
            .and_then(|origin| Uri::from_str(origin).ok())
            // `null` parses as an authority without a scheme.
            .filter(|origin| origin.scheme().is_some())
            .and_then(|origin| origin.authority().cloned());
        let is_allowed = origin.is_some_and(|origin| {
            is_local_name(origin.host())
                || parse_ip(origin.host()).is_some_and(|ip| ip.is_loopback())
                || is_allowed_host(origin.host())
                || origin.as_str().eq_ignore_ascii_case(authority.as_str())
        });
        if !is_allowed {
            return Err(Deny::new(StatusCode::FORBIDDEN, "Origin is another site"));
        }
    }
    Ok(())
}

/// Returns the authority `req` names.
///
/// Fails without a single valid `Host` before HTTP/2, as RFC 9112 Section 3.2
/// asks, and on an HTTP/2 `Host` naming another authority.
fn local_request_authority(req: &HttpRequest) -> Result<Authority, Deny> {
    let mut hosts = req.headers.get_all(header::HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(Deny::bad_request("More than one Host"));
    }
    let host = host
        .map(|host| {
            let host = host.to_str().ok().and_then(|host| host.parse().ok());
            host.ok_or_else(|| Deny::bad_request("Invalid Host"))
        })
        .transpose()?;
    let authority = match req.version >= http::Version::HTTP_2 {
        true => req.uri.authority().cloned(),
        false => None,
    };
    let authority = match (authority, host) {
        (Some(authority), Some(host))
            if !host.as_str().eq_ignore_ascii_case(authority.as_str()) =>
        {
            return Err(Deny::bad_request("Host differs from the authority"));
        }
        (Some(authority), _) | (None, Some(authority)) => authority,
        (None, None) => return Err(Deny::bad_request("Missing Host")),
    };
    let is_valid = !authority.host().is_empty()
        && !authority.as_str().contains('@')
        && parse_port(&authority).is_ok();
    match is_valid {
        true => Ok(authority),
        false => Err(Deny::bad_request("Invalid Host")),
    }
}

/// Returns whether `host` is `localhost` or a name below it, per RFC 6761.
fn is_local_name(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// Returns `host` in lowercase, without the brackets of an IPv6 host and a trailing dot.
fn normalize_host(host: &str) -> String {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Parses an IP literal, with or without the brackets of an IPv6 host.
fn parse_ip(host: &str) -> Option<IpAddr> {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.parse().ok()
}

/// Chains multiple request handlers, trying each in order.
///
/// Returns the first successful result. A handler passes a request on to the
/// next one only with [`Deny::no_match`], and the next one gets the request
/// as the chain got it. Any other [`Deny`] ends the chain. Useful for
/// supporting both forward and reverse proxy modes simultaneously.
///
/// # Example
///
/// ```ignore
/// let handler = RequestHandlerChain::default()
///     .push(StaticForwardProxy(upstream_id))
///     .push(StaticReverseProxy::new(destination));
/// ```
#[derive(Default)]
pub struct RequestHandlerChain(Vec<Box<DynRequestHandler<'static>>>);

impl RequestHandlerChain {
    /// Appends a handler to the chain.
    pub fn push(mut self, handler: impl RequestHandler + 'static) -> Self {
        self.0.push(DynRequestHandler::new_box(handler));
        self
    }
}

impl RequestHandler for RequestHandlerChain {
    async fn handle_request(
        &self,
        src_addr: SrcAddr,
        req: &mut HttpRequest,
    ) -> Result<EndpointId, Deny> {
        let mut last_miss = None;
        let mut handlers = self.0.iter().peekable();
        while let Some(handler) = handlers.next() {
            // A missing handler may have changed the request.
            let original = handlers.peek().is_some().then(|| req.clone());
            match handler.handle_request(src_addr.clone(), req).await {
                Ok(destination) => return Ok(destination),
                Err(deny) if deny.is_no_match() => {
                    if let Some(original) = original {
                        *req = original;
                    }
                    last_miss = Some(deny);
                }
                Err(deny) => return Err(deny),
            }
        }
        let err = last_miss.unwrap_or_else(|| {
            Deny::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The handler chain is empty",
            )
        });
        Err(err)
    }
}

/// Request rejection with HTTP status code and reason.
///
/// Returned by [`RequestHandler`] to reject a request. The proxy will
/// send an error response to the client with the specified status code.
pub struct Deny {
    /// Human-readable explanation (for logging, not sent to client).
    pub reason: AnyError,
    /// HTTP status code to return to the client.
    pub code: StatusCode,
    is_no_match: bool,
}

impl From<AnyError> for Deny {
    fn from(value: AnyError) -> Self {
        Self::bad_request(value)
    }
}

impl Deny {
    /// Creates a 400 Bad Request denial.
    pub fn bad_request(reason: impl Into<AnyError>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, reason)
    }

    /// Creates a denial with the specified status code and reason.
    pub fn new(code: StatusCode, reason: impl Into<AnyError>) -> Self {
        Self {
            code,
            reason: reason.into(),
            is_no_match: false,
        }
    }

    /// Creates a 400 Bad Request denial of a request the handler does not route.
    ///
    /// A [`RequestHandlerChain`] tries its next handler after this denial alone.
    pub fn no_match(reason: impl Into<AnyError>) -> Self {
        Self {
            is_no_match: true,
            ..Self::bad_request(reason)
        }
    }

    /// Returns whether this denial is a [`no_match`](Self::no_match).
    pub fn is_no_match(&self) -> bool {
        self.is_no_match
    }
}

impl From<InvalidHeaderValue> for Deny {
    fn from(_value: InvalidHeaderValue) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid header value")
    }
}
