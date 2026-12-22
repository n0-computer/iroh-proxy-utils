use std::{future::Future, net::SocketAddr};

use bytes::Bytes;
use dynosaur::dynosaur;
use http::{
    HeaderMap, HeaderName, HeaderValue, Response, StatusCode, header, header::InvalidHeaderValue,
    uri::Scheme,
};
use iroh::EndpointId;
use n0_error::StackError;

use crate::{Authority, HttpProxyRequestKind, parse::HttpProxyRequest};

/// Outcome of resolving a proxy request.
///
/// Returned by [`OriginResolver::resolve`] to decide how the upstream proxy handles a
/// request once the resolver has accepted it.
#[derive(Debug)]
#[non_exhaustive]
pub enum Resolution {
    /// Forwards the request to an origin server.
    ///
    /// The request target is rewritten to the origin's authority, then handled
    /// through the normal CONNECT tunnel or absolute-form forwarding paths.
    Forward(Origin),
    /// Serves this response directly, without contacting any origin.
    ///
    /// Use this to answer a proxied request with locally generated content, such
    /// as a static file or a status page. Hop-by-hop headers are removed, and
    /// `content-length` is set from the body. A 1xx status, or a 2xx to CONNECT,
    /// is answered with 500 Internal Server Error, as no switch or tunnel follows.
    /// Envoy calls this a direct response.
    ///
    /// No `Proxy-Status` is added, so set one naming
    /// [`UPSTREAM_PROXY_NAME`](crate::UPSTREAM_PROXY_NAME) if wanted.
    Respond(Response<Bytes>),
}

impl From<Origin> for Resolution {
    fn from(origin: Origin) -> Self {
        Self::Forward(origin)
    }
}

/// The origin server a request is forwarded to, and the `Host` and headers it receives.
///
/// A redirect from the origin to its own authority is mapped back to the
/// authority of the request, as nginx's `proxy_redirect default` does.
///
/// # Examples
///
/// ```
/// use http::HeaderValue;
/// use iroh_proxy_utils::{Authority, upstream::Origin};
///
/// let authority = Authority::new("localhost".to_owned(), 3000);
/// let origin = Origin::new(authority).with_host(HeaderValue::from_static("site.example"));
/// assert_eq!(origin.authority().port, 3000);
/// ```
///
/// A resolver filtering by address looks the name up itself and forwards to the
/// address it checked, so the upstream connects without another lookup:
///
/// ```
/// # use iroh_proxy_utils::{Authority, upstream::Origin};
/// # async fn resolve(requested: Authority) -> Option<Origin> {
/// let mut addrs = tokio::net::lookup_host(requested.to_string()).await.ok()?;
/// let addr = addrs.find(|addr| !addr.ip().is_loopback())?;
/// Some(Origin::from(addr).preserve_host())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Origin {
    authority: Authority,
    host: HostRewrite,
    headers: HeaderMap,
    is_tls: bool,
}

/// The `Host` an origin receives.
#[derive(Debug, Clone)]
enum HostRewrite {
    /// The origin's own authority.
    Origin,
    /// The authority of the request target.
    Preserve,
    /// A fixed value.
    Literal(HeaderValue),
}

impl Origin {
    /// Creates the origin at `authority`, with its own authority as `Host`.
    ///
    /// This is the default of nginx and Apache, and Envoy's `auto_host_rewrite`.
    pub fn new(authority: Authority) -> Self {
        Self {
            authority,
            host: HostRewrite::Origin,
            headers: HeaderMap::new(),
            is_tls: false,
        }
    }

    /// Connects to the origin over TLS once [`UpstreamProxy::with_origin_tls`] enables it.
    ///
    /// CONNECT tunnels stay plain TCP, since their client brings its own TLS.
    ///
    /// [`UpstreamProxy::with_origin_tls`]: crate::upstream::UpstreamProxy#tls
    pub fn with_tls(mut self) -> Self {
        self.is_tls = true;
        self
    }

    /// Sends the authority the downstream proxy named as `Host`.
    ///
    /// This is Apache's `ProxyPreserveHost On`, and the default of Caddy and Envoy.
    pub fn preserve_host(mut self) -> Self {
        self.host = HostRewrite::Preserve;
        self
    }

    /// Sends `host` as `Host`, as Envoy's `host_rewrite_literal` does.
    pub fn with_host(mut self, host: HeaderValue) -> Self {
        self.host = HostRewrite::Literal(host);
        self
    }

    /// Sets `name` to `value` on each request, replacing the request's own.
    ///
    /// Use it for headers the origin trusts, such as `X-Forwarded-Proto`,
    /// since [`ForwardedHeaders`] removes those of the remote endpoint.
    ///
    /// [`ForwardedHeaders`]: crate::upstream::ForwardedHeaders
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Returns the authority of the origin server.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Returns the scheme requests to the origin use.
    pub(crate) fn scheme(&self) -> Scheme {
        match self.is_tls {
            true => Scheme::HTTPS,
            false => Scheme::HTTP,
        }
    }

    /// Sets the `Host` and headers the origin receives in `headers`.
    pub(crate) fn set_headers(&self, headers: &mut HeaderMap) -> Result<(), InvalidHeaderValue> {
        let host = match &self.host {
            HostRewrite::Origin => Some(HeaderValue::try_from(
                self.authority.to_uri_authority(&self.scheme()),
            )?),
            // The upstream sets `Host` from the request target before resolving.
            HostRewrite::Preserve => None,
            HostRewrite::Literal(host) => Some(host.clone()),
        };
        if let Some(host) = host {
            headers.insert(header::HOST, host);
        }
        for (name, value) in &self.headers {
            headers.insert(name, value.clone());
        }
        Ok(())
    }
}

impl From<Authority> for Origin {
    fn from(authority: Authority) -> Self {
        Self::new(authority)
    }
}

impl From<SocketAddr> for Origin {
    fn from(addr: SocketAddr) -> Self {
        Self::new(Authority::new(addr.ip().to_string(), addr.port()))
    }
}

/// Reasons a request was rejected.
///
/// Returned by [`OriginResolver::resolve`] to indicate why a request was rejected.
/// The upstream proxy answers with [`Rejection::status`].
#[derive(StackError)]
#[non_exhaustive]
pub enum Rejection {
    /// Credentials are malformed or failed validation.
    InvalidCredentials,
    /// Credentials were valid but have expired.
    TokenExpired,
    /// The resolver denied this request.
    Forbidden,
    /// Request is invalid for the authentication scheme.
    BadRequest,
}

impl Rejection {
    /// Returns the status the upstream proxy answers with.
    ///
    /// `BadRequest` answers 400 Bad Request, and every other reason 403 Forbidden.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::InvalidCredentials | Self::TokenExpired | Self::Forbidden => {
                StatusCode::FORBIDDEN
            }
        }
    }
}

#[dynosaur(pub(crate) DynOriginResolver = dyn(box) OriginResolver)]
/// Resolves how to handle proxy requests from remote endpoints.
///
/// Implement this trait to control which requests are allowed through the
/// upstream proxy and where they go. Decisions can be based on the remote
/// endpoint identity, request target, headers, or any other criteria.
pub trait OriginResolver: Send + Sync {
    /// Resolves how to handle the request from `remote_id`.
    ///
    /// Returns a [`Resolution`] decision (forward to an origin, or respond
    /// directly) to allow the request, or a [`Rejection`] to reject it.
    fn resolve<'a>(
        &'a self,
        remote_id: EndpointId,
        req: &'a HttpProxyRequest,
    ) -> impl Future<Output = Result<Resolution, Rejection>> + Send + 'a;
}

/// An origin resolver that rejects all requests with 403 Forbidden.
#[derive(Debug, Default)]
pub struct DenyAll;

impl OriginResolver for DenyAll {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        _req: &HttpProxyRequest,
    ) -> Result<Resolution, Rejection> {
        Err(Rejection::Forbidden)
    }
}

/// An origin resolver that forwards every request to the authority it names.
///
/// This reaches any host the upstream can reach, including its local network.
/// Suitable for testing or when access control is handled elsewhere. An
/// `https` target goes to an origin [with TLS](Origin::with_tls).
#[derive(Debug, Default)]
pub struct AcceptAll;

impl OriginResolver for AcceptAll {
    async fn resolve(
        &self,
        _remote_id: EndpointId,
        req: &HttpProxyRequest,
    ) -> Result<Resolution, Rejection> {
        let authority = req.kind.authority().map_err(|_| Rejection::BadRequest)?;
        let origin = Origin::new(authority);
        let is_https = matches!(&req.kind, HttpProxyRequestKind::Absolute { target, .. }
            if target.scheme() == Some(&Scheme::HTTPS));
        match is_https {
            true => Ok(origin.with_tls().into()),
            false => Ok(origin.into()),
        }
    }
}
