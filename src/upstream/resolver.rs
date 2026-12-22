use std::{future::Future, net::SocketAddr};

use bytes::Bytes;
use dynosaur::dynosaur;
use http::{
    HeaderMap, HeaderName, HeaderValue, Response, StatusCode, Uri, header,
    header::InvalidHeaderValue, uri::Scheme,
};
use iroh::EndpointId;
use n0_error::StackError;

use crate::{Authority, HttpProxyRequestKind, parse::HttpProxyRequest, upstream::ForwardedHeaders};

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
/// A `Location` or `Content-Location` naming the origin's authority, over
/// `http` or `https`, is mapped back to the request's scheme and authority, as
/// nginx's `proxy_redirect default` does. See [`Self::with_public_url`] and
/// [`Self::with_relative_redirects`] for other mappings.
///
/// # Examples
///
/// ```
/// use http::HeaderValue;
/// use iroh_proxy_utils::{Authority, upstream::Origin};
///
/// # fn main() -> n0_error::Result {
/// let authority = Authority::new("localhost".to_owned(), 3000)?;
/// let origin = Origin::new(authority).with_host(HeaderValue::from_static("site.example"));
/// assert_eq!(origin.authority().port(), 3000);
/// # Ok(())
/// # }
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
/// Some(Origin::from(addr).with_preserved_host())
/// # }
/// ```
///
/// An origin served publicly at `https://site.example` gets that URL in
/// forwarded headers, and its redirects become paths, correct under any name:
///
/// ```
/// use http::uri::Scheme;
/// use iroh_proxy_utils::{Authority, upstream::Origin};
///
/// # fn main() -> n0_error::Result {
/// let public = Authority::new("site.example".to_owned(), 443)?;
/// let origin = Origin::new(Authority::new("localhost".to_owned(), 3000)?)
///     .with_public_url(Scheme::HTTPS, public)
///     .with_relative_redirects();
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Origin {
    authority: Authority,
    host: HostRewrite,
    headers: HeaderMap,
    is_tls: bool,
    public_url: Option<(Scheme, Authority)>,
    has_relative_redirects: bool,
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
            public_url: None,
            has_relative_redirects: false,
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
    pub fn with_preserved_host(mut self) -> Self {
        self.host = HostRewrite::Preserve;
        self
    }

    /// Sends `host` as `Host`, as Envoy's `host_rewrite_literal` does.
    pub fn with_host(mut self, host: HeaderValue) -> Self {
        self.host = HostRewrite::Literal(host);
        self
    }

    /// Declares that clients reach the origin at `scheme://authority`.
    ///
    /// Requests carry the URL in `X-Forwarded-Proto` and `X-Forwarded-Host`,
    /// and as `proto` and `host` in the upstream's `Forwarded` element.
    /// Redirects naming the origin or the URL map to the URL, including an
    /// `http` redirect to an `https` URL on default ports.
    pub fn with_public_url(mut self, scheme: Scheme, authority: Authority) -> Self {
        self.public_url = Some((scheme, authority));
        self
    }

    /// Maps redirects naming the origin, or its [public URL], to their path.
    ///
    /// A relative `Location` stays correct under every name the origin is
    /// reached by (RFC 9110 Section 10.2.2).
    ///
    /// [public URL]: Self::with_public_url
    pub fn with_relative_redirects(mut self) -> Self {
        self.has_relative_redirects = true;
        self
    }

    /// Sets `name` to `value` on each request, replacing the request's own.
    ///
    /// Use it for headers the origin trusts, since [`ForwardedHeaders`]
    /// removes those of the remote endpoint. These apply after the headers of
    /// the [public URL](Self::with_public_url).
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

    /// Sets the `Host` and headers the origin receives in `headers`, after the `forwarded` policy.
    pub(crate) fn set_headers(
        &self,
        headers: &mut HeaderMap,
        forwarded: &ForwardedHeaders,
    ) -> Result<(), InvalidHeaderValue> {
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
        if let Some((scheme, authority)) = &self.public_url {
            forwarded.set_public_url(headers, scheme, authority)?;
        }
        for (name, value) in &self.headers {
            headers.insert(name, value.clone());
        }
        Ok(())
    }

    /// Maps the `Location` and `Content-Location` in response `headers` if they name the origin.
    ///
    /// Without a public URL, they map to a `scheme` URL at `requested`.
    pub(crate) fn map_locations(
        &self,
        headers: &mut HeaderMap,
        scheme: &Scheme,
        requested: &Authority,
    ) {
        for name in [header::LOCATION, header::CONTENT_LOCATION] {
            let mapped = headers
                .get(&name)
                .and_then(|value| value.to_str().ok())
                .and_then(|location| self.map_location(location, scheme, requested))
                .and_then(|location| HeaderValue::try_from(location).ok());
            if let Some(mapped) = mapped {
                headers.insert(name, mapped);
            }
        }
    }

    /// Returns `location` mapped, or `None` if it does not name the origin.
    fn map_location(
        &self,
        location: &str,
        scheme: &Scheme,
        requested: &Authority,
    ) -> Option<String> {
        let (location, fragment) = match location.split_once('#') {
            Some((location, fragment)) => (location, format!("#{fragment}")),
            None => (location, String::new()),
        };
        let uri = Uri::try_from(location).ok()?;
        let named_scheme = uri
            .scheme()
            .filter(|named| **named == Scheme::HTTP || **named == Scheme::HTTPS)?;
        let named = Authority::from_absolute_uri(&uri).ok()?;
        let public = self.public_url.as_ref();
        // Default ports compare equal, so `http://site.example` names `https://site.example`.
        let names_public = public.is_some_and(|(public_scheme, authority)| {
            let public = authority.to_uri_authority(public_scheme);
            named
                .to_uri_authority(named_scheme)
                .eq_ignore_ascii_case(&public)
        });
        let names_origin = names_public
            || (named.host().eq_ignore_ascii_case(self.authority.host())
                && named.port() == self.authority.port());
        if !names_origin {
            return None;
        }
        let path = match uri.query() {
            Some(query) => format!("{}?{query}", uri.path()),
            None => uri.path().to_owned(),
        };
        if self.has_relative_redirects {
            // A path starting with `//`, or `/\` to browsers, would name another host.
            let dot = match path.starts_with("//") || path.starts_with("/\\") {
                true => "/.",
                false => "",
            };
            return Some(format!("{dot}{path}{fragment}"));
        }
        let (scheme, authority) = match public {
            Some((scheme, authority)) => (scheme, authority),
            None => (scheme, requested),
        };
        let authority = authority.to_uri_authority(scheme);
        Some(format!("{scheme}://{authority}{path}{fragment}"))
    }
}

impl From<Authority> for Origin {
    fn from(authority: Authority) -> Self {
        Self::new(authority)
    }
}

impl From<SocketAddr> for Origin {
    fn from(addr: SocketAddr) -> Self {
        Self::new(Authority::from(addr))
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
    /// The request is invalid.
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
    /// directly) to allow the request, or a [`Rejection`] to reject it. `req`
    /// arrives without hop-by-hop headers, except `Proxy-Authorization` and
    /// those kept for a supported upgrade or a chunked body.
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
