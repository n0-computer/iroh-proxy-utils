use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

#[cfg(any(feature = "downstream", feature = "upstream"))]
use bytes::Bytes;
#[cfg(any(feature = "downstream", feature = "upstream"))]
use http::Response;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version,
    header::{self, AsHeaderName, InvalidHeaderValue},
    uri::{Scheme, Uri},
};
use n0_error::{Result, StackResultExt, StdResultExt, anyerr, ensure_any};
use tokio::io;
#[cfg(any(feature = "downstream", feature = "upstream"))]
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

#[cfg(feature = "downstream")]
use crate::downstream::ClientAddr;
#[cfg(any(feature = "downstream", feature = "upstream"))]
use crate::util::Prebuffered;

pub(crate) const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub(crate) const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Maximum number of headers in a request or response head.
const MAX_HEADERS: usize = 100;

/// The upgrade protocols both proxies forward.
#[cfg(any(feature = "downstream", feature = "upstream"))]
const SUPPORTED_UPGRADE_PROTOCOLS: [&str; 1] = ["websocket"];

/// Hop-by-hop headers that MUST NOT be forwarded by proxies per RFC 9110 Section 7.6.1.
///
/// `Keep-Alive` and `Proxy-Connection` are the legacy ones RFC 9110 names.
#[cfg(any(feature = "downstream", feature = "upstream"))]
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

/// Host and port extracted from HTTP request targets (RFC 9110 Section 7.2).
///
/// Represents the authority component of a URI, containing the host (domain name
/// or IP address) and port number. Used for routing proxy requests to origin servers.
/// The host is a DNS name, an IPv4 literal or a bracketed IPv6 literal.
#[derive(Debug, Clone, derive_more::Display, Ord, PartialOrd, Hash, Eq, PartialEq)]
#[display("{host}:{port}")]
pub struct Authority {
    host: String,
    port: u16,
}

impl FromStr for Authority {
    type Err = n0_error::AnyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_authority_str(s)
    }
}

impl From<SocketAddr> for Authority {
    fn from(addr: SocketAddr) -> Self {
        let host = match addr.ip() {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        };
        Self {
            host,
            port: addr.port(),
        }
    }
}

impl Authority {
    /// Creates an authority from host and port components.
    ///
    /// An IPv6 literal may come without brackets.
    ///
    /// # Errors
    ///
    /// If `host` is no DNS name, IPv4 literal or IPv6 literal.
    pub fn new(host: String, port: u16) -> Result<Self> {
        let bracketed = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'));
        let host = match bracketed {
            Some(ip) => {
                let ip: Ipv6Addr = ip.parse().std_context("invalid IPv6 literal")?;
                format!("[{ip}]")
            }
            None if host.contains(':') => {
                let ip: Ipv6Addr = host.parse().std_context("invalid host")?;
                format!("[{ip}]")
            }
            None => {
                ensure_any!(is_dns_name(&host), "invalid host");
                host
            }
        };
        Ok(Self { host, port })
    }

    /// Returns the host, with brackets for an IPv6 literal.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Parses an authority-form request target (RFC 9112 Section 3.2.3).
    ///
    /// Authority-form is used with CONNECT requests: `host:port` with no scheme or path.
    ///
    /// # Errors
    ///
    /// Returns an error if the URI contains a scheme, path, or lacks a valid port.
    pub fn from_authority_uri(uri: &Uri) -> Result<Self> {
        ensure_any!(uri.scheme().is_none(), "expected URI without scheme");
        ensure_any!(uri.path_and_query().is_none(), "expected URI without path");
        let authority = uri.authority().context("expected URI with authority")?;
        let port = parse_port(authority)?.context("expected URI with port")?;
        Self::new(authority.host().to_owned(), port)
    }

    /// Parses an absolute-form request target (RFC 9112 Section 3.2.2).
    ///
    /// Absolute-form includes scheme, host, and optional port: `http://host:port/path`.
    /// If no port is specified, defaults to 80 for HTTP or 443 for HTTPS.
    ///
    /// # Errors
    ///
    /// Returns an error if the URI lacks an authority, has an invalid port, or
    /// has an unsupported scheme without an explicit port.
    pub fn from_absolute_uri(uri: &Uri) -> Result<Self> {
        let authority = uri.authority().context("expected URI with authority")?;
        let port = match parse_port(authority)? {
            Some(port) => port,
            None => match uri.scheme() {
                Some(scheme) if *scheme == Scheme::HTTP => 80,
                Some(scheme) if *scheme == Scheme::HTTPS => 443,
                _ => Err(anyerr!("expected URI with port or http(s) scheme"))?,
            },
        };
        Self::new(authority.host().to_owned(), port)
    }

    /// Parses an authority-form string (`host:port`).
    ///
    /// See [`from_authority_uri`](Self::from_authority_uri) for details.
    pub fn from_authority_str(s: &str) -> Result<Self> {
        Self::from_authority_uri(&Uri::from_str(s).std_context("invalid authority string")?)
    }

    /// Parses an absolute-form URI string.
    ///
    /// See [`from_absolute_uri`](Self::from_absolute_uri) for details.
    pub fn from_absolute_uri_str(s: &str) -> Result<Self> {
        Self::from_absolute_uri(&Uri::from_str(s).std_context("invalid authority string")?)
    }

    /// Returns the authority of a `scheme` URL, without the scheme's default port.
    pub(crate) fn to_uri_authority(&self, scheme: &Scheme) -> String {
        let is_default = (*scheme == Scheme::HTTP && self.port == 80)
            || (*scheme == Scheme::HTTPS && self.port == 443);
        match is_default {
            true => self.host.clone(),
            false => self.to_string(),
        }
    }

    /// Returns `uri` with `scheme` and this authority, without the scheme's default port.
    fn to_absolute_uri(&self, scheme: Scheme, uri: &Uri) -> Result<Uri> {
        let mut parts = uri.clone().into_parts();
        parts.authority = Some(self.to_uri_authority(&scheme).parse().anyerr()?);
        parts.scheme = Some(scheme);
        Uri::from_parts(parts).anyerr()
    }

    #[cfg(feature = "downstream")]
    pub(crate) fn to_connect_request(&self) -> String {
        format!("CONNECT {self} HTTP/1.1\r\nHost: {self}\r\n\r\n")
    }
}

/// Parsed HTTP request with method, URI, headers, and version.
///
/// Contains the request-line and header section of an HTTP message (RFC 9110 Section 6).
/// The message body is handled separately via streaming.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// HTTP version (e.g., HTTP/1.1, HTTP/2).
    pub version: Version,
    /// Header fields from the request.
    pub headers: HeaderMap<HeaderValue>,
    /// Request target URI.
    pub uri: Uri,
    /// HTTP method (GET, POST, CONNECT, etc.).
    pub method: Method,
}

impl HttpRequest {
    /// Creates a request from hyper request parts.
    pub fn from_parts(parts: http::request::Parts) -> Self {
        Self {
            version: parts.version,
            headers: parts.headers,
            method: parts.method,
            uri: parts.uri,
        }
    }

    /// Parses a request and the length of its head from a buffer, returning `None` if incomplete.
    ///
    /// Use this for incremental parsing when data arrives in chunks.
    pub fn parse_with_len(buf: &[u8]) -> Result<Option<(usize, Self)>> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        match check_parsed(req.parse(buf), "invalid HTTP request")? {
            httparse::Status::Partial => Ok(None),
            httparse::Status::Complete(header_len) => {
                Self::from_parsed_request(req).map(|req| Some((header_len, req)))
            }
        }
    }

    /// Converts from an `httparse::Request` after successful parsing.
    fn from_parsed_request(req: httparse::Request) -> Result<Self> {
        let method_str = req.method.context("missing HTTP method")?;
        let method = method_str.parse().std_context("invalid HTTP method")?;
        let path = req.path.context("missing request target")?;
        let uri = Uri::from_str(path).std_context("invalid request target")?;
        let headers = to_header_map(req.headers);
        let version = if req.version == Some(1) {
            http::Version::HTTP_11
        } else {
            http::Version::HTTP_10
        };
        Ok(Self {
            version,
            headers,
            uri,
            method,
        })
    }

    /// Reads and parses the request line and header section.
    ///
    /// Does not remove the header section from `reader`.
    /// Returns the length of the header section and the request.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::OutOfMemory`] if the header section exceeds the buffer limit
    /// or holds more than 100 headers.
    #[cfg(feature = "upstream")]
    pub(crate) async fn peek(
        reader: &mut Prebuffered<impl AsyncRead + Unpin>,
    ) -> Result<(usize, Self)> {
        let limit = "buffer size limit reached before end of request header section";
        peek_head(reader, Self::parse_with_len, limit).await
    }

    /// Parses a request from a buffer, returning `None` if incomplete.
    pub fn parse(buf: &[u8]) -> Result<Option<Self>> {
        Ok(Self::parse_with_len(buf)?.map(|(_len, req)| req))
    }

    /// Converts to a proxy request for authority-form or absolute-form targets.
    ///
    /// # Errors
    ///
    /// Returns an error for origin-form requests (`GET /path`), which lack
    /// routing information for forward proxies, and for an absolute-form URI
    /// with neither a port nor an `http` or `https` scheme.
    pub fn try_into_proxy_request(self) -> Result<HttpProxyRequest> {
        let (kind, authority) = match self.method {
            Method::CONNECT => {
                let authority = Authority::from_authority_uri(&self.uri)?;
                let kind = HttpProxyRequestKind::Tunnel {
                    authority: authority.clone(),
                };
                (kind, authority)
            }
            _ => {
                if self.uri.scheme().is_none() || self.uri.authority().is_none() {
                    return Err(anyerr!("missing absolute-form request target"));
                }
                let authority = Authority::from_absolute_uri(&self.uri)?;
                let kind = HttpProxyRequestKind::Absolute {
                    method: self.method,
                    uri: self.uri,
                };
                (kind, authority)
            }
        };
        Ok(HttpProxyRequest {
            kind,
            headers: self.headers,
            authority,
        })
    }

    /// Returns the target host from the request.
    ///
    /// For HTTP/2+, extracts from the `:authority` pseudo-header (via URI).
    /// For HTTP/1.x, extracts from the `Host` header field.
    pub fn host(&self) -> Option<&str> {
        if self.version >= Version::HTTP_2 {
            self.uri.host()
        } else {
            self.header_str(http::header::HOST)
        }
    }

    /// Returns a header value as a string, if present and valid UTF-8.
    pub fn header_str(&self, name: impl AsHeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|x| x.to_str().ok())
    }

    /// Classifies the request by its target form (RFC 9112 Section 3.2).
    ///
    /// # Errors
    ///
    /// Returns an error if a CONNECT request lacks a valid authority-form target,
    /// or if an HTTP/1 absolute-form request target includes a scheme but no authority.
    pub fn classify(&self) -> Result<HttpRequestKind> {
        let uri = &self.uri;
        match self.method {
            Method::CONNECT => {
                ensure_any!(
                    uri.scheme().is_none()
                        && uri.path_and_query().is_none()
                        && uri.authority().and_then(|a| a.port_u16()).is_some(),
                    "invalid request-target form for CONNECT request"
                );

                Ok(HttpRequestKind::Tunnel)
            }
            _ => {
                // Only HTTP/1 has absolute-form requests. HTTP/2 cannot tell them
                // from origin-form, so we always report origin-form.
                if self.uri.scheme().is_some() && self.version < Version::HTTP_2 {
                    ensure_any!(
                        self.uri.authority().is_some(),
                        "invalid request target: scheme without authority"
                    );
                    Ok(HttpRequestKind::Absolute)
                } else {
                    Ok(HttpRequestKind::Origin)
                }
            }
        }
    }

    /// Appends an `X-Forwarded-For` header with the client's IP address, without the port.
    ///
    /// Per the de facto standard, this identifies the originating client IP
    /// for requests forwarded through proxies.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHeaderValue`] if the address text is not a valid header value.
    pub fn set_forwarded_for(
        &mut self,
        client_addr: SocketAddr,
    ) -> Result<&mut Self, InvalidHeaderValue> {
        let value = HeaderValue::try_from(client_addr.ip().to_string())?;
        self.headers.append(X_FORWARDED_FOR, value);
        Ok(self)
    }

    /// Appends an `X-Forwarded-For` header with the client address if the source is a TCP address.
    ///
    /// Does nothing if `client_addr` is [`ClientAddr::Unix`].
    ///
    /// # Errors
    ///
    /// Fails as [`Self::set_forwarded_for`] does.
    #[cfg(feature = "downstream")]
    pub fn set_forwarded_for_if_tcp(
        &mut self,
        client_addr: ClientAddr,
    ) -> Result<&mut Self, InvalidHeaderValue> {
        match client_addr {
            ClientAddr::Tcp(addr) => self.set_forwarded_for(addr),
            #[cfg(unix)]
            ClientAddr::Unix(_) => Ok(self),
        }
    }

    /// Removes the specified headers from the request.
    pub fn remove_headers(
        &mut self,
        names: impl IntoIterator<Item = impl AsHeaderName>,
    ) -> &mut Self {
        for header in names {
            self.headers.remove(header);
        }
        self
    }

    /// Appends a `Via` header indicating this proxy (RFC 9110 Section 7.6.3).
    ///
    /// The header value includes the protocol version and the given pseudonym.
    pub fn set_via(
        &mut self,
        pseudonym: impl std::fmt::Display,
    ) -> Result<&mut Self, InvalidHeaderValue> {
        self.headers.append(
            header::VIA,
            HeaderValue::from_str(&format!("{:?} {}", self.version, pseudonym))?,
        );
        Ok(self)
    }

    /// Sets the request target URI and updates the `Host` header.
    ///
    /// Sets `X-Forwarded-Host` to the original `Host`, or to the original URI
    /// authority without its userinfo if there is no `Host`. For HTTP/2 the
    /// URI authority comes first. Removes `X-Forwarded-Host` if there is
    /// neither.
    pub fn set_target(&mut self, target: Uri) -> Result<&mut Self, InvalidHeaderValue> {
        let host = self.headers.remove(header::HOST);
        let authority = self
            .uri
            .authority()
            .map(|authority| HeaderValue::from_str(strip_userinfo(authority)))
            .transpose()?;
        let original_host = match self.version >= Version::HTTP_2 {
            true => authority.or(host),
            false => host.or(authority),
        };
        match original_host {
            Some(host) => self.headers.insert(X_FORWARDED_HOST, host),
            None => self.headers.remove(X_FORWARDED_HOST),
        };
        if let Some(authority) = target.authority() {
            self.headers
                .insert(header::HOST, HeaderValue::from_str(authority.as_str())?);
        }
        self.uri = target;
        Ok(self)
    }

    /// Converts the request to absolute-form with the given authority.
    ///
    /// Sets the scheme to HTTP and updates the `Host` header to match.
    /// Used by reverse proxies to transform origin-form requests.
    pub fn set_absolute_http_authority(&mut self, authority: Authority) -> Result<&mut Self> {
        self.set_absolute_authority(Scheme::HTTP, authority)
    }

    /// Converts the request to absolute-form with `scheme` and `authority`, and updates `Host`.
    pub(crate) fn set_absolute_authority(
        &mut self,
        scheme: Scheme,
        authority: Authority,
    ) -> Result<&mut Self> {
        let uri = authority.to_absolute_uri(scheme, &self.uri)?;
        self.set_target(uri).anyerr()?;
        Ok(self)
    }

    #[cfg(feature = "downstream")]
    pub(crate) async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Send + Unpin),
    ) -> io::Result<()> {
        let request_line = format!("{} {} HTTP/1.1\r\n", self.method, self.uri);
        writer.write_all(request_line.as_bytes()).await?;
        write_header_section(writer, &self.headers).await
    }
}

/// Classification of HTTP request target forms (RFC 9112 Section 3.2).
#[derive(Debug, Eq, PartialEq)]
pub enum HttpRequestKind {
    /// CONNECT method with authority-form target (`host:port`).
    Tunnel,
    /// Request with absolute-form target (`http://host/path`).
    ///
    /// Only available in HTTP/1, because in HTTP/2 origin-form requests usually
    /// have the authority set as well.
    Absolute,
    /// Request with origin-form target (`/path`).
    Origin,
}

/// Proxy-specific request target classification (RFC 9112 Section 3.2).
///
/// Distinguishes between CONNECT tunneling and absolute-form forwarding,
/// both of which are valid for forward proxies.
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub enum HttpProxyRequestKind {
    /// CONNECT tunnel request with authority-form target.
    Tunnel {
        /// The `host:port` to tunnel to.
        authority: Authority,
    },
    /// Forward proxy request with absolute-form target.
    Absolute {
        /// The HTTP method.
        method: Method,
        /// The full target URL.
        uri: Uri,
    },
}

/// HTTP request suitable for proxy routing decisions.
///
/// Contains the classified request target, its authority and the headers.
/// The body is handled separately via streaming.
#[derive(Debug, Clone)]
pub struct HttpProxyRequest {
    pub(crate) kind: HttpProxyRequestKind,
    pub(crate) headers: HeaderMap,
    pub(crate) authority: Authority,
}

impl HttpProxyRequest {
    /// Returns the classified request target.
    pub fn kind(&self) -> &HttpProxyRequestKind {
        &self.kind
    }

    /// Returns the header fields of the request.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the authority the request targets.
    ///
    /// An absolute-form target without a port has its scheme's default port.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Returns the scheme of an absolute-form target, or `None` for a tunnel.
    pub fn scheme(&self) -> Option<&Scheme> {
        match &self.kind {
            HttpProxyRequestKind::Tunnel { .. } => None,
            HttpProxyRequestKind::Absolute { uri, .. } => uri.scheme(),
        }
    }

    /// Rewrites the request target to point at `authority`, and an absolute-form one to `scheme`.
    #[cfg(feature = "upstream")]
    pub(crate) fn set_target(&mut self, scheme: Scheme, authority: Authority) -> Result<()> {
        match &mut self.kind {
            HttpProxyRequestKind::Tunnel { authority: target } => *target = authority.clone(),
            HttpProxyRequestKind::Absolute { uri, .. } => {
                *uri = authority.to_absolute_uri(scheme, uri)?;
            }
        }
        self.authority = authority;
        Ok(())
    }
}

/// Parsed HTTP response with status line and headers.
///
/// Contains the status-line and header section of an HTTP response (RFC 9110 Section 6).
/// The message body is handled separately via streaming.
#[derive(derive_more::Debug)]
pub struct HttpResponse {
    /// HTTP status code (e.g., 200, 404, 502).
    pub status: StatusCode,
    /// Reason phrase from the status line, if present.
    pub reason: Option<String>,
    /// Header fields from the response.
    pub headers: HeaderMap<http::HeaderValue>,
}

#[cfg(feature = "upstream")]
impl HttpResponse {
    pub(crate) fn new(status: StatusCode) -> Self {
        Self {
            status,
            reason: None,
            headers: HeaderMap::new(),
        }
    }

    pub(crate) fn with_reason(status: StatusCode, reason: impl ToString) -> Self {
        Self {
            status,
            reason: Some(reason.to_string()),
            headers: HeaderMap::new(),
        }
    }

    pub(crate) fn no_body(mut self) -> Self {
        self.headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        self
    }

    pub(crate) async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Send + Unpin),
    ) -> io::Result<()> {
        writer.write_all(self.status_line().as_bytes()).await?;
        write_header_section(writer, &self.headers).await
    }
}

impl HttpResponse {
    /// Returns the reason phrase, falling back to the canonical phrase for the status code.
    pub fn reason(&self) -> &str {
        self.reason
            .as_deref()
            .or(self.status.canonical_reason())
            .unwrap_or("")
    }

    /// Formats an HTTP/1.1 status line (e.g., `HTTP/1.1 200 OK\r\n`).
    pub fn status_line(&self) -> String {
        format!("HTTP/1.1 {} {}\r\n", self.status.as_u16(), self.reason())
    }

    /// Parses a response from a buffer, returning `None` if incomplete.
    pub fn parse(buf: &[u8]) -> Result<Option<Self>> {
        Ok(Self::parse_with_len(buf)?.map(|(_len, res)| res))
    }

    /// Parses a response and the length of its head from a buffer, returning `None` if incomplete.
    pub fn parse_with_len(buf: &[u8]) -> Result<Option<(usize, Self)>> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut res = httparse::Response::new(&mut headers);
        match check_parsed(res.parse(buf), "failed to parse HTTP response")? {
            httparse::Status::Partial => Ok(None),
            httparse::Status::Complete(header_len) => {
                let code = res.code.context("missing response status code")?;
                let status =
                    StatusCode::from_u16(code).std_context("invalid response status code")?;
                let reason = res.reason.map(ToOwned::to_owned);
                let headers = to_header_map(res.headers);
                Ok(Some((
                    header_len,
                    HttpResponse {
                        status,
                        reason,
                        headers,
                    },
                )))
            }
        }
    }

    /// Reads and parses the response status line and header section.
    ///
    /// Does not remove the header section from `reader`.
    /// Returns the length of the header section and the response.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::OutOfMemory`] if the header section exceeds the buffer limit
    /// or holds more than 100 headers.
    #[cfg(feature = "downstream")]
    pub(crate) async fn peek(
        reader: &mut Prebuffered<impl AsyncRead + Unpin>,
    ) -> Result<(usize, Self)> {
        let limit = "buffer size limit reached before end of response header section";
        peek_head(reader, Self::parse_with_len, limit).await
    }

    /// Reads and parses the response status line and header section.
    ///
    /// Removes the header section from `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::OutOfMemory`] if the header section exceeds the buffer limit
    /// or holds more than 100 headers.
    #[cfg(feature = "downstream")]
    pub(crate) async fn read(reader: &mut Prebuffered<impl AsyncRead + Unpin>) -> Result<Self> {
        let (len, response) = Self::peek(reader).await?;
        reader.discard(len);
        Ok(response)
    }
}

/// Returns whether `host` is a DNS name or an IPv4 literal, with an optional final dot.
fn is_dns_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    let is_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let is_number = |label: &str| match label.strip_prefix("0x").or(label.strip_prefix("0X")) {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => label.bytes().all(|b| b.is_ascii_digit()),
    };
    // Resolvers read a numeric last label as IPv4, as in `127.1` or `0x7f000001`.
    let ends_in_number = name.rsplit('.').next().is_some_and(is_number);
    name.len() <= 253
        && name.split('.').all(is_label)
        && (!ends_in_number || name.parse::<Ipv4Addr>().is_ok())
}

/// Returns `authority` without its userinfo.
pub(crate) fn strip_userinfo(authority: &http::uri::Authority) -> &str {
    let authority = authority.as_str();
    authority
        .rsplit_once('@')
        .map_or(authority, |(_userinfo, host_and_port)| host_and_port)
}

/// Parses the port of `authority`, or returns `None` if it is absent or empty.
pub(crate) fn parse_port(authority: &http::uri::Authority) -> Result<Option<u16>> {
    // `port_u16` also gives `None` for an invalid port, and that would pass as the default.
    let rest = strip_userinfo(authority)
        .strip_prefix(authority.host())
        .context("invalid authority")?;
    let port = match rest {
        "" | ":" => return Ok(None),
        rest => rest.strip_prefix(':').context("invalid authority")?,
    };
    ensure_any!(port.bytes().all(|b| b.is_ascii_digit()), "invalid port");
    let port = port.parse().std_context("invalid port")?;
    Ok(Some(port))
}

/// Returns the header map of parsed `headers`, without those that are not valid fields.
fn to_header_map(headers: &[httparse::Header]) -> HeaderMap {
    HeaderMap::from_iter(headers.iter().flat_map(|h| {
        let value = HeaderValue::from_bytes(h.value).ok()?;
        let name = HeaderName::from_bytes(h.name.as_bytes()).ok()?;
        Some((name, value))
    }))
}

/// Writes `headers` and the empty line ending a header section.
#[cfg(any(feature = "downstream", feature = "upstream"))]
async fn write_header_section(
    writer: &mut (impl AsyncWrite + Send + Unpin),
    headers: &HeaderMap,
) -> io::Result<()> {
    for (name, value) in headers {
        writer.write_all(name.as_str().as_bytes()).await?;
        writer.write_all(b": ").await?;
        writer.write_all(value.as_bytes()).await?;
        writer.write_all(b"\r\n").await?;
    }
    writer.write_all(b"\r\n").await
}

/// Returns the items of the comma-separated lists in the `name` fields of `headers`.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn list_items(headers: &HeaderMap, name: HeaderName) -> impl Iterator<Item = &str> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// Returns whether both proxies forward upgrades to `protocol`.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn is_supported_upgrade(protocol: &str) -> bool {
    SUPPORTED_UPGRADE_PROTOCOLS
        .iter()
        .any(|supported| supported.eq_ignore_ascii_case(protocol))
}

/// Returns the protocol a request with `headers` upgrades to, if both proxies forward it.
///
/// That takes `Connection: upgrade`, a single supported `Upgrade` and no body.
/// Any other upgrade is an ordinary request.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn upgrade_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    // An upgrade's body goes out after the response, and an origin may answer only after it.
    let has_body = headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .any(|value| value.as_bytes() != b"0");
    let mut protocols = headers.get_all(header::UPGRADE).iter();
    let protocol = protocols.next().filter(|_| protocols.next().is_none())?;
    let is_supported = protocol.to_str().is_ok_and(is_supported_upgrade);
    (lists_upgrade(headers) && !has_body && is_supported).then(|| protocol.clone())
}

/// Returns whether the `Connection` fields of `headers` list the `upgrade` option.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn lists_upgrade(headers: &HeaderMap) -> bool {
    list_items(headers, header::CONNECTION).any(|option| option.eq_ignore_ascii_case("upgrade"))
}

/// Returns whether `headers` mark a chunked body, the only transfer coding the proxies forward.
///
/// # Errors
///
/// Returns 501 Not Implemented for a coding before `chunked`, and 400 Bad
/// Request for any other list than a single `chunked` (RFC 9112 Section 6).
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn is_chunked(headers: &HeaderMap) -> Result<bool, StatusCode> {
    if !headers.contains_key(header::TRANSFER_ENCODING) {
        return Ok(false);
    }
    let mut codings = Vec::new();
    for value in headers.get_all(header::TRANSFER_ENCODING) {
        let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        codings.extend(
            value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty()),
        );
    }
    let is_chunked = |coding: &&str| coding.eq_ignore_ascii_case("chunked");
    match codings.as_slice() {
        [coding] if is_chunked(coding) => Ok(true),
        [rest @ .., last] if is_chunked(last) && !rest.iter().any(is_chunked) => {
            Err(StatusCode::NOT_IMPLEMENTED)
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

/// Returns whether a `status` response to `method` has content.
///
/// Responses to HEAD, 204 No Content and 304 Not Modified have none.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn response_has_content(method: &Method, status: StatusCode) -> bool {
    method != Method::HEAD && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

/// Decrements `Max-Forwards` of a TRACE or OPTIONS, and returns the answer at 0.
///
/// RFC 9110 Section 7.6.2 asks this of every intermediary. A TRACE gets its
/// head back as `message/http`, without credentials.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn answer_max_forwards(
    method: &Method,
    target: &Uri,
    version: Version,
    headers: &mut HeaderMap,
) -> Option<Response<Bytes>> {
    if method != Method::TRACE && method != Method::OPTIONS {
        return None;
    }
    let max_forwards: u64 = headers
        .get(header::MAX_FORWARDS)?
        .to_str()
        .ok()?
        .parse()
        .ok()?;
    if let Some(max_forwards) = max_forwards.checked_sub(1) {
        headers.insert(header::MAX_FORWARDS, HeaderValue::from(max_forwards));
        return None;
    }
    let mut response = Response::new(Bytes::new());
    if method == Method::TRACE {
        let credentials = [
            header::AUTHORIZATION,
            header::COOKIE,
            header::PROXY_AUTHORIZATION,
        ];
        let mut echo = format!("{method} {target} {version:?}\r\n").into_bytes();
        for (name, value) in headers
            .iter()
            .filter(|(name, _)| !credentials.contains(name))
        {
            echo.extend([name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"].concat());
        }
        echo.extend_from_slice(b"\r\n");
        let content_type = HeaderValue::from_static("message/http");
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, content_type);
        *response.body_mut() = Bytes::from(echo);
    }
    Some(response)
}

/// Sets `Connection: upgrade` and `Upgrade: protocol` in `headers`.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn set_upgrade(headers: &mut HeaderMap, protocol: HeaderValue) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, protocol);
}

/// Removes the hop-by-hop headers and those `Connection` lists, per RFC 9110 Section 7.6.1.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn filter_hop_by_hop_headers(headers: &mut HeaderMap<HeaderValue>) {
    let listed: Vec<HeaderName> = list_items(headers, header::CONNECTION)
        .filter_map(|name| name.parse().ok())
        .collect();
    for name in HOP_BY_HOP_HEADERS.iter().chain(&listed) {
        headers.remove(name);
    }
}

/// Removes the hop-by-hop headers except `Proxy-Authorization`, and `Upgrade` unless `is_upgrade`.
///
/// A proxy calls this on a request it receives, before it sets its own headers,
/// and the downstream proxy on a response. A chunked body keeps a single
/// `chunked`, since between the proxies it marks a body ending at FIN.
#[cfg(any(feature = "downstream", feature = "upstream"))]
pub(crate) fn filter_hop_by_hop_request_headers(headers: &mut HeaderMap, is_upgrade: bool) {
    // Transfer-Encoding overrides Content-Length, and the body ends at FIN upstream.
    let is_chunked = headers.contains_key(header::TRANSFER_ENCODING);
    if is_chunked {
        headers.remove(header::CONTENT_LENGTH);
    }
    let protocol = headers.get(header::UPGRADE).cloned().filter(|_| is_upgrade);
    let proxy_authorization = headers.remove(header::PROXY_AUTHORIZATION);
    filter_hop_by_hop_headers(headers);
    if let Some(proxy_authorization) = proxy_authorization {
        headers.insert(header::PROXY_AUTHORIZATION, proxy_authorization);
    }
    // hyper drops the body of a GET without a framing header.
    if is_chunked {
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    if let Some(protocol) = protocol {
        set_upgrade(headers, protocol);
    }
}

/// Buffers `reader` until `parse` returns a head, and returns the head with its length.
#[cfg(any(feature = "downstream", feature = "upstream"))]
async fn peek_head<T>(
    reader: &mut Prebuffered<impl AsyncRead + Unpin>,
    parse: impl Fn(&[u8]) -> Result<Option<(usize, T)>>,
    limit: &'static str,
) -> Result<(usize, T)> {
    loop {
        // A pipelined request or a final head after an interim one can already be buffered.
        if let Some(head) = parse(reader.buffer())? {
            return Ok(head);
        }
        if reader.is_full() {
            return Err(io::Error::new(io::ErrorKind::OutOfMemory, limit).into());
        }
        reader.buffer_more().await?;
    }
}

/// Adds `context` to an `httparse` error, and maps too many headers to `OutOfMemory`.
fn check_parsed(
    status: Result<httparse::Status<usize>, httparse::Error>,
    context: &'static str,
) -> Result<httparse::Status<usize>> {
    match status {
        Err(httparse::Error::TooManyHeaders) => Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "header section holds too many headers",
        )
        .into()),
        status => status.std_context(context),
    }
}
