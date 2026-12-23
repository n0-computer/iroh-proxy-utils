//! The RFC 9209 `Proxy-Status` header on responses the proxies generate.

#[cfg(feature = "upstream")]
use std::{error::Error, io, iter};

use http::HeaderName;
#[cfg(any(feature = "downstream", feature = "upstream"))]
use http::{HeaderValue, StatusCode};

/// The name of the downstream proxy in `Proxy-Status`, an sf-token per RFC 8941 Section 3.3.4.
pub const DOWNSTREAM_PROXY_NAME: &str = "iroh-proxy-downstream";

/// The name of the upstream proxy in `Proxy-Status`, an sf-token per RFC 8941 Section 3.3.4.
pub const UPSTREAM_PROXY_NAME: &str = "iroh-proxy-upstream";

/// The RFC 9209 `Proxy-Status` header, which both proxies add to their error responses.
pub const PROXY_STATUS: HeaderName = HeaderName::from_static("proxy-status");

/// A failure kind of RFC 9209 Section 2.3.
#[cfg(any(feature = "downstream", feature = "upstream"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, derive_more::Display)]
#[display(rename_all = "snake_case")]
pub(crate) enum ProxyErrorType {
    ConnectionLimitReached,
    #[cfg(feature = "upstream")]
    ConnectionRefused,
    ConnectionTerminated,
    ConnectionTimeout,
    #[cfg(feature = "upstream")]
    DestinationIpUnroutable,
    DestinationUnavailable,
    HttpProtocolError,
    HttpRequestDenied,
    HttpRequestError,
    HttpResponseTimeout,
    #[cfg(feature = "upstream")]
    HttpResponseTransferCoding,
    HttpUpgradeFailed,
    #[cfg(feature = "upstream")]
    ProxyConfigurationError,
    ProxyInternalError,
    #[cfg(feature = "origin-tls")]
    TlsCertificateError,
    #[cfg(feature = "origin-tls")]
    TlsProtocolError,
}

#[cfg(any(feature = "downstream", feature = "upstream"))]
impl ProxyErrorType {
    /// Returns the error type of a request refused with `status`.
    pub(crate) fn from_refusal(status: StatusCode) -> Self {
        match status {
            StatusCode::BAD_REQUEST => Self::HttpRequestError,
            status if status.is_client_error() => Self::HttpRequestDenied,
            _ => Self::ProxyInternalError,
        }
    }

    /// Returns the status of a response to a failure to reach the next hop.
    ///
    /// These are the statuses RFC 9209 recommends, except 502 for
    /// `destination_unavailable`, as nginx answers.
    pub(crate) fn gateway_status(self) -> StatusCode {
        match self {
            Self::ConnectionLimitReached => StatusCode::SERVICE_UNAVAILABLE,
            Self::ConnectionTimeout => StatusCode::GATEWAY_TIMEOUT,
            _ => StatusCode::BAD_GATEWAY,
        }
    }

    /// Returns the error type of a failed TCP connect.
    #[cfg(feature = "upstream")]
    pub(crate) fn from_connect_error(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            io::ErrorKind::TimedOut => Self::ConnectionTimeout,
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
                Self::DestinationIpUnroutable
            }
            _ => Self::DestinationUnavailable,
        }
    }

    /// Returns the error type of a failed origin request.
    #[cfg(feature = "upstream")]
    pub(crate) fn from_client_error(err: &hyper_util::client::legacy::Error) -> Self {
        if !err.is_connect() {
            let error = err
                .source()
                .and_then(|err| err.downcast_ref::<hyper::Error>());
            let is_terminated = error.is_some_and(|err| {
                err.is_incomplete_message()
                    || err.is_canceled()
                    || err.is_closed()
                    || err.source().is_some_and(|err| err.is::<io::Error>())
            });
            return match is_terminated {
                true => Self::ConnectionTerminated,
                false => Self::HttpProtocolError,
            };
        }
        // `io::Error::source` skips its wrapped error, so the walk reads `io::Error::get_ref`.
        let mut causes =
            iter::successors(err.source(), |&err| match err.downcast_ref::<io::Error>() {
                Some(err) => err.get_ref().map(|inner| inner as &(dyn Error + 'static)),
                None => err.source(),
            });
        #[cfg(feature = "origin-tls")]
        if let Some(err) = causes
            .clone()
            .find_map(|err| err.downcast_ref::<rustls::Error>())
        {
            return match err {
                rustls::Error::InvalidCertificate(_)
                | rustls::Error::NoCertificatesPresented
                | rustls::Error::InvalidCertRevocationList(_) => Self::TlsCertificateError,
                _ => Self::TlsProtocolError,
            };
        }
        causes
            .find_map(|err| err.downcast_ref::<io::Error>())
            .map_or(Self::DestinationUnavailable, Self::from_connect_error)
    }

    /// Returns the `Proxy-Status` entry for this error at the proxy named `proxy`.
    pub(crate) fn header_value(self, proxy: &'static str) -> HeaderValue {
        // The name and the error type are sf-tokens, so the entry is a valid value.
        HeaderValue::try_from(format!("{proxy}; error={self}"))
            .unwrap_or_else(|_| HeaderValue::from_static(proxy))
    }
}
