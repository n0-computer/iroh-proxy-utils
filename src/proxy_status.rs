//! The RFC 9209 `Proxy-Status` header on responses the proxies generate.

#[cfg(feature = "upstream")]
use std::{error::Error, io, iter};

use http::{HeaderName, HeaderValue, StatusCode};

pub(crate) const PROXY_STATUS: HeaderName = HeaderName::from_static("proxy-status");

/// The proxy's name in `Proxy-Status`, an sf-token per RFC 8941 Section 3.3.4.
const PROXY_NAME: &str = "iroh-proxy-utils";

/// A failure kind of RFC 9209 Section 2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, derive_more::Display)]
#[display(rename_all = "snake_case")]
pub(crate) enum ProxyErrorType {
    ConnectionRefused,
    ConnectionTerminated,
    ConnectionTimeout,
    DestinationIpUnroutable,
    DestinationUnavailable,
    HttpProtocolError,
    HttpRequestDenied,
    HttpRequestError,
    HttpResponseTimeout,
    ProxyInternalError,
    ProxyInternalResponse,
}

impl ProxyErrorType {
    /// Returns the error type of a request refused with `status`.
    pub(crate) fn from_refusal(status: StatusCode) -> Self {
        match status {
            StatusCode::BAD_REQUEST => Self::HttpRequestError,
            _ => Self::HttpRequestDenied,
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
    pub(crate) fn from_reqwest_error(err: &reqwest::Error) -> Self {
        if !err.is_connect() {
            return Self::HttpProtocolError;
        }
        // The client only has a connect timeout.
        if err.is_timeout() {
            return Self::ConnectionTimeout;
        }
        iter::successors(err.source(), |err| (*err).source())
            .find_map(|err| err.downcast_ref::<io::Error>())
            .map_or(Self::DestinationUnavailable, Self::from_connect_error)
    }
}

impl From<ProxyErrorType> for HeaderValue {
    fn from(error: ProxyErrorType) -> Self {
        // The name and the error type are sf-tokens, so the entry is a valid value.
        HeaderValue::try_from(format!("{PROXY_NAME}; error={error}"))
            .unwrap_or_else(|_| HeaderValue::from_static(PROXY_NAME))
    }
}
