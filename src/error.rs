//! The denial of a request, shared by both proxies.

use http::{StatusCode, header::InvalidHeaderValue};
use n0_error::AnyError;

/// Request denial with HTTP status code and reason.
///
/// An `EndpointResolver` or `OriginResolver` returns it to deny a request. The
/// proxy answers with the status, or 500 for a status other than 4xx or 5xx.
#[derive(Debug)]
pub struct Deny {
    status: StatusCode,
    reason: AnyError,
    #[cfg(feature = "downstream")]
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

    /// Creates a 403 Forbidden denial.
    pub fn forbidden(reason: impl Into<AnyError>) -> Self {
        Self::new(StatusCode::FORBIDDEN, reason)
    }

    /// Creates a denial with the specified status code and reason.
    pub fn new(status: StatusCode, reason: impl Into<AnyError>) -> Self {
        let status = match status.is_client_error() || status.is_server_error() {
            true => status,
            false => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            status,
            reason: reason.into(),
            #[cfg(feature = "downstream")]
            is_no_match: false,
        }
    }

    /// Creates a 400 Bad Request denial of a request the resolver does not route.
    ///
    /// An [`EndpointResolverChain`] tries its next resolver after this denial alone.
    ///
    /// [`EndpointResolverChain`]: crate::downstream::EndpointResolverChain
    #[cfg(feature = "downstream")]
    pub fn no_match(reason: impl Into<AnyError>) -> Self {
        Self {
            is_no_match: true,
            ..Self::bad_request(reason)
        }
    }

    /// Returns whether this denial is a [`no_match`](Self::no_match).
    #[cfg(feature = "downstream")]
    pub fn is_no_match(&self) -> bool {
        self.is_no_match
    }

    /// Returns the status the proxy answers with.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the explanation for logs.
    ///
    /// The proxy never sends it to the client.
    pub fn reason(&self) -> &AnyError {
        &self.reason
    }

    /// Consumes the denial and returns its reason.
    #[cfg(feature = "downstream")]
    pub(crate) fn into_reason(self) -> AnyError {
        self.reason
    }
}

impl From<InvalidHeaderValue> for Deny {
    fn from(_value: InvalidHeaderValue) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid header value")
    }
}
