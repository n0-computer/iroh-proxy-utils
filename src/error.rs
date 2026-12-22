//! The refusal of a request, shared by both proxies.

use http::{StatusCode, header::InvalidHeaderValue};
use n0_error::AnyError;

/// Request rejection with HTTP status code and reason.
///
/// A `RequestHandler` or `OriginResolver` returns it to reject a request. The
/// proxy answers with the code, or 500 for a code other than 4xx or 5xx.
pub struct Deny {
    /// The explanation for logs, never sent to the client.
    pub reason: AnyError,
    /// HTTP status code to return to the client.
    pub code: StatusCode,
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
    pub fn new(code: StatusCode, reason: impl Into<AnyError>) -> Self {
        Self {
            code,
            reason: reason.into(),
            #[cfg(feature = "downstream")]
            is_no_match: false,
        }
    }

    /// Creates a 400 Bad Request denial of a request the handler does not route.
    ///
    /// A [`RequestHandlerChain`] tries its next handler after this denial alone.
    ///
    /// [`RequestHandlerChain`]: crate::downstream::RequestHandlerChain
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
    pub(crate) fn response_status(&self) -> StatusCode {
        match self.code.is_client_error() || self.code.is_server_error() {
            true => self.code,
            false => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<InvalidHeaderValue> for Deny {
    fn from(_value: InvalidHeaderValue) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid header value")
    }
}
