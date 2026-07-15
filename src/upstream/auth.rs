use std::future::Future;

use bytes::Bytes;
use dynosaur::dynosaur;
use http::Response;
use iroh::EndpointId;
use n0_error::StackError;

use crate::{Authority, parse::HttpProxyRequest};

/// Outcome of resolving an authorized proxy request.
///
/// Returned by [`AuthHandler::authorize`] to decide how the upstream proxy
/// handles a request once it has passed authorization.
pub enum Resolved {
    /// Forwards the request to this origin authority.
    ///
    /// The request target is rewritten to `authority`, then handled through the
    /// normal CONNECT tunnel or absolute-form forwarding paths. Use this to
    /// route a request to a different origin than the one named in the request.
    Forward(Authority),
    /// Serves this response directly, without contacting any origin.
    ///
    /// Use this to answer a proxied request with locally generated content, such
    /// as a static file or a status page. A `content-length` header is added if
    /// the response does not already carry one.
    Respond(Response<Bytes>),
}

/// Authorization failure reasons.
///
/// Returned by [`AuthHandler::authorize`] to indicate why a request was rejected.
/// The upstream proxy responds with 403 Forbidden for all variants.
#[derive(StackError)]
pub enum AuthError {
    /// Credentials are malformed or failed validation.
    InvalidCredentials,
    /// Credentials were valid but have expired.
    TokenExpired,
    /// Authorization denied for this request.
    Forbidden,
    /// Request is invalid for the authentication scheme.
    BadRequest,
}

#[dynosaur(pub(crate) DynAuthHandler = dyn(box) AuthHandler)]
/// Authorizes proxy requests from remote endpoints.
///
/// Implement this trait to control which requests are allowed through the
/// upstream proxy. Authorization decisions can be based on the remote endpoint
/// identity, request target, headers, or any other criteria.
pub trait AuthHandler: Send + Sync {
    /// Resolves how to handle the request from `remote_id`.
    ///
    /// Returns a [`Resolved`] decision (forward to an origin, or respond
    /// directly) to allow the request, or an [`AuthError`] to reject it with a
    /// 403 Forbidden response.
    fn authorize<'a>(
        &'a self,
        remote_id: EndpointId,
        req: &'a HttpProxyRequest,
    ) -> impl Future<Output = Result<Resolved, AuthError>> + Send + 'a;
}

/// Authorization handler that rejects all requests with 403 Forbidden.
#[derive(Debug, Default)]
pub struct DenyAll;

impl AuthHandler for DenyAll {
    async fn authorize<'a>(
        &'a self,
        _remote_id: EndpointId,
        _req: &'a HttpProxyRequest,
    ) -> Result<Resolved, AuthError> {
        Err(AuthError::Forbidden)
    }
}

/// Authorization handler that accepts all requests unconditionally.
///
/// Suitable for testing or when authorization is handled elsewhere.
#[derive(Debug, Default)]
pub struct AcceptAll;

impl AuthHandler for AcceptAll {
    async fn authorize<'a>(
        &'a self,
        _remote_id: EndpointId,
        req: &'a HttpProxyRequest,
    ) -> Result<Resolved, AuthError> {
        req.kind
            .authority()
            .map(Resolved::Forward)
            .map_err(|_| AuthError::BadRequest)
    }
}
