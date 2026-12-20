use std::future::Future;

use bytes::Bytes;
use dynosaur::dynosaur;
use http::{HeaderValue, Response};
use iroh::EndpointId;
use n0_error::StackError;

use crate::{Authority, parse::HttpProxyRequest};

/// Outcome of resolving a proxy request.
///
/// Returned by [`OriginResolver::resolve`] to decide how the upstream proxy handles a
/// request once the resolver has accepted it.
pub enum Resolution {
    /// Forwards the request to this origin authority.
    ///
    /// The request target is rewritten to `authority`, then handled through the
    /// normal CONNECT tunnel or absolute-form forwarding paths. Use this to
    /// route a request to a different origin than the one named in the request.
    /// The origin receives its own authority as `Host`.
    Forward(Authority),
    /// Forwards the request to `origin` like [`Resolution::Forward`], with `host` as its `Host`.
    ///
    /// Use this for an origin that serves a name other than its own authority.
    ForwardWithHost {
        /// Origin the request goes to.
        origin: Authority,
        /// `Host` header the origin receives.
        host: HeaderValue,
    },
    /// Serves this response directly, without contacting any origin.
    ///
    /// Use this to answer a proxied request with locally generated content, such
    /// as a static file or a status page. A `content-length` header is added if
    /// the response does not already carry one.
    Respond(Response<Bytes>),
}

/// Reasons a request was rejected.
///
/// Returned by [`OriginResolver::resolve`] to indicate why a request was rejected.
/// The upstream proxy responds with 403 Forbidden for all variants.
#[derive(StackError)]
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
    /// directly) to allow the request, or a [`Rejection`] to reject it with a
    /// 403 Forbidden response.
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
    async fn resolve<'a>(
        &'a self,
        _remote_id: EndpointId,
        _req: &'a HttpProxyRequest,
    ) -> Result<Resolution, Rejection> {
        Err(Rejection::Forbidden)
    }
}

/// An origin resolver that forwards every request to the authority it names.
///
/// Suitable for testing or when access control is handled elsewhere.
#[derive(Debug, Default)]
pub struct AcceptAll;

impl OriginResolver for AcceptAll {
    async fn resolve<'a>(
        &'a self,
        _remote_id: EndpointId,
        req: &'a HttpProxyRequest,
    ) -> Result<Resolution, Rejection> {
        req.kind
            .authority()
            .map(Resolution::Forward)
            .map_err(|_| Rejection::BadRequest)
    }
}
