use std::{collections::BTreeSet, net::Ipv6Addr};

use http::{HeaderMap, HeaderName, HeaderValue, header, header::InvalidHeaderValue};
use iroh::EndpointId;

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Client address headers removed along with `Forwarded` and `X-Forwarded-*`.
const CLIENT_HEADERS: [HeaderName; 3] = [
    HeaderName::from_static("x-real-ip"),
    HeaderName::from_static("client-ip"),
    HeaderName::from_static("true-client-ip"),
];

/// Handling of `Forwarded`, `X-Forwarded-*` and `X-Real-IP` from remote endpoints.
///
/// The pseudonym of a remote endpoint is `X-Forwarded-For: 100::<first 8 bytes
/// of its id>`, in the RFC 6666 discard prefix, and `Forwarded: for="_<its
/// id>"`. Unless headers pass through, only the upstream and trusted endpoints
/// add addresses in `100::/64`, so origins can trust that range as proxies.
///
/// Headers a resolver sets with [`Origin::with_header`] apply after this policy.
///
/// [`Origin::with_header`]: crate::upstream::Origin::with_header
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForwardedHeaders {
    /// Replaces the headers of every remote endpoint with its pseudonym.
    ///
    /// The full id in `Forwarded` lets origins link an endpoint's requests
    /// across origins, and [`Self::Strip`] avoids that.
    #[default]
    Replace,
    /// Removes the headers and adds none.
    Strip,
    /// Appends the pseudonym to the headers of these endpoints, and replaces those of others.
    Trust(BTreeSet<EndpointId>),
    /// Passes the headers on unchanged.
    PassThrough,
}

impl ForwardedHeaders {
    /// Applies this policy to `headers` of a request from `remote_id`.
    pub(crate) fn apply(
        &self,
        remote_id: EndpointId,
        headers: &mut HeaderMap,
    ) -> Result<(), InvalidHeaderValue> {
        match self {
            Self::PassThrough => return Ok(()),
            Self::Strip => {
                remove_forwarded_headers(headers);
                return Ok(());
            }
            Self::Trust(trusted) if trusted.contains(&remote_id) => {}
            Self::Replace | Self::Trust(_) => remove_forwarded_headers(headers),
        }
        append_to_list(headers, X_FORWARDED_FOR, &pseudonym(remote_id).to_string())?;
        append_to_list(headers, header::FORWARDED, &format!("for=\"_{remote_id}\""))
    }
}

/// Returns the address in `100::/64` standing for `endpoint_id`.
fn pseudonym(endpoint_id: EndpointId) -> Ipv6Addr {
    let &[a, b, c, d, e, f, g, h, ..] = endpoint_id.as_bytes();
    let [w, x, y, z] = [[a, b], [c, d], [e, f], [g, h]].map(u16::from_be_bytes);
    Ipv6Addr::new(0x100, 0, 0, 0, w, x, y, z)
}

fn remove_forwarded_headers(headers: &mut HeaderMap) {
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            *name == header::FORWARDED
                || name.as_str().starts_with("x-forwarded-")
                || CLIENT_HEADERS.contains(name)
        })
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

/// Appends `value` to the list in `name`, as a single field line.
fn append_to_list(
    headers: &mut HeaderMap,
    name: HeaderName,
    value: &str,
) -> Result<(), InvalidHeaderValue> {
    let mut joined = Vec::new();
    for prior in headers.get_all(&name) {
        joined.extend_from_slice(prior.as_bytes());
        joined.extend_from_slice(b", ");
    }
    joined.extend_from_slice(value.as_bytes());
    headers.insert(name, HeaderValue::from_bytes(&joined)?);
    Ok(())
}
