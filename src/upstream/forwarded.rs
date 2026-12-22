use std::{collections::BTreeSet, net::Ipv6Addr};

use http::{HeaderMap, HeaderName, HeaderValue, header, header::InvalidHeaderValue, uri::Scheme};
use iroh::EndpointId;

use crate::{
    Authority,
    parse::{X_FORWARDED_FOR, X_FORWARDED_HOST},
};

const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// Client address headers removed along with `Forwarded` and `X-Forwarded-*`.
const CLIENT_HEADERS: [HeaderName; 3] = [
    HeaderName::from_static("x-real-ip"),
    HeaderName::from_static("client-ip"),
    HeaderName::from_static("true-client-ip"),
];

/// Handling of `Forwarded`, `X-Forwarded-*` and `X-Real-IP` from remote endpoints.
///
/// The address of a remote endpoint is `X-Forwarded-For: 100::<first 8 bytes
/// of its id>`, in the RFC 6666 discard prefix, and `Forwarded: for="_<its
/// id>"`. Unless headers pass through, only the upstream and trusted endpoints
/// add addresses in `100::/64`, so origins can trust that range as proxies.
///
/// Headers a resolver sets with [`Origin::with_public_url`] and
/// [`Origin::with_header`] apply after this policy.
///
/// [`Origin::with_public_url`]: crate::upstream::Origin::with_public_url
/// [`Origin::with_header`]: crate::upstream::Origin::with_header
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForwardedHeaders {
    /// Replaces the headers of every remote endpoint with its address.
    ///
    /// The full id in `Forwarded` lets origins link an endpoint's requests
    /// across origins, and [`Self::Strip`] avoids that.
    #[default]
    Replace,
    /// Removes the headers and adds none.
    Strip,
    /// Appends the address to the headers of these endpoints, and replaces those of others.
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
        let addr = endpoint_addr(remote_id).to_string();
        append_to_list(headers, X_FORWARDED_FOR, &addr)?;
        append_to_list(headers, header::FORWARDED, &format!("for=\"_{remote_id}\""))
    }

    /// Sets `scheme://authority` as the forwarded host and proto in `headers`, after [`Self::apply`].
    ///
    /// `Forwarded` gets them in the element holding the address, or in a new
    /// element if this policy adds none.
    pub(crate) fn set_public_url(
        &self,
        headers: &mut HeaderMap,
        scheme: &Scheme,
        authority: &Authority,
    ) -> Result<(), InvalidHeaderValue> {
        let host = authority.to_uri_authority(scheme);
        let proto = scheme.as_str();
        headers.insert(X_FORWARDED_HOST, HeaderValue::try_from(&host)?);
        headers.insert(X_FORWARDED_PROTO, HeaderValue::try_from(proto)?);
        let params = format!(
            "host={};proto={}",
            to_forwarded_value(&host),
            to_forwarded_value(proto)
        );
        let separator = match self {
            Self::Replace | Self::Trust(_) => ";",
            Self::Strip | Self::PassThrough => ", ",
        };
        append_with_separator(headers, header::FORWARDED, separator, &params)
    }
}

/// Returns the address in `100::/64` standing for `endpoint_id`.
fn endpoint_addr(endpoint_id: EndpointId) -> Ipv6Addr {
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
    append_with_separator(headers, name, ", ", value)
}

/// Appends `value` to the field lines of `name` after `separator`, as a single field line.
fn append_with_separator(
    headers: &mut HeaderMap,
    name: HeaderName,
    separator: &str,
    value: &str,
) -> Result<(), InvalidHeaderValue> {
    let prior: Vec<&[u8]> = headers
        .get_all(&name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    let mut joined = prior.join(&b", "[..]);
    if !joined.is_empty() {
        joined.extend_from_slice(separator.as_bytes());
    }
    joined.extend_from_slice(value.as_bytes());
    headers.insert(name, HeaderValue::from_bytes(&joined)?);
    Ok(())
}

/// Returns `value` as an RFC 7239 value, a token or else a quoted-string.
fn to_forwarded_value(value: &str) -> String {
    let is_token = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    match is_token {
        true => value.to_owned(),
        false => format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")),
    }
}
