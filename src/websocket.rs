//! The WebSocket opening handshake of RFC 6455, on the HTTP/1.1 side of a proxy.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use http::HeaderValue;
#[cfg(feature = "upstream")]
use http::{HeaderMap, header};
use n0_error::{Result, StdResultExt};
#[cfg(feature = "upstream")]
use n0_error::{anyerr, ensure_any};

#[cfg(feature = "upstream")]
use crate::parse::list_items;

/// The GUID a WebSocket key is hashed with, per RFC 6455 Section 1.3.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Returns the `Sec-WebSocket-Accept` answering the `Sec-WebSocket-Key` `key`.
pub(crate) fn accept(key: &[u8]) -> Result<HeaderValue> {
    let mut sha1 = sha1_smol::Sha1::new();
    sha1.update(key);
    sha1.update(GUID);
    HeaderValue::try_from(BASE64.encode(sha1.digest().bytes())).anyerr()
}

/// Sets a new `Sec-WebSocket-Key` in `headers` and returns the `Sec-WebSocket-Accept` it needs.
#[cfg(feature = "upstream")]
pub(crate) fn set_key(headers: &mut HeaderMap) -> Result<HeaderValue> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|err| anyerr!("failed to make a WebSocket key: {err}"))?;
    let key = BASE64.encode(nonce);
    let accept = accept(key.as_bytes())?;
    headers.insert(
        header::SEC_WEBSOCKET_KEY,
        HeaderValue::try_from(key).anyerr()?,
    );
    Ok(accept)
}

/// Checks that an origin's 101 completes the handshake, per RFC 6455 Section 4.1.
///
/// `accept` must be the only `Sec-WebSocket-Accept`, and a selected protocol
/// one the request offered.
#[cfg(feature = "upstream")]
pub(crate) fn check_handshake(
    request: &HeaderMap,
    response: &HeaderMap,
    accept: &HeaderValue,
) -> Result<()> {
    let mut accepts = response.get_all(header::SEC_WEBSOCKET_ACCEPT).iter();
    let is_accepted = accepts.next() == Some(accept) && accepts.next().is_none();
    let mut selected = list_items(response, header::SEC_WEBSOCKET_PROTOCOL);
    let is_offered = match (selected.next(), selected.next()) {
        (None, _) => true,
        (Some(protocol), None) => {
            list_items(request, header::SEC_WEBSOCKET_PROTOCOL).any(|offered| offered == protocol)
        }
        (Some(_), Some(_)) => false,
    };
    ensure_any!(
        is_accepted && is_offered,
        "origin did not complete the WebSocket handshake"
    );
    Ok(())
}
