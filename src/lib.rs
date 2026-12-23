//! HTTP proxy utilities for [iroh](https://github.com/n0-computer/iroh) connections.
//!
//! This crate provides building blocks for HTTP proxies that bridge TCP traffic over
//! iroh's peer-to-peer QUIC connections. It supports both forward and reverse proxy
//! modes, with pluggable request routing and resolution.
//!
//! # Architecture
//!
//! The proxy operates in two layers:
//!
//! - **Downstream proxy** ([`DownstreamProxy`]): Accepts TCP connections from
//!   clients and forwards them over iroh to an upstream proxy.
//! - **Upstream proxy** ([`UpstreamProxy`]): Receives proxied streams from iroh
//!   and forwards them to origin TCP servers.
//!
//! # Protocol
//!
//! Communication between downstream and upstream uses HTTP/3 (RFC 9114) on the
//! iroh connection. The protocol supports:
//!
//! - **CONNECT tunneling** (RFC 9114 Section 4.4): For opaque TCP tunnels
//! - **Requests with a scheme and authority**: For HTTP forward and reverse proxying
//! - **Extended CONNECT** (RFC 9220): For WebSocket
//!
//! # Example
//!
//! See the `examples/` directory for complete usage examples.
//!
//! # Features
//!
//! - `downstream` (default): [`DownstreamProxy`].
//! - `upstream` (default): [`UpstreamProxy`], with `hyper`'s client for origin requests.
//! - `origin-tls`: [`OriginTls`], for TLS to origins. Implies `upstream`.
// The first definition wins, so a link falls back to the feature list with its feature off.
//!
#![cfg_attr(
    feature = "downstream",
    doc = "[`DownstreamProxy`]: downstream::DownstreamProxy"
)]
#![cfg_attr(
    feature = "upstream",
    doc = "[`UpstreamProxy`]: upstream::UpstreamProxy"
)]
#![cfg_attr(feature = "origin-tls", doc = "[`OriginTls`]: upstream::OriginTls")]
//! [`DownstreamProxy`]: #features
//! [`UpstreamProxy`]: #features
//! [`OriginTls`]: #features

/// Downstream proxying from TCP clients to iroh endpoints.
#[cfg(feature = "downstream")]
pub mod downstream;
#[cfg(any(feature = "downstream", feature = "upstream"))]
mod error;
#[cfg(any(feature = "downstream", feature = "upstream"))]
mod http3;
mod parse;
mod proxy_status;
/// Upstream proxying from iroh streams to TCP origins.
#[cfg(feature = "upstream")]
pub mod upstream;
#[cfg(any(feature = "downstream", feature = "upstream"))]
mod util;
#[cfg(any(feature = "downstream", feature = "upstream"))]
mod websocket;

#[cfg(any(feature = "downstream", feature = "upstream"))]
pub use error::Deny;
pub use parse::{
    Authority, HttpProxyRequest, HttpProxyRequestKind, HttpRequest, HttpRequestKind, HttpResponse,
};
pub use proxy_status::{DOWNSTREAM_PROXY_NAME, UPSTREAM_PROXY_NAME};

/// HTTP header for routing requests to specific iroh endpoints.
///
/// When using dynamic routing, downstream proxies can read this header to
/// determine which upstream endpoint should handle the request.
pub const IROH_DESTINATION_HEADER: &str = "Iroh-Destination";

/// ALPN protocol identifier for iroh HTTP proxy connections.
///
/// Both downstream and upstream proxies must use this ALPN to establish
/// compatible QUIC connections.
pub const ALPN: &[u8] = b"iroh-http-proxy-h3/1";

#[cfg(all(test, feature = "downstream", feature = "upstream"))]
mod tests;
