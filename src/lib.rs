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
//! Communication between downstream and upstream uses HTTP/1.1 over QUIC bidirectional
//! streams. The protocol supports:
//!
//! - **CONNECT tunneling** (RFC 9110 Section 9.3.6): For opaque TCP tunnels
//! - **Absolute-form requests** (RFC 9112 Section 3.2.2): For HTTP forward proxying
//!
//! # Example
//!
//! An upstream proxy forwards to origins, and a downstream proxy on another
//! endpoint serves `http://localhost:8080` from the origin at `localhost:3000`
//! through it. The `examples/` directory has more.
//!
//! ```no_run
//! # #[cfg(all(feature = "downstream", feature = "upstream"))]
//! # async fn run() -> n0_error::Result {
//! use iroh::{Endpoint, endpoint::presets, protocol::Router};
//! use iroh_proxy_utils::{
//!     ALPN, Authority,
//!     downstream::{
//!         DownstreamProxy, EndpointAuthority, HttpProxyOpts, ProxyMode, StaticReverseProxy,
//!     },
//!     upstream::{AcceptAll, UpstreamProxy},
//! };
//! use tokio::net::TcpListener;
//!
//! // `AcceptAll` lets every remote reach the upstream's network, so it suits demos only.
//! let upstream = Endpoint::bind(presets::N0).await?;
//! let upstream_id = upstream.id();
//! let _router = Router::builder(upstream)
//!     .accept(ALPN, UpstreamProxy::new(AcceptAll))
//!     .spawn();
//!
//! let downstream = DownstreamProxy::new(Endpoint::bind(presets::N0).await?);
//! let origin = EndpointAuthority::new(upstream_id, Authority::new("localhost", 3000)?);
//! let mode = ProxyMode::Http(HttpProxyOpts::new(StaticReverseProxy::new(origin)));
//! let listener = TcpListener::bind("localhost:8080").await?;
//! downstream.forward_tcp_listener(listener, mode).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Features
//!
//! - `downstream` (default): [`DownstreamProxy`].
//! - `upstream` (default): [`UpstreamProxy`], with `hyper`'s client for origin requests.
//! - `origin-tls`: [`OriginTls`], for TLS to origins. Implies `upstream`.
//! - `metrics` (default): counting in the proxies' metrics and in iroh's.
//!   Without it, the counters stay at zero unless another crate in the build
//!   enables `iroh-metrics/metrics`, as iroh's default features do.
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
mod parse;
mod proxy_status;
/// Upstream proxying from iroh streams to TCP origins.
#[cfg(feature = "upstream")]
pub mod upstream;
#[cfg(any(feature = "downstream", feature = "upstream"))]
mod util;

#[cfg(any(feature = "downstream", feature = "upstream"))]
pub use error::Deny;
pub use parse::{Authority, HttpProxyRequest, HttpProxyRequestKind, HttpRequest, HttpRequestKind};
pub use proxy_status::{DOWNSTREAM_PROXY_NAME, PROXY_STATUS, UPSTREAM_PROXY_NAME};

/// ALPN protocol identifier for iroh HTTP proxy connections.
///
/// Both downstream and upstream proxies must use this ALPN to establish
/// compatible QUIC connections.
pub const ALPN: &[u8] = b"iroh-http-proxy/1";

#[cfg(all(test, feature = "downstream", feature = "upstream"))]
mod tests;
