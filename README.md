# iroh-proxy-utils

![CI](https://github.com/n0-computer/iroh-proxy-utils/actions/workflows/ci.yml/badge.svg)
[![Crates.io](https://img.shields.io/crates/v/iroh-proxy-utils.svg)](https://crates.io/crates/iroh-proxy-utils)
[![docs.rs](https://img.shields.io/docsrs/iroh-proxy-utils)](https://docs.rs/iroh-proxy-utils)
[![License](https://img.shields.io/crates/l/iroh-proxy-utils)](https://crates.io/crates/iroh-proxy-utils)

Primitives for TCP and HTTP proxying over [iroh](https://github.com/n0-computer/iroh) connections.

## Status

Work in progress. API subject to change.

## Overview

This crate provides two main components for building HTTP proxies that bridge TCP and HTTP over iroh:

* The **DownstreamProxy** accepts TCP connections and forwards them over iroh. Supports both forward proxy mode (client specifies destination via absolute-form requests or HTTP `CONNECT`) and reverse proxy mode (destination extracted from origin-form requests). For all modes, an `EndpointResolver` picks the upstream proxy's iroh endpoint id, either a static one from the proxy configuration or one taken from the HTTP request.

* The **UpstreamProxy** implements an iroh `ProtocolHandler` that accepts proxied streams from iroh connections, resolves them with a pluggable `OriginResolver`, and forwards to TCP origins or answers directly. Handles both CONNECT tunneling and absolute-form HTTP requests.

## Protocol

The downstream and upstream proxy establish iroh connections with the ALPN identifier `iroh-http-proxy/1`. On each connection, the downstream proxy can open any number of bidirectional streams. Each stream carries a single HTTP/1.1 request, and its body streams until the downstream proxy finishes its side of the stream. The request is either a `CONNECT` request for a tunnel from the upstream proxy to an origin, or an absolute-form request the upstream proxy forwards to its origin.

## Features

* `downstream` (default): the `DownstreamProxy`.
* `upstream` (default): the `UpstreamProxy`, with hyper's client for origin requests.
* `origin-tls`: TLS to origins, with `OriginTls`. Implies `upstream`.
* `metrics` (default): counting in the proxies' metrics and in iroh's. Without it, the counters stay at zero unless another crate in the build enables `iroh-metrics/metrics`, as iroh's default features do.

## License

Copyright 2025 N0, INC.

This project is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or
   http://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
