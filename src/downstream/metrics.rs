use iroh_metrics::{Counter, MetricsGroup};

/// Aggregate metrics of a [`DownstreamProxy`](super::DownstreamProxy), across all upstreams.
#[derive(Debug, MetricsGroup)]
#[non_exhaustive]
#[metrics(name = "proxy-downstream", default)]
pub struct DownstreamMetrics {
    /// Requests the proxy began to forward, over HTTP or TCP.
    pub requests_accepted: Counter,

    /// Requests in `ProxyMode::Tcp`, a single one per connection.
    pub requests_accepted_tcp: Counter,
    /// HTTP/1 requests that reached the downstream proxy.
    pub requests_accepted_h1: Counter,
    /// HTTP/2 requests that reached the downstream proxy.
    pub requests_accepted_h2: Counter,

    /// HTTP/1 CONNECT requests, each opening a tunnel.
    pub requests_accepted_h1_connect: Counter,
    /// HTTP/1 upgrade requests, such as for WebSocket.
    pub requests_accepted_h1_upgrade: Counter,

    /// HTTP/2 CONNECT requests other than extended CONNECT, each opening a tunnel.
    pub requests_accepted_h2_connect: Counter,
    /// HTTP/2 extended CONNECT requests of RFC 8441, for WebSocket over HTTP/2.
    pub requests_accepted_h2_extended_connect: Counter,

    /// Requests denied by the `EndpointResolver` before opening an upstream tunnel.
    pub requests_denied: Counter,
    /// Requests that successfully finished and were proxied upstream.
    pub requests_completed: Counter,
    /// Accepted requests that failed, as on an upstream or network error.
    pub requests_failed: Counter,

    /// Iroh connections opened to upstream proxies.
    pub iroh_connections_opened: Counter,
    /// Iroh connections the pool closed after their idle timeout.
    pub iroh_connections_closed_idle: Counter,
    /// Iroh connections that ended with an error, such as a timeout or a reset.
    pub iroh_connections_closed_error: Counter,

    /// Bytes written to upstream proxies.
    pub bytes_to_upstream: Counter,
    /// Bytes read from upstream proxies.
    pub bytes_from_upstream: Counter,
}

impl DownstreamMetrics {
    /// Returns the number of requests currently in flight.
    ///
    /// Calculated as `accepted - completed - failed` using saturating arithmetic.
    pub fn active_requests(&self) -> u64 {
        self.requests_accepted
            .get()
            .saturating_sub(self.requests_completed.get())
            .saturating_sub(self.requests_failed.get())
    }

    /// Returns the total number of opened QUIC connections.
    pub fn total_iroh_connections(&self) -> u64 {
        self.iroh_connections_opened.get()
    }

    /// Returns the estimated number of currently open QUIC connections.
    pub fn active_iroh_connections(&self) -> u64 {
        self.iroh_connections_opened
            .get()
            .saturating_sub(self.iroh_connections_closed_idle.get())
            .saturating_sub(self.iroh_connections_closed_error.get())
    }
}
