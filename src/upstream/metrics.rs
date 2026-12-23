use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

use iroh_metrics::{Counter, MetricsGroup};

use crate::Authority;

/// Most origins with their own metrics, as a pass-through resolver lets remotes name any.
const MAX_ORIGINS: usize = 1024;

/// Aggregate metrics of an [`UpstreamProxy`](super::UpstreamProxy), across all origins.
///
/// [`OriginMetricsMap`] holds the metrics of each origin.
#[derive(Debug, MetricsGroup)]
#[non_exhaustive]
#[metrics(name = "proxy-upstream", default)]
pub struct UpstreamMetrics {
    /// Requests the resolver forwarded or answered.
    pub requests_accepted: Counter,
    /// Requests the resolver denied.
    pub requests_denied: Counter,
    /// Accepted requests that finished.
    pub requests_completed: Counter,
    /// Accepted requests that failed, as on an origin or network error.
    pub requests_failed: Counter,
    /// Requests to origins past the first 1024, without metrics of their own.
    pub requests_overflowed: Counter,

    /// Iroh connections accepted from downstream proxies.
    pub iroh_connections_accepted: Counter,
    /// Iroh connections from downstream proxies that closed.
    pub iroh_connections_closed: Counter,

    /// Bytes of requests to origins, as received over iroh.
    pub bytes_to_origin: Counter,
    /// Bytes of responses from origins, as written back over iroh.
    pub bytes_from_origin: Counter,
}

impl UpstreamMetrics {
    /// Returns the number of requests currently in flight.
    ///
    /// Calculated as `accepted - completed - failed` using saturating arithmetic.
    pub fn active_requests(&self) -> u64 {
        self.requests_accepted
            .get()
            .saturating_sub(self.requests_completed.get())
            .saturating_sub(self.requests_failed.get())
    }

    /// Returns the total number of accepted iroh connections.
    pub fn total_iroh_connections(&self) -> u64 {
        self.iroh_connections_accepted.get()
    }

    /// Returns the number of currently open iroh connections.
    pub fn active_iroh_connections(&self) -> u64 {
        self.iroh_connections_accepted
            .get()
            .saturating_sub(self.iroh_connections_closed.get())
    }
}

/// Metrics of each origin an [`UpstreamProxy`](super::UpstreamProxy) forwards to.
///
/// Origins are keyed by the authority the resolver forwarded to. The first
/// 1024 origins get their own metrics, and requests to later ones count in
/// [`UpstreamMetrics::requests_overflowed`].
#[derive(Debug, Default)]
pub struct OriginMetricsMap(RwLock<BTreeMap<Authority, Arc<OriginMetrics>>>);

impl OriginMetricsMap {
    /// Returns the metrics of `origin`, if any requests were forwarded to it.
    pub fn origin(&self, origin: &Authority) -> Option<Arc<OriginMetrics>> {
        let origins = self.0.read().expect("poisoned");
        origins.get(origin).cloned()
    }

    /// Calls `f` for each tracked origin and its metrics.
    ///
    /// Holds a read lock on the origins for the duration of the call.
    pub fn for_each_origin(&self, mut f: impl FnMut(&Authority, &OriginMetrics)) {
        let origins = self.0.read().expect("poisoned");
        for (origin, metrics) in origins.iter() {
            f(origin, metrics);
        }
    }

    /// Returns the metrics of `origin`, or `None` past the limit of origins.
    fn get_or_insert(&self, origin: Authority) -> Option<Arc<OriginMetrics>> {
        {
            let origins = self.0.read().expect("poisoned");
            if let Some(metrics) = origins.get(&origin) {
                return Some(metrics.clone());
            }
        }
        let mut origins = self.0.write().expect("poisoned");
        if origins.len() >= MAX_ORIGINS && !origins.contains_key(&origin) {
            return None;
        }
        Some(origins.entry(origin).or_default().clone())
    }
}

/// Request and byte counts of a single origin the upstream proxy forwards to.
///
/// Each forwarded request increments `requests_accepted`, and on completion
/// either `requests_failed` or `requests_completed`.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct OriginMetrics {
    /// Requests forwarded to this origin.
    pub requests_accepted: Counter,
    /// Forwarded requests that finished.
    pub requests_completed: Counter,
    /// Forwarded requests that failed, as on a connection error or an unreachable origin.
    pub requests_failed: Counter,
    /// Bytes of requests to this origin, as received over iroh.
    ///
    /// The count is of the iroh stream, not the origin socket, so header
    /// rewrites, chunk framing and TLS are left out.
    pub bytes_to_origin: Counter,
    /// Bytes of responses from this origin, as written back over iroh.
    ///
    /// The count is of the iroh stream, not the origin socket, so header
    /// rewrites, chunk framing and TLS are left out.
    pub bytes_from_origin: Counter,
}

impl OriginMetrics {
    /// Returns the number of requests to this origin currently in flight.
    ///
    /// Uses saturating arithmetic since counters are read non-atomically.
    pub fn active_requests(&self) -> u64 {
        self.requests_accepted
            .get()
            .saturating_sub(self.requests_completed.get())
            .saturating_sub(self.requests_failed.get())
    }
}

/// A single accepted request, counted as failed unless completed first.
#[derive(Debug)]
pub(super) struct RequestOutcome {
    metrics: Arc<UpstreamMetrics>,
    origin: Option<Arc<OriginMetrics>>,
    is_completed: bool,
}

impl RequestOutcome {
    /// Counts a request as accepted.
    pub(super) fn accept(metrics: Arc<UpstreamMetrics>) -> Self {
        metrics.requests_accepted.inc();
        Self {
            metrics,
            origin: None,
            is_completed: false,
        }
    }

    /// Counts the request as accepted for `origin` in `origins`, and returns its byte counters.
    pub(super) fn set_origin(
        &mut self,
        origins: &OriginMetricsMap,
        origin: Authority,
    ) -> ByteCounters {
        let origin = origins.get_or_insert(origin).unwrap_or_else(|| {
            self.metrics.requests_overflowed.inc();
            Arc::default()
        });
        origin.requests_accepted.inc();
        self.origin = Some(origin.clone());
        ByteCounters {
            total: self.metrics.clone(),
            origin,
        }
    }

    /// Counts the request as completed.
    pub(super) fn complete(mut self) {
        self.is_completed = true;
        self.metrics.requests_completed.inc();
        if let Some(origin) = &self.origin {
            origin.requests_completed.inc();
        }
    }
}

impl Drop for RequestOutcome {
    fn drop(&mut self) {
        if self.is_completed {
            return;
        }
        self.metrics.requests_failed.inc();
        if let Some(origin) = &self.origin {
            origin.requests_failed.inc();
        }
    }
}

/// The byte counters of a single request, in total and for its origin.
#[derive(Debug, Clone)]
pub(super) struct ByteCounters {
    total: Arc<UpstreamMetrics>,
    origin: Arc<OriginMetrics>,
}

impl ByteCounters {
    /// Counts `n` bytes of the request.
    pub(super) fn add_to_origin(&self, n: u64) {
        self.total.bytes_to_origin.inc_by(n);
        self.origin.bytes_to_origin.inc_by(n);
    }

    /// Counts `n` bytes of the response.
    pub(super) fn add_from_origin(&self, n: u64) {
        self.total.bytes_from_origin.inc_by(n);
        self.origin.bytes_from_origin.inc_by(n);
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_ORIGINS, OriginMetricsMap};
    use crate::Authority;

    #[test]
    fn test_origins_past_the_limit_get_no_metrics() -> n0_error::Result {
        let origins = OriginMetricsMap::default();
        let origin = |port| Authority::new("localhost".to_owned(), port);
        let limit = MAX_ORIGINS as u16;
        for port in 0..limit {
            assert!(origins.get_or_insert(origin(port)?).is_some());
        }
        assert!(origins.get_or_insert(origin(limit)?).is_none());
        assert!(origins.get_or_insert(origin(0)?).is_some());
        assert!(origins.origin(&origin(limit)?).is_none());
        assert!(origins.origin(&origin(0)?).is_some());
        Ok(())
    }
}
