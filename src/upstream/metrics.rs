use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

use iroh_metrics::Counter;

use crate::Authority;

/// Most targets with their own metrics, as a pass-through resolver lets remotes name any.
const MAX_TARGETS: usize = 1024;

/// Aggregate metrics for an [`super::UpstreamProxy`] instance.
///
/// Tracks connection and request counts across all targets, and provides
/// access to per-target metrics via [`UpstreamMetrics::get`] and [`UpstreamMetrics::for_each`].
/// Targets are the origins requests were forwarded to. The first 1024 targets
/// get their own metrics, and requests to later ones count in
/// [`UpstreamMetrics::overflowed_requests`].
#[derive(Debug, Default)]
pub struct UpstreamMetrics {
    targets: RwLock<BTreeMap<Authority, Arc<TargetMetrics>>>,
    pub(super) connections_accepted: Counter,
    pub(super) connections_completed: Counter,
    pub(super) requests_accepted: Counter,
    pub(super) requests_denied: Counter,
    pub(super) requests_completed: Counter,
    pub(super) requests_failed: Counter,
    requests_overflowed: Counter,
}

impl UpstreamMetrics {
    /// Returns the number of requests to targets without their own metrics, past the first 1024.
    pub fn overflowed_requests(&self) -> u64 {
        self.requests_overflowed.get()
    }

    /// Returns the total number of denied requests across all targets.
    pub fn denied_requests(&self) -> u64 {
        self.requests_denied.get()
    }

    /// Returns the total number of accepted requests across all targets.
    pub fn accepted_requests(&self) -> u64 {
        self.requests_accepted.get()
    }

    /// Returns the estimated number of currently in-flight requests.
    ///
    /// Uses saturating arithmetic since counters are read non-atomically.
    pub fn active_requests(&self) -> u64 {
        self.requests_accepted
            .get()
            .saturating_sub(self.requests_completed.get())
            .saturating_sub(self.requests_failed.get())
    }

    /// Returns the estimated number of currently open iroh connections.
    ///
    /// Uses saturating arithmetic since counters are read non-atomically.
    pub fn active_iroh_connections(&self) -> u64 {
        self.connections_accepted
            .get()
            .saturating_sub(self.connections_completed.get())
    }

    /// Returns the total number of iroh connections ever accepted.
    pub fn total_iroh_connections(&self) -> u64 {
        self.connections_accepted.get()
    }

    /// Returns the per-target metrics for `target`, if any requests were forwarded to it.
    pub fn get(&self, target: &Authority) -> Option<Arc<TargetMetrics>> {
        let inner = self.targets.read().expect("poisoned");
        inner.get(target).cloned()
    }

    pub(super) fn get_or_insert(&self, target: Authority) -> Arc<TargetMetrics> {
        {
            let inner = self.targets.read().expect("poisoned");
            if let Some(value) = inner.get(&target) {
                return value.clone();
            }
        }
        let mut inner = self.targets.write().expect("poisoned");
        if inner.len() >= MAX_TARGETS && !inner.contains_key(&target) {
            self.requests_overflowed.inc();
            return Arc::default();
        }
        let value = inner.entry(target).or_default();
        value.clone()
    }

    /// Calls `f` for each tracked target and its metrics.
    ///
    /// Holds a read lock on the target map for the duration of the call.
    pub fn for_each(&self, f: impl Fn(&Authority, &TargetMetrics)) {
        let inner = self.targets.read().expect("poisoned");
        for (k, v) in inner.iter() {
            f(k, v);
        }
    }
}

/// A single accepted request, counted as failed unless completed first.
#[derive(Debug)]
pub(super) struct RequestOutcome {
    metrics: Arc<UpstreamMetrics>,
    target: Option<Arc<TargetMetrics>>,
    is_completed: bool,
}

impl RequestOutcome {
    /// Counts a request as accepted.
    pub(super) fn accept(metrics: Arc<UpstreamMetrics>) -> Self {
        metrics.requests_accepted.inc();
        Self {
            metrics,
            target: None,
            is_completed: false,
        }
    }

    /// Counts the request as accepted for `target`, and returns the metrics of `target`.
    pub(super) fn set_target(&mut self, target: Authority) -> Arc<TargetMetrics> {
        let target = self.metrics.get_or_insert(target);
        target.requests_accepted.inc();
        self.target = Some(target.clone());
        target
    }

    /// Counts the request as completed.
    pub(super) fn complete(mut self) {
        self.is_completed = true;
        self.metrics.requests_completed.inc();
        if let Some(target) = &self.target {
            target.requests_completed.inc();
        }
    }
}

impl Drop for RequestOutcome {
    fn drop(&mut self) {
        if self.is_completed {
            return;
        }
        self.metrics.requests_failed.inc();
        if let Some(target) = &self.target {
            target.requests_failed.inc();
        }
    }
}

/// Per-target metrics tracked by the upstream proxy.
///
/// Each forwarded request increments `requests_accepted`, and on completion
/// either `requests_failed` or `requests_completed`.
#[derive(Default, Debug)]
pub struct TargetMetrics {
    pub(super) requests_accepted: Counter,
    pub(super) requests_completed: Counter,
    pub(super) requests_failed: Counter,
    pub(super) bytes_to_origin: Counter,
    pub(super) bytes_from_origin: Counter,
}

impl TargetMetrics {
    /// Returns the number of requests forwarded to this target.
    pub fn accepted_requests(&self) -> u64 {
        self.requests_accepted.get()
    }

    /// Returns the number of requests that failed (connection error, origin unreachable, etc.).
    pub fn failed_requests(&self) -> u64 {
        self.requests_failed.get()
    }

    /// Returns the estimated number of currently in-flight requests for this target.
    ///
    /// Uses saturating arithmetic since counters are read non-atomically.
    pub fn active_requests(&self) -> u64 {
        self.requests_accepted
            .get()
            .saturating_sub(self.requests_completed.get())
            .saturating_sub(self.requests_failed.get())
    }

    /// Returns the bytes of requests to this target, as received over iroh.
    ///
    /// The count is of the iroh stream, not the origin socket, so header
    /// rewrites, chunk framing and TLS are left out.
    pub fn bytes_to_origin(&self) -> u64 {
        self.bytes_to_origin.get()
    }

    /// Returns the bytes of responses from this target, as written back over iroh.
    ///
    /// The count is of the iroh stream, not the origin socket, so header
    /// rewrites, chunk framing and TLS are left out.
    pub fn bytes_from_origin(&self) -> u64 {
        self.bytes_from_origin.get()
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_TARGETS, UpstreamMetrics};
    use crate::Authority;

    #[test]
    fn test_targets_past_the_limit_count_as_overflow() -> n0_error::Result {
        let metrics = UpstreamMetrics::default();
        let target = |port| Authority::new("localhost".to_owned(), port);
        let limit = MAX_TARGETS as u16;
        for port in 0..limit {
            metrics.get_or_insert(target(port)?);
        }
        metrics.get_or_insert(target(limit)?);
        metrics.get_or_insert(target(0)?);
        assert!(metrics.get(&target(limit)?).is_none());
        assert!(metrics.get(&target(0)?).is_some());
        assert_eq!(metrics.overflowed_requests(), 1);
        Ok(())
    }
}
