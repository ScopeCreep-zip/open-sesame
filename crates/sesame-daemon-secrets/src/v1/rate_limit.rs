//! Per-requester rate limiting for secret operations.
//!
//! Token bucket: 10 requests/second, burst of 20. Keyed on the principal the
//! hub admitted the requester as: the hub admits no other end. Every session
//! of one principal shares its bucket, so a requester gains nothing by
//! dialling again, and there are never more buckets than principals.

use std::collections::HashMap;
use std::num::NonZeroU32;

use sesame_types::v1::Principal;

/// Per-requester rate limiter for secret operations (governor's in-memory
/// GCRA).
pub(crate) struct SecretRateLimiter {
    limiters: HashMap<Principal, governor::DefaultDirectRateLimiter>,
    quota: governor::Quota,
}

/// Sustained requests per second per requester.
const PER_SECOND: NonZeroU32 = NonZeroU32::new(10).unwrap();
/// Requests a requester may burst above the sustained rate.
const BURST: NonZeroU32 = NonZeroU32::new(20).unwrap();

impl SecretRateLimiter {
    pub(crate) fn new() -> Self {
        Self {
            limiters: HashMap::new(),
            quota: governor::Quota::per_second(PER_SECOND).allow_burst(BURST),
        }
    }

    /// Whether `requester` is within its rate.
    pub(crate) fn check(&mut self, requester: Principal) -> bool {
        let limiter = self
            .limiters
            .entry(requester)
            .or_insert_with(|| governor::RateLimiter::direct(self.quota));
        limiter.check().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::Daemon;

    const LAUNCHER: Principal = Principal::Daemon(Daemon::Launcher);

    // SECURITY INVARIANT: The limiter allows up to the burst capacity (20
    // requests) before denying, so a legitimate burst is not throttled.
    #[test]
    fn a_burst_is_allowed() {
        let mut limiter = SecretRateLimiter::new();
        for i in 0..20 {
            assert!(limiter.check(LAUNCHER), "request {i} is within the burst");
        }
    }

    // SECURITY INVARIANT: The 21st request of a burst is denied. The rate
    // limit is the defence against secret enumeration.
    #[test]
    fn the_request_past_the_burst_is_denied() {
        let mut limiter = SecretRateLimiter::new();
        for _ in 0..20 {
            limiter.check(LAUNCHER);
        }
        assert!(!limiter.check(LAUNCHER));
    }

    // SECURITY INVARIANT: Each requester has its own bucket: one that
    // exhausts its quota does not take another's.
    #[test]
    fn one_requesters_exhausted_quota_is_not_anothers() {
        let mut limiter = SecretRateLimiter::new();
        for _ in 0..20 {
            limiter.check(LAUNCHER);
        }
        assert!(!limiter.check(LAUNCHER));
        assert!(limiter.check(Principal::User));
    }
}
