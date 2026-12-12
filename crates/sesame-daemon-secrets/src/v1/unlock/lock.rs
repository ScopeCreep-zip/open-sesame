//! Locking: one profile's vault, or every vault.

use sesame_types::v1::{Reply, TrustProfileName};
use std::collections::BTreeSet;

use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::rate_limit::SecretRateLimiter;

/// Handle `Lock`: lock `profile`, or every profile this daemon holds
/// anything of. A lock needs no policy and no unlocked vault, and locking
/// what is already locked succeeds.
///
/// `success` is false when native work joined on the way failed; every
/// profile in `profiles_locked` is locked all the same (its authorization
/// revoked, its vault closed, its key dropped).
pub(crate) async fn handle_lock_request(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: Option<&TrustProfileName>,
) -> Reply {
    let profiles: BTreeSet<TrustProfileName> = match profile {
        Some(target) => BTreeSet::from([target.clone()]),
        None => ctx.vault_state.held(),
    };
    let locked = ctx.vault_state.lock(&profiles).await;
    if let Err(error) = &locked {
        tracing::error!(%error, "native work joined by the lock failed");
    }
    *ctx.rate_limiter = SecretRateLimiter::new();
    let outcome = if locked.is_ok() { "success" } else { "failed" };
    for target in &profiles {
        audit(ctx, requester, "lock", target, None, outcome).await;
    }
    Reply::Lock {
        success: locked.is_ok(),
        profiles_locked: profiles.into_iter().collect(),
    }
}
