//! Locking: one profile's vault, or every vault.

use dcbor::TryClone;
use sesame_types::v1::{Reply, SecretAction, SecretOutcome, TrustProfileName};
use std::collections::TryReserveError;

use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::rate_limit::SecretRateLimiter;

// Reserve the complete reply before revoking the first authorization.
fn targets<'a>(
    holdings: impl Iterator<Item = &'a TrustProfileName>,
) -> Result<Vec<TrustProfileName>, TryReserveError> {
    let mut names = Vec::new();
    for profile in holdings {
        names.try_reserve(1)?;
        names.push(profile);
    }
    names.sort_unstable();
    names.dedup();
    let mut profiles = Vec::new();
    profiles.try_reserve_exact(names.len())?;
    for profile in names {
        profiles.push(profile.try_clone()?);
    }
    Ok(profiles)
}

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
) -> Result<Reply, TryReserveError> {
    let profiles = match profile {
        Some(target) => targets(std::iter::once(target)),
        None => targets(ctx.vault_state.holdings()),
    }?;
    let locked = ctx.vault_state.lock(profile).await;
    if let Err(error) = &locked {
        tracing::error!(
            class = error.class(),
            errno = sesame_types::v1::PrivateCause::errno(error),
            "native work joined by the lock failed"
        );
    }
    *ctx.rate_limiter = SecretRateLimiter::new();
    let outcome = if locked.is_ok() {
        SecretOutcome::Success
    } else {
        SecretOutcome::Failed
    };
    for target in &profiles {
        audit(ctx, requester, SecretAction::Lock, target, None, outcome).await;
    }
    Ok(Reply::Lock {
        success: locked.is_ok(),
        profiles_locked: profiles,
    })
}

#[test]
fn each_locked_profile_is_named_once_in_order_and_in_storage_of_its_own() {
    use crate::v1::test_support::profile;
    let names = [profile("b"), profile("a"), profile("b")];
    let owned = targets(names.iter()).unwrap();
    assert_ne!(owned[0].as_ptr(), names[1].as_ptr());
    drop(names);
    assert_eq!(owned, [profile("a"), profile("b")]);
}
