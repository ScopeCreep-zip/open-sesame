//! Locking: one profile's vault, or every vault.

use sesame_types::v1::{Reply, SecretAction, SecretOutcome, TrustProfileName};
use std::collections::TryReserveError;

use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::rate_limit::SecretRateLimiter;

// Reserve the complete reply before revoking the first authorization.
fn targets<'a>(
    holdings: impl Iterator<Item = &'a TrustProfileName>,
    mut retain: impl FnMut(&TrustProfileName) -> Result<TrustProfileName, TryReserveError>,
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
        profiles.push(retain(profile)?);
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
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    profile: Option<&TrustProfileName>,
) -> Result<Reply, TryReserveError> {
    let profiles = match profile {
        Some(target) => targets(std::iter::once(target), |name| {
            TrustProfileName::try_from(name)
        }),
        None => targets(ctx.vault_state.holdings(), |name| {
            TrustProfileName::try_from(name)
        }),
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
fn lock_targets_are_independent_and_complete_or_refused() {
    use crate::v1::test_support::profile;
    let names = [profile("b"), profile("a"), profile("b")];
    let mut calls = 0;
    assert!(
        targets(names.iter(), |name| {
            calls += 1;
            if calls == 2 {
                String::new().try_reserve_exact(usize::MAX)?;
            }
            TrustProfileName::try_from(name)
        })
        .is_err()
    );
    assert_eq!(calls, 2);
    let mut retained = 0;
    let owned = targets(names.iter(), |name| {
        retained += 1;
        TrustProfileName::try_from(name)
    })
    .unwrap();
    assert_eq!(retained, 2);
    assert_ne!(owned[0].as_ptr(), names[1].as_ptr());
    drop(names);
    assert_eq!(owned, [profile("a"), profile("b")]);
}
