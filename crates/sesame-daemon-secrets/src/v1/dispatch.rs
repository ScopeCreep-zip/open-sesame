//! Request dispatch: gives each request the hub carries here to the module
//! that serves it, and gives its one answer.

use super::persistence::OperationCustody;
use super::rate_limit::SecretRateLimiter;
use super::unlock::Regulator;
use super::vault::VaultState;
use super::{acl, crud, lifecycle, unlock};

use sesame_bus::v1::carried::Asker;
use sesame_bus::v1::dialler::{Asked, Dialler};
use sesame_daemon::v1::ConfigApplicationState;
use sesame_types::v1::{
    DaemonId, Event, Reply, SecretAction, SecretOutcome, SecretsRequest, SecurityLevel,
    TrustProfileName, own_text,
};
use std::collections::TryReserveError;

/// Who asked, as the hub states the asker: the name its key is registered
/// under and the id of that key. Nothing a request states names its
/// requester.
pub(crate) struct Requester<'a> {
    pub(crate) id: DaemonId,
    pub(crate) name: &'a str,
}

impl<'a> From<&'a Asker> for Requester<'a> {
    fn from(asker: &'a Asker) -> Self {
        Self {
            id: asker.daemon_id(),
            name: &asker.name,
        }
    }
}

/// What a handler draws on.
pub(crate) struct Context<'a> {
    pub(crate) client: &'a Dialler,
    pub(crate) vault_state: &'a mut VaultState,
    pub(crate) rate_limiter: &'a mut SecretRateLimiter,
    pub(crate) regulator: &'a mut Regulator,
    pub(crate) config: &'a ConfigApplicationState,
    pub(crate) operations: &'a mut OperationCustody,
}

/// Record the `outcome` of `action` by `requester` on `profile`: a local
/// log entry, and an audit event told to the hub, which the profile
/// daemon commits to the authenticated audit log. The event is best
/// effort: one not told fails no operation, and is logged.
///
/// Only metadata is recorded (action, profile, key name, requester,
/// outcome): never a secret value or a factor's key.
pub(crate) async fn audit(
    ctx: &Context<'_>,
    requester: &Requester<'_>,
    action: SecretAction,
    profile: &TrustProfileName,
    key: Option<&str>,
    outcome: SecretOutcome,
) {
    acl::audit_secret_access(action.label(), requester.id, profile, key, outcome.label());
    let Ok(event) = audit_event(requester, action, profile, key, outcome, own_text) else {
        tracing::warn!(
            action = action.label(),
            "secret audit event storage unavailable"
        );
        return;
    };
    if let Err(error) = ctx.client.publish(&event, SecurityLevel::Internal).await {
        tracing::warn!(%error, action = action.label(), "the secret audit event is not told to the hub");
    }
}

fn audit_event(
    requester: &Requester<'_>,
    action: SecretAction,
    profile: &TrustProfileName,
    key: Option<&str>,
    outcome: SecretOutcome,
    mut reserve: impl FnMut(&str) -> Result<String, TryReserveError>,
) -> Result<Event, TryReserveError> {
    Ok(Event::SecretOperationAudit {
        action,
        profile: TrustProfileName::try_from(profile)?,
        key: key.map(&mut reserve).transpose()?,
        requester: requester.id,
        requester_name: Some(reserve(requester.name)?),
        outcome,
    })
}

/// Borrow the authenticated identity and request from the same owner.
pub(crate) async fn serve(owed: Asked<SecretsRequest>, ctx: &mut Context<'_>) {
    let requester = Requester::from(owed.asker());
    // Every request this daemon serves, and no other: the hub hands it
    // none that is another daemon's.
    if let Ok(reply) = dispatch(&requester, ctx, owed.request(), owed.deadline()).await {
        respond(ctx.client, owed, reply).await;
    } else {
        tracing::error!(
            operation = owed.request().name(),
            "request storage unavailable"
        );
        sesame_daemon::v1::refuse(
            owed,
            sesame_daemon::v1::Refusal::Failed,
            "request storage unavailable",
        )
        .await;
    }
}

async fn dispatch(
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    request: &SecretsRequest,
    deadline: tokio::time::Instant,
) -> Result<Reply, TryReserveError> {
    Ok(match request {
        SecretsRequest::FactorSubmit {
            factor_id,
            key_material,
            profile,
            audit_metadata,
        } => {
            unlock::handle_factor_submit(
                requester,
                ctx,
                *factor_id,
                key_material,
                profile,
                audit_metadata,
                unlock::regulation::now,
            )
            .await?
        }
        SecretsRequest::VaultAuthQuery { profile } => {
            unlock::vault_auth_requirements(ctx.vault_state, profile).await?
        }
        SecretsRequest::Lock { profile } => {
            unlock::handle_lock_request(requester, ctx, profile.as_ref()).await?
        }
        SecretsRequest::SecretGet { profile, key } => {
            crud::handle_secret_get(requester, ctx, profile, key).await?
        }
        SecretsRequest::SecretSet {
            profile,
            key,
            value,
        } => crud::handle_secret_set(requester, ctx, profile, key, value).await,
        SecretsRequest::SecretDelete { profile, key } => {
            crud::handle_secret_delete(requester, ctx, profile, key).await
        }
        SecretsRequest::SecretList { profile } => {
            crud::handle_secret_list(requester, ctx, profile).await
        }
        // A refusal is a reply that says why: an asker that is not the
        // hub is told so, not left to time out.
        SecretsRequest::TransitionExecute { intent } => {
            lifecycle::handle(
                requester,
                ctx,
                intent,
                lifecycle::Asked::Execution,
                deadline,
            )
            .await
        }
        SecretsRequest::TransitionExecutionLookup { intent } => {
            lifecycle::handle(requester, ctx, intent, lifecycle::Asked::Lookup, deadline).await
        }
        SecretsRequest::SecretsState => crud::secrets_state(ctx.vault_state)?,
    })
}

/// The lock-state event `reply` implies: a completed unlock is
/// `VaultUnlocked`; a lock that locked any vault is `VaultsLocked`,
/// whether or not every native join succeeded, since each named vault is
/// locked all the same.
fn lock_state_announcement(reply: &Reply) -> Result<Option<Event>, TryReserveError> {
    Ok(match reply {
        Reply::Factor {
            accepted: true,
            unlock_complete: true,
            profile,
            ..
        } => Some(Event::VaultUnlocked {
            profile: TrustProfileName::try_from(profile)?,
        }),
        Reply::Lock {
            profiles_locked, ..
        } if !profiles_locked.is_empty() => {
            let profiles = TrustProfileName::retain_all(profiles_locked.iter())?;
            Some(Event::VaultsLocked { profiles })
        }
        _ => None,
    })
}

/// Tell the hub the lock-state change `reply` implies, then answer. The
/// event goes first and on the same session, so the profile daemon has
/// the change even if this daemon ends between the two.
async fn respond(client: &Dialler, owed: Asked<SecretsRequest>, reply: Reply) {
    // Release credentials before either send can wait. The answer future
    // remains unpolled until the lock-state event has been published.
    let answer = sesame_daemon::v1::answer(owed, &reply);
    let failure = match lock_state_announcement(&reply) {
        Ok(Some(event)) => client
            .publish(&event, SecurityLevel::Internal)
            .await
            .err()
            .map(|_| "publication"),
        Ok(None) => None,
        Err(_) => Some("storage"),
    };
    if let Some(reason) = failure {
        tracing::error!(
            audit = "security",
            reason,
            "the lock state change is not told to the hub: the profile daemon's account of \
             the vaults is stale until its next reconciliation"
        );
    }
    answer.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::profile;

    fn factor_reply(accepted: bool, unlock_complete: bool) -> Reply {
        Reply::Factor {
            accepted,
            unlock_complete,
            remaining_factors: vec![],
            remaining_additional: 0,
            profile: profile("work"),
            error: None,
        }
    }

    #[test]
    fn audit_storage_failure_never_returns_a_partial_event() {
        let requester = Requester {
            id: DaemonId::new(),
            name: "user",
        };
        let work = profile("work");
        for failure in 1..=2 {
            let mut calls = 0;
            let result = audit_event(
                &requester,
                SecretAction::Get,
                &work,
                Some("key"),
                SecretOutcome::Success,
                |text| {
                    calls += 1;
                    if calls == failure {
                        String::new().try_reserve_exact(usize::MAX)?;
                    }
                    own_text(text)
                },
            );
            assert!(result.is_err());
            assert_eq!(calls, failure);
        }
    }

    #[test]
    fn a_completed_unlock_and_a_lock_of_any_vault_are_announced_and_nothing_else_is() {
        assert!(matches!(
            lock_state_announcement(&factor_reply(true, true)).unwrap(),
            Some(Event::VaultUnlocked { profile: unlocked }) if unlocked == profile("work")
        ));
        assert!(
            lock_state_announcement(&factor_reply(true, false))
                .unwrap()
                .is_none()
        );
        assert!(
            lock_state_announcement(&factor_reply(false, false))
                .unwrap()
                .is_none()
        );
        for success in [true, false] {
            assert!(matches!(
                lock_state_announcement(&Reply::Lock {
                    success,
                    profiles_locked: vec![profile("work")],
                }).unwrap(),
                Some(Event::VaultsLocked { profiles }) if profiles == [profile("work")]
            ));
        }
        assert!(
            lock_state_announcement(&Reply::Lock {
                success: true,
                profiles_locked: vec![],
            })
            .unwrap()
            .is_none()
        );
    }
}
