//! Request dispatch: gives each request the hub carries here to the module
//! that serves it, and gives its one answer.

use super::persistence::OperationCustody;
use super::rate_limit::SecretRateLimiter;
use super::unlock::Regulator;
use super::vault::VaultState;
use super::{acl, crud, lifecycle, unlock};

use dcbor::TryClone;
use sesame_bus::v1::carried::Asker;
use sesame_bus::v1::dialler::{Asked, Dialler};
use sesame_daemon::v1::ConfigApplicationState;
use sesame_types::v1::exact::identifier::SecretKey;
use sesame_types::v1::{
    DaemonId, Event, FactorOutcome, Principal, Reply, SecretAction, SecretOutcome, SecretsRequest,
    SecurityLevel, TrustProfileName,
};
use std::collections::TryReserveError;

/// Who asked, as the hub states the asker: the principal it admitted and the
/// id of its key. Nothing a request states names its requester.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Requester {
    pub(crate) id: DaemonId,
    pub(crate) principal: Principal,
}

impl From<&Asker> for Requester {
    fn from(asker: &Asker) -> Self {
        Self {
            id: asker.daemon_id(),
            principal: asker.principal(),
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
    requester: &Requester,
    action: SecretAction,
    profile: &TrustProfileName,
    key: Option<&SecretKey>,
    outcome: SecretOutcome,
) {
    acl::audit_secret_access(
        action.label(),
        requester.id,
        profile,
        key.map(SecretKey::as_str),
        outcome.label(),
    );
    let Ok(event) = audit_event(requester, action, profile, key, outcome) else {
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
    requester: &Requester,
    action: SecretAction,
    profile: &TrustProfileName,
    key: Option<&SecretKey>,
    outcome: SecretOutcome,
) -> Result<Event, TryReserveError> {
    Ok(Event::SecretOperationAudit {
        action,
        profile: profile.try_clone()?,
        key: key.map(TryClone::try_clone).transpose()?,
        requester: requester.id,
        requester_principal: requester.principal,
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
    requester: &Requester,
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
            crud::handle_secret_get(requester, ctx, profile, key.as_str()).await?
        }
        SecretsRequest::SecretSet {
            profile,
            key,
            value,
        } => crud::handle_secret_set(requester, ctx, profile, key.as_str(), value).await?,
        SecretsRequest::SecretDelete { profile, key } => {
            crud::handle_secret_delete(requester, ctx, profile, key.as_str()).await?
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
            profile,
            outcome: FactorOutcome::Unlocked,
        } => Some(Event::VaultUnlocked {
            profile: profile.try_clone()?,
        }),
        Reply::Lock {
            profiles_locked, ..
        } if !profiles_locked.is_empty() => Some(Event::VaultsLocked {
            profiles: profiles_locked.try_clone()?,
        }),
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

    #[test]
    fn an_audit_event_states_the_requester_and_outlives_what_it_was_made_from() {
        let requester = Requester {
            id: DaemonId::new(),
            principal: Principal::User,
        };
        let (work, key) = (profile("work"), SecretKey::new("api-key").unwrap());
        let event = audit_event(
            &requester,
            SecretAction::Get,
            &work,
            Some(&key),
            SecretOutcome::Success,
        )
        .unwrap();
        drop((work, key));
        assert!(matches!(
            event,
            Event::SecretOperationAudit {
                action: SecretAction::Get,
                profile: stated,
                key: Some(key),
                requester: id,
                requester_principal: Principal::User,
                outcome: SecretOutcome::Success,
            } if stated == profile("work") && key.as_str() == "api-key" && id == requester.id
        ));
    }

    #[test]
    fn a_completed_unlock_and_a_lock_of_any_vault_are_announced_and_nothing_else_is() {
        let factor = |outcome| Reply::Factor {
            profile: profile("work"),
            outcome,
        };
        assert!(matches!(
            lock_state_announcement(&factor(FactorOutcome::Unlocked)).unwrap(),
            Some(Event::VaultUnlocked { profile: unlocked }) if unlocked == profile("work")
        ));
        for outcome in [
            FactorOutcome::MoreRequired {
                factors: vec![],
                additional: 1,
            },
            FactorOutcome::Rejected(sesame_types::v1::FactorFailure::KeyRejected),
        ] {
            assert!(lock_state_announcement(&factor(outcome)).unwrap().is_none());
        }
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
