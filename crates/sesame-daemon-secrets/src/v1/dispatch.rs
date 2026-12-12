//! Request dispatch: gives each request the hub carries here to the module
//! that serves it, and gives its one answer.

use super::persistence::OperationCustody;
use super::rate_limit::SecretRateLimiter;
use super::unlock::Regulator;
use super::vault::VaultState;
use super::{acl, crud, lifecycle, unlock};

use sesame_bus::v1::carried::Asker;
use sesame_bus::v1::dialler::{Dialler, Owed};
use sesame_daemon::v1::ConfigApplicationState;
use sesame_types::v1::{DaemonId, Event, Reply, SecretsRequest, SecurityLevel, TrustProfileName};

/// Who asked, as the hub states the asker: the name its key is registered
/// under and the id of that key. Nothing a request states names its
/// requester.
pub(crate) struct Requester {
    pub(crate) id: DaemonId,
    pub(crate) name: String,
}

impl From<Asker> for Requester {
    fn from(asker: Asker) -> Self {
        Self {
            id: asker.daemon_id(),
            name: asker.name,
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
    action: &str,
    profile: &TrustProfileName,
    key: Option<&str>,
    outcome: &str,
) {
    acl::audit_secret_access(action, requester.id, profile, key, outcome);
    let event = Event::SecretOperationAudit {
        action: action.to_owned(),
        profile: profile.clone(),
        key: key.map(ToOwned::to_owned),
        requester: requester.id,
        requester_name: Some(requester.name.clone()),
        outcome: outcome.to_owned(),
    };
    if let Err(error) = ctx.client.publish(&event, SecurityLevel::Internal).await {
        tracing::warn!(%error, action, "the secret audit event is not told to the hub");
    }
}

/// Serve `request`, asked by `asker`, and give `owed` its answer.
pub(crate) async fn serve(
    asker: Asker,
    request: SecretsRequest,
    owed: Owed,
    ctx: &mut Context<'_>,
) {
    let requester = Requester::from(asker);
    // Every request this daemon serves, and no other: the hub hands it
    // none that is another daemon's.
    let reply = match request {
        SecretsRequest::FactorSubmit {
            factor_id,
            key_material,
            profile,
            audit_metadata,
        } => {
            unlock::handle_factor_submit(
                &requester,
                ctx,
                factor_id,
                &key_material,
                &profile,
                &audit_metadata,
            )
            .await
        }
        SecretsRequest::VaultAuthQuery { profile } => {
            unlock::vault_auth_requirements(ctx.vault_state, &profile)
        }
        SecretsRequest::Lock { profile } => {
            unlock::handle_lock_request(&requester, ctx, profile.as_ref()).await
        }
        SecretsRequest::SecretGet { profile, key } => {
            crud::handle_secret_get(&requester, ctx, &profile, &key).await
        }
        SecretsRequest::SecretSet {
            profile,
            key,
            value,
        } => crud::handle_secret_set(&requester, ctx, &profile, &key, &value).await,
        SecretsRequest::SecretDelete { profile, key } => {
            crud::handle_secret_delete(&requester, ctx, &profile, &key).await
        }
        SecretsRequest::SecretList { profile } => {
            crud::handle_secret_list(&requester, ctx, &profile).await
        }
        // A refusal is a reply that says why: an asker that is not the
        // hub is told so, not left to time out.
        SecretsRequest::TransitionExecute { intent } => {
            lifecycle::handle(&requester, ctx, &intent, lifecycle::Asked::Execution).await
        }
        SecretsRequest::TransitionExecutionLookup { intent } => {
            lifecycle::handle(&requester, ctx, &intent, lifecycle::Asked::Lookup).await
        }
        SecretsRequest::SecretsState => crud::secrets_state(ctx.vault_state),
    };
    respond(ctx.client, owed, reply).await;
}

/// The lock-state event `reply` implies: a completed unlock is
/// `VaultUnlocked`; a lock that locked any vault is `VaultsLocked`,
/// whether or not every native join succeeded, since each named vault is
/// locked all the same.
fn lock_state_announcement(reply: &Reply) -> Option<Event> {
    match reply {
        Reply::Factor {
            accepted: true,
            unlock_complete: true,
            profile,
            ..
        } => Some(Event::VaultUnlocked {
            profile: profile.clone(),
        }),
        Reply::Lock {
            profiles_locked, ..
        } if !profiles_locked.is_empty() => Some(Event::VaultsLocked {
            profiles: profiles_locked.clone(),
        }),
        _ => None,
    }
}

/// Tell the hub the lock-state change `reply` implies, then answer. The
/// event goes first and on the same session, so the profile daemon has
/// the change even if this daemon ends between the two.
async fn respond(client: &Dialler, owed: Owed, reply: Reply) {
    if let Some(event) = lock_state_announcement(&reply)
        && let Err(error) = client.publish(&event, SecurityLevel::Internal).await
    {
        tracing::error!(
            audit = "security",
            %error,
            "the lock state change is not told to the hub: the profile daemon's account of \
             the vaults is stale until its next reconciliation"
        );
    }
    sesame_daemon::v1::answer(owed, &reply).await;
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
    fn a_completed_unlock_and_a_lock_of_any_vault_are_announced_and_nothing_else_is() {
        assert!(matches!(
            lock_state_announcement(&factor_reply(true, true)),
            Some(Event::VaultUnlocked { profile: unlocked }) if unlocked == profile("work")
        ));
        assert!(lock_state_announcement(&factor_reply(true, false)).is_none());
        assert!(lock_state_announcement(&factor_reply(false, false)).is_none());
        for success in [true, false] {
            assert!(matches!(
                lock_state_announcement(&Reply::Lock {
                    success,
                    profiles_locked: vec![profile("work")],
                }),
                Some(Event::VaultsLocked { profiles }) if profiles == [profile("work")]
            ));
        }
        assert!(
            lock_state_announcement(&Reply::Lock {
                success: true,
                profiles_locked: vec![],
            })
            .is_none()
        );
    }
}
