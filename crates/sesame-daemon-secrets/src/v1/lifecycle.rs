//! Profile transitions: making a profile's secrets available or
//! unavailable, as the hub admits and this daemon durably records.
//!
//! A transition is identified by its intent. Its admission is recorded
//! before anything is changed and its execution after, so a daemon that
//! stops between the two answers "interrupted" when asked again, and an
//! intent already executed is answered from the record and not executed a
//! second time. An admission left without its execution is closed, with
//! the profile's availability as it then is, before the profile's next
//! transition is admitted: it never stands in the way of a revocation.

use dcbor::TryClone;
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError};
use sesame_types::v1::{
    Daemon, DaemonId, Principal, ProfileAvailability, ProfileId, Reply, TransitionExecution,
    TransitionFailure, TransitionIntent, TransitionOutcome, TransitionStatus, TrustProfileName,
};

use super::dispatch::{Context, Requester};
use super::vault::VaultState;

mod authorization;
use authorization::Interruption;
#[cfg(test)]
mod completion_tests;
#[cfg(test)]
mod test_support;

/// What the hub asks of a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Execute it, or answer what its earlier execution came to.
    Execution,
    /// Answer what is retained of it. Executes nothing.
    Lookup,
}

/// Answer a transition request. Only the hub asks one: any other
/// requester is answered `Unauthorized`, which is a reply and not a
/// silence, so it does not wait out a timeout.
pub(crate) async fn handle(
    requester: &Requester,
    ctx: &mut Context<'_>,
    intent: &TransitionIntent,
    asked: Asked,
    deadline: tokio::time::Instant,
) -> Reply {
    let result = if requester.principal != Principal::Daemon(Daemon::Profile) {
        Err(TransitionFailure::Unauthorized)
    } else if intent.validate().is_err() {
        Err(TransitionFailure::InvalidIntent)
    } else {
        match asked {
            Asked::Lookup => ctx
                .operations
                .lookup(intent, deadline)
                .await
                .map_err(|error| error.failure()),
            Asked::Execution => execute(ctx, intent, deadline).await,
        }
    };
    intent.answer(result)
}

async fn execute(
    ctx: &mut Context<'_>,
    intent: &TransitionIntent,
    deadline: tokio::time::Instant,
) -> Result<TransitionStatus, TransitionFailure> {
    // What is retained is historical evidence: a change of installation
    // or configuration since neither reinterprets it nor runs the
    // transition again.
    let retained = ctx
        .operations
        .lookup(intent, deadline)
        .await
        .map_err(|error| error.failure())?;
    if retained != TransitionStatus::Unknown {
        return Ok(retained);
    }
    converge(ctx, intent, deadline).await;
    // The installation this daemon applied: a running daemon acts under
    // the identity it accepted (a changed one requires restart,
    // `ConfigApplicationState::restart_fields`), so a file since
    // rewritten or made unreadable neither moves a profile's identity nor
    // vetoes a revocation.
    let installation = ctx
        .config
        .snapshot()
        .map_err(|error| {
            tracing::error!(%error, operation = %intent.operation_id, "no configuration is applied, so the transition's target is not established");
            TransitionFailure::PersistenceUnavailable
        })?
        .installation
        .ok_or_else(|| {
            tracing::error!(operation = %intent.operation_id, "there is no installation, so the transition names no profile of one");
            TransitionFailure::InvalidIntent
        })?;
    validate_target(intent, &installation.namespace)?;
    let config = ctx.config;
    // An activation is granted under the applied policy. With none it is
    // refused before anything is recorded, so the refusal leaves no
    // admission behind. A deactivation needs no policy.
    if intent.desired == ProfileAvailability::Active
        && let Err(error) = config.policy()
    {
        tracing::warn!(%error, operation = %intent.operation_id, "no authorization policy is applied, so the activation is refused and not admitted");
        return Err(TransitionFailure::Unauthorized);
    }
    let unfinished = ctx
        .operations
        .pending(&intent.profile, deadline)
        .await
        .map_err(|error| error.failure())?;
    let operations = &mut *ctx.operations;
    close_unfinished(
        unfinished,
        availability(ctx.vault_state, &intent.profile),
        async |execution| operations.complete(execution, deadline).await,
    )
    .await?;
    // One reading of this daemon's id for the request: the record accepts
    // a completion only from the executor it admitted, and the id changes
    // with a key rotation.
    let executor = ctx.client.daemon_id();
    let retained_intent = intent
        .try_clone()
        .map_err(|_| TransitionFailure::PersistenceUnavailable)?;
    match ctx
        .operations
        .admit(intent, executor, deadline)
        .await
        .map_err(|error| error.failure())?
    {
        Admission::Retained(status) => return Ok(status),
        Admission::Fresh => {}
    }
    let previously_active = ctx.vault_state.active_profiles.contains(&intent.profile);
    let outcome = match authorization::mutate(ctx.vault_state, &|| config.policy(), intent).await {
        Ok(outcome) => outcome,
        Err(error) => {
            // Admitted and not executed: the record says so until the
            // profile's next transition closes it (`close_unfinished`).
            // A configuration rejected since the admission is the
            // operator's to correct and is a warning, as it is when it
            // refuses the admission. A vault that fails is an error.
            match &error {
                Interruption::NoPolicy(_) => {
                    tracing::warn!(%error, operation = %intent.operation_id, "the transition is admitted and not executed");
                }
                Interruption::Vault(_) => {
                    tracing::error!(%error, operation = %intent.operation_id, "the transition is admitted and not executed");
                }
            }
            return Ok(TransitionStatus::Interrupted {
                intent: retained_intent,
                executor,
            });
        }
    };
    let actual = availability(ctx.vault_state, &intent.profile);
    let execution = TransitionExecution {
        intent: retained_intent,
        executor,
        actual,
        outcome,
    };
    let operations = &mut *ctx.operations;
    complete(
        ctx.vault_state,
        execution,
        previously_active,
        async |execution| operations.complete(execution, deadline).await,
    )
    .await
}

/// Apply the configuration on disk before `intent` is decided by it:
/// `sesame init` writes the configuration and the installation and asks
/// for the profile's activation at once, before the watch reports either.
///
/// A deactivation is decided by the applied installation alone, so once
/// there is one it does not wait on the disk. A configuration that is not
/// applied by `deadline` is logged, and the transition is decided by what
/// is applied: an activation is then refused for want of a policy.
async fn converge(ctx: &Context<'_>, intent: &TransitionIntent, deadline: tokio::time::Instant) {
    let installed = ctx
        .config
        .snapshot()
        .is_ok_and(|applied| applied.installation.is_some());
    if installed && intent.desired == ProfileAvailability::Inactive {
        return;
    }
    let converged = tokio::time::timeout_at(deadline, ctx.config.converge(ctx.client))
        .await
        .unwrap_or_else(|elapsed| Err(elapsed.into()));
    if let Err(error) = converged {
        tracing::warn!(%error, operation = %intent.operation_id, "the configuration on disk is not applied, so the transition is decided by the one applied before");
    }
}

/// Whether `state` serves `profile`'s secrets now.
fn availability(state: &VaultState, profile: &TrustProfileName) -> ProfileAvailability {
    if state.active_profiles.contains(profile) {
        ProfileAvailability::Active
    } else {
        ProfileAvailability::Inactive
    }
}

/// Close `unfinished`, the admission of a profile that no execution will
/// complete. Transitions are executed one at a time, so an admission
/// without completion when the next is asked was left by an execution
/// that failed or by a daemon that stopped. Left open it refuses every
/// later transition of the profile, its revocation among them.
///
/// It is completed through `commit` with what is true now, `actual`:
/// `Applied` when that is the state it desired, `Rejected` when it is
/// not, since nothing of it stands. The completion names the executor
/// the operation was admitted to.
async fn close_unfinished(
    unfinished: Option<(TransitionIntent, DaemonId)>,
    actual: ProfileAvailability,
    commit: impl AsyncFnOnce(&TransitionExecution) -> Result<(), LifecycleError>,
) -> Result<(), TransitionFailure> {
    let Some((intent, executor)) = unfinished else {
        return Ok(());
    };
    let outcome = if actual == intent.desired {
        TransitionOutcome::Applied
    } else {
        TransitionOutcome::Rejected
    };
    let execution = TransitionExecution {
        intent,
        executor,
        actual,
        outcome,
    };
    if let Err(error) = commit(&execution).await {
        tracing::error!(
            %error,
            operation = %execution.intent.operation_id,
            "an unfinished transition is not closed, so the profile admits no other"
        );
        return Err(error.failure());
    }
    tracing::warn!(
        operation = %execution.intent.operation_id,
        profile = %execution.intent.profile,
        ?actual,
        ?outcome,
        "an unfinished transition is closed with the profile's present availability"
    );
    Ok(())
}

/// Record `execution` through `commit`. An execution that is not recorded
/// supports no new grant: an activation this execution applied is
/// revoked. An authorization the profile had before is left, and no
/// inverse execution is invented.
async fn complete(
    state: &mut VaultState,
    execution: TransitionExecution,
    previously_active: bool,
    commit: impl AsyncFnOnce(&TransitionExecution) -> Result<(), LifecycleError>,
) -> Result<TransitionStatus, TransitionFailure> {
    struct Grant<'a> {
        state: &'a mut VaultState,
        revoke: Option<&'a TrustProfileName>,
    }
    impl Drop for Grant<'_> {
        fn drop(&mut self) {
            if let Some(profile) = self.revoke {
                self.state.active_profiles.remove(profile);
            }
        }
    }
    let mut grant = Grant {
        state,
        revoke: (!previously_active
            && execution.outcome == TransitionOutcome::Applied
            && execution.intent.desired == ProfileAvailability::Active)
            .then_some(&execution.intent.profile),
    };
    if let Err(error) = commit(&execution).await {
        tracing::error!(
            %error,
            operation = %execution.intent.operation_id,
            executor = %execution.executor,
            "the transition's execution is not recorded"
        );
        return Err(error.failure());
    }
    grant.revoke = None;
    drop(grant);
    Ok(TransitionStatus::Executed(execution))
}

/// The intent's target is its profile's identity in this installation
/// (`ProfileId::of_profile` in `namespace`), and the installation has a
/// namespace.
fn validate_target(
    intent: &TransitionIntent,
    namespace: &uuid::Uuid,
) -> Result<(), TransitionFailure> {
    if namespace.is_nil()
        || intent.target != ProfileId::of_profile(namespace, intent.profile.as_ref())
    {
        return Err(TransitionFailure::InvalidIntent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::{
        DaemonId, ProfileAvailability, ProfileId, TransitionId, TransitionIntent, TrustProfileName,
    };
    use uuid::Uuid;

    use super::{TransitionFailure, validate_target};

    #[test]
    fn a_target_is_the_named_profile_of_this_installation_and_no_other() {
        let namespace = Uuid::new_v4();
        let mut intent = TransitionIntent {
            operation_id: TransitionId::generate(),
            target: ProfileId::of_profile(&namespace, "work"),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        assert_eq!(validate_target(&intent, &namespace), Ok(()));
        assert_eq!(
            validate_target(&intent, &Uuid::new_v4()),
            Err(TransitionFailure::InvalidIntent)
        );
        intent.profile = TrustProfileName::try_from("other").unwrap();
        assert_eq!(
            validate_target(&intent, &namespace),
            Err(TransitionFailure::InvalidIntent)
        );
        intent.target = ProfileId::of_profile(&Uuid::nil(), "other");
        assert_eq!(
            validate_target(&intent, &Uuid::nil()),
            Err(TransitionFailure::InvalidIntent)
        );
    }
}
