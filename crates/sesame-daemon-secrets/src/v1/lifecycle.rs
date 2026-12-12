//! Profile transitions: making a profile's secrets available or
//! unavailable, as the hub admits and this daemon durably records.
//!
//! A transition is identified by its intent. Its admission is recorded
//! before anything is changed and its execution after, so a daemon that
//! stops between the two answers "interrupted" when asked again, and an
//! intent already executed is answered from the record and not executed a
//! second time.

use sesame_secrets::v1::lifecycle::{Admission, LifecycleError};
use sesame_types::v1::{
    Daemon, ProfileAvailability, ProfileId, Reply, TransitionExecution, TransitionFailure,
    TransitionIntent, TransitionOutcome, TransitionStatus,
};

use super::dispatch::{Context, Requester};
use super::vault::VaultState;

mod authorization;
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
) -> Reply {
    let result = if requester.name != Daemon::Profile.name() {
        Err(TransitionFailure::Unauthorized)
    } else if intent.validate().is_err() {
        Err(TransitionFailure::InvalidIntent)
    } else {
        match asked {
            Asked::Lookup => ctx
                .operations
                .lookup(intent)
                .map_err(|error| error.failure()),
            Asked::Execution => execute(ctx, intent).await,
        }
    };
    Reply::ProfileTransition {
        operation_id: intent.operation_id,
        result,
    }
}

async fn execute(
    ctx: &mut Context<'_>,
    intent: &TransitionIntent,
) -> Result<TransitionStatus, TransitionFailure> {
    // What is retained is historical evidence: a change of installation
    // or configuration since neither reinterprets it nor runs the
    // transition again.
    let retained = ctx
        .operations
        .lookup(intent)
        .map_err(|error| error.failure())?;
    if retained != TransitionStatus::Unknown {
        return Ok(retained);
    }
    let installation = sesame_config::v1::load_installation(&ctx.vault_state.layout)
        .map_err(|error| {
            tracing::error!(%error, operation = %intent.operation_id, "the installation is not read, so the transition's target is not established");
            TransitionFailure::PersistenceUnavailable
        })?
        .ok_or_else(|| {
            tracing::error!(operation = %intent.operation_id, "there is no installation, so the transition names no profile of one");
            TransitionFailure::InvalidIntent
        })?;
    validate_target(intent, &installation.namespace)?;
    // One reading of this daemon's id for the request: the record accepts
    // a completion only from the executor it admitted, and the id changes
    // with a key rotation.
    let executor = ctx.client.daemon_id();
    match ctx
        .operations
        .admit(intent, executor)
        .map_err(|error| error.failure())?
    {
        Admission::Retained(status) => return Ok(status),
        Admission::Fresh => {}
    }
    let previously_active = ctx.vault_state.active_profiles.contains(&intent.profile);
    let config = ctx.config;
    let outcome = match authorization::mutate(ctx.vault_state, &|| config.policy(), intent).await {
        Ok(outcome) => outcome,
        Err(error) => {
            // Admitted and not executed: the record says so until the
            // hub asks again.
            tracing::error!(%error, operation = %intent.operation_id, "the transition is admitted and not executed");
            return Ok(TransitionStatus::Interrupted {
                intent: intent.clone(),
                executor,
            });
        }
    };
    let actual = if ctx.vault_state.active_profiles.contains(&intent.profile) {
        ProfileAvailability::Active
    } else {
        ProfileAvailability::Inactive
    };
    let execution = TransitionExecution {
        intent: intent.clone(),
        executor,
        actual,
        outcome,
    };
    let operations = &mut *ctx.operations;
    complete(ctx.vault_state, execution, previously_active, |execution| {
        operations.complete(execution)
    })
}

/// Record `execution` through `commit`. An execution that is not recorded
/// supports no new grant: an activation this execution applied is
/// revoked. An authorization the profile had before is left, and no
/// inverse execution is invented.
fn complete(
    state: &mut VaultState,
    execution: TransitionExecution,
    previously_active: bool,
    commit: impl FnOnce(&TransitionExecution) -> Result<(), LifecycleError>,
) -> Result<TransitionStatus, TransitionFailure> {
    if let Err(error) = commit(&execution) {
        if !previously_active
            && execution.outcome == TransitionOutcome::Applied
            && execution.intent.desired == ProfileAvailability::Active
        {
            state.active_profiles.remove(&execution.intent.profile);
        }
        tracing::error!(
            %error,
            operation = %execution.intent.operation_id,
            executor = %execution.executor,
            "the transition's execution is not recorded"
        );
        return Err(error.failure());
    }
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
        DaemonId, ProfileAvailability, ProfileId, TransitionIntent, TrustProfileName,
    };
    use uuid::Uuid;

    use super::{TransitionFailure, validate_target};

    #[test]
    fn a_target_is_the_named_profile_of_this_installation_and_no_other() {
        let namespace = Uuid::new_v4();
        let mut intent = TransitionIntent {
            operation_id: Uuid::new_v4(),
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
