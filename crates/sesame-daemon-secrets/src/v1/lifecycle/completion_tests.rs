use rusqlite::{Connection, Error as DatabaseError};
use sesame_config::v1::Config;
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{
    DaemonId, ProfileAvailability, TransitionExecution, TransitionFailure, TransitionIntent,
    TransitionOutcome, TransitionStatus, TrustProfileName,
};
use std::future::pending;
use std::sync::Arc;

use super::{authorization, close_unfinished, complete, test_support};

/// The applied policy that configures `intent`'s profile.
fn configured(intent: &TransitionIntent) -> impl Fn() -> sesame_types::v1::Result<Config> {
    let config = test_support::config(intent);
    move || Ok(config.clone())
}

#[tokio::test]
async fn an_execution_that_is_not_recorded_revokes_its_grant_and_stays_interrupted_on_reopen() {
    let owner = Arc::new(Governance::start());
    for fault in [
        "CREATE TRIGGER reject_completion BEFORE UPDATE ON lifecycle_operations
         BEGIN SELECT RAISE(ABORT, 'injected completion statement failure'); END;",
        "CREATE TRIGGER reject_completion BEFORE UPDATE ON lifecycle_operations
         BEGIN SELECT RAISE(ROLLBACK, 'injected automatic rollback'); END;",
        "PRAGMA foreign_keys=ON;
         CREATE TABLE parent(id INTEGER PRIMARY KEY);
         CREATE TABLE child(parent INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_completion AFTER UPDATE ON lifecycle_operations
         BEGIN INSERT INTO child(parent) VALUES(42); END;",
    ] {
        let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let database = directory.path().join("operations.db");
        drop(LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap());
        let connection = Connection::open(&database).unwrap();
        connection.execute_batch(fault).unwrap();
        let mut operations = LifecycleStore::new(&owner, connection).unwrap();
        let intent = test_support::intent();
        let executor = DaemonId::new();
        assert!(matches!(
            operations
                .admit(&intent, executor, pending())
                .await
                .unwrap(),
            Admission::Fresh
        ));
        let mut state = test_support::state(directory.path(), &intent);
        let outcome = authorization::mutate(&mut state, &configured(&intent), &intent)
            .await
            .unwrap();
        assert_eq!(outcome, TransitionOutcome::Applied);
        assert!(state.active_profiles.contains(&intent.profile));
        let execution = TransitionExecution {
            intent: intent.clone(),
            executor,
            actual: ProfileAvailability::Active,
            outcome,
        };
        let mut original = None;
        assert_eq!(
            complete(&mut state, execution, false, async |execution| {
                let result = operations.complete(execution, pending()).await;
                original = result.as_ref().err().cloned();
                result
            })
            .await,
            Err(TransitionFailure::PersistenceUnavailable)
        );
        assert!(!state.active_profiles.contains(&intent.profile));
        assert!(state.vault_for(&intent.profile).await.is_err());
        let Some(LifecycleError::Database(original)) = original else {
            panic!("the completion did not keep the database's failure");
        };
        let LifecycleError::Database(retained) = operations.check_health().unwrap_err() else {
            panic!("the writer's health is another failure than the completion's");
        };
        assert!(Arc::ptr_eq(&original, &retained));
        let LifecycleError::Database(retained) =
            operations.lookup(&intent, pending()).await.unwrap_err()
        else {
            panic!("a lookup is another failure than the completion's");
        };
        assert!(Arc::ptr_eq(&original, &retained));
        drop(operations);
        let mut recovered =
            LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap();
        let retained = TransitionStatus::Interrupted {
            intent: intent.clone(),
            executor,
        };
        assert_eq!(
            recovered.lookup(&intent, pending()).await.unwrap(),
            retained
        );
        assert!(matches!(
            recovered.admit(&intent, DaemonId::new(), pending()).await.unwrap(),
            Admission::Retained(status) if status == retained
        ));
        state.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn cancelling_completion_revokes_only_the_new_activation() {
    for previously_active in [false, true] {
        let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let intent = test_support::intent();
        let mut state = test_support::state(directory.path(), &intent);
        let outcome = authorization::mutate(&mut state, &configured(&intent), &intent)
            .await
            .unwrap();
        assert_eq!(outcome, TransitionOutcome::Applied);
        let other = TrustProfileName::try_from("other").unwrap();
        state.active_profiles.insert(other.clone());
        let execution = TransitionExecution {
            intent: intent.clone(),
            executor: DaemonId::new(),
            actual: ProfileAvailability::Active,
            outcome,
        };
        {
            let (entered, started) = tokio::sync::oneshot::channel();
            let completion = complete(&mut state, execution, previously_active, async move |_| {
                entered.send(()).unwrap();
                pending().await
            });
            tokio::select! {
                signal = started => signal.unwrap(),
                _ = completion => panic!("completion returned without durable confirmation"),
            }
        }
        assert_eq!(
            state.active_profiles.contains(&intent.profile),
            previously_active
        );
        assert_eq!(
            state.vault_for(&intent.profile).await.is_ok(),
            previously_active
        );
        assert!(state.active_profiles.contains(&other));
        state.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn an_unrecorded_execution_revokes_no_earlier_grant_and_no_other_profiles() {
    let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let intent = test_support::intent();
    let mut state = test_support::state(directory.path(), &intent);
    assert_eq!(
        authorization::mutate(&mut state, &configured(&intent), &intent)
            .await
            .unwrap(),
        TransitionOutcome::Applied
    );
    let other = TrustProfileName::try_from("other").unwrap();
    state.active_profiles.insert(other.clone());
    let execution = TransitionExecution {
        intent: intent.clone(),
        executor: DaemonId::new(),
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    assert_eq!(
        complete(&mut state, execution, true, async |_| {
            Err(LifecycleError::from(DatabaseError::InvalidQuery))
        })
        .await,
        Err(TransitionFailure::PersistenceUnavailable)
    );
    assert!(state.active_profiles.contains(&intent.profile));
    assert!(state.active_profiles.contains(&other));
    assert!(state.vault_for(&intent.profile).await.is_ok());
    state.shutdown().await.unwrap();
}

/// An admission left without its execution refuses the profile's next
/// transition until it is closed. Closed, it states the profile's
/// availability as it is, and a revocation is admitted.
#[tokio::test]
async fn an_unfinished_admission_is_closed_and_the_profiles_revocation_is_admitted() {
    let owner = Arc::new(Governance::start());
    for (active, desired, outcome) in [
        (
            false,
            ProfileAvailability::Active,
            TransitionOutcome::Rejected,
        ),
        (
            false,
            ProfileAvailability::Inactive,
            TransitionOutcome::Applied,
        ),
        (
            true,
            ProfileAvailability::Active,
            TransitionOutcome::Applied,
        ),
        (
            true,
            ProfileAvailability::Inactive,
            TransitionOutcome::Rejected,
        ),
    ] {
        let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let database = directory.path().join("operations.db");
        let mut unfinished = test_support::intent();
        unfinished.desired = desired;
        let admitted_to = DaemonId::new();
        let mut stopped =
            LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap();
        stopped
            .admit(&unfinished, admitted_to, pending())
            .await
            .unwrap();
        drop(stopped);

        let mut operations =
            LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap();
        let mut revocation = unfinished.clone();
        revocation.operation_id = sesame_types::v1::TransitionId::generate();
        revocation.desired = ProfileAvailability::Inactive;
        let executor = DaemonId::new();
        assert!(matches!(
            operations.admit(&revocation, executor, pending()).await,
            Err(LifecycleError::Conflict)
        ));
        let actual = if active {
            ProfileAvailability::Active
        } else {
            ProfileAvailability::Inactive
        };
        let waiting = operations
            .pending(&unfinished.profile, pending())
            .await
            .unwrap();
        assert_eq!(waiting, Some((unfinished.clone(), admitted_to)));
        close_unfinished(waiting, actual, async |execution| {
            operations.complete(execution, pending()).await
        })
        .await
        .unwrap();
        assert_eq!(
            operations.lookup(&unfinished, pending()).await.unwrap(),
            TransitionStatus::Executed(TransitionExecution {
                intent: unfinished.clone(),
                executor: admitted_to,
                actual,
                outcome,
            })
        );
        assert_eq!(
            operations
                .pending(&unfinished.profile, pending())
                .await
                .unwrap(),
            None
        );
        assert!(matches!(
            operations
                .admit(&revocation, executor, pending())
                .await
                .unwrap(),
            Admission::Fresh
        ));
    }
}

/// With no admission left unfinished nothing is recorded, and a closing
/// that is not recorded is the failure of the transition asked.
#[tokio::test]
async fn nothing_is_closed_without_an_unfinished_admission_and_a_closing_not_recorded_fails() {
    close_unfinished(None, ProfileAvailability::Inactive, async |_| {
        panic!("nothing is recorded")
    })
    .await
    .unwrap();
    assert_eq!(
        close_unfinished(
            Some((test_support::intent(), DaemonId::new())),
            ProfileAvailability::Inactive,
            async |_| Err(LifecycleError::from(DatabaseError::InvalidQuery)),
        )
        .await,
        Err(TransitionFailure::PersistenceUnavailable)
    );
}

#[tokio::test]
async fn a_vault_that_is_closed_interrupts_the_transition_and_does_not_reject_it() {
    let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let database = directory.path().join("native-failure-operations.db");
    let owner = Arc::new(Governance::start());
    let mut operations = LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap();
    let intent = test_support::intent();
    let executor = DaemonId::new();
    assert!(matches!(
        operations
            .admit(&intent, executor, pending())
            .await
            .unwrap(),
        Admission::Fresh
    ));
    let mut state = test_support::state(directory.path(), &intent);
    state.prepare_vault(&intent.profile).await.unwrap();
    state
        .vaults
        .get(&intent.profile)
        .unwrap()
        .store()
        .shutdown()
        .await
        .unwrap();
    let error = authorization::mutate(&mut state, &configured(&intent), &intent)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "vault transition failed");
    assert!(
        std::error::Error::source(&error)
            .unwrap()
            .to_string()
            .contains("closed")
    );
    assert!(!state.active_profiles.contains(&intent.profile));
    drop(operations);
    let mut recovered = LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap();
    let interrupted = TransitionStatus::Interrupted {
        intent: intent.clone(),
        executor,
    };
    assert_eq!(
        recovered.lookup(&intent, pending()).await.unwrap(),
        interrupted
    );
    assert!(matches!(
        recovered.admit(&intent, DaemonId::new(), pending()).await.unwrap(),
        Admission::Retained(status) if status == interrupted
    ));
    state.shutdown().await.unwrap();
}
