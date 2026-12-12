use rusqlite::{Connection, Error as DatabaseError};
use sesame_config::v1::Config;
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, TransitionExecution, TransitionFailure, TransitionIntent,
    TransitionOutcome, TransitionStatus, TrustProfileName,
};
use std::sync::Arc;

use super::{authorization, complete, test_support};

/// The applied policy that configures `intent`'s profile.
fn configured(intent: &TransitionIntent) -> impl Fn() -> anyhow::Result<Config> {
    let config = test_support::config(intent);
    move || Ok(config.clone())
}

#[tokio::test]
async fn an_execution_that_is_not_recorded_revokes_its_grant_and_stays_interrupted_on_reopen() {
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
        drop(LifecycleStore::new(Connection::open(&database).unwrap()).unwrap());
        let connection = Connection::open(&database).unwrap();
        connection.execute_batch(fault).unwrap();
        let mut operations = LifecycleStore::new(connection).unwrap();
        let intent = test_support::intent();
        let executor = DaemonId::new();
        assert!(matches!(
            operations.admit(&intent, executor).unwrap(),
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
            complete(&mut state, execution, false, |execution| {
                let result = operations.complete(execution);
                original = result.as_ref().err().cloned();
                result
            }),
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
        let LifecycleError::Database(retained) = operations.lookup(&intent).unwrap_err() else {
            panic!("a lookup is another failure than the completion's");
        };
        assert!(Arc::ptr_eq(&original, &retained));
        drop(operations);
        let mut recovered = LifecycleStore::new(Connection::open(&database).unwrap()).unwrap();
        let retained = TransitionStatus::Interrupted {
            intent: intent.clone(),
            executor,
        };
        assert_eq!(recovered.lookup(&intent).unwrap(), retained);
        assert!(matches!(
            recovered.admit(&intent, DaemonId::new()).unwrap(),
            Admission::Retained(status) if status == retained
        ));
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
        complete(&mut state, execution, true, |_| {
            Err(LifecycleError::from(DatabaseError::InvalidQuery))
        }),
        Err(TransitionFailure::PersistenceUnavailable)
    );
    assert!(state.active_profiles.contains(&intent.profile));
    assert!(state.active_profiles.contains(&other));
    assert!(state.vault_for(&intent.profile).await.is_ok());
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_vault_that_is_closed_interrupts_the_transition_and_does_not_reject_it() {
    let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let database = directory.path().join("native-failure-operations.db");
    let mut operations = LifecycleStore::new(Connection::open(&database).unwrap()).unwrap();
    let intent = test_support::intent();
    let executor = DaemonId::new();
    assert!(matches!(
        operations.admit(&intent, executor).unwrap(),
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
    assert!(error.to_string().contains("closed"), "{error}");
    assert!(!state.active_profiles.contains(&intent.profile));
    drop(operations);
    let mut recovered = LifecycleStore::new(Connection::open(&database).unwrap()).unwrap();
    let interrupted = TransitionStatus::Interrupted {
        intent: intent.clone(),
        executor,
    };
    assert_eq!(recovered.lookup(&intent).unwrap(), interrupted);
    assert!(matches!(
        recovered.admit(&intent, DaemonId::new()).unwrap(),
        Admission::Retained(status) if status == interrupted
    ));
    state.shutdown().await.unwrap();
}
