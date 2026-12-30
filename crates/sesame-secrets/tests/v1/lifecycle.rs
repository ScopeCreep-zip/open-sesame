use rusqlite::Connection;
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::exact::DecodeError;
use sesame_types::v1::exact::driver::{Governance, Stopped};
use sesame_types::v1::{
    DaemonId, PrivateCause, ProfileAvailability, ProfileId, TransitionExecution, TransitionFailure,
    TransitionId, TransitionIntent, TransitionOutcome, TransitionStatus, TrustProfileName,
};
use std::future::pending;
use std::sync::Arc;
use uuid::Uuid;

fn intent() -> TransitionIntent {
    TransitionIntent {
        operation_id: TransitionId::generate(),
        target: ProfileId::new(),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    }
}

fn open(path: &std::path::Path) -> LifecycleStore {
    store_for(Connection::open(path).unwrap()).unwrap()
}

fn store_for(connection: Connection) -> Result<LifecycleStore, LifecycleError> {
    LifecycleStore::new(&Arc::new(Governance::start()), connection)
}

#[tokio::test]
async fn expiry_before_commit_rolls_back_the_confirmed_row() {
    use std::task::Poll;
    // Admission and publication of the record's preparation, of its write and
    // of the transaction.
    for expire_at in 1..=6 {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("operations.db");
        let mut store = open(&path);
        let request = intent();
        let mut polls = 0;
        let deadline = std::future::poll_fn(|_| {
            polls += 1;
            if polls == expire_at {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        assert!(matches!(
            store.admit(&request, DaemonId::new(), deadline).await,
            Err(LifecycleError::Stopped(Stopped::Deadline))
        ));
        assert_eq!(polls, expire_at);
        store.check_health().unwrap();
        assert_eq!(
            store.lookup(&request, pending()).await.unwrap(),
            TransitionStatus::Unknown
        );
        let next = intent();
        let executor = DaemonId::new();
        assert!(matches!(
            store.admit(&next, executor, pending()).await,
            Ok(Admission::Fresh)
        ));
        drop(store);
        let reopened = open(&path);
        assert_eq!(
            reopened.lookup(&request, pending()).await.unwrap(),
            TransitionStatus::Unknown
        );
        assert_eq!(
            reopened.lookup(&next, pending()).await.unwrap(),
            TransitionStatus::Interrupted {
                intent: next,
                executor
            }
        );
    }
}

#[tokio::test]
async fn restart_retains_interrupted_admission_and_blocks_duplicate_mutation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    let request = intent();
    let executor = DaemonId::new();
    let mut store = open(&path);
    assert!(matches!(
        store.admit(&request, executor, pending()).await.unwrap(),
        Admission::Fresh
    ));
    drop(store);

    let mut restarted = open(&path);
    let expected = TransitionStatus::Interrupted {
        intent: request.clone(),
        executor,
    };
    assert_eq!(
        restarted.lookup(&request, pending()).await.unwrap(),
        expected
    );
    assert!(
        matches!(restarted.admit(&request, DaemonId::new(), pending()).await.unwrap(),
        Admission::Retained(status) if status == expected)
    );
    let mut competing = request.clone();
    competing.operation_id = TransitionId::generate();
    assert!(matches!(
        restarted.admit(&competing, executor, pending()).await,
        Err(LifecycleError::Conflict)
    ));
    restarted.check_health().unwrap();
    assert_eq!(
        restarted.lookup(&competing, pending()).await.unwrap(),
        TransitionStatus::Unknown
    );
}

#[tokio::test]
async fn the_pending_admission_of_a_profile_is_the_one_without_completion() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    let request = intent();
    let executor = DaemonId::new();
    let mut store = open(&path);
    assert_eq!(
        store.pending(&request.profile, pending()).await.unwrap(),
        None
    );
    store.admit(&request, executor, pending()).await.unwrap();
    drop(store);

    let mut restarted = open(&path);
    assert_eq!(
        restarted
            .pending(&request.profile, pending())
            .await
            .unwrap(),
        Some((request.clone(), executor))
    );
    assert_eq!(
        restarted
            .pending(&TrustProfileName::try_from("other").unwrap(), pending())
            .await
            .unwrap(),
        None,
        "another profile's admission is not this profile's"
    );
    restarted
        .complete(
            &TransitionExecution {
                intent: request.clone(),
                executor,
                actual: ProfileAvailability::Inactive,
                outcome: TransitionOutcome::Rejected,
            },
            pending(),
        )
        .await
        .unwrap();
    assert_eq!(
        restarted
            .pending(&request.profile, pending())
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn lost_response_retrieves_exact_terminal_execution_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    let request = intent();
    let executor = DaemonId::new();
    let execution = TransitionExecution {
        intent: request.clone(),
        executor,
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    let mut store = open(&path);
    assert!(matches!(
        store.admit(&request, executor, pending()).await.unwrap(),
        Admission::Fresh
    ));
    store.complete(&execution, pending()).await.unwrap();
    drop(store);

    let mut restarted = open(&path);
    assert_eq!(
        restarted.lookup(&request, pending()).await.unwrap(),
        TransitionStatus::Executed(execution.clone())
    );
    assert!(
        matches!(restarted.admit(&request, DaemonId::new(), pending()).await.unwrap(),
        Admission::Retained(TransitionStatus::Executed(retained)) if retained == execution)
    );
    restarted.complete(&execution, pending()).await.unwrap();
    let mut conflicting = execution.clone();
    conflicting.outcome = TransitionOutcome::Rejected;
    assert!(matches!(
        restarted.complete(&conflicting, pending()).await,
        Err(LifecycleError::Conflict)
    ));
    restarted.check_health().unwrap();
    assert_eq!(
        restarted.lookup(&request, pending()).await.unwrap(),
        TransitionStatus::Executed(execution)
    );
}

#[tokio::test]
async fn requester_target_and_desired_state_cannot_be_substituted() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let request = intent();
    let executor = DaemonId::new();
    store.admit(&request, executor, pending()).await.unwrap();
    let mut substitutions = vec![request.clone(); 3];
    substitutions[0].requested_by = DaemonId::new();
    substitutions[1].target = ProfileId::new();
    substitutions[2].desired = ProfileAvailability::Inactive;
    for substitution in substitutions {
        assert!(matches!(
            store.lookup(&substitution, pending()).await,
            Err(LifecycleError::Conflict)
        ));
        assert!(matches!(
            store.admit(&substitution, executor, pending()).await,
            Err(LifecycleError::Conflict)
        ));
        store.check_health().unwrap();
    }
    assert!(matches!(
        store.lookup(&request, pending()).await.unwrap(),
        TransitionStatus::Interrupted { .. }
    ));
}

#[tokio::test]
async fn substituted_executor_cannot_complete_admitted_operation() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let request = intent();
    let executor = DaemonId::new();
    store.admit(&request, executor, pending()).await.unwrap();
    let mut execution = TransitionExecution {
        intent: request.clone(),
        executor: DaemonId::new(),
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    assert!(matches!(
        store.complete(&execution, pending()).await,
        Err(LifecycleError::Conflict)
    ));
    execution.executor = executor;
    store.complete(&execution, pending()).await.unwrap();
}

#[tokio::test]
async fn malformed_retained_evidence_is_failure_not_absence() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    let request = intent();
    let mut store = open(&path);
    store
        .admit(&request, DaemonId::new(), pending())
        .await
        .unwrap();
    drop(store);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE lifecycle_operations SET intent=?1 WHERE operation=?2",
            rusqlite::params![
                br#"{"private-marker":true}"#.as_slice(),
                request.operation_id.as_uuid().as_bytes().as_slice()
            ],
        )
        .unwrap();
    drop(connection);
    let Err(error) = store_for(Connection::open(&path).unwrap()) else {
        panic!("admitted malformed evidence");
    };
    let LifecycleError::Encoding(cause) = &error else {
        panic!("{error}")
    };
    assert_eq!(error.failure(), TransitionFailure::PersistenceUnavailable);
    let retained = error.clone();
    let private = std::error::Error::source(&retained).unwrap();
    assert!(private.source().is_none());
    let shared = private.downcast_ref::<PrivateCause>().unwrap();
    // One retained cause, shared by every clone, and it is the class alone.
    assert!(std::ptr::eq(
        cause.inspect::<DecodeError>().unwrap(),
        shared.inspect::<DecodeError>().unwrap()
    ));
    assert_eq!(
        PrivateCause::decode_class(&retained),
        Some(DecodeError::Malformed)
    );
    assert!(!format!("{error} {error:?}").contains("private-marker"));
}

#[tokio::test]
async fn admission_rolls_back_a_substituted_profile_before_returning_fresh() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    drop(open(&path));
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER substitute AFTER INSERT ON lifecycle_operations
         BEGIN UPDATE lifecycle_operations SET profile='other'; END;",
        )
        .unwrap();
    let mut store = store_for(connection).unwrap();
    let request = intent();
    assert!(matches!(
        store.admit(&request, DaemonId::new(), pending()).await,
        Err(LifecycleError::Corrupt(_))
    ));
    assert_eq!(
        store.check_health().unwrap_err().failure(),
        TransitionFailure::PersistenceUnavailable
    );
    drop(store);
    let store = open(&path);
    assert_eq!(
        store.lookup(&request, pending()).await.unwrap(),
        TransitionStatus::Unknown
    );
    let other = TrustProfileName::try_from("other").unwrap();
    assert_eq!(store.pending(&other, pending()).await.unwrap(), None);
}

#[tokio::test]
async fn invalid_callers_do_not_poison_the_writer() {
    let mut store = store_for(Connection::open_in_memory().unwrap()).unwrap();
    let mut request = intent();
    let executor = DaemonId::from_uuid(Uuid::nil());
    assert!(matches!(
        store.admit(&request, executor, pending()).await,
        Err(LifecycleError::Invalid)
    ));
    // A nil operation cannot be stated; an intent that compensates itself
    // can, and is no intent.
    request.compensates = Some(request.operation_id);
    assert_eq!(
        store
            .lookup(&request, pending())
            .await
            .unwrap_err()
            .failure(),
        TransitionFailure::InvalidIntent
    );
    let execution = TransitionExecution {
        intent: request,
        executor,
        actual: ProfileAvailability::Inactive,
        outcome: TransitionOutcome::Applied,
    };
    assert!(matches!(
        store.complete(&execution, pending()).await,
        Err(LifecycleError::Invalid)
    ));
    assert!(matches!(
        store.admit(&intent(), DaemonId::new(), pending()).await,
        Ok(Admission::Fresh)
    ));
}

#[tokio::test]
async fn ignored_or_replaced_writes_never_publish_success() {
    for (trigger, completing) in [
        (
            "BEFORE INSERT ON lifecycle_operations BEGIN SELECT RAISE(IGNORE); END;",
            false,
        ),
        (
            "AFTER INSERT ON lifecycle_operations BEGIN DELETE FROM lifecycle_operations; END;",
            false,
        ),
        (
            "BEFORE UPDATE ON lifecycle_operations BEGIN SELECT RAISE(IGNORE); END;",
            true,
        ),
        (
            "AFTER UPDATE ON lifecycle_operations WHEN NEW.execution IS NOT NULL
          BEGIN UPDATE lifecycle_operations SET execution=NULL; END;",
            true,
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("operations.db");
        drop(open(&path));
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(&format!("CREATE TRIGGER substitute {trigger}"))
            .unwrap();
        let mut store = store_for(connection).unwrap();
        let request = intent();
        let executor = DaemonId::new();
        let result = store.admit(&request, executor, pending()).await;
        let expected = if completing {
            assert!(matches!(result, Ok(Admission::Fresh)));
            let execution = TransitionExecution {
                intent: request.clone(),
                executor,
                actual: ProfileAvailability::Active,
                outcome: TransitionOutcome::Applied,
            };
            assert!(matches!(
                store.complete(&execution, pending()).await,
                Err(LifecycleError::WriteMismatch)
            ));
            TransitionStatus::Interrupted {
                intent: request.clone(),
                executor,
            }
        } else {
            assert!(matches!(result, Err(LifecycleError::WriteMismatch)));
            TransitionStatus::Unknown
        };
        let error = store.check_health().unwrap_err();
        assert_eq!(error.failure(), TransitionFailure::PersistenceUnavailable);
        drop(store);
        assert_eq!(
            open(&path).lookup(&request, pending()).await.unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn startup_rejects_semantically_corrupt_indexes_and_terminal_evidence() {
    for corruption in [
        "UPDATE lifecycle_operations SET profile='other'",
        "UPDATE lifecycle_operations SET operation=zeroblob(16)",
        "UPDATE lifecycle_operations SET executor=zeroblob(16)",
        "UPDATE lifecycle_operations SET execution=x'00'",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("operations.db");
        let mut store = open(&path);
        store
            .admit(&intent(), DaemonId::new(), pending())
            .await
            .unwrap();
        drop(store);
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(corruption).unwrap();
        let structural: String = connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(structural, "ok");
        drop(connection);
        assert!(
            store_for(Connection::open(&path).unwrap()).is_err(),
            "startup accepted semantic corruption: {corruption}"
        );
    }
}

#[tokio::test]
async fn compensation_requires_retained_applied_execution_of_exact_parent() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let original = intent();
    let executor = DaemonId::new();
    let mut compensation = original.clone();
    compensation.operation_id = TransitionId::generate();
    compensation.compensates = Some(original.operation_id);
    compensation.desired = ProfileAvailability::Inactive;
    assert!(matches!(
        store.admit(&compensation, executor, pending()).await,
        Err(LifecycleError::Conflict)
    ));
    store.admit(&original, executor, pending()).await.unwrap();
    assert!(matches!(
        store.admit(&compensation, executor, pending()).await,
        Err(LifecycleError::Conflict)
    ));
    store
        .complete(
            &TransitionExecution {
                intent: original.clone(),
                executor,
                actual: ProfileAvailability::Active,
                outcome: TransitionOutcome::Applied,
            },
            pending(),
        )
        .await
        .unwrap();
    let mut substituted = compensation.clone();
    substituted.target = ProfileId::new();
    assert!(matches!(
        store.admit(&substituted, executor, pending()).await,
        Err(LifecycleError::Conflict)
    ));
    assert!(matches!(
        store
            .admit(&compensation, executor, pending())
            .await
            .unwrap(),
        Admission::Fresh
    ));
}

#[tokio::test]
async fn rejected_operation_cannot_authorize_compensation() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let original = intent();
    let executor = DaemonId::new();
    store.admit(&original, executor, pending()).await.unwrap();
    store
        .complete(
            &TransitionExecution {
                intent: original.clone(),
                executor,
                actual: ProfileAvailability::Inactive,
                outcome: TransitionOutcome::Rejected,
            },
            pending(),
        )
        .await
        .unwrap();
    let mut compensation = original.clone();
    compensation.operation_id = TransitionId::generate();
    compensation.compensates = Some(original.operation_id);
    compensation.desired = ProfileAvailability::Inactive;
    assert!(matches!(
        store.admit(&compensation, executor, pending()).await,
        Err(LifecycleError::Conflict)
    ));
    assert_eq!(
        store.lookup(&compensation, pending()).await.unwrap(),
        TransitionStatus::Unknown
    );
}
