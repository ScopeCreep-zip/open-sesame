use rusqlite::Connection;
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionIntent,
    TransitionOutcome, TransitionStatus, TrustProfileName,
};
use uuid::Uuid;

fn intent() -> TransitionIntent {
    TransitionIntent {
        operation_id: Uuid::new_v4(),
        target: ProfileId::new(),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    }
}

fn open(path: &std::path::Path) -> LifecycleStore {
    LifecycleStore::new(Connection::open(path).unwrap()).unwrap()
}

#[test]
fn restart_retains_interrupted_admission_and_blocks_duplicate_mutation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    let request = intent();
    let executor = DaemonId::new();
    let mut store = open(&path);
    assert!(matches!(
        store.admit(&request, executor).unwrap(),
        Admission::Fresh
    ));
    drop(store);

    let mut restarted = open(&path);
    let expected = TransitionStatus::Interrupted {
        intent: request.clone(),
        executor,
    };
    assert_eq!(restarted.lookup(&request).unwrap(), expected);
    assert!(
        matches!(restarted.admit(&request, DaemonId::new()).unwrap(),
        Admission::Retained(status) if status == expected)
    );
    let mut competing = request.clone();
    competing.operation_id = Uuid::new_v4();
    assert!(matches!(
        restarted.admit(&competing, executor),
        Err(LifecycleError::Conflict)
    ));
    restarted.check_health().unwrap();
    assert_eq!(
        restarted.lookup(&competing).unwrap(),
        TransitionStatus::Unknown
    );
}

#[test]
fn the_pending_admission_of_a_profile_is_the_one_without_completion() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    let request = intent();
    let executor = DaemonId::new();
    let mut store = open(&path);
    assert_eq!(store.pending(&request.profile).unwrap(), None);
    store.admit(&request, executor).unwrap();
    drop(store);

    let mut restarted = open(&path);
    assert_eq!(
        restarted.pending(&request.profile).unwrap(),
        Some((request.clone(), executor))
    );
    assert_eq!(
        restarted
            .pending(&TrustProfileName::try_from("other").unwrap())
            .unwrap(),
        None,
        "another profile's admission is not this profile's"
    );
    restarted
        .complete(&TransitionExecution {
            intent: request.clone(),
            executor,
            actual: ProfileAvailability::Inactive,
            outcome: TransitionOutcome::Rejected,
        })
        .unwrap();
    assert_eq!(restarted.pending(&request.profile).unwrap(), None);
}

#[test]
fn lost_response_retrieves_exact_terminal_execution_after_restart() {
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
        store.admit(&request, executor).unwrap(),
        Admission::Fresh
    ));
    store.complete(&execution).unwrap();
    drop(store);

    let mut restarted = open(&path);
    assert_eq!(
        restarted.lookup(&request).unwrap(),
        TransitionStatus::Executed(execution.clone())
    );
    assert!(
        matches!(restarted.admit(&request, DaemonId::new()).unwrap(),
        Admission::Retained(TransitionStatus::Executed(retained)) if retained == execution)
    );
    restarted.complete(&execution).unwrap();
    let mut conflicting = execution.clone();
    conflicting.outcome = TransitionOutcome::Rejected;
    assert!(matches!(
        restarted.complete(&conflicting),
        Err(LifecycleError::Conflict)
    ));
    restarted.check_health().unwrap();
    assert_eq!(
        restarted.lookup(&request).unwrap(),
        TransitionStatus::Executed(execution)
    );
}

#[test]
fn requester_target_and_desired_state_cannot_be_substituted() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let request = intent();
    let executor = DaemonId::new();
    store.admit(&request, executor).unwrap();
    let mut substitutions = vec![request.clone(); 3];
    substitutions[0].requested_by = DaemonId::new();
    substitutions[1].target = ProfileId::new();
    substitutions[2].desired = ProfileAvailability::Inactive;
    for substitution in substitutions {
        assert!(matches!(
            store.lookup(&substitution),
            Err(LifecycleError::Conflict)
        ));
        assert!(matches!(
            store.admit(&substitution, executor),
            Err(LifecycleError::Conflict)
        ));
        store.check_health().unwrap();
    }
    assert!(matches!(
        store.lookup(&request).unwrap(),
        TransitionStatus::Interrupted { .. }
    ));
}

#[test]
fn substituted_executor_cannot_complete_admitted_operation() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let request = intent();
    let executor = DaemonId::new();
    store.admit(&request, executor).unwrap();
    let mut execution = TransitionExecution {
        intent: request.clone(),
        executor: DaemonId::new(),
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    assert!(matches!(
        store.complete(&execution),
        Err(LifecycleError::Conflict)
    ));
    execution.executor = executor;
    store.complete(&execution).unwrap();
}

#[test]
fn malformed_retained_evidence_is_failure_not_absence() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("operations.db");
    let request = intent();
    let mut store = open(&path);
    store.admit(&request, DaemonId::new()).unwrap();
    drop(store);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "UPDATE lifecycle_operations SET intent=?1 WHERE operation=?2",
            rusqlite::params![
                b"malformed".as_slice(),
                request.operation_id.as_bytes().as_slice()
            ],
        )
        .unwrap();
    drop(connection);
    assert!(matches!(
        LifecycleStore::new(Connection::open(&path).unwrap()),
        Err(LifecycleError::Encoding(_))
    ));
}

#[test]
fn startup_rejects_semantically_corrupt_indexes_and_terminal_evidence() {
    for corruption in [
        "UPDATE lifecycle_operations SET profile='other'",
        "UPDATE lifecycle_operations SET operation=zeroblob(16)",
        "UPDATE lifecycle_operations SET executor=zeroblob(16)",
        "UPDATE lifecycle_operations SET execution=x'00'",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("operations.db");
        let mut store = open(&path);
        store.admit(&intent(), DaemonId::new()).unwrap();
        drop(store);
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(corruption).unwrap();
        let structural: String = connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(structural, "ok");
        drop(connection);
        assert!(
            LifecycleStore::new(Connection::open(&path).unwrap()).is_err(),
            "startup accepted semantic corruption: {corruption}"
        );
    }
}

#[test]
fn compensation_requires_retained_applied_execution_of_exact_parent() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let original = intent();
    let executor = DaemonId::new();
    let mut compensation = original.clone();
    compensation.operation_id = Uuid::new_v4();
    compensation.compensates = Some(original.operation_id);
    compensation.desired = ProfileAvailability::Inactive;
    assert!(matches!(
        store.admit(&compensation, executor),
        Err(LifecycleError::Conflict)
    ));
    store.admit(&original, executor).unwrap();
    assert!(matches!(
        store.admit(&compensation, executor),
        Err(LifecycleError::Conflict)
    ));
    store
        .complete(&TransitionExecution {
            intent: original.clone(),
            executor,
            actual: ProfileAvailability::Active,
            outcome: TransitionOutcome::Applied,
        })
        .unwrap();
    let mut substituted = compensation.clone();
    substituted.target = ProfileId::new();
    assert!(matches!(
        store.admit(&substituted, executor),
        Err(LifecycleError::Conflict)
    ));
    assert!(matches!(
        store.admit(&compensation, executor).unwrap(),
        Admission::Fresh
    ));
}

#[test]
fn rejected_operation_cannot_authorize_compensation() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = open(&directory.path().join("operations.db"));
    let original = intent();
    let executor = DaemonId::new();
    store.admit(&original, executor).unwrap();
    store
        .complete(&TransitionExecution {
            intent: original.clone(),
            executor,
            actual: ProfileAvailability::Inactive,
            outcome: TransitionOutcome::Rejected,
        })
        .unwrap();
    let mut compensation = original.clone();
    compensation.operation_id = Uuid::new_v4();
    compensation.compensates = Some(original.operation_id);
    compensation.desired = ProfileAvailability::Inactive;
    assert!(matches!(
        store.admit(&compensation, executor),
        Err(LifecycleError::Conflict)
    ));
    assert_eq!(
        store.lookup(&compensation).unwrap(),
        TransitionStatus::Unknown
    );
}
