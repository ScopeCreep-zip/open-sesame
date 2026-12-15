use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::Arc;

use rusqlite::{Connection, ffi};
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionIntent,
    TransitionOutcome, TransitionStatus, TrustProfileName,
};
use uuid::Uuid;

/// An `SQLite` authorizer that refuses `ROLLBACK` and permits everything else.
#[expect(
    unsafe_code,
    reason = "the C callback this test installs with sqlite3_set_authorizer"
)]
unsafe extern "C" fn deny_rollback(
    _: *mut c_void,
    action: c_int,
    operation: *const c_char,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
) -> c_int {
    if action == ffi::SQLITE_TRANSACTION && !operation.is_null()
        // SAFETY: for SQLITE_TRANSACTION, SQLite passes a NUL-terminated
        // operation name that is valid for the duration of the callback.
        && unsafe { CStr::from_ptr(operation) }.to_bytes() == b"ROLLBACK"
    {
        ffi::SQLITE_DENY
    } else {
        ffi::SQLITE_OK
    }
}

fn assert_same_failure(expected: &LifecycleError, actual: LifecycleError) {
    let (
        LifecycleError::Rollback {
            primary: expected_primary,
            rollback: expected_rollback,
        },
        LifecycleError::Rollback { primary, rollback },
    ) = (expected, actual)
    else {
        panic!("retained failure lost native statement or rollback evidence");
    };
    assert!(Arc::ptr_eq(expected_rollback, &rollback));
    let (LifecycleError::Database(expected), LifecycleError::Database(actual)) =
        (expected_primary.as_ref(), primary.as_ref())
    else {
        panic!("retained primary failure changed type");
    };
    assert!(Arc::ptr_eq(expected, actual));
}

fn assert_admission_closed(
    store: &mut LifecycleStore,
    intent: &TransitionIntent,
    expected: &LifecycleError,
) {
    assert_same_failure(expected, store.lookup(intent).unwrap_err());
    assert_same_failure(expected, store.check_health().unwrap_err());
    let mut next = intent.clone();
    next.operation_id = Uuid::new_v4();
    next.profile = TrustProfileName::try_from("other").unwrap();
    let Err(error) = store.admit(&next, DaemonId::new()) else {
        panic!("failed writer admitted another profile");
    };
    assert_same_failure(expected, error);
}

#[test]
fn statement_and_rollback_failures_survive_poisoning_and_reopen() {
    for completing in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("operations.db");
        drop(LifecycleStore::new(Connection::open(&database).unwrap()).unwrap());
        let connection = Connection::open(&database).unwrap();
        let mutation = if completing { "UPDATE" } else { "INSERT" };
        connection
            .execute_batch(&format!(
                "CREATE TRIGGER reject_write BEFORE {mutation} ON lifecycle_operations
             BEGIN SELECT RAISE(ABORT, 'injected statement failure'); END;"
            ))
            .unwrap();
        // SAFETY: `connection` is open and owned by this thread; the callback
        // is a `fn` with no state and its user-data pointer is null, so
        // nothing it reaches outlives the connection it stays installed on.
        #[expect(
            unsafe_code,
            reason = "sqlite3_set_authorizer is the FFI call that installs the callback"
        )]
        let installed = unsafe {
            ffi::sqlite3_set_authorizer(
                connection.handle(),
                Some(deny_rollback),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(installed, ffi::SQLITE_OK);
        let mut store = LifecycleStore::new(connection).unwrap();
        store.check_health().unwrap();
        let intent = TransitionIntent {
            operation_id: Uuid::new_v4(),
            target: ProfileId::from_uuid(Uuid::new_v4()),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        let executor = DaemonId::new();
        let error = if completing {
            assert!(matches!(
                store.admit(&intent, executor).unwrap(),
                Admission::Fresh
            ));
            store
                .complete(&TransitionExecution {
                    intent: intent.clone(),
                    executor,
                    actual: ProfileAvailability::Active,
                    outcome: TransitionOutcome::Applied,
                })
                .unwrap_err()
        } else {
            match store.admit(&intent, executor) {
                Err(error) => error,
                Ok(_) => panic!("injected admission failure was hidden"),
            }
        };
        assert_admission_closed(&mut store, &intent, &error);
        let LifecycleError::Rollback { primary, rollback } = error else {
            panic!("both failure boundaries must remain typed");
        };
        assert!(matches!(*primary, LifecycleError::Database(error)
            if error.sqlite_error().unwrap().extended_code.get() & 0xff == ffi::SQLITE_CONSTRAINT));
        assert_eq!(
            rollback.sqlite_error().unwrap().extended_code.get(),
            ffi::SQLITE_AUTH
        );
        drop(store);
        let recovered = LifecycleStore::new(Connection::open(&database).unwrap()).unwrap();
        recovered.check_health().unwrap();
        let expected = if completing {
            TransitionStatus::Interrupted {
                intent: intent.clone(),
                executor,
            }
        } else {
            TransitionStatus::Unknown
        };
        assert_eq!(recovered.lookup(&intent).unwrap(), expected);
    }
}
