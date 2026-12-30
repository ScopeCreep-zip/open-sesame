use sesame_types::v1::exact::driver::{Governance, Stopped};
use std::cell::Cell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::future::pending;
use std::sync::Arc;

use rusqlite::{Connection, ffi};
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionId, TransitionIntent,
    TransitionOutcome, TransitionStatus, TrustProfileName,
};

thread_local! {
    /// The write this thread's connection last asked the authorizer for.
    static WRITE: Cell<Option<c_int>> = const { Cell::new(None) };
}

/// An `SQLite` authorizer that refuses `ROLLBACK`, permits everything else and
/// notes each write in [`WRITE`].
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
    if [ffi::SQLITE_INSERT, ffi::SQLITE_UPDATE].contains(&action) {
        WRITE.set(Some(action));
    }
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
    match (expected_primary.as_ref(), primary.as_ref()) {
        (LifecycleError::Database(expected), LifecycleError::Database(actual)) => {
            assert!(Arc::ptr_eq(expected, actual));
        }
        (LifecycleError::Stopped(expected), LifecycleError::Stopped(actual)) => {
            assert_eq!(expected, actual);
        }
        _ => panic!("retained primary failure changed type"),
    }
}

async fn assert_admission_closed(
    store: &mut LifecycleStore,
    intent: &TransitionIntent,
    expected: &LifecycleError,
) {
    assert_same_failure(expected, store.lookup(intent, pending()).await.unwrap_err());
    assert_same_failure(expected, store.check_health().unwrap_err());
    let mut next = intent.clone();
    next.operation_id = TransitionId::generate();
    next.profile = TrustProfileName::try_from("other").unwrap();
    let Err(error) = store.admit(&next, DaemonId::new(), pending()).await else {
        panic!("failed writer admitted another profile");
    };
    assert_same_failure(expected, error);
}

fn refuse_rollback(connection: &Connection, mutation: Option<&str>) {
    if let Some(mutation) = mutation {
        connection
            .execute_batch(&format!(
                "CREATE TRIGGER reject_write BEFORE {mutation} ON lifecycle_operations
             BEGIN SELECT RAISE(ABORT, 'injected statement failure'); END;"
            ))
            .unwrap();
    }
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
}

#[tokio::test]
async fn statement_or_deadline_and_rollback_failures_survive_poisoning_and_reopen() {
    let owner = Arc::new(Governance::start());
    for (completing, expire) in [(false, false), (true, false), (false, true), (true, true)] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("operations.db");
        drop(LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap());
        let connection = Connection::open(&database).unwrap();
        let (mutation, write) = if completing {
            ("UPDATE", ffi::SQLITE_UPDATE)
        } else {
            ("INSERT", ffi::SQLITE_INSERT)
        };
        WRITE.set(None);
        refuse_rollback(&connection, (!expire).then_some(mutation));
        let mut store = LifecycleStore::new(&owner, connection).unwrap();
        store.check_health().unwrap();
        let intent = TransitionIntent {
            operation_id: TransitionId::generate(),
            target: ProfileId::new(),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        let executor = DaemonId::new();
        let stop = std::future::poll_fn(|_| {
            // Between the write and its commit, however many turns the
            // record's encoding took before the transaction opened.
            if expire && WRITE.get() == Some(write) {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        });
        let error = if completing {
            assert!(matches!(
                store.admit(&intent, executor, pending()).await.unwrap(),
                Admission::Fresh
            ));
            store
                .complete(
                    &TransitionExecution {
                        intent: intent.clone(),
                        executor,
                        actual: ProfileAvailability::Active,
                        outcome: TransitionOutcome::Applied,
                    },
                    stop,
                )
                .await
                .unwrap_err()
        } else {
            match store.admit(&intent, executor, stop).await {
                Err(error) => error,
                Ok(_) => panic!("injected admission failure was hidden"),
            }
        };
        assert_admission_closed(&mut store, &intent, &error).await;
        assert!(!format!("{error} {error:?}").contains("injected statement failure"));
        let LifecycleError::Rollback { primary, rollback } = error else {
            panic!("both failure boundaries must remain typed");
        };
        if expire {
            assert!(matches!(
                *primary,
                LifecycleError::Stopped(Stopped::Deadline)
            ));
        } else {
            assert!(matches!(*primary, LifecycleError::Database(error)
                if error.sqlite_error().unwrap().extended_code.get() & 0xff == ffi::SQLITE_CONSTRAINT));
        }
        assert_eq!(
            rollback.sqlite_error().unwrap().extended_code.get(),
            ffi::SQLITE_AUTH
        );
        drop(store);
        let recovered = LifecycleStore::new(&owner, Connection::open(&database).unwrap()).unwrap();
        recovered.check_health().unwrap();
        let expected = if completing {
            TransitionStatus::Interrupted {
                intent: intent.clone(),
                executor,
            }
        } else {
            TransitionStatus::Unknown
        };
        assert_eq!(
            recovered.lookup(&intent, pending()).await.unwrap(),
            expected
        );
    }
}
