//! Explicit transaction finishing retains statement, commit, and rollback errors.

use rusqlite::Transaction;

use super::LifecycleError;

pub(super) enum Change<T> {
    Read(T),
    Write(T),
}

pub(super) fn finish<T>(
    transaction: Transaction<'_>,
    result: Result<Change<T>, LifecycleError>,
) -> Result<T, LifecycleError> {
    match result {
        Ok(Change::Read(value)) => {
            transaction.rollback()?;
            Ok(value)
        }
        Ok(Change::Write(value)) => {
            // Calling Transaction::commit consumes its owner on failure; its
            // destructor then discards rollback errors. Keep ownership until
            // both the commit result and any required rollback are checked.
            match transaction.execute_batch("COMMIT") {
                Ok(()) => Ok(value),
                Err(error) => rollback(transaction, LifecycleError::from(error)),
            }
        }
        Err(error) => rollback(transaction, error),
    }
}

fn rollback<T>(transaction: Transaction<'_>, primary: LifecycleError) -> Result<T, LifecycleError> {
    // SQLite may already have rolled back the transaction (RAISE(ROLLBACK),
    // SQLITE_FULL, or an I/O failure). Autocommit is the connection's native
    // transaction state, so do not manufacture a second rollback failure.
    if transaction.is_autocommit() {
        return Err(primary);
    }
    match transaction.rollback() {
        Ok(()) => Err(primary),
        Err(rollback) => Err(LifecycleError::Rollback {
            primary: Box::new(primary),
            rollback: rollback.into(),
        }),
    }
}
