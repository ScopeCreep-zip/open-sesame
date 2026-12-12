//! Native codes determine whether a vault can safely accept another operation.

use rusqlite::{Error as DatabaseError, ffi};
use sesame_types::v1::Error;
use std::io::Error as IoError;
use thiserror::Error as ThisError;

#[derive(Debug, ThisError)]
#[error("{operation}: {source}")]
struct NativeFailure {
    operation: &'static str,
    #[source]
    source: DatabaseError,
}

pub(super) fn native_error(operation: &'static str, source: DatabaseError) -> Error {
    Error::Io(IoError::other(NativeFailure { operation, source }))
}

pub(super) fn requires_recovery(error: &Error) -> bool {
    match error {
        Error::NotFound(_) | Error::Validation(_) => false,
        Error::Io(source) => {
            let Some(database) = source.get_ref().and_then(|source| {
                source.downcast_ref::<DatabaseError>().or_else(|| {
                    source
                        .downcast_ref::<NativeFailure>()
                        .map(|failure| &failure.source)
                })
            }) else {
                return true;
            };
            let Some(native) = database.sqlite_error() else {
                // Conversion/schema/statement contract failures are not absence
                // and cannot establish a healthy encrypted storage contract.
                return true;
            };
            !matches!(
                native.extended_code & 0xff,
                ffi::SQLITE_BUSY
                    | ffi::SQLITE_LOCKED
                    | ffi::SQLITE_CONSTRAINT
                    | ffi::SQLITE_ABORT
                    | ffi::SQLITE_INTERRUPT
                    | ffi::SQLITE_AUTH
                    | ffi::SQLITE_PERM
                    | ffi::SQLITE_READONLY
                    | ffi::SQLITE_TOOBIG
            )
        }
        _ => true,
    }
}
