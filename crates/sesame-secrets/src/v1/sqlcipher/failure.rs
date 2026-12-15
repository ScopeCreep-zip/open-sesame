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

/// Whether `error` leaves the vault unfit for another operation. An absent
/// key and a refused name say nothing of the storage. Neither does a value
/// protected memory had no room for (`Error::SecureMemory`): the entry was
/// read and opened, and the vault serves the next request.
pub(super) fn requires_recovery(error: &Error) -> bool {
    match error {
        Error::NotFound(_) | Error::Validation(_) | Error::SecureMemory(_) => false,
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
                native.extended_code.get() & 0xff,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A value protected memory refuses does not close the vault; a value
    /// that does not decrypt does.
    #[test]
    fn a_refusal_of_protected_memory_leaves_the_vault_open() {
        let refused = sesame_crypto::v1::SecureVec::try_with_capacity(0)
            .expect_err("no bytes is no allocation");
        assert!(!requires_recovery(&Error::SecureMemory(refused)));
        assert!(!requires_recovery(&Error::NotFound("secret key: k".into())));
        assert!(requires_recovery(&Error::Crypto(
            "decryption failed: tag verification error".into()
        )));
    }
}
