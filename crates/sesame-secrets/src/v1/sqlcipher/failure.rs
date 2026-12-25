//! Native codes determine whether a vault can safely accept another operation.

use rusqlite::{Error as DatabaseError, ffi};
use sesame_types::v1::Error;
use std::io::Error as IoError;
use thiserror::Error as ThisError;

#[derive(ThisError)]
#[error("{operation}")]
struct NativeFailure {
    operation: &'static str,
    #[source]
    source: DatabaseError,
}

impl std::fmt::Debug for NativeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.operation)
    }
}

pub(super) fn native_error(operation: &'static str, source: DatabaseError) -> Error {
    Error::Io(IoError::other(NativeFailure { operation, source }))
}

fn database_error(source: &IoError) -> Option<&DatabaseError> {
    let inner = source.get_ref()?;
    inner.downcast_ref::<DatabaseError>().or_else(|| {
        inner
            .downcast_ref::<NativeFailure>()
            .map(|failure| &failure.source)
    })
}

impl super::SqlCipherStore {
    /// Whether the encrypted database was unreadable under the submitted key.
    /// `SQLITE_NOTADB` cannot distinguish a damaged header from a key mismatch.
    /// Open, lock, memory and schema failures provide no evidence against a key.
    #[must_use]
    pub fn key_rejected(error: &Error) -> bool {
        matches!(error, Error::Io(source) if database_error(source)
            .and_then(DatabaseError::sqlite_error)
            .is_some_and(|native| native.extended_code.get() & 0xff == ffi::SQLITE_NOTADB))
    }
}

/// Whether `error` leaves the vault unfit for another operation. An absent
/// key and a refused name say nothing of the storage. Neither does a value
/// protected memory had no room for (`Error::SecureMemory`): the entry was
/// read and opened, and the vault serves the next request.
pub(super) fn requires_recovery(error: &Error) -> bool {
    match error {
        Error::NotFound(_) | Error::Validation(_) => false,
        error if error.is_memory_refusal() => false,
        Error::Io(source) => {
            let Some(database) = database_error(source) else {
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
        assert!(!requires_recovery(&Error::GuardedLength));
        assert!(!requires_recovery(&Error::GuardedAllocation(
            Vec::<u8>::new().try_reserve(usize::MAX).unwrap_err()
        )));
        assert!(!requires_recovery(&Error::NotFound("secret key: k".into())));
        assert!(requires_recovery(&Error::Crypto(
            "decryption failed: tag verification error".into()
        )));
    }
}
