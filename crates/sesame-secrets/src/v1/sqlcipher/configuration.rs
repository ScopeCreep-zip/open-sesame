//! Require native cipher support and explicit memory/durability settings.

use super::failure::native_error;
use rusqlite::{Connection, types::ValueRef};
use sesame_types::v1::{Error, Result};

pub(super) fn secure(connection: &Connection) -> Result<()> {
    // SQLite silently accepts unknown PRAGMAs. A successful key/configuration
    // statement alone cannot establish that the linked library encrypts pages.
    let version: String = connection
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .map_err(|source| native_error("SQLCipher support verification failed", source))?;
    if version.trim().is_empty() {
        return Err(Error::Secrets(
            "SQLCipher support returned an empty version".into(),
        ));
    }
    connection
        .execute_batch(
            "PRAGMA cipher_memory_security = ON;
         PRAGMA synchronous = FULL;",
        )
        .map_err(|source| {
            native_error("vault security configuration verification failed", source)
        })?;
    let secured = connection
        .query_row("PRAGMA cipher_memory_security", [], |row| {
            // SQLCipher versions expose this flag as either text or an integer.
            Ok(matches!(
                row.get_ref(0)?,
                ValueRef::Integer(1) | ValueRef::Text(b"1")
            ))
        })
        .map_err(|source| native_error("SQLCipher memory-security verification failed", source))?;
    let synchronization: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .map_err(|source| native_error("vault synchronization verification failed", source))?;
    if !secured || synchronization != 2 {
        return Err(Error::Secrets(
            "vault memory security or full synchronization was not enabled".into(),
        ));
    }
    Ok(())
}
