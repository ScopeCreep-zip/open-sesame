//! The store's operations: each is admitted by the async side and runs as
//! one statement on the blocking pool.

use rusqlite::{Error as DatabaseError, params};
use sesame_crypto::v1::SecureBytes;
use sesame_types::v1::{BoxFuture, Error, Result};
use std::io::Error as IoError;
use std::sync::MutexGuard;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use super::{Native, SqlCipherStore};
use crate::v1::store::{SecretsStore, not_found};

impl SecretsStore for SqlCipherStore {
    fn synchronize(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.worker.lock().await.synchronize().await })
    }

    fn get(&self, key: &str) -> BoxFuture<'_, Result<SecureBytes>> {
        let key = key.to_owned();
        Box::pin(async move { self.run(move |native| native.get(&key)).await })
    }

    fn set(&self, key: &str, value: &[u8]) -> BoxFuture<'_, Result<()>> {
        let key = key.to_owned();
        let value = Zeroizing::new(value.to_vec());
        Box::pin(async move { self.run(move |native| native.set(&key, value)).await })
    }

    fn delete(&self, key: &str) -> BoxFuture<'_, Result<()>> {
        let key = key.to_owned();
        Box::pin(async move { self.run(move |native| native.delete(&key)).await })
    }

    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move { self.run(|native| native.list_keys()).await })
    }
}

impl Native {
    /// The connection, for one statement. A poisoned lock is an error: a
    /// statement panicked while it held the connection.
    fn connection(&self) -> Result<MutexGuard<'_, rusqlite::Connection>> {
        self.conn
            .lock()
            .map_err(|_| Error::Secrets("vault connection poisoned".into()))
    }

    fn get(&self, key: &str) -> Result<SecureBytes> {
        let ciphertext: Vec<u8> = self
            .connection()?
            .query_row("SELECT value FROM secrets WHERE key=?1", [key], |row| {
                row.get(0)
            })
            .map_err(|error| match error {
                DatabaseError::QueryReturnedNoRows => not_found(key),
                error => database_error(error),
            })?;
        self.entry_key.open_wire(&ciphertext)
    }

    fn set(&self, key: &str, value: Zeroizing<Vec<u8>>) -> Result<()> {
        let ciphertext = self.entry_key.seal_wire(&value);
        drop(value);
        let ciphertext = ciphertext?;
        let now = now_secs()?;
        self.connection()?
            .execute(
                "INSERT INTO secrets (key,value,created_at,updated_at) VALUES (?1,?2,?3,?3)
                 ON CONFLICT(key) DO UPDATE SET value=?2,updated_at=?3",
                params![key, ciphertext, now],
            )
            .map_err(database_error)?;
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<()> {
        let changed = self
            .connection()?
            .execute("DELETE FROM secrets WHERE key=?1", [key])
            .map_err(database_error)?;
        if changed == 0 {
            Err(not_found(key))
        } else {
            Ok(())
        }
    }

    fn list_keys(&self) -> Result<Vec<String>> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT key FROM secrets ORDER BY key")
            .map_err(database_error)?;
        statement
            .query_map([], |row| row.get(0))
            .map_err(database_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(database_error)
    }
}

/// Current Unix timestamp in seconds, recorded as the entry's creation and
/// update time.
///
/// # Errors
///
/// A system clock before the Unix epoch or beyond `i64` seconds.
fn now_secs() -> Result<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::Secrets(format!("system clock is before the Unix epoch: {e}")))?
        .as_secs();
    i64::try_from(secs)
        .map_err(|_| Error::Secrets(format!("system clock {secs}s exceeds the i64 range")))
}

/// A statement's `SQLite` error, kept as the error's source.
fn database_error(error: DatabaseError) -> Error {
    Error::Io(IoError::other(error))
}
