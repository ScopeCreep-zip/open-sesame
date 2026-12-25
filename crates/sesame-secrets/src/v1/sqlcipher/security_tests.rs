use rusqlite::Connection;
use rusqlite::Error as DatabaseError;
#[cfg(unix)]
use rusqlite::ffi;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use sesame_crypto::v1::SecureBytes;
use sesame_types::v1::{HkdfAlgorithm, Result};
use std::error::Error as StdError;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;

use super::{SqlCipherStore, configuration};

fn open(database: &Path, key: &SecureBytes) -> Result<SqlCipherStore> {
    SqlCipherStore::open(database, key, HkdfAlgorithm::Blake3)
}

fn open_existing(database: &Path, key: &SecureBytes) -> Result<SqlCipherStore> {
    SqlCipherStore::open_existing(database, key, HkdfAlgorithm::Blake3)
}

#[test]
fn creation_and_existing_verification_return_fully_synchronized_connections() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("vault.db");
    let key = SecureBytes::try_from_slice(&[0x41; 32]).unwrap();
    for existing in [false, true] {
        let store = if existing {
            open_existing(&database, &key)
        } else {
            open(&database, &key)
        }
        .unwrap();
        let connection = store.conn.lock().unwrap();
        let synchronization: i64 = connection
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronization, 2);
        configuration::secure(&connection).unwrap();
    }
}

#[test]
fn cipher_capability_inspection_failure_is_propagated() {
    let mut connection = Connection::open_in_memory().unwrap();
    connection.authorizer(Some(deny_cipher_version)).unwrap();
    let error = configuration::secure(&connection).unwrap_err();
    assert_eq!(error.category(), sesame_types::v1::ErrorClass::Io);
    assert_eq!(
        native_source(&error)
            .sqlite_error()
            .unwrap()
            .extended_code
            .get(),
        rusqlite::ffi::SQLITE_AUTH
    );
}

fn deny_cipher_version(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Pragma {
            pragma_name: "cipher_version",
            ..
        } => Authorization::Deny,
        _ => Authorization::Allow,
    }
}

fn native_source<'a>(error: &'a (dyn StdError + 'static)) -> &'a DatabaseError {
    let mut source = error;
    loop {
        if let Some(database) = source.downcast_ref::<DatabaseError>() {
            return database;
        }
        source = source
            .source()
            .expect("native SQLCipher error source was flattened");
    }
}

#[cfg(unix)]
#[test]
fn vault_open_rejects_symlink_without_mutating_target_and_retains_native_code() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("original.db");
    let alias = directory.path().join("alias.db");
    let key = SecureBytes::try_from_slice(&[0x52; 32]).unwrap();
    drop(open(&database, &key).unwrap());
    let original = std::fs::read(&database).unwrap();
    symlink(&database, &alias).unwrap();
    for existing in [false, true] {
        let error = if existing {
            open_existing(&alias, &key)
        } else {
            open(&alias, &key)
        }
        .unwrap_err();
        assert_eq!(
            native_source(&error)
                .sqlite_error()
                .unwrap()
                .extended_code
                .get(),
            ffi::SQLITE_CANTOPEN_SYMLINK
        );
        assert_eq!(std::fs::read(&database).unwrap(), original);
        assert_eq!(std::fs::read_link(&alias).unwrap(), database);
    }
}

#[test]
fn existing_verification_keeps_original_sqlcipher_failure_in_source_chain() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("wrong-key.db");
    drop(
        open(
            &database,
            &SecureBytes::try_from_slice(&[0x53; 32]).unwrap(),
        )
        .unwrap(),
    );
    let original = std::fs::read(&database).unwrap();
    let error = open_existing(
        &database,
        &SecureBytes::try_from_slice(&[0x54; 32]).unwrap(),
    )
    .unwrap_err();
    assert!(native_source(&error).sqlite_error().is_some());
    assert_eq!(std::fs::read(&database).unwrap(), original);
}
