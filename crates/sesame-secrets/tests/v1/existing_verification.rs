use sesame_crypto::v1::SecureBytes;
use sesame_secrets::v1::{SecretsStore, SqlCipherStore};
use sesame_types::v1::{Error, HkdfAlgorithm, Result};
use std::path::Path;

fn open(database: &Path, key: &SecureBytes) -> Result<SqlCipherStore> {
    SqlCipherStore::open(database, key, HkdfAlgorithm::Blake3)
}

fn open_existing(database: &Path, key: &SecureBytes) -> Result<SqlCipherStore> {
    SqlCipherStore::open_existing(database, key, HkdfAlgorithm::Blake3)
}

#[test]
fn invalid_key_length_is_rejected_before_database_creation() {
    let directory = tempfile::tempdir().unwrap();
    for length in [0, 16, 31, 33, 64] {
        let database = directory.path().join(format!("invalid-{length}.db"));
        let key = SecureBytes::try_from_slice(&vec![0x41; length]).unwrap();
        assert!(matches!(open(&database, &key), Err(Error::Crypto(_))));
        assert!(!database.exists());
        assert!(matches!(
            open_existing(&database, &key),
            Err(Error::Crypto(_))
        ));
        assert!(!database.exists());
    }
}

#[tokio::test]
async fn rejected_existing_key_preserves_database_and_retained_secret() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("existing.db");
    let key = SecureBytes::try_from_slice(&[0x41; 32]).unwrap();
    let store = open(&database, &key).unwrap();
    store.set("retained", b"original").await.unwrap();
    drop(store);
    let before = std::fs::read(&database).unwrap();
    let wrong = SecureBytes::try_from_slice(&[0x42; 32]).unwrap();
    let error = open_existing(&database, &wrong).unwrap_err();
    assert!(SqlCipherStore::key_rejected(&error));
    assert_eq!(error.category(), sesame_types::v1::ErrorClass::Io);
    assert!(
        std::fs::read(&database).unwrap() == before,
        "verification changed the database"
    );
    let store = open_existing(&database, &key).unwrap();
    assert!(
        store.get("retained").await.unwrap().as_bytes() == b"original",
        "retained value changed"
    );
}

#[test]
fn verification_cannot_create_a_missing_database_or_initialize_an_empty_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("existing.db");
    let key = SecureBytes::try_from_slice(&[0x41; 32]).unwrap();
    let missing = open_existing(&database, &key).unwrap_err();
    assert!(!SqlCipherStore::key_rejected(&missing));
    assert!(!database.exists());
    std::fs::write(&database, []).unwrap();
    let error = open_existing(&database, &key).unwrap_err();
    assert!(!SqlCipherStore::key_rejected(&error));
    assert_eq!(error.category(), sesame_types::v1::ErrorClass::Io);
    assert_eq!(std::fs::metadata(&database).unwrap().len(), 0);
}

#[tokio::test]
async fn verified_existing_store_remains_usable_without_migrating_on_verification() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("existing.db");
    let key = SecureBytes::try_from_slice(&[0x41; 32]).unwrap();
    let store = open(&database, &key).unwrap();
    store.set("retained", b"original").await.unwrap();
    drop(store);
    let before = std::fs::read(&database).unwrap();
    let store = open_existing(&database, &key).unwrap();
    assert!(
        store.get("retained").await.unwrap().as_bytes() == b"original",
        "retained value changed"
    );
    drop(store);
    assert!(
        std::fs::read(&database).unwrap() == before,
        "verification changed the database"
    );
    let store = open_existing(&database, &key).unwrap();
    store.set("retained", b"authorized update").await.unwrap();
    assert!(
        store.get("retained").await.unwrap().as_bytes() == b"authorized update",
        "updated value differs"
    );
}
