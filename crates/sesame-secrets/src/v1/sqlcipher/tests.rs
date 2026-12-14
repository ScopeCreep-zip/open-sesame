use rusqlite::{Connection, params};
use sesame_crypto::v1::{EncryptionKey, KeyContext, SecureBytes};
use sesame_types::v1::{Error, HkdfAlgorithm, Result, TrustProfileName};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::SqlCipherStore;
use crate::v1::compliance::compliance_tests;
use crate::v1::store::SecretsStore;

const HKDF: HkdfAlgorithm = HkdfAlgorithm::Blake3;

fn test_vault_key() -> SecureBytes {
    let key: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    SecureBytes::try_new(key).unwrap()
}

/// [`sesame_crypto::v1::derive_key`], on a host whose limit has room for a
/// test's keys.
fn derive_key(hkdf: HkdfAlgorithm, context: &KeyContext<'_>, ikm: &[u8]) -> SecureBytes {
    sesame_crypto::v1::derive_key(hkdf, context, ikm).unwrap()
}

fn open(db: &Path, key: &SecureBytes) -> Result<SqlCipherStore> {
    SqlCipherStore::open(db, key, HKDF)
}

fn open_test_store(dir: &Path) -> SqlCipherStore {
    open(&dir.join("test.db"), &test_vault_key()).unwrap()
}

fn vault_key(master_key: &SecureBytes, profile: &str) -> SecureBytes {
    let profile = TrustProfileName::try_from(profile).unwrap();
    derive_key(HKDF, &KeyContext::Vault(&profile), master_key.as_bytes())
}

/// Read the stored ciphertext of `key`.
fn stored(store: &SqlCipherStore, key: &str) -> Vec<u8> {
    store
        .conn
        .lock()
        .unwrap()
        .query_row(
            "SELECT value FROM secrets WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .unwrap()
}

/// Marks the re-run child and names its database directory: `SQLite`
/// initializes once per process, so the first open runs in a fresh
/// child.
const CHILD: &str = "PDS_SESAME_SECRETS_FIRST_OPEN_CHILD";

#[expect(
    clippy::disallowed_methods,
    reason = "PDS_SESAME_SECRETS_FIRST_OPEN_CHILD is this module's test marker"
)]
fn child_dir() -> Option<PathBuf> {
    std::env::var_os(CHILD).map(PathBuf::from)
}

/// Stores opened concurrently as a process's first `SQLite` use all set
/// their key: an open racing `SQLCipher`'s initialization had its
/// `PRAGMA key` refused ("PRAGMA key failed"), with nothing logged.
#[test]
fn concurrent_first_opens_all_set_their_key() {
    const THREADS: usize = 16;
    const RUNS: usize = 20;
    if let Some(dir) = child_dir() {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let openers: Vec<_> = (0..THREADS)
            .map(|i| {
                let barrier = std::sync::Arc::clone(&barrier);
                let db = dir.join(format!("{i}.db"));
                std::thread::spawn(move || {
                    barrier.wait();
                    open(&db, &test_vault_key()).map(drop)
                })
            })
            .collect();
        let refused = openers
            .into_iter()
            .filter_map(|opener| opener.join().expect("opener thread").err())
            .inspect(|e| eprintln!("refused: {e}"))
            .count();
        std::process::exit(i32::try_from(refused).unwrap_or(i32::MAX));
    }
    for run in 0..RUNS {
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "v1::sqlcipher::tests::concurrent_first_opens_all_set_their_key",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD, dir.path())
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "run {run}: refused opens of {THREADS} concurrent first opens: {status}"
        );
    }
}

#[tokio::test]
async fn entries_are_sealed_under_the_vaults_entry_key() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_vault_key();
    for hkdf in [HkdfAlgorithm::Blake3, HkdfAlgorithm::HkdfSha256] {
        let db = dir.path().join(format!("{hkdf:?}.db"));
        let store = SqlCipherStore::open(&db, &key, hkdf).unwrap();
        store.set("k", b"v").await.unwrap();
        let entry_key = derive_key(hkdf, &KeyContext::SqlCipherEntry, key.as_bytes());
        let expected = EncryptionKey::from_bytes(entry_key.as_bytes().try_into().unwrap());
        assert_eq!(
            expected.open_wire(&stored(&store, "k")).unwrap().as_bytes(),
            b"v"
        );
    }
}

#[tokio::test]
async fn a_vault_opens_only_under_the_hkdf_its_entries_were_sealed_with() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("hkdf.db");
    let key = test_vault_key();
    let store = SqlCipherStore::open(&db, &key, HkdfAlgorithm::Blake3).unwrap();
    store.set("k", b"v").await.unwrap();
    drop(store);
    let other = SqlCipherStore::open_existing(&db, &key, HkdfAlgorithm::HkdfSha256).unwrap();
    assert!(
        matches!(other.get("k").await, Err(Error::Io(_))),
        "an entry sealed under another derivation is not opened, and closes the vault"
    );
}

#[tokio::test]
async fn sqlcipher_passes_compliance() {
    let dir = tempfile::tempdir().unwrap();
    compliance_tests(&open_test_store(dir.path())).await;
}

#[tokio::test]
async fn db_file_contains_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path());

    let secret_value = b"THIS_IS_A_VERY_UNIQUE_SECRET_VALUE_12345";
    store.set("plaintext-check", secret_value).await.unwrap();

    // Force flush by dropping the store.
    drop(store);

    // Read raw DB bytes and verify no plaintext.
    let db_bytes = std::fs::read(dir.path().join("test.db")).unwrap();
    let db_str = String::from_utf8_lossy(&db_bytes);
    assert!(
        !db_str.contains("THIS_IS_A_VERY_UNIQUE_SECRET_VALUE_12345"),
        "plaintext secret found in encrypted DB file"
    );
    assert!(
        !db_str.contains("plaintext-check"),
        "plaintext key name found in encrypted DB file"
    );
}

#[tokio::test]
async fn different_vault_keys_cannot_access() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cross-key.db");

    let store1 = open(&db, &test_vault_key()).unwrap();
    store1.set("secret", b"hidden").await.unwrap();
    drop(store1);

    // Open with a different key — should fail to verify.
    let mut key2_bytes = [0u8; 32];
    key2_bytes[0] = 0xFF;
    let result = open(&db, &SecureBytes::try_from_slice(&key2_bytes).unwrap());
    assert!(result.is_err(), "different vault key should be rejected");
}

#[tokio::test]
async fn schema_migration_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("migrate.db");
    let key = test_vault_key();

    // Open twice — schema migration should not fail.
    let store1 = open(&db, &key).unwrap();
    store1.set("k", b"v").await.unwrap();
    drop(store1);

    let store2 = open(&db, &key).unwrap();
    let val = store2.get("k").await.unwrap();
    assert_eq!(val.as_bytes(), b"v");
}

// ===== Cross-Profile Vault Isolation =====

#[tokio::test]
async fn cross_profile_keys_are_independent() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cross-profile.db");

    let master_key = SecureBytes::try_new((0..32u8).map(|i| i.wrapping_mul(11)).collect()).unwrap();

    // Open vault with work key and store a secret
    let vault_key_work = vault_key(&master_key, "work");
    let store_work = open(&db_path, &vault_key_work).unwrap();
    store_work.set("api-key", b"secret-value").await.unwrap();
    drop(store_work);

    // Same master key, different profile: a distinct vault key.
    let vault_key_personal = vault_key(&master_key, "personal");
    assert_ne!(vault_key_work.as_bytes(), vault_key_personal.as_bytes());

    // Attempt to open the same vault DB with the personal key — must fail
    let result = open(&db_path, &vault_key_personal);
    assert!(
        result.is_err(),
        "opening vault encrypted with key A using key B must fail"
    );
}

#[tokio::test]
async fn cross_profile_secret_access_returns_error() {
    let dir = tempfile::tempdir().unwrap();

    let mut master_key = [0u8; 32];
    master_key[0] = 0x42;
    let master_key = SecureBytes::try_from_slice(&master_key).unwrap();

    // Vault A for "work" profile
    let store_a = open(
        &dir.path().join("vault-a.db"),
        &vault_key(&master_key, "work"),
    )
    .unwrap();
    store_a.set("shared-key", b"work-secret").await.unwrap();

    // Vault B for "personal" profile (separate DB file)
    let store_b = open(
        &dir.path().join("vault-b.db"),
        &vault_key(&master_key, "personal"),
    )
    .unwrap();

    // Attempt to read the same key name from vault B — must be NotFound
    let result = store_b.get("shared-key").await;
    assert!(
        matches!(result, Err(Error::NotFound(_))),
        "expected NotFound error, got: {result:?}"
    );
}

#[test]
fn vault_key_derivation_domain_separation() {
    let mut master_key = [0u8; 32];
    master_key[0] = 0xFF;
    let vault_key = vault_key(
        &SecureBytes::try_from_slice(&master_key).unwrap(),
        "test-profile",
    );
    let entry_key = derive_key(HKDF, &KeyContext::SqlCipherEntry, vault_key.as_bytes());
    assert_ne!(
        vault_key.as_bytes(),
        entry_key.as_bytes(),
        "vault key and entry key must differ via domain separation"
    );
}

// ===== Encrypted DB Contains No Plaintext Key Names =====

#[tokio::test]
async fn db_file_contains_no_key_names_in_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path());

    let key_names = [
        "very-unique-key-alpha",
        "very-unique-key-beta",
        "very-unique-key-gamma",
        "very-unique-key-delta",
        "very-unique-key-epsilon",
    ];

    for key in &key_names {
        store.set(key, b"secret-value").await.unwrap();
    }

    drop(store);

    let db_bytes = std::fs::read(dir.path().join("test.db")).unwrap();
    let db_str = String::from_utf8_lossy(&db_bytes);

    for key in &key_names {
        assert!(
            !db_str.contains(key),
            "encrypted DB must not contain plaintext key name: {key}"
        );
    }
}

// ===== Nonce Uniqueness =====

#[tokio::test]
async fn encrypt_same_value_produces_different_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(dir.path());

    let plaintext = b"deterministic-plaintext-value";
    let mut nonces = HashSet::new();

    for i in 0..100 {
        let key = format!("nonce-test-{i}");
        store.set(&key, plaintext).await.unwrap();
        let ciphertext = stored(&store, &key);

        assert!(
            ciphertext.len() >= 12,
            "ciphertext must include 12-byte nonce prefix"
        );

        let nonce: [u8; 12] = ciphertext[..12].try_into().unwrap();
        nonces.insert(nonce);
    }

    assert_eq!(
        nonces.len(),
        100,
        "all 100 nonces must be unique (random generation)"
    );
}

#[tokio::test]
async fn reopen_persists_data() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("persist.db");
    let key = test_vault_key();

    let store = open(&db, &key).unwrap();
    store.set("persist/key", b"survives-restart").await.unwrap();
    drop(store);

    let store = open(&db, &key).unwrap();
    let val = store.get("persist/key").await.unwrap();
    assert_eq!(val.as_bytes(), b"survives-restart");
}

#[tokio::test]
async fn a_closed_vault_stays_encrypted() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("closed.db");
    let key = test_vault_key();
    let store = open(&db, &key).unwrap();
    store.set("k", b"secret-payload").await.unwrap();
    drop(store);
    let conn = Connection::open(&db).unwrap();
    assert!(
        conn.execute_batch("SELECT count(*) FROM sqlite_master;")
            .is_err(),
        "a closed vault must not be readable without its key"
    );
}
