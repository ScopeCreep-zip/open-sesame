//! `SecretsStore` trait — dyn-compatible async secret CRUD over encrypted
//! storage.
//!
//! Implementations wrap `SQLCipher` databases keyed with per-profile vault
//! keys. The store operates on an already-derived vault key provided at
//! construction time.

use sesame_crypto::v1::SecureBytes;
use sesame_types::v1::BoxFuture;

/// Encrypted secret storage backend.
///
/// Each implementation manages a single profile's encrypted vault.
/// Cross-profile isolation is enforced cryptographically: each profile
/// gets a different vault key, so one profile's key cannot decrypt
/// another's data.
///
/// Methods return a [`BoxFuture`] for dyn-compatibility.
pub trait SecretsStore: Send + Sync {
    /// Join work admitted earlier and report a failure the store retains.
    /// A cache calls this before it serves a value it holds; a closed store
    /// answers with an error.
    fn synchronize(&self) -> BoxFuture<'_, sesame_types::v1::Result<()>>;

    /// Retrieve a secret by key. Returns error if key does not exist.
    fn get(&self, key: &str) -> BoxFuture<'_, sesame_types::v1::Result<SecureBytes>>;

    /// Store a secret. Overwrites if key already exists.
    fn set(&self, key: &str, value: &[u8]) -> BoxFuture<'_, sesame_types::v1::Result<()>>;

    /// Delete a secret by key. Returns error if key does not exist.
    fn delete(&self, key: &str) -> BoxFuture<'_, sesame_types::v1::Result<()>>;

    /// List all keys in this store. Values are NOT returned (no bulk decryption).
    fn list_keys(&self) -> BoxFuture<'_, sesame_types::v1::Result<Vec<String>>>;
}

/// The not-found error of `key`, shared by every store.
pub(crate) fn not_found(key: &str) -> sesame_types::v1::Error {
    sesame_types::v1::Error::NotFound(format!("secret key: {key}"))
}

/// In-memory store: the compliance suite's reference implementation.
/// Values are `SecureBytes` (mlock'd, zeroize-on-drop).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryStore {
    data: tokio::sync::RwLock<std::collections::HashMap<String, SecureBytes>>,
}

#[cfg(test)]
impl SecretsStore for InMemoryStore {
    fn synchronize(&self) -> BoxFuture<'_, sesame_types::v1::Result<()>> {
        // The write lock is granted after every earlier read and mutation;
        // the store runs no work of its own.
        Box::pin(async move {
            drop(self.data.write().await);
            Ok(())
        })
    }

    fn get(&self, key: &str) -> BoxFuture<'_, sesame_types::v1::Result<SecureBytes>> {
        let key = key.to_owned();
        Box::pin(async move {
            self.data
                .read()
                .await
                .get(&key)
                .cloned()
                .ok_or_else(|| not_found(&key))
        })
    }

    fn set(&self, key: &str, value: &[u8]) -> BoxFuture<'_, sesame_types::v1::Result<()>> {
        let key = key.to_owned();
        let value = SecureBytes::from_slice(value);
        Box::pin(async move {
            self.data.write().await.insert(key, value);
            Ok(())
        })
    }

    fn delete(&self, key: &str) -> BoxFuture<'_, sesame_types::v1::Result<()>> {
        let key = key.to_owned();
        Box::pin(async move {
            self.data
                .write()
                .await
                .remove(&key)
                .map(drop)
                .ok_or_else(|| not_found(&key))
        })
    }

    fn list_keys(&self) -> BoxFuture<'_, sesame_types::v1::Result<Vec<String>>> {
        Box::pin(async move { Ok(self.data.read().await.keys().cloned().collect()) })
    }
}
