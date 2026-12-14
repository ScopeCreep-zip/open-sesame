//! JIT (Just-In-Time) secret delivery with TTL cache.
//!
//! Wraps a `SecretsStore` with a time-limited in-memory cache.
//! Cache entries are `SecureBytes` (never swapped, zeroize-on-drop).
//! Flush zeroes all cached secrets — called on profile deactivation.
//!
//! The cache serves nothing the store would not: every resolution first
//! asks the store to [`synchronize`](SecretsStore::synchronize), and a store
//! that is closed or holds a failure empties the cache.

use sesame_crypto::v1::SecureBytes;
use sesame_types::v1::BoxFuture;

use super::store::SecretsStore;
use std::collections::HashMap;
use std::time::{Duration, Instant};

struct CachedSecret {
    value: SecureBytes,
    fetched_at: Instant,
}

/// TTL-cached wrapper around any `SecretsStore`.
///
/// Secrets are fetched from the underlying store on first access or after
/// TTL expiry. The cache holds `SecureBytes` clones — both the cache entry
/// and the returned value independently zeroize on drop.
pub struct JitDelivery<S: SecretsStore> {
    store: S,
    cache: tokio::sync::RwLock<HashMap<String, CachedSecret>>,
    ttl: Duration,
}

impl<S: SecretsStore> JitDelivery<S> {
    /// Cache `store`'s secrets for `ttl` after each fetch.
    #[must_use]
    pub fn new(store: S, ttl: Duration) -> Self {
        Self {
            store,
            cache: tokio::sync::RwLock::new(HashMap::new()),
            ttl,
        }
    }

    /// Resolve a secret by key, using cache if valid.
    ///
    /// The cache lock is held from the store's synchronization to the
    /// insertion of a fetched value, so a flush or a mutation neither
    /// interleaves with the fetch nor is followed by a stale insertion.
    pub fn resolve<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, sesame_types::v1::Result<SecureBytes>> {
        Box::pin(async move {
            let mut cache = self.cache.write().await;
            if let Err(error) = self.store.synchronize().await {
                cache.clear();
                return Err(error);
            }
            if let Some(cached) = cache.get(key)
                && cached.fetched_at.elapsed() < self.ttl
            {
                return Ok(cached.value.try_clone()?);
            }
            // An expired value leaves the cache before the fetch is awaited:
            // a fetch that fails or is cancelled leaves nothing behind.
            cache.remove(key);
            let value = self.store.get(key).await?;
            // The value is served whether or not protected memory has room
            // for the cache's copy: without one, the next resolution asks
            // the store again.
            match value.try_clone() {
                Ok(copy) => {
                    cache.insert(
                        key.to_owned(),
                        CachedSecret {
                            value: copy,
                            fetched_at: Instant::now(),
                        },
                    );
                }
                Err(refused) => {
                    tracing::warn!(error = %refused, "a fetched secret is not cached");
                }
            }
            Ok(value)
        })
    }

    /// Store a secret through the cache: the cache is emptied before the
    /// store is asked, so a write that is cancelled after the store took it
    /// leaves no earlier value to serve.
    ///
    /// # Errors
    ///
    /// The store's [`SecretsStore::set`] errors.
    pub async fn set(&self, key: &str, value: &[u8]) -> sesame_types::v1::Result<()> {
        let mut cache = self.cache.write().await;
        cache.clear();
        self.store.set(key, value).await
    }

    /// Delete a secret through the cache, as [`set`](Self::set) stores one.
    ///
    /// # Errors
    ///
    /// The store's [`SecretsStore::delete`] errors.
    pub async fn delete(&self, key: &str) -> sesame_types::v1::Result<()> {
        let mut cache = self.cache.write().await;
        cache.clear();
        self.store.delete(key).await
    }

    /// Flush all cached secrets. `SecureBytes` are zeroed on drop.
    /// Called on profile deactivation (ADR-SEC-002).
    pub async fn flush(&self) {
        let mut cache = self.cache.write().await;
        cache.clear();
    }

    /// Access the underlying store directly (bypassing cache).
    pub fn store(&self) -> &S {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::SqlCipherStore;
    use crate::v1::store::InMemoryStore;
    use sesame_types::v1::{Error, HkdfAlgorithm};

    #[tokio::test]
    async fn resolve_caches_value() {
        let store = InMemoryStore::default();
        store.set("key1", b"secret").await.unwrap();

        let jit = JitDelivery::new(store, Duration::from_mins(1));
        let v1 = jit.resolve("key1").await.unwrap();
        assert_eq!(v1.as_bytes(), b"secret");

        // Modify underlying store — cache should still return old value
        jit.store().set("key1", b"modified").await.unwrap();
        let v2 = jit.resolve("key1").await.unwrap();
        assert_eq!(v2.as_bytes(), b"secret"); // cached
    }

    #[tokio::test]
    async fn flush_clears_cache() {
        let store = InMemoryStore::default();
        store.set("key1", b"secret").await.unwrap();

        let jit = JitDelivery::new(store, Duration::from_mins(1));
        let _ = jit.resolve("key1").await.unwrap();

        // Modify underlying, then flush
        jit.store().set("key1", b"rotated").await.unwrap();
        jit.flush().await;

        let val = jit.resolve("key1").await.unwrap();
        assert_eq!(val.as_bytes(), b"rotated"); // fresh fetch after flush
    }

    #[tokio::test]
    async fn ttl_expiry_refetches() {
        let store = InMemoryStore::default();
        store.set("key1", b"v1").await.unwrap();

        let jit = JitDelivery::new(store, Duration::from_millis(1));
        let _ = jit.resolve("key1").await.unwrap();

        // Wait for TTL expiry
        tokio::time::sleep(Duration::from_millis(10)).await;

        jit.store().set("key1", b"v2").await.unwrap();
        let val = jit.resolve("key1").await.unwrap();
        assert_eq!(val.as_bytes(), b"v2"); // refetched after TTL
    }

    #[tokio::test]
    async fn a_closed_store_empties_the_cache_and_serves_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let store = SqlCipherStore::open(
            &directory.path().join("cache.db"),
            &SecureBytes::try_from_slice(&[0x65; 32]).unwrap(),
            HkdfAlgorithm::Blake3,
        )
        .unwrap();
        let jit = JitDelivery::new(store, Duration::from_mins(1));
        for key in ["first", "second"] {
            jit.set(key, b"protected").await.unwrap();
        }
        for key in ["first", "second"] {
            jit.resolve(key).await.unwrap();
        }
        assert_eq!(jit.cache.read().await.len(), 2);
        jit.store().shutdown().await.unwrap();
        assert!(jit.resolve("first").await.is_err());
        assert!(jit.cache.read().await.is_empty());
    }

    #[tokio::test]
    async fn a_failed_refresh_leaves_no_expired_value_in_the_cache() {
        let jit = JitDelivery::new(InMemoryStore::default(), Duration::from_mins(1));
        jit.set("removed", b"protected").await.unwrap();
        jit.resolve("removed").await.unwrap();
        jit.cache
            .write()
            .await
            .get_mut("removed")
            .unwrap()
            .fetched_at = Instant::now().checked_sub(Duration::from_mins(2)).unwrap();
        jit.store().delete("removed").await.unwrap();
        assert!(matches!(
            jit.resolve("removed").await,
            Err(Error::NotFound(_))
        ));
        assert!(jit.cache.read().await.is_empty());
    }
}
