//! Public production contracts under blocking-pool saturation and cancellation.

use sesame_crypto::v1::SecureBytes;
use sesame_secrets::v1::{JitDelivery, SecretsStore, SqlCipherStore};
use sesame_types::v1::{Error, HkdfAlgorithm, Result};
use std::future::{Future, poll_fn};
use std::path::Path;
use std::pin::Pin;
use std::sync::mpsc;
use std::task::Poll;
use std::thread;
use std::time::Duration;
use tokio::runtime::Builder;
use tokio::sync::oneshot;

fn open(database: &Path, key: &SecureBytes) -> Result<SqlCipherStore> {
    SqlCipherStore::open(database, key, HkdfAlgorithm::Blake3)
}

fn open_existing(database: &Path, key: &SecureBytes) -> Result<SqlCipherStore> {
    SqlCipherStore::open_existing(database, key, HkdfAlgorithm::Blake3)
}

async fn pending<F: Future + ?Sized>(future: Pin<&mut F>) {
    let mut future = future;
    poll_fn(|context| {
        assert!(future.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[test]
fn destroying_store_waits_for_cancelled_native_write_before_releasing_database() {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("destroyed.db");
        let key = SecureBytes::try_from_slice(&[0x61; 32]).unwrap();
        let store = open(&database, &key).unwrap();
        let (entered, observed) = oneshot::channel();
        let (release, barrier) = mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        observed.await.unwrap();
        let mut write = store.set("owned", b"durable");
        pending(write.as_mut()).await;
        drop(write);
        let (dropping, started) = oneshot::channel();
        let (finished, mut completion) = oneshot::channel();
        let destructor = thread::spawn(move || {
            dropping.send(()).unwrap();
            drop(store);
            finished.send(()).unwrap();
        });
        started.await.unwrap();
        assert!(matches!(
            completion.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), completion)
            .await
            .unwrap()
            .unwrap();
        destructor.join().unwrap();
        blocker.await.unwrap();
        let reopened = open_existing(&database, &key).unwrap();
        assert_eq!(reopened.get("owned").await.unwrap().as_bytes(), b"durable");
        reopened.shutdown().await.unwrap();
    });
}

#[test]
fn queued_cancelled_write_is_joined_before_shutdown_and_reopen() {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("queued.db");
        let key = SecureBytes::try_from_slice(&[0x41; 32]).unwrap();
        let store = open(&database, &key).unwrap();
        let (entered, observed) = oneshot::channel();
        let (release, barrier) = mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        observed.await.unwrap();
        let mut write = store.set("queued", b"retained-value");
        pending(write.as_mut()).await;
        // A second request waits its turn behind the queued write.
        let mut read = store.get("queued");
        pending(read.as_mut()).await;
        drop(read);
        drop(write);
        let mut shutdown = Box::pin(store.shutdown());
        pending(shutdown.as_mut()).await;
        drop(shutdown);
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), store.shutdown())
            .await
            .unwrap()
            .unwrap();
        blocker.await.unwrap();
        assert!(store.set("after-close", b"rejected").await.is_err());
        drop(store);
        let reopened = open_existing(&database, &key).unwrap();
        assert_eq!(
            reopened.get("queued").await.unwrap().as_bytes(),
            b"retained-value"
        );
        assert!(matches!(
            reopened.get("after-close").await,
            Err(Error::NotFound(_))
        ));
    });
}

#[test]
fn cancelled_cached_mutation_cannot_return_the_previous_value() {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = tempfile::tempdir().unwrap();
        let store = open(
            &directory.path().join("cache.db"),
            &SecureBytes::try_from_slice(&[0x46; 32]).unwrap(),
        )
        .unwrap();
        let vault = JitDelivery::new(store, Duration::from_mins(1));
        vault.set("key", b"old").await.unwrap();
        assert_eq!(vault.resolve("key").await.unwrap().as_bytes(), b"old");
        let (entered, observed) = oneshot::channel();
        let (release, barrier) = mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        observed.await.unwrap();
        let mut mutation = Box::pin(vault.set("key", b"new"));
        pending(mutation.as_mut()).await;
        drop(mutation);
        let mut resolve = vault.resolve("key");
        pending(resolve.as_mut()).await;
        release.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), resolve)
                .await
                .unwrap()
                .unwrap()
                .as_bytes(),
            b"new"
        );
        blocker.await.unwrap();
        vault.delete("key").await.unwrap();
        assert!(matches!(
            vault.resolve("key").await,
            Err(Error::NotFound(_))
        ));
        vault.store().shutdown().await.unwrap();
    });
}
