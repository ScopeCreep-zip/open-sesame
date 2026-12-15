//! Exercise the production CRUD futures and native `SQLite` fault boundaries.

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Error as DatabaseError, ffi};
use sesame_crypto::v1::SecureBytes;
use sesame_types::v1::{Error, HkdfAlgorithm, Result};
use std::future::{Future, poll_fn};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::time::Duration;
use tokio::sync::oneshot;

use super::SqlCipherStore;
use crate::v1::jit::JitDelivery;
use crate::v1::store::SecretsStore;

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

struct ReadBoundary {
    entered: Mutex<Option<oneshot::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
}

fn wait_at_read(boundary: &ReadBoundary, context: AuthContext<'_>) -> Authorization {
    if context.action != AuthAction::Select {
        return Authorization::Allow;
    }
    let sender = boundary.entered.lock().unwrap().take();
    if let Some(sender) = sender {
        if sender.send(()).is_err() {
            return Authorization::Deny;
        }
        if boundary
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .is_err()
        {
            return Authorization::Deny;
        }
    }
    Authorization::Allow
}

#[tokio::test(flavor = "current_thread")]
async fn running_native_read_does_not_block_executor_and_cancelled_failure_stays_in_its_vault() {
    let directory = tempfile::tempdir().unwrap();
    let key = SecureBytes::try_from_slice(&[0x42; 32]).unwrap();
    let store = open(&directory.path().join("first.db"), &key).unwrap();
    let other = open(&directory.path().join("other.db"), &key).unwrap();
    let (entered, observed) = oneshot::channel();
    let (release, barrier) = mpsc::channel();
    let boundary = ReadBoundary {
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(barrier),
    };
    {
        let mut connection = store.conn.lock().unwrap();
        connection
            .authorizer(Some(move |context: AuthContext<'_>| {
                wait_at_read(&boundary, context)
            }))
            .unwrap();
    }
    let mut read = store.get("missing");
    pending(read.as_mut()).await;
    tokio::time::timeout(Duration::from_secs(5), observed)
        .await
        .unwrap()
        .unwrap();
    drop(read);
    other.set("independent", b"available").await.unwrap();
    assert_eq!(
        other.get("independent").await.unwrap().as_bytes(),
        b"available"
    );
    let mut shutdown = Box::pin(store.shutdown());
    pending(shutdown.as_mut()).await;
    drop(shutdown);
    release.send(()).unwrap();
    let failure = tokio::time::timeout(Duration::from_secs(5), store.shutdown())
        .await
        .unwrap()
        .unwrap_err();
    let Error::Io(source) = failure else {
        panic!("abandoned error lost source custody");
    };
    let retained = source
        .get_ref()
        .unwrap()
        .downcast_ref::<Arc<Error>>()
        .unwrap();
    assert!(matches!(retained.as_ref(), Error::NotFound(_)));
    other.set("following", b"still-available").await.unwrap();
    {
        let mut connection = store.conn.lock().unwrap();
        connection
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
    }
    drop(store);
}

#[tokio::test]
async fn native_statement_failure_is_typed_and_does_not_corrupt_existing_value() {
    let directory = tempfile::tempdir().unwrap();
    let store = open(
        &directory.path().join("failure.db"),
        &SecureBytes::try_from_slice(&[0x43; 32]).unwrap(),
    )
    .unwrap();
    store.set("existing", b"original").await.unwrap();
    store
        .conn
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_update BEFORE UPDATE ON secrets
         BEGIN SELECT RAISE(ABORT, 'injected native update failure'); END;",
        )
        .unwrap();
    let Error::Io(source) = store.set("existing", b"replacement").await.unwrap_err() else {
        panic!("native statement error was flattened");
    };
    assert!(
        source
            .get_ref()
            .unwrap()
            .downcast_ref::<DatabaseError>()
            .is_some()
    );
    assert_eq!(store.get("existing").await.unwrap().as_bytes(), b"original");
    store.shutdown().await.unwrap();
}

fn retained(error: Error) -> Arc<Error> {
    let Error::Io(source) = error else {
        panic!("retained failure lost native source");
    };
    source
        .get_ref()
        .unwrap()
        .downcast_ref::<Arc<Error>>()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn native_full_closes_only_failed_vault_and_cache_cannot_bypass_failure() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("full.db");
    let key = SecureBytes::try_from_slice(&[0x44; 32]).unwrap();
    let store = open(&database, &key).unwrap();
    let other = open(&directory.path().join("healthy.db"), &key).unwrap();
    store.set("existing", b"original").await.unwrap();
    let vault = JitDelivery::new(store, Duration::from_mins(1));
    assert_eq!(
        vault.resolve("existing").await.unwrap().as_bytes(),
        b"original"
    );
    {
        let connection = vault.store().conn.lock().unwrap();
        let pages: i64 = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        let maximum: i64 = connection
            .query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(maximum, pages);
    }
    let original = retained(
        vault
            .store()
            .set("oversized", &vec![0x55; 65536])
            .await
            .unwrap_err(),
    );
    let Error::Io(source) = original.as_ref() else {
        panic!("native FULL source changed");
    };
    let database_error = source
        .get_ref()
        .unwrap()
        .downcast_ref::<DatabaseError>()
        .unwrap();
    assert_eq!(
        database_error.sqlite_error().unwrap().extended_code.get() & 0xff,
        ffi::SQLITE_FULL
    );
    assert!(Arc::ptr_eq(
        &original,
        &retained(vault.resolve("existing").await.unwrap_err())
    ));
    assert!(Arc::ptr_eq(
        &original,
        &retained(vault.store().shutdown().await.unwrap_err())
    ));
    other.set("independent", b"available").await.unwrap();
    assert_eq!(
        other.get("independent").await.unwrap().as_bytes(),
        b"available"
    );
    drop(vault);
    let reopened = open_existing(&database, &key).unwrap();
    assert_eq!(
        reopened.get("existing").await.unwrap().as_bytes(),
        b"original"
    );
    assert!(matches!(
        reopened.get("oversized").await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn cached_plaintext_is_unavailable_after_native_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let store = open(
        &directory.path().join("closed.db"),
        &SecureBytes::try_from_slice(&[0x45; 32]).unwrap(),
    )
    .unwrap();
    let vault = JitDelivery::new(store, Duration::from_mins(1));
    vault.set("cached", b"plaintext").await.unwrap();
    vault.resolve("cached").await.unwrap();
    vault.store().shutdown().await.unwrap();
    assert!(
        vault
            .resolve("cached")
            .await
            .unwrap_err()
            .to_string()
            .contains("closed")
    );
}
