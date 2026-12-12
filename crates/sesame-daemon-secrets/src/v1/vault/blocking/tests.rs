use std::future::{Future, poll_fn};
use std::sync::mpsc;
use std::sync::{Arc, atomic::AtomicBool};
use std::task::Poll;
use std::time::Duration;

use sesame_crypto::v1::SecureBytes;
use sesame_types::v1::Error;
use tokio::sync::oneshot;

use super::{BlockingTasks, deliver};
use crate::v1::test_support::{profile, unlocked};

#[tokio::test]
async fn cancelled_collection_retains_already_joined_unreturned_failure() {
    let mut owner = BlockingTasks::default();
    let (sender, receiver) = oneshot::channel();
    let accepted = Arc::new(AtomicBool::new(false));
    owner.tasks.spawn_blocking(move || {
        deliver(
            Err::<(), _>(Error::Crypto("unreturned verification failure".into())),
            sender,
            accepted,
        )
    });
    assert!(receiver.await.unwrap().is_err());
    // Join one completed result while leaving another worker outstanding, then
    // cancel collection. Evidence already removed from JoinSet must stay owned.
    let first = owner.tasks.join_next().await.unwrap().unwrap().unwrap();
    owner.deliveries.push(first);
    let (release, barrier) = mpsc::channel();
    let (sender, receiver) = oneshot::channel();
    owner.tasks.spawn_blocking(move || {
        barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        deliver(Ok(()), sender, Arc::new(AtomicBool::new(false)))
    });
    let mut collection = Box::pin(owner.collect());
    poll_pending(collection.as_mut()).await;
    drop(collection);
    drop(receiver);
    release.send(()).unwrap();
    let error = owner.shutdown().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unreturned verification failure")
    );
    assert!(owner.tasks.is_empty());
    assert!(owner.deliveries.is_empty());
}

#[tokio::test]
async fn owner_destruction_waits_for_started_native_resource_release() {
    for panic_on_exit in [false, true] {
        let mut owner = BlockingTasks::default();
        let (entered, observed) = oneshot::channel();
        let (release, barrier) = mpsc::channel();
        let (resource, destroyed) = oneshot::channel::<()>();
        let mut request = Box::pin(owner.run(move || {
            let _resource = resource;
            entered.send(()).unwrap();
            barrier.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(!panic_on_exit, "owner-drop native panic");
            Ok(())
        }));
        poll_pending(request.as_mut()).await;
        observed.await.unwrap();
        drop(request);
        let (dropping, drop_started) = oneshot::channel();
        let (dropped, mut drop_finished) = oneshot::channel();
        let destructor = std::thread::spawn(move || {
            dropping.send(()).unwrap();
            drop(owner);
            dropped.send(()).unwrap();
        });
        drop_started.await.unwrap();
        assert!(matches!(
            drop_finished.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), drop_finished)
            .await
            .unwrap()
            .unwrap();
        assert!(destroyed.await.is_err());
        destructor.join().unwrap();
    }
}

async fn poll_pending(future: std::pin::Pin<&mut impl Future>) {
    let mut future = future;
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn returned_result_has_no_unjoined_worker_and_preserves_typed_failure() {
    let mut owner = BlockingTasks::default();
    let (resource, destroyed) = oneshot::channel::<()>();
    let result = owner
        .run(move || {
            let _resource = resource;
            Err::<(), _>(Error::Crypto("verification rejected".into()))
        })
        .await;
    assert!(matches!(result, Err(Error::Crypto(message)) if message == "verification rejected"));
    assert!(owner.tasks.is_empty());
    assert!(destroyed.await.is_err());
    let key = owner
        .run(|| Ok(SecureBytes::try_from_slice(&[0x61; 32]).unwrap()))
        .await
        .unwrap();
    assert_eq!(key.as_bytes(), &[0x61; 32]);
    assert!(owner.tasks.is_empty());
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn cached_vault_access_joins_cancelled_work_and_surfaces_its_failure() {
    let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let profile = profile("cached");
    let mut state = unlocked(directory.path(), &["cached"]);
    state.prepare_vault(&profile).await.unwrap();
    state.activate_profile(&profile);
    let (release, barrier) = mpsc::channel();
    let mut request = Box::pin(state.preparation.run(move || {
        barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        Err::<(), _>(Error::Secrets("cancelled cached-vault work failed".into()))
    }));
    poll_pending(request.as_mut()).await;
    drop(request);
    let mut access = Box::pin(state.vault_for(&profile));
    poll_pending(access.as_mut()).await;
    release.send(()).unwrap();
    let Err(error) = tokio::time::timeout(Duration::from_secs(5), access)
        .await
        .unwrap()
    else {
        panic!("cached access must retain cancelled worker failure");
    };
    assert!(
        error
            .to_string()
            .contains("cancelled cached-vault work failed")
    );
    assert!(state.preparation.tasks.is_empty());
    assert!(state.vaults.contains_key(&profile));
    assert!(state.deactivate_profile(&profile).await.is_err());
    assert!(!state.active_profiles.contains(&profile));
    assert!(state.vaults.is_empty());
    assert!(state.preparation.shutdown().await.is_err());
}

#[tokio::test]
async fn delivered_error_without_acceptance_is_retained_by_worker_join() {
    let mut owner = BlockingTasks::default();
    let (sender, receiver) = oneshot::channel();
    let accepted = Arc::new(AtomicBool::new(false));
    let acceptance = accepted.clone();
    owner.tasks.spawn_blocking(move || {
        deliver(
            Err::<(), _>(Error::Secrets("queued database failure".into())),
            sender,
            acceptance,
        )
    });
    // Observe delivery without accepting it, then emulate cancellation at
    // that boundary. A successful send alone must not erase error evidence.
    assert!(receiver.await.unwrap().is_err());
    drop(accepted);
    let error = owner.shutdown().await.unwrap_err();
    assert!(error.to_string().contains("queued database failure"));
    assert!(owner.tasks.is_empty());
}

#[test]
fn unaccepted_delivery_releases_the_only_blocking_thread() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut owner = BlockingTasks::default();
        let (sender, receiver) = oneshot::channel();
        let accepted = Arc::new(AtomicBool::new(false));
        owner.tasks.spawn_blocking(move || {
            deliver(
                Err::<(), _>(Error::Secrets("unaccepted native failure".into())),
                sender,
                accepted,
            )
        });
        assert!(receiver.await.unwrap().is_err());
        // Do not join or accept delivery yet: a second native job must be able
        // to run on the same single-thread pool while the receipt is outstanding.
        let following = tokio::task::spawn_blocking(|| 42);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), following)
                .await
                .unwrap()
                .unwrap(),
            42
        );
        assert!(
            owner
                .shutdown()
                .await
                .unwrap_err()
                .to_string()
                .contains("unaccepted native failure")
        );
        assert!(owner.tasks.is_empty());
    });
}

#[tokio::test]
async fn deactivation_revokes_before_waiting_and_joins_cancelled_key_bearing_work() {
    let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let profile = profile("deactivating");
    let key = SecureBytes::try_new(vec![0x51; 32]).unwrap();
    let mut state = unlocked(directory.path(), &["deactivating"]);
    state.activate_profile(&profile);
    let (release, barrier) = mpsc::channel();
    let (resource, destroyed) = oneshot::channel::<()>();
    let mut request = Box::pin(state.preparation.run(move || {
        let _resource = resource;
        barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        Ok(key)
    }));
    poll_pending(request.as_mut()).await;
    drop(request);
    let mut deactivation = Box::pin(state.deactivate_profile(&profile));
    poll_pending(deactivation.as_mut()).await;
    drop(deactivation);
    assert!(!state.active_profiles.contains(&profile));
    assert_eq!(state.preparation.tasks.len(), 1);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), state.deactivate_profile(&profile))
        .await
        .unwrap()
        .unwrap();
    assert!(destroyed.await.is_err());
    assert!(state.preparation.tasks.is_empty());
    assert!(state.vaults.is_empty());
    state.preparation.shutdown().await.unwrap();
}

#[test]
fn cancelled_native_open_does_not_publish_store_or_authorization_and_retry_joins_it() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let profile = profile("cancelled");
        let mut state = unlocked(directory.path(), &["cancelled"]);
        let (entered, observed) = oneshot::channel();
        let (release, barrier) = mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        observed.await.unwrap();
        let mut preparation = Box::pin(state.prepare_vault(&profile));
        poll_pending(preparation.as_mut()).await;
        drop(preparation);
        assert_eq!(state.preparation.tasks.len(), 1);
        assert!(state.vaults.is_empty());
        assert!(state.active_profiles.is_empty());
        let mut retry = Box::pin(state.prepare_vault(&profile));
        poll_pending(retry.as_mut()).await;
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), retry)
            .await
            .unwrap()
            .unwrap();
        blocker.await.unwrap();
        assert!(state.vaults.contains_key(&profile));
        assert!(state.active_profiles.is_empty());
        state.preparation.shutdown().await.unwrap();
    });
}

#[tokio::test]
async fn cancelled_request_and_shutdown_retain_worker_until_resources_drop() {
    let mut owner = BlockingTasks::default();
    let (entered, observed) = oneshot::channel();
    let (release, barrier) = mpsc::channel();
    let (resource, destroyed) = oneshot::channel::<()>();
    let mut request = Box::pin(owner.run(move || {
        let _resource = resource;
        entered.send(()).unwrap();
        barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        Ok(())
    }));
    poll_pending(request.as_mut()).await;
    tokio::time::timeout(Duration::from_secs(5), observed)
        .await
        .unwrap()
        .unwrap();
    drop(request);
    assert_eq!(owner.tasks.len(), 1);
    let mut shutdown = Box::pin(owner.shutdown());
    poll_pending(shutdown.as_mut()).await;
    drop(shutdown);
    assert_eq!(owner.tasks.len(), 1);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), owner.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert!(owner.tasks.is_empty());
    assert!(destroyed.await.is_err());
    assert!(owner.run(|| Ok(())).await.is_err());
}

#[tokio::test]
async fn cancelled_request_retains_worker_failure_during_shutdown() {
    let mut owner = BlockingTasks::default();
    let (release, barrier) = mpsc::channel();
    let mut request = Box::pin(owner.run(move || {
        barrier.recv_timeout(Duration::from_secs(5)).unwrap();
        Err::<(), _>(Error::Secrets("abandoned database failure".into()))
    }));
    poll_pending(request.as_mut()).await;
    drop(request);
    release.send(()).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(5), owner.shutdown())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("abandoned database failure"));
    assert!(owner.tasks.is_empty());
}

#[tokio::test]
async fn worker_panic_is_retained_after_request_failure() {
    let mut owner = BlockingTasks::default();
    let request_error = owner
        .run(|| -> sesame_types::v1::Result<()> { panic!("vault worker panic") })
        .await
        .unwrap_err();
    assert!(request_error.to_string().contains("vault worker panic"));
    assert!(
        owner.tasks.is_empty(),
        "panic path must join before returning"
    );
    let error = owner.shutdown().await.unwrap_err();
    assert!(error.to_string().contains("vault worker panic"));
    assert!(owner.tasks.is_empty());
}
