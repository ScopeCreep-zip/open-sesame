use sesame_secrets::v1::SecretsStore;
use sesame_types::v1::Error;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::time::Duration;
use tokio::runtime::Builder;
use tokio::sync::oneshot;

use crate::v1::test_support::{profile, unlocked};

/// Poll `future` once and hold that it is pending.
async fn pending<F: Future + ?Sized>(mut future: Pin<&mut F>) {
    poll_fn(|context| {
        assert!(future.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn a_cached_vault_that_is_closed_is_not_prepared() {
    let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let work = profile("work");
    let mut state = unlocked(directory.path(), &["work"]);
    state.prepare_vault(&work).await.unwrap();
    state
        .vaults
        .get(&work)
        .unwrap()
        .store()
        .shutdown()
        .await
        .unwrap();
    let error = state.prepare_vault(&work).await.unwrap_err();
    assert!(error.to_string().contains("closed"), "{error}");
    assert!(!state.active_profiles.contains(&work));
    state.shutdown().await.unwrap();
}

/// A request dropped while its statement waits for the blocking pool, and
/// a deactivation dropped while it joins that statement: the vault stays
/// in the state's ownership until a deactivation completes, the other
/// profile is untouched, and a statement that failed with no caller left
/// is the deactivation's error.
#[test]
fn a_dropped_request_and_a_dropped_deactivation_leave_the_vault_owned_until_it_is_joined() {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        for failed in [false, true] {
            let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
            let (work, other) = (profile("work"), profile("other"));
            let mut state = unlocked(directory.path(), &["work", "other"]);
            for p in [&work, &other] {
                state.prepare_vault(p).await.unwrap();
                state.activate_profile(p);
            }
            state
                .vault_for(&other)
                .await
                .unwrap()
                .set("healthy", b"available")
                .await
                .unwrap();
            // The pool's one thread is held, so a statement queues.
            let (entered, observed) = oneshot::channel();
            let (release, barrier) = mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                barrier.recv_timeout(Duration::from_secs(5)).unwrap();
            });
            observed.await.unwrap();
            let vault = state.vault_for(&work).await.unwrap();
            if failed {
                let mut request = vault.store().get("missing");
                pending(request.as_mut()).await;
                drop(request);
            } else {
                let mut request = Box::pin(vault.set("queued", b"committed"));
                pending(request.as_mut()).await;
                drop(request);
            }
            let mut deactivation = Box::pin(state.deactivate_profile(&work));
            pending(deactivation.as_mut()).await;
            drop(deactivation);
            assert!(!state.active_profiles.contains(&work));
            assert!(
                state.vaults.contains_key(&work),
                "a dropped join gives up the vault's ownership"
            );
            assert!(state.active_profiles.contains(&other));
            release.send(()).unwrap();
            let result =
                tokio::time::timeout(Duration::from_secs(5), state.deactivate_profile(&work))
                    .await
                    .unwrap();
            if failed {
                let Error::Io(source) = result.unwrap_err() else {
                    panic!("the deactivation's error is not the statement's failure");
                };
                let retained = source
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<Arc<Error>>()
                    .unwrap();
                assert!(matches!(retained.as_ref(), Error::NotFound(_)));
            } else {
                result.unwrap();
            }
            blocker.await.unwrap();
            assert!(!state.vaults.contains_key(&work));
            assert!(state.vault_for(&work).await.is_err());
            let healthy = state
                .vault_for(&other)
                .await
                .unwrap()
                .resolve("healthy")
                .await
                .unwrap();
            assert_eq!(healthy.as_bytes(), b"available");
            state.shutdown().await.unwrap();
        }
    });
}
