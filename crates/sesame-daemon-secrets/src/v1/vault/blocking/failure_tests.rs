use std::sync::{Arc, atomic::AtomicBool};

use sesame_types::v1::Error;
use tokio::sync::oneshot;

use super::{BlockingTasks, deliver};

#[tokio::test]
async fn received_but_unaccepted_failure_retains_io_kind_and_os_code() {
    let mut owner = BlockingTasks::default();
    let (sender, receiver) = oneshot::channel();
    owner.tasks.spawn_blocking(move || {
        deliver(
            Err::<(), _>(Error::Io(std::io::Error::from_raw_os_error(13))),
            sender,
            Arc::new(AtomicBool::new(false)),
        )
    });
    let delivered = receiver.await.unwrap();
    assert!(delivered.is_err());
    drop(delivered);
    assert!(owner.shutdown().await.is_err());
    assert!(matches!(owner.failures.as_slice(), [Error::Io(error)]
        if error.kind() == std::io::ErrorKind::PermissionDenied
            && error.raw_os_error() == Some(13)));
}

#[tokio::test]
async fn closed_receiver_failure_retains_original_crypto_variant() {
    let mut owner = BlockingTasks::default();
    let (sender, receiver) = oneshot::channel();
    drop(receiver);
    owner.tasks.spawn_blocking(move || {
        deliver(
            Err::<(), _>(Error::Crypto("invalid vault key".into())),
            sender,
            Arc::new(AtomicBool::new(false)),
        )
    });
    assert!(owner.shutdown().await.is_err());
    assert!(matches!(owner.failures.as_slice(), [Error::Crypto(message)]
        if message == "invalid vault key"));
}

#[tokio::test]
async fn accepted_failure_has_one_consumer_and_does_not_poison_following_work() {
    let mut owner = BlockingTasks::default();
    let error = owner
        .run(|| Err::<(), _>(Error::Io(std::io::Error::from_raw_os_error(13))))
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Io(error) if error.raw_os_error() == Some(13)));
    assert!(owner.failures.is_empty());
    assert!(owner.deliveries.is_empty());
    assert_eq!(owner.run(|| Ok(42)).await.unwrap(), 42);
    owner.shutdown().await.unwrap();
}
