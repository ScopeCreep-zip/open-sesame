//! One admitted native operation per vault, with retained cancellation evidence.

use super::failure::requires_recovery;
use sesame_types::v1::{Error, Result};
use std::io::Error as IoError;
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

#[derive(Default)]
pub(super) struct Worker {
    tasks: JoinSet<Delivery>,
    delivery: Option<Delivery>,
    failure: Option<Arc<Error>>,
    closed: bool,
    lifetime: Arc<Lifetime>,
}

impl Worker {
    pub(super) async fn run<T: Send + 'static>(
        &mut self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.synchronize().await?;
        let (sender, receiver) = oneshot::channel();
        let accepted = Arc::new(AtomicBool::new(false));
        let receipt = accepted.clone();
        let lifetime = self.lifetime.admit();
        self.tasks.spawn_blocking(move || {
            let _lifetime = lifetime;
            let result = work().map_err(SharedFailure::new);
            let failure = result.as_ref().err().cloned();
            // Sending never waits for async acknowledgment on a native thread.
            // Undelivered successful plaintext is destroyed by the send error.
            drop(sender.send(result));
            Delivery {
                accepted: receipt,
                failure,
            }
        });
        let delivered = receiver.await;
        self.collect().await;
        let result = match delivered {
            Ok(result) => result.map_err(|failure| failure.take()),
            Err(error) => Err(Error::Secrets(format!(
                "vault CRUD delivery failed: {error}"
            ))),
        };
        let result = match result {
            Err(error) if requires_recovery(&error) => {
                let retained = self.failure.get_or_insert_with(|| Arc::new(error)).clone();
                Err(Error::Io(IoError::other(retained)))
            }
            result => result,
        };
        // There is no suspension between accepting a checked completion and
        // returning it. Cancellation while joining leaves the receipt unaccepted.
        accepted.store(true, Ordering::Release);
        self.classify()?;
        result
    }

    pub(super) async fn shutdown(&mut self) -> Result<()> {
        self.closed = true;
        self.drain().await
    }

    pub(super) async fn synchronize(&mut self) -> Result<()> {
        self.drain().await?;
        if self.closed {
            Err(Error::Secrets("vault CRUD admission closed".into()))
        } else {
            Ok(())
        }
    }

    async fn drain(&mut self) -> Result<()> {
        self.collect().await;
        self.classify()
    }

    async fn collect(&mut self) {
        while let Some(result) = self.tasks.join_next().await {
            match result {
                Ok(delivery) => self.delivery = Some(delivery),
                Err(error) => self.failure = Some(Arc::new(Error::Io(IoError::other(error)))),
            }
        }
    }

    fn classify(&mut self) -> Result<()> {
        if let Some(delivery) = self.delivery.take()
            && !delivery.accepted.load(Ordering::Acquire)
            && let Some(failure) = delivery.failure
        {
            self.failure = Some(Arc::new(failure.take()));
        }
        if let Some(failure) = &self.failure {
            Err(Error::Io(IoError::other(failure.clone())))
        } else {
            Ok(())
        }
    }
}

struct Delivery {
    accepted: Arc<AtomicBool>,
    failure: Option<SharedFailure>,
}

#[derive(Clone)]
struct SharedFailure(Arc<Mutex<Option<Error>>>);

impl SharedFailure {
    fn new(error: Error) -> Self {
        Self(Arc::new(Mutex::new(Some(error))))
    }

    fn take(&self) -> Error {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| Error::Secrets("vault CRUD failure already consumed".into()))
    }
}

#[derive(Default)]
struct Lifetime {
    active: Mutex<usize>,
    finished: Condvar,
}

impl Lifetime {
    fn admit(self: &Arc<Self>) -> Guard {
        *self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
        Guard(self.clone())
    }

    fn wait(&self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *active != 0 {
            active = self
                .finished
                .wait(active)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

struct Guard(Arc<Lifetime>);

impl Drop for Guard {
    fn drop(&mut self) {
        *self
            .0
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) -= 1;
        self.0.finished.notify_all();
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.closed = true;
        self.lifetime.wait();
    }
}
