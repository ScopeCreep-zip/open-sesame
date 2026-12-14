//! Ownership of the native work that opens and verifies a vault.
//!
//! Work on the blocking pool cannot be stopped once it starts: dropping
//! the future that awaits it leaves it running, holding a key and a
//! database. [`BlockingTasks`] is the owner that outlives the request.
//! Work is run one at a time; work a dropped request left is joined
//! before the next starts, before the owner is shut down, and before it
//! is dropped; and a failure whose request is gone is kept for whoever
//! joins next.

use sesame_types::v1::{Error, Result};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

mod lifetime;

/// The owner of vault preparation work.
#[derive(Default)]
pub(crate) struct BlockingTasks {
    /// Work started and not yet joined.
    tasks: JoinSet<Result<Delivery>>,
    /// Failures no request received.
    failures: Vec<Error>,
    /// Set by [`shutdown`](Self::shutdown): no further work is run.
    closed: bool,
    /// Counts work that is running, for the wait in `Drop`.
    lifetime: Arc<lifetime::Lifetime>,
    /// Joined work whose delivery is not yet classified as received by
    /// its request or not.
    deliveries: Vec<Delivery>,
}

impl BlockingTasks {
    /// Run `work` on the blocking pool and return its result, once the
    /// work has ended and been joined.
    ///
    /// # Errors
    ///
    /// `work`'s own error; the owner closed; a failure kept from work an
    /// earlier request left; work that panicked.
    pub(crate) async fn run<T: Send + 'static>(
        &mut self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.closed {
            return Err(Error::Secrets(
                "the daemon is stopping: no further vault is opened or verified".into(),
            ));
        }
        // A cancelled open must finish before a retry can access the same DB.
        // The owner remains borrowed, not moved into the request future.
        self.drain().await?;
        let (sender, receiver) = oneshot::channel();
        let accepted = Arc::new(AtomicBool::new(false));
        let acceptance = accepted.clone();
        let lifetime = self.lifetime.admit();
        self.tasks.spawn_blocking(move || {
            let _lifetime = lifetime;
            deliver(work(), sender, acceptance)
        });
        let delivered = receiver.await;
        // Delivery may precede worker exit. Join before the caller can publish
        // the returned store or start another native operation.
        self.collect().await;
        let result = match delivered {
            Ok(result) => result.map_err(|failure: SharedFailure| failure.take()),
            Err(error) => Err(Error::Secrets(format!(
                "vault preparation worker failed before delivery: {error}"
            ))),
        };
        // Acceptance means return to the caller, not merely receiving a value.
        // There is no suspension between this receipt and result return. If the
        // request is cancelled during joining, the owner retains its delivery.
        accepted.store(true, Ordering::Release);
        match (result, self.classify()) {
            (result, Ok(())) => result,
            (Ok(_), Err(join)) => Err(join),
            (Err(primary), Err(join)) => Err(Error::Secrets(format!(
                "{primary}; vault preparation completion also failed: {join}"
            ))),
        }
    }

    /// Close the owner to further work and join what is running.
    ///
    /// # Errors
    ///
    /// The failures kept from work no request received.
    pub(crate) async fn shutdown(&mut self) -> Result<()> {
        self.closed = true;
        self.drain().await
    }

    /// Join the work a dropped request left running.
    ///
    /// # Errors
    ///
    /// The failures kept from that work. They stay kept: each later join
    /// returns them too, so no vault is opened over a failure nobody saw.
    pub(crate) async fn drain(&mut self) -> Result<()> {
        self.collect().await;
        self.classify()
    }

    async fn collect(&mut self) {
        // Started blocking closures cannot be aborted. Explicit joins retain
        // panic evidence and guarantee resource release before shutdown returns.
        while let Some(result) = self.tasks.join_next().await {
            match result {
                Ok(Ok(delivery)) => self.deliveries.push(delivery),
                Ok(Err(error)) => self.failures.push(error),
                Err(error) => self.failures.push(Error::Secrets(format!(
                    "vault preparation join failed: {error}"
                ))),
            }
        }
    }

    fn classify(&mut self) -> Result<()> {
        for delivery in self.deliveries.drain(..) {
            if !delivery.accepted.load(Ordering::Acquire)
                && let Some(error) = delivery.failure
            {
                self.failures.push(error.take());
            }
        }
        if self.failures.is_empty() {
            Ok(())
        } else {
            Err(Error::Secrets(
                self.failures
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            ))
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
    fn take(&self) -> Error {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| Error::Secrets("worker failure custody already consumed".into()))
    }
}

impl Drop for BlockingTasks {
    fn drop(&mut self) {
        self.closed = true;
        // Async shutdown remains the error-reporting path. Destruction is a
        // synchronous resource barrier: JoinSet drop alone aborts handles but
        // cannot stop started native work. No worker waits on async acceptance.
        self.lifetime.wait();
    }
}

fn deliver<T>(
    result: Result<T>,
    sender: oneshot::Sender<std::result::Result<T, SharedFailure>>,
    accepted: Arc<AtomicBool>,
) -> Result<Delivery> {
    let result = result.map_err(|error| SharedFailure(Arc::new(Mutex::new(Some(error)))));
    let failure = result.as_ref().err().cloned();
    match sender.send(result) {
        Ok(()) => {
            // The native thread exits immediately. The checked join classifies
            // delivery using the request's receipt; it never waits for the async
            // executor while occupying a blocking-pool thread.
            Ok(Delivery { accepted, failure })
        }
        Err(Ok(_)) => Ok(Delivery {
            accepted,
            failure: None,
        }),
        Err(Err(error)) => Err(error.take()),
    }
}

#[cfg(test)]
mod failure_tests;
#[cfg(test)]
mod tests;
