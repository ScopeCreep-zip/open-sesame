//! Public `LibXpcClient`: the CLI's interface to the helper.
//!
//! Owns a `QueueSubmitter` and communicates with the dispatch-queue
//! executor through bounded commands. No native XPC state crosses
//! threads; only boxed commands and channel results do.
//!
//! Lifecycle:
//! ```text
//! LibXpcClient::installed()
//!   → create_executor (serial queue + state anchor + finalizer)
//!   → submit Connect, wait CONNECT_TIMEOUT
//!   → return active client
//!
//! client.exchange(request)
//!   → submit Exchange { generation, request, completion }
//!   → wait EXCHANGE_TIMEOUT
//!   → if expired: submit Timeout, wait COMMAND_GRACE_TIMEOUT
//!   → return result or mark detached
//!
//! Drop
//!   → submit Shutdown, wait SHUTDOWN_GRACE_TIMEOUT
//!   → if expired: leak submitter (forget)
//! ```

#![forbid(unsafe_code)]

use std::sync::mpsc;

use super::worker::{
    self, COMMAND_GRACE_TIMEOUT, CONNECT_TIMEOUT, EXCHANGE_TIMEOUT, QueueSubmitter,
    SHUTDOWN_GRACE_TIMEOUT, ShutdownOutcome, SubmitError, WorkerCommand,
};

pub use super::worker::{WorkerError, WorkerFailureKind};

#[derive(Debug, thiserror::Error)]
pub enum XpcTransportError {
    #[error("executor creation failed: {0}")]
    ExecutorCreate(String),
    #[error("connection setup timed out")]
    ConnectTimeout,
    #[error("connection setup failed: {0}")]
    ConnectFailed(#[source] WorkerError),
    #[error("transport is closed")]
    Closed,
    #[error("transport is detached after grace timeout")]
    Detached,
    #[error("{0}")]
    Worker(#[from] WorkerError),
}

impl XpcTransportError {
    #[must_use]
    pub const fn kind(&self) -> WorkerFailureKind {
        match self {
            Self::ConnectTimeout => WorkerFailureKind::Timeout,
            Self::Closed | Self::Detached => WorkerFailureKind::Interrupted,
            Self::ExecutorCreate(_) => WorkerFailureKind::Unavailable,
            Self::ConnectFailed(error) | Self::Worker(error) => error.kind(),
        }
    }
}

/// Connected client transport. `Send` because the only native-facing
/// field is `QueueSubmitter`, which holds a retained dispatch queue
/// reference and submits boxed commands.
pub struct LibXpcClient {
    submitter: QueueSubmitter,
    detached: bool,
    generation: u64,
}

impl LibXpcClient {
    /// Connect to the installed helper. `largest_record` is the largest
    /// record of the protocol the caller speaks: a larger request is not
    /// sent and a larger reply is refused.
    ///
    /// Creates the dispatch queue executor, submits the `Connect`
    /// command, and waits up to `CONNECT_TIMEOUT`. On timeout or
    /// failure the queue reference is leaked.
    ///
    /// # Errors
    ///
    /// Executor creation, connect timeout, or connect failure.
    pub fn installed(largest_record: usize) -> Result<Self, XpcTransportError> {
        let submitter =
            worker::create_executor(c"open-sesame.workspace-helper.client", largest_record)
                .map_err(|e| XpcTransportError::ExecutorCreate(e.to_string()))?;

        let (sender, receiver) = mpsc::sync_channel(1);
        submitter
            .submit(WorkerCommand::Connect { completion: sender })
            .map_err(|_| XpcTransportError::Closed)?;

        match receiver.recv_timeout(CONNECT_TIMEOUT) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(XpcTransportError::ConnectFailed(e));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Leak: the queue may still be setting up.
                std::mem::forget(submitter);
                return Err(XpcTransportError::ConnectTimeout);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(XpcTransportError::Closed);
            }
        }

        Ok(Self {
            submitter,
            detached: false,
            generation: 1,
        })
    }

    /// Send one protocol record and return the authenticated reply.
    ///
    /// # Errors
    ///
    /// Timeout, worker error, or transport closed/detached.
    pub fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, XpcTransportError> {
        if self.detached {
            return Err(XpcTransportError::Detached);
        }

        let generation = self.generation;
        self.generation = self.generation.wrapping_add(1);

        let (sender, receiver) = mpsc::sync_channel(1);
        self.submitter
            .submit(WorkerCommand::Exchange {
                generation,
                request: request.to_vec(),
                completion: sender,
            })
            .map_err(|_| XpcTransportError::Closed)?;

        match receiver.recv_timeout(EXCHANGE_TIMEOUT) {
            Ok(result) => result.map_err(XpcTransportError::Worker),
            Err(mpsc::RecvTimeoutError::Timeout) => self.handle_timeout(generation),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(XpcTransportError::Closed),
        }
    }

    fn handle_timeout(&mut self, generation: u64) -> Result<Vec<u8>, XpcTransportError> {
        let (ack_sender, ack_receiver) = mpsc::sync_channel(1);
        let submitted = self.submitter.submit(WorkerCommand::Timeout {
            generation,
            acknowledgment: ack_sender,
        });
        if submitted.is_err() {
            self.detach();
            return Err(XpcTransportError::Detached);
        }

        match ack_receiver.recv_timeout(COMMAND_GRACE_TIMEOUT) {
            Ok(()) => {
                // Timeout command was processed; the worker completed
                // the exchange as timed out.
                Err(XpcTransportError::Worker(WorkerError::Timeout))
            }
            Err(_) => {
                // Grace expired: the queue is stuck. Leak everything.
                self.detach();
                Err(XpcTransportError::Detached)
            }
        }
    }

    fn detach(&mut self) {
        self.detached = true;
        self.submitter.close();
        self.submitter.detach();
    }
}

impl Drop for LibXpcClient {
    fn drop(&mut self) {
        if self.detached {
            return;
        }

        let (sender, receiver) = mpsc::sync_channel(1);
        let submitted = self.submitter.submit(WorkerCommand::Shutdown {
            acknowledgment: sender,
        });
        self.submitter.close();
        if submitted.is_err() {
            return;
        }

        match receiver.recv_timeout(SHUTDOWN_GRACE_TIMEOUT) {
            Ok(_outcome) => {
                // Clean shutdown: QueueSubmitter::drop releases the
                // retained queue reference, the finalizer drops the
                // Rc anchor.
            }
            Err(_) => {
                // Grace expired. Leak to prevent use-after-free.
                self.submitter.detach();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detached_client_rejects_exchange() {
        // Without a real dispatch queue we can't construct a full
        // LibXpcClient, but we can test the detach logic on the
        // state machine.
        let mut client = LibXpcClient {
            submitter: unsafe_test_submitter(),
            detached: true,
            generation: 1,
        };
        assert!(matches!(
            client.exchange(b"hello"),
            Err(XpcTransportError::Detached)
        ));
    }

    #[test]
    fn generation_increments_per_exchange_attempt() {
        let mut client = LibXpcClient {
            submitter: unsafe_test_submitter(),
            detached: false,
            generation: 1,
        };
        // Exchange will fail because the submitter is closed, but
        // the generation still advances.
        client.submitter.close();
        let _ = client.exchange(b"a");
        // Generation was consumed even though submission failed.
        assert!(client.generation >= 2);
        client.detached = true; // prevent Drop from submitting
    }

    /// A closed, detached submitter that never touches a real queue.
    fn unsafe_test_submitter() -> QueueSubmitter {
        QueueSubmitter::closed_for_test(worker::execute_command, worker::reject_command)
    }
}
