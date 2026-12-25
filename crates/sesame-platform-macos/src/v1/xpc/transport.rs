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
//!   → if expired: detach the submitter's retained queue reference
//! ```

#![forbid(unsafe_code)]

use sesame_types::v1::GuardedRecord;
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
    #[error("connection setup failed")]
    ConnectFailed(#[source] WorkerError),
    #[error("transport is closed")]
    Closed,
    #[error("transport is detached after grace timeout")]
    Detached,
    #[error("XPC worker failed")]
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
    largest_record: usize,
}

impl LibXpcClient {
    /// Connect to the installed helper. `largest_record` is the largest
    /// record of the protocol the caller speaks: a larger request is not
    /// sent and a larger reply is refused.
    ///
    /// Creates the dispatch queue executor, submits the `Connect`
    /// command, and waits up to `CONNECT_TIMEOUT`. Setup failure and
    /// timeout use the same bounded shutdown as an established client.
    ///
    /// # Errors
    ///
    /// Executor creation, connect timeout, or connect failure.
    pub fn installed(largest_record: usize) -> Result<Self, XpcTransportError> {
        let submitter =
            worker::create_executor(c"open-sesame.workspace-helper.client", largest_record)
                .map_err(|e| XpcTransportError::ExecutorCreate(e.to_string()))?;

        // Own shutdown before submitting Connect. Even when completion
        // races the timeout, Shutdown follows Connect on the serial queue.
        let client = Self {
            submitter,
            detached: false,
            generation: 1,
            largest_record,
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        client
            .submitter
            .submit(WorkerCommand::Connect { completion: sender })
            .map_err(|_| XpcTransportError::Closed)?;

        match receiver.recv_timeout(CONNECT_TIMEOUT) {
            Ok(Ok(())) => Ok(client),
            Ok(Err(e)) => Err(XpcTransportError::ConnectFailed(e)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(XpcTransportError::ConnectTimeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(XpcTransportError::Closed),
        }
    }

    /// Send one protocol record and return the authenticated reply.
    ///
    /// # Errors
    ///
    /// Timeout, worker error, or transport closed/detached. Exhausting the
    /// generation space retires the client before another request is queued.
    pub fn exchange(&mut self, request: &[u8]) -> Result<GuardedRecord, XpcTransportError> {
        if self.detached {
            return Err(XpcTransportError::Detached);
        }

        super::message::check_len(request.len(), self.largest_record).map_err(WorkerError::from)?;
        let generation = self.generation;
        let next = generation.checked_add(1).ok_or(WorkerError::Unusable)?;
        let request = GuardedRecord::try_from(request).map_err(|_| WorkerError::Unavailable)?;
        self.generation = next;

        let (sender, receiver) = mpsc::sync_channel(1);
        self.submitter
            .submit(WorkerCommand::Exchange {
                generation,
                request,
                completion: sender,
            })
            .map_err(|_| XpcTransportError::Closed)?;

        match receiver.recv_timeout(EXCHANGE_TIMEOUT) {
            Ok(result) => result.map_err(XpcTransportError::Worker),
            Err(mpsc::RecvTimeoutError::Timeout) => self.handle_timeout(generation),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(XpcTransportError::Closed),
        }
    }

    fn handle_timeout(&mut self, generation: u64) -> Result<GuardedRecord, XpcTransportError> {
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
            largest_record: 1,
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
            largest_record: 1,
        };
        for invalid in [&b""[..], b"ab"] {
            assert!(matches!(
                client.exchange(invalid),
                Err(XpcTransportError::Worker(WorkerError::Envelope(_)))
            ));
            assert_eq!(client.generation, 1);
        }
        // Exchange will fail because the submitter is closed, but
        // the generation still advances.
        client.submitter.close();
        assert!(matches!(
            client.exchange(b"a"),
            Err(XpcTransportError::Closed)
        ));
        assert_eq!(client.generation, 2);

        client.generation = u64::MAX - 1;
        assert!(matches!(
            client.exchange(b"a"),
            Err(XpcTransportError::Closed)
        ));
        for _ in 0..2 {
            assert!(matches!(
                client.exchange(b"a"),
                Err(XpcTransportError::Worker(WorkerError::Unusable))
            ));
            assert_eq!(client.generation, u64::MAX);
        }
    }

    /// A closed, detached submitter that never touches a real queue.
    fn unsafe_test_submitter() -> QueueSubmitter {
        QueueSubmitter::closed_for_test(worker::execute_command, worker::reject_command)
    }
}
