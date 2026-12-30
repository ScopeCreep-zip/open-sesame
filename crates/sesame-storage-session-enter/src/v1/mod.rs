//! Execute a caller-owned workload only after validated attachment acknowledgment.

#[cfg(target_os = "linux")]
pub mod linux;

use std::io;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::Command;

use sesame_storage_protocol::v1::session::{AttachRequest, AttachResponse};
use sesame_storage_types::v1::session::{LeaseState, SessionBootMismatch};

/// A connection established by this stage, rather than inherited from its CLI.
/// Implementations authenticate the installed helper before sending T and
/// bound decoding before constructing the response.
pub trait StageConnection {
    type Error: std::error::Error + Send + Sync + 'static;
    /// The acknowledgement, lent by the reply that carried it.
    type Attached: std::ops::Deref<Target = AttachResponse>;

    /// # Errors
    /// Returns authenticated transport, protocol, or helper attachment failures.
    fn attach(&mut self, request: AttachRequest) -> Result<Self::Attached, Self::Error>;
}

#[derive(Debug, thiserror::Error)]
pub enum EnterError<E: std::error::Error + 'static> {
    #[error("stage attachment failed")]
    Attach(#[source] E),
    #[error("attachment acknowledged a different lease")]
    LeaseMismatch,
    #[error("attachment acknowledgment does not establish workload membership")]
    NotAttached,
    #[error("attachment acknowledgment has inconsistent boot evidence")]
    BootMismatch(#[from] SessionBootMismatch),
    #[error("workload execution failed")]
    Exec(#[source] io::Error),
}

/// Attach and replace this stage with the workload. Commands and environments
/// remain local; the privileged helper receives only attachment intent.
///
/// The connection is owned here so it is closed before workload execution.
/// A failed execution does not release an attached lease: native membership
/// observation, rather than a client report, owns its eventual termination.
/// # Errors
/// Returns attachment failure, lease/boot mismatch, missing native membership,
/// or failure to execute the workload after attachment.
#[cfg(unix)]
pub fn enter<C: StageConnection>(
    mut connection: C,
    request: AttachRequest,
    mut workload: Command,
) -> Result<std::convert::Infallible, EnterError<C::Error>> {
    let lease = request.lease;
    let response = connection.attach(request).map_err(EnterError::Attach)?;
    response.status.validate()?;
    if response.lease != lease || response.status.lease_id != lease.lease_id {
        return Err(EnterError::LeaseMismatch);
    }
    if !matches!(&response.status.state, LeaseState::Attached { .. }) {
        return Err(EnterError::NotAttached);
    }
    drop(response);
    drop(connection);
    Err(EnterError::Exec(workload.exec()))
}
