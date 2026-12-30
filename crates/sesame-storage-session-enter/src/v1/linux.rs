//! Stage-owned, root-peer-verified seqpacket helper connection.
//!
//! The socket is `sesame_platform_linux::v1::seqpacket`'s and the call is
//! `sesame_storage_protocol::v1::call`'s, as for every client of the
//! helper. What is the stage's own: it requires the attachment capability
//! and nothing else, and an acknowledgement must be of this boot.
//! The private handoff has ended before this helper exchange begins.

use std::path::Path;

use sesame_platform_linux::v1::boot;
use sesame_platform_linux::v1::seqpacket::{self, ClientError, Connection};
use sesame_storage_protocol::v1::session::AttachRequest;
use sesame_storage_protocol::v1::{
    self as helper, CallError, HelperCall, HelperErrorCode, Incompatible, NegotiationError,
};
use sesame_storage_types::v1::ids::BootId;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{HelperCapability, LINUX_HELPER_SOCKET_PATH, STAGE_EXCHANGE_TIMEOUT};

use super::StageConnection;

pub struct LinuxConnection {
    owner: Governance,
    connection: Connection,
    boot_id: BootId,
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error("stage helper connection failed")]
    Connection(#[from] ClientError),
    #[error("invalid stage attachment message")]
    Encoding(#[source] CallError<ClientError>),
    #[error("stage helper protocol is incompatible")]
    Version(#[source] Incompatible),
    #[error("stage helper did not advertise attachment")]
    Capability(#[source] Incompatible),
    #[error("stage helper returned an unrelated response")]
    Correlation,
    #[error("stage helper returned an unexpected result")]
    Result(#[source] helper::UnexpectedResult),
    /// The helper's code and no more: its message may describe native
    /// state and does not enter the stage's diagnostics.
    #[error("stage attachment denied: {0}")]
    Denied(HelperErrorCode),
    #[error("current boot identity unavailable")]
    BootIdentity(#[source] boot::BootIdError),
    #[error("the kernel's boot identity is the nil UUID")]
    NilBoot,
    #[error("attachment acknowledgment belongs to another boot")]
    BootMismatch,
}

impl From<CallError<ClientError>> for ConnectionError {
    fn from(error: CallError<ClientError>) -> Self {
        match error {
            CallError::Exchange(connection) => Self::Connection(connection),
            CallError::Framing(_) | CallError::RequestTooLarge | CallError::ResponseTooLarge => {
                Self::Encoding(error)
            }
            CallError::Uncorrelated => Self::Correlation,
            CallError::Helper(refusal) => Self::Denied(refusal.code),
            CallError::Unexpected(result) => Self::Result(result),
        }
    }
}

impl From<Incompatible> for ConnectionError {
    fn from(incompatible: Incompatible) -> Self {
        match incompatible {
            Incompatible::Version { .. } => Self::Version(incompatible),
            Incompatible::Missing(_) => Self::Capability(incompatible),
        }
    }
}

impl LinuxConnection {
    /// Establish and negotiate the installed root-owned helper connection.
    /// # Errors
    /// Returns socket, peer identity, boot identity, or protocol negotiation failures.
    pub fn installed(owner: Governance) -> Result<Self, ConnectionError> {
        Self::over(
            owner,
            seqpacket::connect_to_root(
                Path::new(LINUX_HELPER_SOCKET_PATH),
                STAGE_EXCHANGE_TIMEOUT,
                helper::MAX_MESSAGE_SIZE,
            )?,
        )
    }

    /// The stage's connection over `connection`, a socket to the helper
    /// whose listener was verified: this boot's identity read, and the
    /// helper required to attach.
    fn over(owner: Governance, mut connection: Connection) -> Result<Self, ConnectionError> {
        let boot_id = current_boot()?;
        helper::negotiate(
            &helper::HelperRpc::new(&owner).with_send_capacity(connection.capacity()),
            |record| connection.exchange(record),
            "stage-negotiate",
            env!("CARGO_PKG_VERSION"),
            HelperCapability::Attach.into(),
        )
        .map_err(|error| match error {
            NegotiationError::Call(call) => ConnectionError::from(call),
            NegotiationError::Incompatible(incompatible) => ConnectionError::from(incompatible),
        })?;
        Ok(Self {
            owner,
            connection,
            boot_id,
        })
    }

    fn call<R: HelperCall>(
        &mut self,
        request_id: &str,
        request: R,
    ) -> Result<helper::Reply<R>, ConnectionError> {
        Ok(helper::call(
            &helper::HelperRpc::new(&self.owner).with_send_capacity(self.connection.capacity()),
            |record| self.connection.exchange(record),
            request_id,
            request,
        )?)
    }
}

impl StageConnection for LinuxConnection {
    type Error = ConnectionError;
    type Attached = helper::Reply<AttachRequest>;

    fn attach(&mut self, attach: AttachRequest) -> Result<Self::Attached, Self::Error> {
        let response = self.call("stage-attach", attach)?;
        if response.status.boot_id == self.boot_id {
            Ok(response)
        } else {
            Err(ConnectionError::BootMismatch)
        }
    }
}

/// This boot's identity, as the kernel states it (`boot::boot_id`).
fn current_boot() -> Result<BootId, ConnectionError> {
    let bytes = boot::boot_id().map_err(ConnectionError::BootIdentity)?;
    BootId::new(uuid::Uuid::from_bytes(bytes)).map_err(|_| ConnectionError::NilBoot)
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;
