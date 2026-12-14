//! Stage-owned, root-peer-verified seqpacket helper connection.
//!
//! The socket is `sesame_platform_linux::v1::seqpacket`'s and the call is
//! `sesame_storage_protocol::v1::call`'s, as for every client of the
//! helper. What is the stage's own: it requires the attachment capability
//! and nothing else, its records are an attachment's size at most, and an
//! acknowledgement must be of this boot.

use std::path::Path;

use sesame_platform_linux::v1::boot;
use sesame_platform_linux::v1::seqpacket::{self, ClientError, Connection};
use sesame_storage_protocol::v1::session::{
    AttachRequest, AttachResponse, MAX_ATTACH_MESSAGE_SIZE,
};
use sesame_storage_protocol::v1::{
    self as helper, CallError, HelperCall, HelperCapability, HelperErrorCode, Incompatible,
    NegotiationError,
};
use sesame_storage_types::v1::ids::BootId;
use sesame_types::v1::{LINUX_HELPER_SOCKET_PATH, STAGE_EXCHANGE_TIMEOUT};

use super::StageConnection;

pub struct LinuxConnection {
    connection: Connection,
    boot_id: BootId,
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error("stage helper connection: {0}")]
    Connection(ClientError),
    #[error("invalid stage attachment message")]
    Encoding,
    #[error("stage helper protocol is incompatible")]
    Version,
    #[error("stage helper did not advertise attachment")]
    Capability,
    #[error("stage helper returned an unrelated response")]
    Correlation,
    #[error("stage helper returned an unexpected result")]
    Result,
    /// The helper's code and no more: its message may describe native
    /// state and does not enter the stage's diagnostics.
    #[error("stage attachment denied: {0}")]
    Denied(HelperErrorCode),
    #[error("the current boot identity: {0}")]
    BootIdentity(#[source] boot::BootIdError),
    #[error("the kernel's boot identity is the nil UUID")]
    NilBoot,
    #[error("attachment acknowledgment belongs to another boot")]
    BootMismatch,
}

impl From<ClientError> for ConnectionError {
    fn from(error: ClientError) -> Self {
        Self::Connection(error)
    }
}

impl From<CallError<ClientError>> for ConnectionError {
    fn from(error: CallError<ClientError>) -> Self {
        match error {
            CallError::Exchange(connection) => Self::Connection(connection),
            CallError::Framing(_) | CallError::RequestTooLarge | CallError::ResponseTooLarge => {
                Self::Encoding
            }
            CallError::Uncorrelated => Self::Correlation,
            CallError::Helper(refusal) => Self::Denied(refusal.code),
            CallError::Unexpected(_) => Self::Result,
        }
    }
}

impl From<Incompatible> for ConnectionError {
    fn from(incompatible: Incompatible) -> Self {
        match incompatible {
            Incompatible::Version { .. } => Self::Version,
            Incompatible::Missing(_) => Self::Capability,
        }
    }
}

impl LinuxConnection {
    /// Establish and negotiate the installed root-owned helper connection.
    /// # Errors
    /// Returns socket, peer identity, boot identity, or protocol negotiation failures.
    pub fn installed() -> Result<Self, ConnectionError> {
        Self::over(seqpacket::connect_to_root(
            Path::new(LINUX_HELPER_SOCKET_PATH),
            STAGE_EXCHANGE_TIMEOUT,
            MAX_ATTACH_MESSAGE_SIZE,
        )?)
    }

    /// The stage's connection over `connection`, a socket to the helper
    /// whose listener was verified: this boot's identity read, and the
    /// helper required to attach.
    fn over(connection: Connection) -> Result<Self, ConnectionError> {
        let boot_id = current_boot()?;
        let mut connection = Self {
            connection,
            boot_id,
        };
        helper::negotiate(
            |record| connection.connection.exchange(record),
            "stage-negotiate",
            env!("CARGO_PKG_VERSION"),
            &[HelperCapability::Attach],
        )
        .map_err(|error| match error {
            NegotiationError::Call(call) => ConnectionError::from(call),
            NegotiationError::Incompatible(incompatible) => ConnectionError::from(incompatible),
        })?;
        Ok(connection)
    }

    fn call<R: HelperCall>(
        &mut self,
        request_id: &str,
        request: R,
    ) -> Result<R::Response, ConnectionError> {
        Ok(helper::call(
            |record| self.connection.exchange(record),
            request_id,
            request,
        )?)
    }
}

impl StageConnection for LinuxConnection {
    type Error = ConnectionError;

    fn attach(&mut self, attach: AttachRequest) -> Result<AttachResponse, Self::Error> {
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
