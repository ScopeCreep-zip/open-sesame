//! macOS privileged helper service over public libxpc.
//!
//! launchd starts the helper on demand for its Mach service
//! (`HELPER_MACH_SERVICE`, registered in the generated LaunchDaemon
//! plist). Startup:
//!
//! ```text
//! open the journal under root custody (lifetime writer lock)
//! → recover incomplete operations (never replans)
//! → listener with the exact CLI peer requirement, then dispatch_main
//! ```
//!
//! Per connection (`platform_macos::xpc::LibXpcListener`): the peer
//! requirement is installed before activation; every received message
//! passes `xpc_peer_requirement_match_received_message`,
//! `SecCodeCreateWithXPCMessage` validation against the exact Team ID
//! and signing identifier, and strict record-shape checks before its
//! bytes reach `Session`. The principal is the connection's EUID, EGID,
//! and audit session (must be > 0) plus the validated code identity.
//!
//! There is no NSXPC, no private audit-token access, and no fallback.

pub mod listener;

use std::sync::Arc;

use sesame_storage_backend::v1::BackendError;
use sesame_storage_engine::v1::coordinator::CoordinatorError;
use sesame_storage_engine::v1::journal::JournalOpenError;
use sesame_storage_enrollment::v1::store::EnrollmentStore;
use sesame_storage_macos::v1::backend::MacOsBackend;

pub use listener::run_workspace_helper_listener;

use super::SystemAccounts;
use crate::v1::authentication::OperationAuthorizer;
use crate::v1::authentication::macos::production_authorizer;

/// Fatal service failure; launchd restarts the helper on the next
/// message.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("audit custody startup failed")]
    AuditCustody(#[from] crate::v1::audit_custody::CustodyServiceError),
    #[error("storage backend startup failed")]
    Backend(#[from] BackendError),
    #[error("journal open failed")]
    Journal(#[from] JournalOpenError),
    #[error("startup recovery failed")]
    Recovery(#[from] CoordinatorError),
    #[error("XPC listener startup failed")]
    Listener(#[from] sesame_platform_macos::v1::xpc::ListenerError),
}

/// Compose the service, recover, and serve until launchd terminates
/// the process.
///
/// # Errors
///
/// Custody, journal, recovery, or listener setup failures.
pub fn run(owner: sesame_types::v1::exact::driver::Governance) -> Result<(), ServiceError> {
    let authorizer: Arc<dyn OperationAuthorizer> = Arc::new(production_authorizer());
    let owner = Arc::new(owner);
    let coordinator = super::recover(
        &owner,
        &authorizer,
        super::journal(&owner)?,
        MacOsBackend::canonical(
            EnrollmentStore::installed(Arc::clone(&owner)),
            SystemAccounts,
        )?,
    )?;
    run_workspace_helper_listener(owner, coordinator, authorizer)
}
