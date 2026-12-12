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

use std::path::Path;
use std::sync::Arc;

use sesame_platform_unix::v1::custody::CustodyPolicy;
use sesame_storage_backend::v1::{BackendError, StorageBackend};
use sesame_storage_engine::v1::coordinator::{Coordinator, CoordinatorError};
use sesame_storage_engine::v1::journal::{FileJournal, JournalIdentity, JournalOpenError};
use sesame_storage_engine::v1::recovery::StartupResult;
use sesame_storage_engine::v1::traits::{OsEntropy, SystemClock};
use sesame_storage_enrollment::v1::store::EnrollmentStore;
use sesame_storage_macos::v1::action::MacOsAction;
use sesame_storage_macos::v1::backend::MacOsBackend;
use sesame_storage_macos::v1::condition::MacOsCondition;
use sesame_storage_protocol::v1::PROTOCOL_VERSION;
use sesame_types::v1::{JOURNAL_FILENAME, MACOS_HELPER_STATE_DIR, PRODUCT_DOMAIN};

pub use listener::run_workspace_helper_listener;

use super::SystemAccounts;
use crate::v1::authentication::OperationAuthorizer;
use crate::v1::authentication::engine::EngineAuthorizer;
use crate::v1::authentication::macos::production_authorizer;

/// Fatal service failure; launchd restarts the helper on the next
/// message.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("audit custody startup: {0}")]
    AuditCustody(#[from] crate::v1::audit_custody::CustodyServiceError),
    #[error("storage backend: {0}")]
    Backend(#[from] BackendError),
    #[error("journal: {0}")]
    Journal(#[from] JournalOpenError),
    #[error("startup recovery: {0}")]
    Recovery(#[from] CoordinatorError),
    #[error("listener: {0}")]
    Listener(#[from] sesame_platform_macos::v1::xpc::ListenerError),
}

/// Compose the service, recover, and serve until launchd terminates
/// the process.
///
/// # Errors
///
/// Custody, journal, recovery, or listener setup failures.
pub fn run() -> Result<(), ServiceError> {
    let authorizer: Arc<dyn OperationAuthorizer> = Arc::new(production_authorizer());
    let coordinator = Arc::new(compose(Arc::clone(&authorizer))?);
    for (operation_id, result) in coordinator.recover_on_startup()? {
        match result {
            StartupResult::Completed(_) => {
                tracing::info!(%operation_id, "recovered operation completed");
            }
            StartupResult::AwaitingAuthorization => {
                tracing::info!(%operation_id, "recovered operation awaits authorization");
            }
            StartupResult::Failed(error) => {
                tracing::error!(%operation_id, %error, "recovery failed");
            }
        }
    }
    run_workspace_helper_listener(coordinator, authorizer)
}

/// Production composition: the canonical APFS backend over the installed
/// enrollment store and the system's accounts, root-custody journal, the
/// helper's authority (Authorization Services), this build's protocol.
fn compose(
    authorizer: Arc<dyn OperationAuthorizer>,
) -> Result<Coordinator<impl StorageBackend + 'static>, ServiceError> {
    let journal = FileJournal::<MacOsAction, MacOsCondition>::open(
        Path::new(MACOS_HELPER_STATE_DIR),
        CustodyPolicy::ROOT_PRIVATE,
        JOURNAL_FILENAME,
        &JournalIdentity {
            product_domain: PRODUCT_DOMAIN.to_owned(),
            helper_version: env!("CARGO_PKG_VERSION").to_owned(),
        },
    )?;
    Ok(Coordinator::new(
        Arc::new(MacOsBackend::canonical(
            EnrollmentStore::installed(),
            SystemAccounts,
        )?),
        Arc::new(SystemClock),
        Box::new(OsEntropy),
        Arc::new(journal),
        Arc::new(EngineAuthorizer(authorizer)),
        PROTOCOL_VERSION,
    ))
}
