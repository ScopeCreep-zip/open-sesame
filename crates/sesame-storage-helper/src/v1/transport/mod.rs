//! Platform service transports.
//!
//! Linux: a systemd socket-activated `SOCK_SEQPACKET` service; the
//! activation descriptor is taken first, while single-threaded.
//! macOS: a launchd Mach-service listener over public libxpc.

pub mod frame;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("the workspace helper supports only Linux and macOS");

use sesame_platform_unix::v1::custody::CustodyPolicy;
use sesame_storage_backend::v1::specification::{AccountResolver, OwnerAccount};
use sesame_storage_backend::v1::{BackendError, StorageBackend};
use sesame_storage_engine::v1::coordinator::{Coordinator, CoordinatorError};
use sesame_storage_engine::v1::journal::{FileJournal, JournalIdentity, JournalOpenError};
use sesame_storage_engine::v1::recovery::StartupResult;
use sesame_storage_engine::v1::traits::{JournalStore, OsEntropy, SystemClock};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{JOURNAL_FILENAME, PRODUCT_DOMAIN};
use std::path::Path;
use std::sync::Arc;

use crate::v1::authentication::OperationAuthorizer;
use crate::v1::authentication::engine::EngineAuthorizer;

#[cfg(target_os = "linux")]
use sesame_types::v1::LINUX_HELPER_STATE_DIR as STATE_DIR;
#[cfg(target_os = "macos")]
use sesame_types::v1::MACOS_HELPER_STATE_DIR as STATE_DIR;

#[cfg(target_os = "linux")]
type InstalledJournal = FileJournal<
    sesame_storage_linux::v1::backend::LinuxAction,
    sesame_storage_linux::v1::backend::LinuxCondition,
>;
#[cfg(target_os = "macos")]
type InstalledJournal = FileJournal<
    sesame_storage_macos::v1::action::MacOsAction,
    sesame_storage_macos::v1::condition::MacOsCondition,
>;

/// The installed journal, read and written under the binary's `owner`.
fn journal(owner: &Arc<Governance>) -> Result<InstalledJournal, JournalOpenError> {
    use sesame_types::v1::exact::identifier::{Build, ProductDomain};
    // Both are fixed at build time; one outside its rule names no journal.
    let unidentified = |_| JournalOpenError::Encoding("journal identity is outside its rule");
    InstalledJournal::open(
        Arc::clone(owner),
        Path::new(STATE_DIR),
        CustodyPolicy::ROOT_PRIVATE,
        JOURNAL_FILENAME,
        &JournalIdentity {
            product_domain: ProductDomain::new(PRODUCT_DOMAIN).map_err(unidentified)?,
            helper_version: Build::new(env!("CARGO_PKG_VERSION")).map_err(unidentified)?,
        },
    )
}

/// Both listeners publish the coordinator only after startup recovery.
fn recover<B: StorageBackend>(
    owner: &Arc<Governance>,
    authorizer: &Arc<dyn OperationAuthorizer>,
    journal: impl JournalStore<B::Action, B::Condition> + 'static,
    backend: B,
) -> Result<Arc<Coordinator<B>>, CoordinatorError> {
    let coordinator = Coordinator::new(
        Arc::clone(owner),
        Arc::new(backend),
        Arc::new(SystemClock),
        Box::new(OsEntropy),
        Arc::new(journal),
        Arc::new(EngineAuthorizer(Arc::clone(authorizer))),
        sesame_storage_protocol::v1::PROTOCOL_VERSION,
    );
    for (operation_id, result) in coordinator.recover_on_startup()? {
        match result {
            StartupResult::Completed(_) => {
                tracing::info!(%operation_id, "recovered operation completed");
            }
            StartupResult::AwaitingAuthorization => {
                tracing::info!(%operation_id, "recovered operation awaits authorization");
            }
            StartupResult::Failed(CoordinatorError::RecoveryRequired { .. }) => {}
            StartupResult::Failed(error) => {
                let code = crate::v1::session::helper_error(&error).code;
                tracing::error!(%operation_id, %code, errno = sesame_types::v1::PrivateCause::errno(&error), "recovery failed");
            }
        }
    }
    Ok(Arc::new(coordinator))
}

/// The system's name service, as a backend resolves a workspace owner
/// (`sesame_platform_unix::v1::account`): the one resolver either
/// platform's backend is composed with.
pub(crate) struct SystemAccounts;

impl AccountResolver for SystemAccounts {
    fn resolve(&self, name: &str) -> Result<Option<OwnerAccount>, BackendError> {
        sesame_platform_unix::v1::account::resolve(name)
            .map(|found| {
                found.map(|account| OwnerAccount {
                    uid: account.uid,
                    gid: account.gid,
                })
            })
            .map_err(|error| BackendError::Inaccessible {
                subject: format!("the account `{name}`"),
                source: Box::new(error),
            })
    }
}

/// Service endpoint handed over by the service manager.
#[cfg(target_os = "linux")]
pub use linux::Activation;

/// Take the service endpoint from the service manager.
///
/// # Safety
///
/// Must be the first thing `main` does, while the process is
/// single-threaded: the Linux transport consumes the socket-activation
/// environment and descriptor 3.
///
/// # Errors
///
/// Missing or inconsistent activation state.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "forwards the activation contract: descriptor 3 taken while single-threaded"
)]
pub unsafe fn activate() -> Result<Activation, linux::ServiceError> {
    // SAFETY: forwarded from this function's contract.
    unsafe { linux::activate() }
}

/// Run the platform service until a fatal error.
///
/// # Errors
///
/// Fatal service failure; the service manager restarts the helper.
#[cfg(target_os = "linux")]
pub fn run(
    activation: Activation,
    owner: sesame_types::v1::exact::driver::Governance,
) -> Result<(), linux::ServiceError> {
    linux::run(activation, owner)
}

/// Run the platform service until launchd terminates the process.
///
/// # Errors
///
/// Fatal service failure before the listener is active.
#[cfg(target_os = "macos")]
pub fn run(owner: sesame_types::v1::exact::driver::Governance) -> Result<(), macos::ServiceError> {
    macos::run(owner)
}
