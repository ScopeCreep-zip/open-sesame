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

use sesame_storage_backend::v1::BackendError;
use sesame_storage_backend::v1::specification::{AccountResolver, OwnerAccount};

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
pub fn run(activation: Activation) -> Result<(), linux::ServiceError> {
    linux::run(activation)
}

/// Run the platform service until launchd terminates the process.
///
/// # Errors
///
/// Fatal service failure before the listener is active.
#[cfg(target_os = "macos")]
pub fn run() -> Result<(), macos::ServiceError> {
    macos::run()
}
