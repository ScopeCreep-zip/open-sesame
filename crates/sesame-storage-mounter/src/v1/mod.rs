//! Boot-time workspace volume mounter implementation.
//!
//! Fixed authority: read enrollment, mount by UUID, verify identity, exit.
//! Accepts no arguments, reads no user configuration, never selects by label.

use std::process::ExitCode;

pub mod error;
#[cfg(target_os = "macos")]
pub mod mount;
#[cfg(target_os = "macos")]
pub mod verify;

use error::MounterError;
use sesame_types::v1::exact::driver::Governance;

/// Runs the mounter once, reading the enrollment under the binary's
/// `owner`. Returns success only after the enrolled volume is mounted and
/// verified.
pub fn run(owner: Governance) -> ExitCode {
    if let Err(error) = sesame_logging::v1::install(sesame_logging::v1::Process::Mounter) {
        eprintln!("sesame-storage-mounter: {error}");
        return ExitCode::FAILURE;
    }
    match mount_enrolled(owner) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %error, "workspace mount failed");
            ExitCode::FAILURE
        }
    }
}

/// The mounter accepts no arguments; any argument is a refusal.
fn require_no_arguments() -> Result<(), MounterError> {
    let count = std::env::args_os().skip(1).count();
    if count == 0 {
        Ok(())
    } else {
        Err(MounterError::UnexpectedArguments { count })
    }
}

/// The installed enrollment (`EnrollmentStore::installed`: the helper's
/// state directory under root-private custody, canonical `/workspace`),
/// read as the helper's backend reads it, then mounted and verified.
#[cfg(target_os = "macos")]
fn mount_enrolled(owner: Governance) -> Result<(), MounterError> {
    use sesame_storage_enrollment::v1::store::EnrollmentStore;

    require_no_arguments()?;
    let store = EnrollmentStore::installed(std::sync::Arc::new(owner));
    let enrollment = store
        .load()?
        .ok_or_else(|| MounterError::EnrollmentAbsent { path: store.path() })?;
    let outcome = mount::ensure_mounted(&enrollment)?;
    verify::verify_mount(&enrollment)?;
    tracing::info!(
        mount_point = %enrollment.mount_point().display(),
        volume = %enrollment.volume_uuid().as_uuid(),
        container = %enrollment.container_uuid().as_uuid(),
        ?outcome,
        "workspace volume mounted and verified"
    );
    Ok(())
}

// The enrollment is macOS's; elsewhere there is nothing for the owner to
// read under.
#[cfg(not(target_os = "macos"))]
fn mount_enrolled(_owner: Governance) -> Result<(), MounterError> {
    require_no_arguments()?;
    Err(MounterError::UnsupportedPlatform)
}
