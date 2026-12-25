//! Privileged workspace storage helper entry point.
//!
//! Linux: with no arguments, the systemd-activated service (the
//! activation descriptor is consumed first, while single-threaded).
//! `render-linux-units <dir>` renders packaging artifacts from the
//! generated identity (build tooling; never a transport).
//!
//! macOS: `serve` (from the `LaunchDaemon` plist), `install` and
//! `uninstall` (from the package scripts, as root), `identity` (print
//! the generated identity manifest for packaging validation).
//!
//! An installation's audit history is enrolled over the service's own
//! connection (`CustodyOperation::Enroll`), never by a command here.

use std::process::ExitCode;

#[cfg(target_os = "macos")]
use super::install;
#[cfg(target_os = "linux")]
use super::packaging;
use super::transport;
use sesame_types::v1::IDENTITY_MANIFEST_JSON;
use sesame_types::v1::exact::driver::Governance;

fn service_failed(error: &(dyn std::error::Error + 'static)) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        use sesame_platform_linux_bus::v1::systemd::UnitError;
        let manager = UnitError::in_chain(error);
        tracing::error!(
            %error, class = manager.map(UnitError::class),
            method_error = manager.and_then(UnitError::refusal),
            errno = sesame_types::v1::PrivateCause::errno(error), "service failed"
        );
    }
    #[cfg(target_os = "macos")]
    tracing::error!(%error, "service failed");
    ExitCode::FAILURE
}

/// Install the helper's subscriber, the one every process of the product
/// installs: `sesame_logging::v1::Process::Helper` states its stream, its
/// format and its level. `false`, with the reason on standard error, where
/// none is installed: the helper serves nothing it cannot log.
fn logging_installed() -> bool {
    match sesame_logging::v1::install(sesame_logging::v1::Process::Helper) {
        Ok(()) => true,
        Err(error) => {
            eprintln!("sesame-storage-helper: {error}");
            false
        }
    }
}

#[cfg(target_os = "linux")]
const USAGE: &str = "usage: sesame-storage-helper [render-linux-units <dir> | identity]";

#[cfg(target_os = "linux")]
#[must_use]
pub fn run(owner: Governance) -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    match arguments.next() {
        None => {
            // SAFETY: first statement of the service path; no other thread
            // exists yet.
            #[expect(
                unsafe_code,
                reason = "socket activation consumes descriptor 3 and its environment while single-threaded"
            )]
            let activation = match unsafe { transport::activate() } {
                Ok(activation) => activation,
                Err(error) => {
                    eprintln!("sesame-storage-helper: {error}");
                    return ExitCode::FAILURE;
                }
            };
            if !logging_installed() {
                return ExitCode::FAILURE;
            }
            match transport::run(activation, owner) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => service_failed(&error),
            }
        }
        Some(command) if command == "render-linux-units" => {
            let (Some(directory), None) = (arguments.next(), arguments.next()) else {
                eprintln!("{USAGE}");
                return ExitCode::FAILURE;
            };
            match packaging::render(std::path::Path::new(&directory)) {
                Ok(written) => {
                    for path in written {
                        println!("{}", path.display());
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("sesame-storage-helper render-linux-units: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(command) if command == "identity" && arguments.next().is_none() => {
            print!("{IDENTITY_MANIFEST_JSON}");
            ExitCode::SUCCESS
        }
        Some(_) => {
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "macos")]
const USAGE: &str = "usage: sesame-storage-helper serve | install | uninstall | identity";

#[cfg(target_os = "macos")]
#[must_use]
pub fn run(owner: Governance) -> ExitCode {
    if !logging_installed() {
        return ExitCode::FAILURE;
    }
    let mut arguments = std::env::args_os().skip(1);
    let command = arguments.next();
    if arguments.next().is_some() {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    }
    match command.as_deref().and_then(|command| command.to_str()) {
        Some("serve") => match transport::run(owner) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => service_failed(&error),
        },
        Some("install") => match install::install() {
            Ok(report) => {
                println!("{report:#?}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("sesame-storage-helper install: {error}");
                ExitCode::FAILURE
            }
        },
        Some("uninstall") => match install::uninstall() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sesame-storage-helper uninstall: {error}");
                ExitCode::FAILURE
            }
        },
        Some("identity") => {
            print!("{IDENTITY_MANIFEST_JSON}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::transport::linux::ServiceError;
    #[cfg(target_os = "macos")]
    use super::transport::macos::ServiceError;
    use super::*;
    use sesame_storage_engine::v1::journal::JournalOpenError;

    #[test]
    fn unsupported_journal_stops_the_service() {
        let failure = ServiceError::Journal(JournalOpenError::UnsupportedSchema { found: 1 });
        let (exit, log) =
            sesame_logging::v1::capture_log(tracing::Level::ERROR, || service_failed(&failure));
        assert_eq!(exit, ExitCode::FAILURE);
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("service failed"));
    }
}
