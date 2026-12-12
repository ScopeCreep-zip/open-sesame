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

/// The helper's own subscriber: events to stderr (the journal or launchd's
/// log), filtered by `RUST_LOG`, `warn` when unset. The helper links none
/// of the user daemons' lifecycle (`sesame-daemon`: the bus, its sandbox),
/// which a root process has no use for.
fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
}

#[cfg(target_os = "linux")]
const USAGE: &str = "usage: sesame-storage-helper [render-linux-units <dir> | identity]";

#[cfg(target_os = "linux")]
pub fn run() -> ExitCode {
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
            init_tracing();
            match transport::run(activation) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    tracing::error!(%error, "service failed");
                    ExitCode::FAILURE
                }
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
pub fn run() -> ExitCode {
    init_tracing();
    let mut arguments = std::env::args_os().skip(1);
    let command = arguments.next();
    if arguments.next().is_some() {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    }
    match command.as_deref().and_then(|command| command.to_str()) {
        Some("serve") => match transport::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                tracing::error!(%error, "service failed");
                ExitCode::FAILURE
            }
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
