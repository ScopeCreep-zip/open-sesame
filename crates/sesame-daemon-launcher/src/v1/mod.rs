//! The launcher's parts: the desktop's applications (`catalog`), the
//! application each desktop role resolves to (`default_apps`), an entry's
//! command lines (`exec`), the terminal a terminal entry runs in
//! (`terminal`), a launched application's environment (`environment`) and
//! GPU (`gpu`), starting its process (`spawn`), the launch that composes
//! them (`launch`), the watch that keeps the catalog current (`watch`),
//! and the daemon that serves them on the bus (`daemon`).
//!
//! The parts are Linux's; [`main`] is the executable's entry on every
//! target.

#[cfg(target_os = "linux")]
pub mod catalog;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod default_apps;
#[cfg(target_os = "linux")]
pub mod environment;
#[cfg(target_os = "linux")]
pub mod exec;
#[cfg(target_os = "linux")]
pub mod gpu;
#[cfg(target_os = "linux")]
pub mod launch;
#[cfg(target_os = "linux")]
pub mod spawn;
#[cfg(target_os = "linux")]
pub mod terminal;
#[cfg(target_os = "linux")]
pub mod watch;

/// The executable's entry: the launcher daemon, or with the `exec`
/// subcommand the helper an application process starts as
/// (`daemon::main`).
#[cfg(target_os = "linux")]
pub use daemon::main;

/// The executable's entry where the daemon does not run.
///
/// # Errors
///
/// Always: the launcher daemon runs on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn main() -> anyhow::Result<std::process::ExitCode> {
    anyhow::bail!("the launcher daemon runs on Linux only")
}
