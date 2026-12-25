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

#[cfg(all(test, target_os = "linux"))]
std::thread_local! {
    static REFUSE_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

// Exercise the allocator's real capacity refusal at a selected preparation step.
#[cfg(target_os = "linux")]
fn reservation(count: usize) -> usize {
    #[cfg(test)]
    if let Some(remaining) = REFUSE_AFTER.get() {
        REFUSE_AFTER.set(remaining.checked_sub(1));
        if remaining == 0 {
            return usize::MAX;
        }
    }
    count
}

#[cfg(target_os = "linux")]
fn rows<T>(count: usize) -> Result<Vec<T>, std::collections::TryReserveError> {
    let mut values = Vec::new();
    values.try_reserve_exact(reservation(count))?;
    Ok(values)
}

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
pub fn main(
    _: sesame_types::v1::exact::driver::Governance,
) -> anyhow::Result<std::process::ExitCode> {
    anyhow::bail!("the launcher daemon runs on Linux only")
}
