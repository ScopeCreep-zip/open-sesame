//! The window manager: the Wayland overlay window switcher and launcher.
//!
//! [`controller::OverlayController`] owns every overlay decision;
//! [`commands::Runtime`] executes its commands and [`serve`] feeds it the
//! daemon's events. The overlay renders on its own thread
//! ([`surface::wayland`]), whose keyboard is the one source of the
//! overlay's keys. `daemon::main` runs the daemon.
//!
//! The parts are Linux's; [`main`] is the executable's entry on every
//! target.

#[cfg(target_os = "linux")]
pub mod commands;
#[cfg(target_os = "linux")]
mod commands_unlock;
#[cfg(target_os = "linux")]
pub mod controller;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod hints;
#[cfg(target_os = "linux")]
pub mod mru;
#[cfg(target_os = "linux")]
pub mod render;
#[cfg(target_os = "linux")]
pub mod search;
#[cfg(target_os = "linux")]
pub mod serve;
#[cfg(target_os = "linux")]
pub mod surface;
#[cfg(target_os = "linux")]
pub mod winlist;

/// The executable's entry: the window manager daemon (`daemon::main`).
#[cfg(target_os = "linux")]
pub use daemon::main;

/// The executable's entry where the daemon does not run.
///
/// # Errors
///
/// Always: the window manager daemon runs on Linux only.
#[cfg(not(target_os = "linux"))]
pub fn main(_: sesame_types::v1::exact::driver::Governance) -> anyhow::Result<()> {
    anyhow::bail!("the window manager daemon runs on Linux only")
}
