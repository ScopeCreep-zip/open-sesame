//! D-Bus clients, systemd managers and optional desktop integration.

#[cfg(target_os = "linux")]
pub mod application;
#[cfg(all(target_os = "linux", feature = "cosmic"))]
mod backend_cosmic;
#[cfg(all(target_os = "linux", feature = "desktop"))]
mod backend_wlr;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub mod clipboard;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub mod compositor;
#[cfg(all(target_os = "linux", feature = "cosmic"))]
pub mod cosmic_theme;
#[cfg(target_os = "linux")]
pub mod dbus;
#[cfg(target_os = "linux")]
pub mod global_shortcuts;
#[cfg(target_os = "linux")]
pub mod keyring;
#[cfg(target_os = "linux")]
pub mod polkit;
#[cfg(target_os = "linux")]
pub mod switcheroo;
#[cfg(target_os = "linux")]
pub mod systemd;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub mod wayland;

/// Resolve desktop libraries while the daemon can still search the loader path.
/// A missing library is reported again by the connection that requires it.
#[cfg(target_os = "linux")]
pub fn preload() {
    #[cfg(feature = "desktop")]
    if wayland::load_client_library() {
        tracing::info!("libwayland-client loaded before the sandbox");
    } else {
        tracing::warn!(
            "libwayland-client.so.0 not found by the dynamic loader: every Wayland connection of this process fails"
        );
    }
}
