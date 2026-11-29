//! Compositor backend trait and detection for Linux Wayland compositors.
//!
//! The [`CompositorBackend`] trait abstracts the toplevel operations
//! daemon-wm performs over two Wayland protocol sets:
//! - `ext_foreign_toplevel_list_v1` + `zcosmic_toplevel_info_v1` +
//!   `zcosmic_toplevel_manager_v1` (COSMIC), in `backend_cosmic`, through
//!   `cosmic-client-toolkit`;
//! - `wlr-foreign-toplevel-management-v1` (Hyprland, sway, niri, Wayfire),
//!   in `backend_wlr`.
//!
//! Both publish into one `wayland::Toplevels` registry on a dedicated
//! dispatch thread, and report every window activation the compositor
//! makes on [`Activations`].
//!
//! To add a new compositor backend:
//! 1. Create `backend_<name>.rs` implementing `CompositorBackend` over a
//!    `wayland::Toplevels` registry.
//! 2. Add `pub(crate) mod backend_<name>;` to `lib.rs`.
//! 3. Add a match arm to `detect_compositor()` below.

use core_types::{Window, WindowId};

/// Where a backend reports each window activation, in the order the
/// compositor made them: a window that becomes activated (focused) is
/// sent, as committed, once per activation, including the window focused
/// when the backend connects.
pub type Activations = tokio::sync::mpsc::UnboundedSender<Window>;

/// The toplevel operations every compositor backend provides.
///
/// Methods are synchronous: the window list is a registry a dispatch
/// thread maintains, and requests are sent on that thread's connection.
pub trait CompositorBackend: Send + Sync {
    /// The open toplevel windows, in the order the compositor announced
    /// them. Recency is reported on the backend's [`Activations`], not by
    /// this order.
    ///
    /// # Errors
    ///
    /// `core_types::Error::Platform` when the registry cannot be read.
    fn list_windows(&self) -> core_types::Result<Vec<Window>>;

    /// Bring window `id` to the foreground with input focus.
    ///
    /// # Errors
    ///
    /// `core_types::Error::Platform` when the window is unknown or the
    /// request cannot be delivered.
    fn activate_window(&self, id: &WindowId) -> core_types::Result<()>;

    /// Ask window `id` to close.
    ///
    /// # Errors
    ///
    /// `core_types::Error::Platform` when the window is unknown or the
    /// request cannot be delivered.
    fn close_window(&self, id: &WindowId) -> core_types::Result<()>;

    /// The backend's name for diagnostics (`cosmic`, `wlr`).
    fn name(&self) -> &'static str;
}

/// Detect and instantiate the compositor backend, reporting window
/// activations on `activations`.
///
/// Detection order:
/// 1. COSMIC-specific protocols (with the `cosmic` feature);
/// 2. wlr-foreign-toplevel-management-v1 (Hyprland, sway, niri).
///
/// # Errors
///
/// `core_types::Error::Platform` when no backend can connect.
pub fn detect_compositor(
    activations: &Activations,
) -> core_types::Result<Box<dyn CompositorBackend>> {
    #[cfg(feature = "cosmic")]
    {
        match crate::backend_cosmic::CosmicBackend::connect(activations.clone()) {
            Ok(backend) => {
                tracing::info!(
                    "compositor backend: cosmic (ext_foreign_toplevel + zcosmic_toplevel)"
                );
                return Ok(Box::new(backend));
            }
            Err(e) => {
                tracing::info!("cosmic backend unavailable, trying wlr: {e}");
            }
        }
    }

    match crate::backend_wlr::WlrBackend::connect(activations.clone()) {
        Ok(backend) => {
            tracing::info!("compositor backend: wlr-foreign-toplevel-management-v1");
            Ok(Box::new(backend))
        }
        Err(e) => Err(core_types::Error::Platform(format!(
            "no supported compositor backend: {e}"
        ))),
    }
}
