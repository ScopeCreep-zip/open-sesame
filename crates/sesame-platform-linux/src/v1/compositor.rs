//! Compositor backend trait and detection for Linux Wayland compositors.
//!
//! The [`CompositorBackend`] trait abstracts the toplevel operations
//! the window manager performs over two Wayland protocol sets:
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
//! 2. Add `pub(crate) mod backend_<name>;` to `v1/mod.rs`.
//! 3. Add a match arm to `detect_compositor()` below.

use sesame_types::v1::{Window, WindowId};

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
    /// `sesame_types::v1::Error::Platform` when the registry cannot be read.
    fn list_windows(&self) -> sesame_types::v1::Result<Vec<Window>>;

    /// Bring window `id` to the foreground with input focus.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the window is unknown or the
    /// request cannot be delivered.
    fn activate_window(&self, id: &WindowId) -> sesame_types::v1::Result<()>;

    /// Ask window `id` to close.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the window is unknown or the
    /// request cannot be delivered.
    fn close_window(&self, id: &WindowId) -> sesame_types::v1::Result<()>;

    /// The backend's name for diagnostics (`cosmic`, `wlr`).
    fn name(&self) -> &'static str;
}

/// Why no compositor backend is available.
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    /// The connection to the compositor failed.
    #[error("Wayland connection failed: {0}")]
    Connect(#[from] crate::v1::wayland::ConnectFailure),
    /// The compositor offers neither backend's protocols.
    #[error("no supported compositor backend: {0}")]
    Unsupported(sesame_types::v1::Error),
}

impl DetectError {
    /// Whether the failure is the daemon's own (its sandbox or unit): a
    /// defect, not the session's limitation.
    #[must_use]
    pub fn is_defect(&self) -> bool {
        matches!(self, Self::Connect(failure) if failure.is_defect())
    }
}

/// Detect and instantiate the compositor backend on the compositor at
/// `socket` (`sesame_layout::v1::Layout::wayland_socket`), reporting window
/// activations on `activations`.
///
/// One connection ([`crate::v1::wayland::connect`]) is offered to each backend
/// in order:
/// 1. COSMIC-specific protocols (with the `cosmic` feature);
/// 2. wlr-foreign-toplevel-management-v1 (Hyprland, sway, niri).
///
/// # Errors
///
/// [`DetectError::Connect`] when the compositor cannot be reached;
/// [`DetectError::Unsupported`] when it offers neither backend's protocols.
pub fn detect_compositor(
    socket: &std::path::Path,
    activations: &Activations,
) -> Result<Box<dyn CompositorBackend>, DetectError> {
    let conn = crate::v1::wayland::connect(socket)?;
    #[cfg(feature = "cosmic")]
    {
        match crate::v1::backend_cosmic::CosmicBackend::connect(conn.clone(), activations.clone()) {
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

    match crate::v1::backend_wlr::WlrBackend::connect(conn, activations.clone()) {
        Ok(backend) => {
            tracing::info!("compositor backend: wlr-foreign-toplevel-management-v1");
            Ok(Box::new(backend))
        }
        Err(e) => Err(DetectError::Unsupported(e)),
    }
}
