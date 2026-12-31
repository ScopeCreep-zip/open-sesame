//! Wayland client plumbing: the one connection to the compositor every
//! client of this crate makes ([`connect`]), the toplevel registry both
//! compositor backends publish into, the dispatch loop of a dedicated event
//! thread, and decoding of packed toplevel state arrays.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec};
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{AppId, WindowId};
use wayland_client::backend::{ReadEventsGuard, WaylandError};
use wayland_client::{Connection, EventQueue};

use crate::v1::compositor::Activations;

/// Why a connection to the compositor failed.
#[derive(Debug, thiserror::Error)]
pub enum ConnectFailure {
    /// No compositor answers at the socket: no session, or a stale socket.
    /// The session lacks one; the daemon runs without it.
    #[error("no compositor at {}", path.display())]
    NoCompositor {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The socket is there and connecting to it is not permitted (`EACCES`,
    /// `EPERM`): the daemon's sandbox or unit does not admit it.
    #[error("connecting to {} is not permitted", path.display())]
    Denied {
        path: PathBuf,
        source: std::io::Error,
    },
    /// libwayland-client is not loaded: the dynamic loader found no
    /// `libwayland-client.so.0` when the sandbox was applied
    /// (`crate::v1::preload` loads it first): the installation
    /// lacks the library.
    #[error("libwayland-client could not be loaded")]
    NoLibrary,
}

impl ConnectFailure {
    /// Whether the failure is the daemon's own (its sandbox or unit), not
    /// the session's: a defect to report as an error, not a degraded mode.
    #[must_use]
    pub fn is_defect(&self) -> bool {
        matches!(self, Self::Denied { .. } | Self::NoLibrary)
    }
}

/// Load libwayland-client: `dlopen(3)` of its soname
/// (`libwayland-client.so.0`), resolved through the dynamic loader's
/// search (`RUNPATH`, `LD_LIBRARY_PATH`, the loader cache, the default
/// directories). wayland-sys loads it once per process and keeps the
/// handle, so every later connection, from this crate or a toolkit on the
/// same backend, uses it. `crate::v1::preload` calls this while
/// the process is unconfined: the search (`openat` and `newfstatat` on each
/// directory, elf/dl-load.c `open_path`) never runs under Landlock or
/// seccomp. Whether the library was found, [`connect`] reports
/// ([`ConnectFailure::NoLibrary`]).
pub(crate) fn load_client_library() -> bool {
    wayland_sys::client::is_lib_available()
}

/// Connect to the compositor listening at `socket`
/// (`sesame_layout::v1::Layout::wayland_socket`).
///
/// # Errors
///
/// [`ConnectFailure`]: libwayland-client not loaded, no compositor at the
/// socket, or a connection the sandbox refuses.
pub fn connect(socket: &Path) -> Result<Connection, ConnectFailure> {
    if !load_client_library() {
        return Err(ConnectFailure::NoLibrary);
    }
    let stream = UnixStream::connect(socket).map_err(|source| {
        let path = socket.to_path_buf();
        if source.kind() == std::io::ErrorKind::PermissionDenied {
            ConnectFailure::Denied { path, source }
        } else {
            ConnectFailure::NoCompositor { path, source }
        }
    })?;
    Connection::from_socket(stream).map_err(|_| ConnectFailure::NoLibrary)
}

/// One committed toplevel: the window it lists as, and the protocol handle
/// requests on it are sent with.
#[derive(Debug, Clone)]
pub(crate) struct Toplevel<H> {
    pub id: WindowId,
    pub app_id: String,
    pub title: String,
    pub state: ToplevelState,
    pub handle: H,
}

impl<H> Toplevel<H> {
    /// Whether the toplevel is listed: one whose app id is empty or holds a
    /// control character is not, since no hint or binding can name it. The
    /// id is its client's to choose.
    fn listed(&self) -> bool {
        Identifier::check(&self.app_id).is_ok()
    }

    /// Whether the toplevel is the listed, activated (focused) window an
    /// activation report names.
    fn focused(&self) -> bool {
        self.listed() && self.state.activated
    }

    /// The window the toplevel lists as; none when it is not listed.
    fn window(&self) -> Option<sesame_types::v1::Window> {
        let app_id = AppId::new(self.app_id.as_str()).ok()?;
        Some(self.state.window(self.id, app_id, self.title.as_str()))
    }
}

/// The toplevels a backend tracks, written by its dispatch thread at each
/// protocol commit point and read by its callers. Entries keep the order
/// the compositor announced them in. Each transition of a toplevel to
/// activated is reported on `activations`: the compositor's activation
/// events are the one source of window recency.
#[derive(Debug)]
pub(crate) struct Toplevels<H> {
    entries: Vec<Toplevel<H>>,
    activations: Activations,
}

impl<H: Clone> Toplevels<H> {
    /// No toplevels yet; activations are reported on `activations`.
    pub(crate) fn new(activations: Activations) -> Self {
        Self {
            entries: Vec::new(),
            activations,
        }
    }

    /// Commit `toplevel`: replace the entry of its id in place or append
    /// it, and report it when it became the focused window (it was not
    /// focused, listed, or known before).
    pub(crate) fn commit(&mut self, toplevel: Toplevel<H>) {
        let report = toplevel.window().filter(|window| window.is_focused);
        let id = toplevel.id;
        let existing = self.entries.iter_mut().find(|entry| entry.id == id);
        let was_focused = if let Some(entry) = existing {
            std::mem::replace(entry, toplevel).focused()
        } else {
            self.entries.push(toplevel);
            false
        };
        if let Some(window) = report.filter(|_| !was_focused)
            && self.activations.send(window).is_err()
        {
            tracing::debug!(window_id = %id, "activation consumer gone");
        }
    }

    /// Remove the toplevel `id`.
    pub(crate) fn close(&mut self, id: &WindowId) {
        self.entries.retain(|entry| entry.id != *id);
    }

    /// The listed windows, in the compositor's announcement order.
    pub(crate) fn windows(&self) -> Vec<sesame_types::v1::Window> {
        self.entries.iter().filter_map(Toplevel::window).collect()
    }

    /// The request handle of toplevel `id`.
    fn handle(&self, id: &WindowId) -> Option<H> {
        self.entries
            .iter()
            .find(|entry| entry.id == *id)
            .map(|entry| entry.handle.clone())
    }
}

/// `toplevels`, locked.
///
/// # Errors
///
/// `sesame_types::v1::Error::Platform` when the lock is poisoned: the dispatch
/// thread panicked mid-commit.
pub(crate) fn locked<H>(
    toplevels: &Mutex<Toplevels<H>>,
) -> sesame_types::v1::Result<MutexGuard<'_, Toplevels<H>>> {
    toplevels
        .lock()
        .map_err(|e| sesame_types::v1::Error::Platform(format!("toplevel registry poisoned: {e}")))
}

/// Send `request` on the handle of toplevel `id` and flush it on `conn`,
/// the dispatch thread's connection.
///
/// # Errors
///
/// `sesame_types::v1::Error::Platform` when the window is unknown, the registry
/// is poisoned, or the flush fails.
pub(crate) fn request<H: Clone>(
    toplevels: &Mutex<Toplevels<H>>,
    conn: &Connection,
    id: &WindowId,
    request: impl FnOnce(&H),
) -> sesame_types::v1::Result<()> {
    let handle = locked(toplevels)?
        .handle(id)
        .ok_or_else(|| sesame_types::v1::Error::Platform(format!("window {id} not found")))?;
    request(&handle);
    conn.flush()
        .map_err(|e| sesame_types::v1::Error::Platform(format!("Wayland flush failed: {e}")))
}

/// Whether a wlr toplevel `state` event's packed array (native-endian
/// `u32` values) holds `value`. A trailing partial element is not a value.
fn has_state(packed: &[u8], value: u32) -> bool {
    let (states, _) = packed.as_chunks::<4>();
    states.contains(&value.to_ne_bytes())
}

/// The values a toplevel protocol's `state` enum assigns to the states
/// the window manager reports.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StateValues {
    pub activated: u32,
    pub minimized: u32,
    pub fullscreen: u32,
}

/// The state values of `zwlr_foreign_toplevel_handle_v1`, read by the wlr
/// backend.
pub(crate) const WLR_STATE: StateValues = {
    use wayland_protocols_wlr::foreign_toplevel::v1::client::zwlr_foreign_toplevel_handle_v1::State;
    StateValues {
        activated: State::Activated as u32,
        minimized: State::Minimized as u32,
        fullscreen: State::Fullscreen as u32,
    }
};

/// A toplevel's state, from its last `state` event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ToplevelState {
    pub activated: bool,
    pub minimized: bool,
    pub fullscreen: bool,
}

impl ToplevelState {
    /// The state a `state` event's packed array reports under `values`.
    pub(crate) fn decode(packed: &[u8], values: StateValues) -> Self {
        Self {
            activated: has_state(packed, values.activated),
            minimized: has_state(packed, values.minimized),
            fullscreen: has_state(packed, values.fullscreen),
        }
    }

    /// The window `id` of `app_id`, titled `title`, in this state.
    pub(crate) fn window(
        self,
        id: WindowId,
        app_id: AppId,
        title: &str,
    ) -> sesame_types::v1::Window {
        let mut window = sesame_types::v1::Window::new(id, app_id, title, self.activated);
        window.is_minimized = Some(self.minimized);
        window.is_fullscreen = Some(self.fullscreen);
        window
    }
}

/// How long one wait for the Wayland socket lasts before the loop checks
/// for buffered events again.
const POLL_INTERVAL: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Exponential backoff after a failed step of the dispatch loop.
struct Backoff(Duration);

impl Backoff {
    fn reset(&mut self) {
        self.0 = INITIAL_BACKOFF;
    }

    /// Log the failure of `step`, sleep, and double the next wait.
    fn fail(&mut self, conn: &Connection, name: &str, step: &str, error: &dyn std::fmt::Display) {
        let protocol_error = conn.protocol_error();
        tracing::error!(
            %error,
            ?protocol_error,
            backoff_ms = self.0.as_millis(),
            "{name} dispatch: {step} failed, backing off"
        );
        std::thread::sleep(self.0);
        self.0 = (self.0 * 2).min(MAX_BACKOFF);
    }
}

/// Wait up to `POLL_INTERVAL` for the socket of `guard` and read it.
/// `Ok(false)` when the wait timed out or was interrupted (the guard is
/// dropped, cancelling the prepared read), or the read found no complete
/// message. `ERR` readiness is left for `read()` to report, as
/// `wayland_client`'s own blocking read does.
fn wait_and_read(guard: ReadEventsGuard) -> Result<bool, WaylandError> {
    let fd = guard.connection_fd();
    let mut fds = [PollFd::new(&fd, PollFlags::IN | PollFlags::ERR)];
    match rustix::event::poll(&mut fds, Some(&POLL_INTERVAL)) {
        Ok(0) | Err(rustix::io::Errno::INTR) => Ok(false),
        Ok(_) => match guard.read() {
            Ok(_) => Ok(true),
            Err(WaylandError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        },
        Err(e) => Err(WaylandError::Io(e.into())),
    }
}

/// Dispatch the events of `queue` into `state` forever, in the order
/// `wayland_client::EventQueue` documents for an external poll loop:
/// flush requests, dispatch everything buffered (including the system
/// backend's inner queue), then wait for the socket (`poll(2)`,
/// `POLL_INTERVAL` at most) and read it. A failed step backs off
/// exponentially from 100 ms to 30 s; `name` identifies the loop in the
/// log. Runs on a dedicated thread.
pub(crate) fn dispatch_forever<D: 'static>(
    conn: &Connection,
    mut queue: EventQueue<D>,
    mut state: D,
    name: &str,
) -> ! {
    let mut backoff = Backoff(INITIAL_BACKOFF);
    loop {
        if let Err(e) = conn.flush() {
            backoff.fail(conn, name, "flush", &e);
            continue;
        }
        if let Err(e) = queue.dispatch_pending(&mut state) {
            backoff.fail(conn, name, "dispatch_pending", &e);
            continue;
        }
        // `None`: events were queued meanwhile; dispatch them first.
        let Some(guard) = conn.prepare_read() else {
            continue;
        };
        match wait_and_read(guard) {
            Ok(true) => backoff.reset(),
            Ok(false) => {}
            Err(e) => backoff.fail(conn, name, "Wayland read", &e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No socket is the session's; a refusal and an unloadable library are
    /// the daemon's own.
    #[test]
    fn connection_failures_name_whose_they_are() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("wayland-absent");
        let failure = connect(&absent).unwrap_err();
        assert!(
            matches!(failure, ConnectFailure::NoCompositor { .. }),
            "{failure}"
        );
        assert!(!failure.is_defect());
        let denied = ConnectFailure::Denied {
            path: absent,
            source: std::io::ErrorKind::PermissionDenied.into(),
        };
        assert!(denied.is_defect());
        assert!(ConnectFailure::NoLibrary.is_defect());
    }

    #[test]
    fn packed_states_are_native_endian_u32_values() {
        let packed: Vec<u8> = [1u32, 2, 4].iter().flat_map(|v| v.to_ne_bytes()).collect();
        assert!(has_state(&packed, 2));
        assert!(!has_state(&packed, 3));
        assert!(!has_state(&[], 2));
        // A trailing partial element is ignored, not misread.
        let mut partial = packed.clone();
        partial.extend([3, 0]);
        assert!(!has_state(&partial, 3));
    }

    fn toplevel(id: WindowId, app_id: &str, activated: bool) -> Toplevel<()> {
        Toplevel {
            id,
            app_id: app_id.into(),
            title: app_id.into(),
            state: ToplevelState {
                activated,
                ..ToplevelState::default()
            },
            handle: (),
        }
    }

    /// Each transition to activated is reported once, in the order the
    /// compositor made them; a commit that leaves a toplevel activated is
    /// not a new activation.
    #[test]
    fn every_activation_is_reported_once_in_order() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut toplevels = Toplevels::new(tx);
        let (a, b) = (WindowId::new(), WindowId::new());
        toplevels.commit(toplevel(a, "a", true));
        toplevels.commit(toplevel(b, "b", false));
        toplevels.commit(toplevel(a, "a", true));
        toplevels.commit(toplevel(a, "a", false));
        toplevels.commit(toplevel(b, "b", true));
        toplevels.commit(toplevel(b, "b", false));
        toplevels.commit(toplevel(a, "a", true));
        let mut reported = Vec::new();
        while let Ok(window) = rx.try_recv() {
            assert!(window.is_focused, "reported as committed, activated");
            reported.push(window.id);
        }
        assert_eq!(reported, [a, b, a]);
    }

    /// An activated toplevel without an app id, or with one that names
    /// nothing, is not listed, so it is not reported; it is once its app id
    /// arrives while still activated.
    #[test]
    fn an_unlisted_window_is_reported_once_listed() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut toplevels = Toplevels::new(tx);
        let c = WindowId::new();
        for unlisted in ["", "c\n", "\u{1b}[2J"] {
            toplevels.commit(toplevel(c, unlisted, true));
            assert!(rx.try_recv().is_err(), "unlisted: {unlisted:?}");
            assert!(toplevels.windows().is_empty(), "{unlisted:?}");
        }
        toplevels.commit(toplevel(c, "c", true));
        assert_eq!(rx.try_recv().map(|window| window.id), Ok(c));
        assert!(rx.try_recv().is_err(), "once");
    }

    /// Windows list in announcement order, a commit keeps an entry's
    /// place, a close removes it, and a toplevel without an app id is not
    /// listed.
    #[test]
    fn windows_list_in_announcement_order() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut toplevels = Toplevels::new(tx);
        let (a, b, c, d) = (
            WindowId::new(),
            WindowId::new(),
            WindowId::new(),
            WindowId::new(),
        );
        toplevels.commit(toplevel(a, "a", false));
        toplevels.commit(toplevel(b, "b", false));
        toplevels.commit(toplevel(c, "c", false));
        toplevels.commit(toplevel(d, "", false));
        toplevels.commit(toplevel(a, "a", true));
        toplevels.close(&b);
        let ids: Vec<WindowId> = toplevels.windows().iter().map(|w| w.id).collect();
        assert_eq!(ids, [a, c]);
        assert!(toplevels.windows()[0].is_focused);
        assert!(toplevels.handle(&b).is_none(), "closed");
        assert!(
            toplevels.handle(&d).is_some(),
            "unlisted, still requestable"
        );
    }

    #[test]
    fn decoded_state_becomes_the_reported_window() {
        let values = StateValues {
            activated: 2,
            minimized: 1,
            fullscreen: 3,
        };
        let packed: Vec<u8> = [1u32, 3].iter().flat_map(|v| v.to_ne_bytes()).collect();
        let state = ToplevelState::decode(&packed, values);
        assert_eq!(
            state,
            ToplevelState {
                activated: false,
                minimized: true,
                fullscreen: true,
            }
        );
        let window = state.window(WindowId::new(), AppId::new("firefox").unwrap(), "Docs");
        assert!(!window.is_focused);
        assert_eq!(window.is_minimized, Some(true));
        assert_eq!(window.is_fullscreen, Some(true));
        assert_eq!(window.workspace_id, None);
    }
}
