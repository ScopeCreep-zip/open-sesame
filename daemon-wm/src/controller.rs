//! Overlay lifecycle controller.
//!
//! Single owner of all overlay state, timing, and decisions. The main loop
//! feeds events in, executes the returned commands, and does nothing else.
//!
//! States:
//! - `Idle`: nothing happening.
//! - `Armed`: overlay surface mapped but drawing nothing, keyboard
//!   exclusive, picker NOT visible.
//!   Waiting for modifier release (quick-switch) or dwell timeout (show picker).
//! - `Picking`: picker visible, user browsing/typing.
//!
//! All window data (MRU order, hints, overlay info) is pre-computed eagerly
//! at activation time and carried through phase transitions. No recomputation
//! occurs after user keyboard actions — only index updates and command emission.
//!
//! Origin handling: the origin is the window the compositor reports
//! focused, and only that window; it moves to the last index, lowest
//! priority in cycling order. The user can still reach it by cycling all
//! the way around or by typing its hint key. Origin is never the *default*
//! target for quick-switch or initial selection. With no focused window
//! (an empty workspace) there is no origin, and the most recently used
//! window is the target.
//!
//! Families: every window's badge is each key that selects it, and a key's
//! family is the windows its binding covers. Typing a key narrows the
//! picker to its family and
//! selects the family's most recent window other than the origin; from
//! there the same key, Alt+Tab, Alt+Space, and the arrow keys cycle within
//! the family in recency order. Another key switches family, Backspace
//! widens back to every window, and a key with no window stages its
//! binding's launch. The release or Enter commits either way.
//!
//! Revealed launches: `?` in the picker shows, after the window rows, a row
//! for each app a key would launch (no window of its family is open), its
//! badge every key that launches it; `?` again hides them. The rows are the
//! same rows: cycling, typing, and the commit treat them as they treat
//! windows, and committing one launches it. Nothing else of the picker
//! changes.

use crate::hints;
use crate::mru::{self, MruStore};
use crate::surface::wayland::WindowInfo;
use core_config::WmConfig;
use core_types::{
    EventKind, LaunchDenial, LaunchFailure, LaunchOutcome, SecurityLevel, TrustProfileName, Window,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Commands — concrete orders the main loop executes without interpretation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Command {
    /// Send `OverlayCmd::ShowBorder` to the overlay (acquires
    /// `KeyboardInteractivity::Exclusive`). When `zero_window_launcher` is
    /// true, immediately confirm IPC keyboard input to prevent the stale
    /// activation timeout (the Wayland compositor will not grant keyboard
    /// focus when zero toplevel windows exist).
    ShowBorder { zero_window_launcher: bool },
    /// Send `OverlayCmd::ShowFull`: every entry the picker can show (the
    /// windows, then the launches `?` reveals) with its badge, showing the
    /// entries `rows` narrowed to `family`, entry `selection` selected.
    ShowPicker {
        windows: Vec<WindowInfo>,
        hints: Vec<String>,
        family: Option<char>,
        rows: Vec<usize>,
        selection: usize,
    },
    /// Send `OverlayCmd::UpdatePicker`: the picker narrowed to `family`
    /// (every window when `None`), showing the entries `rows`, with entry
    /// `selection` selected.
    UpdatePicker {
        family: Option<char>,
        rows: Vec<usize>,
        selection: usize,
    },
    /// Send `OverlayCmd::HideAndSync`, wait for the `SurfaceUnmapped` ack.
    HideAndSync,
    /// Send `OverlayCmd::Hide` (no sync needed).
    Hide,
    /// Activate a window via compositor backend + save MRU state.
    ActivateWindow { window: Window },
    /// Launch an application via IPC (request-response, not fire-and-forget).
    LaunchApp(LaunchRequest),
    /// Show a launch error toast in the overlay.
    ShowLaunchError { message: String },
    /// Show "Launching..." spinner/status in the overlay (launch in progress).
    ShowLaunching,
    /// Show staged launch intent in the overlay (waiting for Alt release).
    ShowLaunchStaged { command: String },
    /// Reset the overlay's modifier-poll grace timer. Sent on IPC
    /// re-activation to prove Alt is still held and prevent premature commit.
    ResetGrace,
    /// Publish an IPC event.
    Publish(EventKind, SecurityLevel),
    /// Work out where `profile`'s unlock stands: submit every factor the
    /// vault still requires that needs no interaction, and report the
    /// result as `Event::UnlockStatus`.
    ResolveUnlock { profile: TrustProfileName },
    /// Show password entry prompt.
    ShowPasswordPrompt { profile: TrustProfileName },
    /// A password character was typed. Main loop appends to `SecureVec`.
    PasswordChar(char),
    /// Backspace in password mode. Main loop truncates `SecureVec`.
    PasswordBackspace,
    /// Submit the password buffer to daemon-secrets as the password
    /// factor (`FactorSubmit`).
    SubmitPasswordUnlock { profile: TrustProfileName },
    /// Zeroize and reset the password buffer.
    ClearPasswordBuffer,
    /// Show error message in unlock overlay.
    ShowUnlockError { message: String },
    /// Activate profiles via IPC before retrying a launch.
    ActivateProfiles { profiles: Vec<TrustProfileName> },
}

// ---------------------------------------------------------------------------
// Events — everything the controller can receive
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Event {
    /// Alt+Tab / activation requested.
    Activate,
    /// Alt+Shift+Tab / backward activation.
    ActivateBackward,
    /// Alt+Space / launcher mode (brief Armed dwell for keyboard focus, then Picking).
    ActivateLauncher,
    /// Alt+Shift+Space / launcher mode with backward initial selection.
    ActivateLauncherBackward,
    /// Modifier (Alt) released.
    ModifierReleased,
    /// Character typed.
    Char(char),
    /// Backspace.
    Backspace,
    /// Tab / Down arrow.
    SelectionDown,
    /// Shift+Tab / Up arrow.
    SelectionUp,
    /// Enter.
    Confirm,
    /// Escape.
    Escape,
    /// Stale activation timeout — overlay was visible too long with no
    /// keyboard interaction. Dismiss without activating any window.
    Dismiss,
    /// The dwell timer expired (main loop polls `next_deadline()`).
    DwellTimeout,
    /// The outcome of `request`. Fed back from the executor; a request that
    /// got no answer from daemon-launcher is `LaunchFailure::Unconfirmed`.
    LaunchResult {
        request: LaunchRequest,
        outcome: LaunchOutcome,
    },
    /// Where `profile`'s unlock stands, after `ResolveUnlock` or a password
    /// submission. Fed back from the executor.
    UnlockStatus {
        profile: TrustProfileName,
        status: UnlockStatus,
    },
}

/// Where one vault's unlock stands once every factor that needs no
/// interaction has been submitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockStatus {
    /// The vault is unlocked.
    Unlocked,
    /// The vault requires its password; `error` says why the previous entry
    /// did not open it.
    NeedsPassword { error: Option<String> },
    /// The vault cannot be unlocked from the overlay; `message` says why.
    Failed { message: String },
}

// ---------------------------------------------------------------------------
// Pre-computed activation snapshot — built once, carried through phases
// ---------------------------------------------------------------------------

/// All data needed for the overlay lifecycle, computed eagerly at activation.
///
/// After `mru::reorder`, the window list is ordered:
/// `[MRU previous, ..., origin]`
///
/// Index 0 = most recent non-origin window (forward quick-switch target).
/// Last index = origin (currently focused, lowest switch priority).
///
/// The origin is always present for display and reachable by full-circle
/// cycling or explicit hint selection. It is never the default target for
/// quick-switch or initial selection.
#[derive(Debug, Clone)]
struct Snapshot {
    /// MRU-reordered, truncated window list.
    windows: Vec<Window>,
    /// The launches `?` reveals, each once: entry `windows.len() + i` is
    /// `launches[i]`.
    launches: Vec<LaunchRequest>,
    /// Each entry's badge (windows, then launches): every key that selects
    /// the window or launches the app.
    hints: Vec<String>,
    /// Each entry as the overlay draws it (windows, then launches).
    overlay_windows: Vec<WindowInfo>,
    /// Index of the origin window in `windows`, if present.
    /// Used to prevent auto-selection of origin on quick-switch.
    origin_index: Option<usize>,
    /// Key bindings snapshot for launch-or-focus.
    key_bindings: BTreeMap<String, core_config::WmKeyBinding>,
}

impl Snapshot {
    fn build(windows: &[Window], config: &WmConfig, store: &MruStore) -> Self {
        // Prune MRU entries for windows that no longer exist, so the file
        // stays bounded by the live windows across open/close cycles.
        let live_ids: std::collections::HashSet<String> =
            windows.iter().map(|w| w.id.to_string()).collect();
        store.prune(&live_ids);

        let mru_state = store.load();
        let mut win_list = windows.to_vec();
        mru::reorder(&mut win_list, |w| w.id.to_string(), &mru_state);
        win_list.truncate(usize::try_from(config.max_visible_windows).unwrap_or(usize::MAX));

        // Rotate the origin (the window the compositor reports focused,
        // which the activation reports put on top of the stack) to the
        // end. This gives the picker a natural display order:
        //   top    = MRU previous (switch target)
        //   ...    = remaining windows in MRU order
        //   bottom = origin (currently focused, lowest priority)
        let origin_index = win_list.iter().position(|w| w.is_focused).map(|pos| {
            let origin = win_list.remove(pos);
            win_list.push(origin);
            win_list.len() - 1
        });

        let snap = Self::ordered(win_list, config, origin_index);
        tracing::info!(
            window_count = snap.windows.len(),
            ?origin_index,
            hints = ?snap.hints,
            mru_current = mru_state.current().unwrap_or("<none>"),
            quick_target = snap.windows.first().map(|w| w.id.to_string()).as_deref().unwrap_or("<none>"),
            "snapshot: pre-computed overlay data"
        );
        snap
    }

    /// The snapshot of `windows` in display order, the origin at
    /// `origin_index`, under `config`'s key bindings (static and dynamic,
    /// `hints::KeyRegistry`): the windows' badges, then each launch a key
    /// would stage (`hints::launch_keys`, the staged launch of
    /// [`staged_launch`]) once, its badge every key that stages it.
    fn ordered(windows: Vec<Window>, config: &WmConfig, origin_index: Option<usize>) -> Self {
        let app_ids: Vec<&str> = windows.iter().map(|w| w.app_id.as_str()).collect();
        let mut hints = hints::badges(&app_ids, &config.key_bindings);
        let mut overlay_windows: Vec<WindowInfo> = windows
            .iter()
            .map(|w| WindowInfo {
                app_id: w.app_id.to_string(),
                title: w.title.clone(),
            })
            .collect();
        let mut launches: Vec<LaunchRequest> = Vec::new();
        for key in hints::launch_keys(&app_ids, &config.key_bindings) {
            let Some(launch) = staged_launch(key, &config.key_bindings) else {
                continue;
            };
            if let Some(at) = launches.iter().position(|known| *known == launch) {
                hints[windows.len() + at].push(key);
            } else {
                // No window, so no window title: the title column names the
                // app, which the default columns (title only) then show.
                hints.push(key.to_string());
                overlay_windows.push(WindowInfo {
                    app_id: launch.command.clone(),
                    title: hints::display_name(&launch.command),
                });
                launches.push(launch);
            }
        }
        Self {
            windows,
            launches,
            hints,
            overlay_windows,
            origin_index,
            key_bindings: config.key_bindings.clone(),
        }
    }

    /// The command that shows the picker narrowed to `family`, its launches
    /// revealed when `revealed`, at `selection`, so the row the overlay
    /// highlights is the one a release or Enter commits.
    fn show_picker(&self, family: Option<char>, selection: usize, revealed: bool) -> Command {
        Command::ShowPicker {
            windows: self.overlay_windows.clone(),
            hints: self.hints.clone(),
            family,
            rows: self.rows(family, revealed),
            selection,
        }
    }

    /// The command that narrows the shown picker to `family`'s rows, its
    /// launches revealed when `revealed`, with entry `selection` selected.
    fn update(&self, family: Option<char>, selection: usize, revealed: bool) -> Command {
        Command::UpdatePicker {
            family,
            rows: self.rows(family, revealed),
            selection,
        }
    }

    /// The windows of `family` (every window when `None`), in display
    /// order (`hints::members`).
    fn members(&self, family: Option<char>) -> Vec<usize> {
        let app_ids: Vec<&str> = self.windows.iter().map(|w| w.app_id.as_str()).collect();
        hints::members(family, &app_ids, &self.key_bindings)
    }

    /// The entries the picker shows narrowed to `family`: its windows and,
    /// when `revealed`, the launches its key stages (every launch when
    /// `family` is `None`). The rows the overlay draws and selection cycles
    /// through.
    fn rows(&self, family: Option<char>, revealed: bool) -> Vec<usize> {
        let mut rows = self.members(family);
        if revealed {
            rows.extend(
                (self.windows.len()..self.hints.len())
                    .filter(|&entry| family.is_none_or(|key| self.hints[entry].contains(key))),
            );
        }
        rows
    }

    /// The revealed launch row of `key`: the entry of the launch it stages.
    fn launch_row(&self, key: char) -> Option<usize> {
        (self.windows.len()..self.hints.len()).find(|&entry| self.hints[entry].contains(key))
    }

    /// The launch of entry `selection` when it is a launch row and the
    /// launches are `revealed`.
    fn launch_at(&self, selection: usize, revealed: bool) -> Option<LaunchRequest> {
        if !revealed {
            return None;
        }
        let at = selection.checked_sub(self.windows.len())?;
        self.launches.get(at).cloned()
    }

    /// The selection one row on from `selection` in `direction` among
    /// `family`'s rows (every row when `None`), wrapping. A `selection`
    /// outside them moves to the first (forward) or last (backward) row;
    /// with no rows `selection` stays as it is.
    fn step(
        &self,
        family: Option<char>,
        selection: usize,
        direction: Direction,
        revealed: bool,
    ) -> usize {
        let rows = self.rows(family, revealed);
        match rows.iter().position(|&index| index == selection) {
            Some(position) => rows[direction.step(position, rows.len())],
            None => match direction {
                Direction::Forward => rows.first(),
                Direction::Backward => rows.last(),
            }
            .copied()
            .unwrap_or(selection),
        }
    }

    /// The window typing `key` selects: its family's most recent window
    /// that is not the origin, else its only window; `None` when no window
    /// of the family is open.
    fn family_entry(&self, key: char) -> Option<usize> {
        let members = self.members(Some(key));
        members
            .iter()
            .copied()
            .find(|&index| Some(index) != self.origin_index)
            .or_else(|| members.first().copied())
    }

    /// The initial selection in `direction`: the first (forward) or last
    /// (backward) window, skipping the origin when another window exists.
    fn initial(&self, direction: Direction) -> usize {
        match direction {
            Direction::Forward => self.initial_forward(),
            Direction::Backward => self.initial_backward(),
        }
    }

    /// First valid forward selection (index 0 unless that's origin).
    fn initial_forward(&self) -> usize {
        usize::from(self.origin_index == Some(0) && self.windows.len() > 1)
    }

    /// First valid backward selection (last index unless that's origin).
    fn initial_backward(&self) -> usize {
        let last = self.windows.len().saturating_sub(1);
        if self.origin_index == Some(last) && last > 0 {
            last - 1
        } else {
            last
        }
    }

    /// Whether there are any windows to activate. A single window is a valid
    /// target — the user may be on a different workspace and Alt+Tab should
    /// bring it to them.
    fn has_targets(&self) -> bool {
        !self.windows.is_empty()
    }

    /// Test-only constructor with an explicit `origin_index`.
    #[cfg(test)]
    fn with_origin(windows: &[Window], config: &WmConfig, origin_index: Option<usize>) -> Self {
        Self::ordered(windows.to_vec(), config, origin_index)
    }
}

/// The launch typing `key` stages when no window of its family is open: its
/// binding's command, tags, and arguments; `None` for a key without a
/// launch command.
fn staged_launch(
    key: char,
    key_bindings: &BTreeMap<String, core_config::WmKeyBinding>,
) -> Option<LaunchRequest> {
    let binding = hints::binding_for_key(key, key_bindings)?;
    Some(LaunchRequest {
        command: binding.launch.clone()?,
        tags: binding.tags.clone(),
        launch_args: binding.launch_args.clone(),
    })
}

/// The commands that dismiss the overlay without activating a window.
fn dismissed() -> Vec<Command> {
    vec![
        Command::Hide,
        Command::Publish(EventKind::WmOverlayDismissed, SecurityLevel::Internal),
    ]
}

/// Which way a selection moves through the window cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Forward,
    Backward,
}

impl Direction {
    /// The index after `index` in this direction around a cycle of `len`
    /// windows; `index` itself when there are none.
    fn step(self, index: usize, len: usize) -> usize {
        if len == 0 {
            return index;
        }
        match self {
            Self::Forward => (index + 1) % len,
            Self::Backward => (index + len - 1) % len,
        }
    }
}

// ---------------------------------------------------------------------------
// Controller state
// ---------------------------------------------------------------------------

/// One launch: the desktop entry, the launch profile tags composed into its
/// environment, and its extra arguments. Staged in Armed/Picking until Alt
/// release, sent as `Command::LaunchApp`, and kept through an inline unlock
/// for the retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchRequest {
    pub command: String,
    pub tags: Vec<String>,
    pub launch_args: Vec<String>,
}

/// Sub-mode within the vault unlock flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMode {
    /// The executor is submitting the factors that need no interaction.
    /// Overlay shows "Authenticating…".
    Resolving,
    /// Password entry mode. Overlay shows dot-masked field.
    Password,
    /// The password factor is in flight. Overlay shows "Verifying…".
    Verifying,
}

/// The overlay's phase. In Armed and Picking, `selection` indexes every
/// entry of `snap` (its windows, then its launches), and `family` is the
/// key the picker is narrowed to.
#[derive(Debug)]
enum Phase {
    Idle,
    Armed {
        entered_at: Instant,
        snap: Snapshot,
        selection: usize,
        family: Option<char>,
        dwell_ms: u32,
        pending_launch: Option<LaunchRequest>,
    },
    Picking {
        snap: Snapshot,
        selection: usize,
        family: Option<char>,
        pending_launch: Option<LaunchRequest>,
        /// While `?` reveals the launches, the selection before it did,
        /// which hiding them restores when a launch row is selected.
        reveal: Option<usize>,
    },
    /// Waiting for `LaunchExecuteResponse` from daemon-launcher.
    Launching,
    /// Launch failed — showing error toast. Any key dismisses.
    /// Error details are already forwarded to the overlay via `ShowLaunchError`.
    LaunchError,
    /// Vault unlock in progress — waiting for auth or password input.
    Unlocking {
        /// All profiles that need unlocking.
        profiles_to_unlock: Vec<TrustProfileName>,
        /// Index into `profiles_to_unlock` for the current profile.
        current_index: usize,
        /// Number of characters in the password buffer (for dot rendering).
        password_len: usize,
        /// Current unlock sub-mode.
        unlock_mode: UnlockMode,
        /// The launch retried once every profile is unlocked.
        retry: LaunchRequest,
    },
}

#[derive(Debug, Clone, Copy)]
enum ActivationMode {
    /// Alt+Tab: Armed, selection at MRU previous, quick-switch eligible.
    Forward,
    /// Alt+Shift+Tab: Armed, selection at least-recently-used non-origin.
    Backward,
    /// Alt+Space: brief Armed dwell for keyboard focus, then Picking.
    Launcher,
    /// Alt+Shift+Space: launcher mode with backward initial selection.
    LauncherBackward,
}

impl ActivationMode {
    /// The direction the selection starts and cycles in.
    const fn direction(self) -> Direction {
        match self {
            Self::Forward | Self::Launcher => Direction::Forward,
            Self::Backward | Self::LauncherBackward => Direction::Backward,
        }
    }

    /// Whether this is launcher mode, which activates even with no windows.
    const fn is_launcher(self) -> bool {
        matches!(self, Self::Launcher | Self::LauncherBackward)
    }
}

/// Window within which a `SelectionDown`/`SelectionUp` event is suppressed
/// after an IPC re-activation already advanced the selection. Prevents
/// the same physical keystroke from advancing twice (once via IPC
/// `WmActivateOverlay` and once via the SCTK/IPC keyboard event).
const REACTIVATION_DEDUP: Duration = Duration::from_millis(100);

/// The key that reveals the launches in the picker, and hides them again.
const REVEAL: char = '?';

#[derive(Debug)]
pub struct OverlayController {
    phase: Phase,
    /// Timestamp of the last IPC re-activation that advanced selection.
    /// Used to suppress duplicate `SelectionDown`/`SelectionUp` events from
    /// the SCTK keyboard handler or IPC `InputKeyEvent` that correspond to
    /// the same physical keystroke that triggered the re-activation.
    last_ipc_advance: Option<Instant>,
    /// The MRU stack activation snapshots are ordered by.
    mru: MruStore,
}

impl OverlayController {
    /// An idle controller ordering windows by the stack in `mru`.
    #[must_use]
    pub fn new(mru: MruStore) -> Self {
        Self {
            phase: Phase::Idle,
            last_ipc_advance: None,
            mru,
        }
    }

    /// Returns the next deadline the main loop should wake for, if any.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        match &self.phase {
            Phase::Armed {
                entered_at,
                dwell_ms,
                ..
            } => Some(*entered_at + Duration::from_millis(u64::from(*dwell_ms))),
            _ => None,
        }
    }

    /// Is the controller idle?
    #[must_use]
    pub fn is_idle(&self) -> bool {
        matches!(self.phase, Phase::Idle)
    }

    /// Force the controller back to Idle, discarding all in-flight state.
    /// Used when the overlay thread dies and must be respawned.
    pub fn force_idle(&mut self) {
        self.phase = Phase::Idle;
        self.last_ipc_advance = None;
    }

    /// Return the profile currently being unlocked, if in the unlocking phase.
    #[must_use]
    pub fn current_unlock_profile(&self) -> Option<&TrustProfileName> {
        if let Phase::Unlocking {
            profiles_to_unlock,
            current_index,
            ..
        } = &self.phase
        {
            profiles_to_unlock.get(*current_index)
        } else {
            None
        }
    }

    /// Test-only: enter Armed phase with a pre-built snapshot.
    #[cfg(test)]
    fn arm_with_snapshot(&mut self, snap: Snapshot, dwell_ms: u32) {
        let selection = snap.initial_forward();
        self.phase = Phase::Armed {
            entered_at: Instant::now(),
            snap,
            selection,
            family: None,
            dwell_ms,
            pending_launch: None,
        };
    }

    /// Test-only: enter Picking phase with a pre-built snapshot.
    #[cfg(test)]
    fn pick_with_snapshot(&mut self, snap: Snapshot) {
        let selection = snap.initial_forward();
        self.phase = Phase::Picking {
            snap,
            selection,
            family: None,
            pending_launch: None,
            reveal: None,
        };
    }

    /// Handle an event, returning commands to execute.
    pub fn handle(&mut self, event: Event, windows: &[Window], config: &WmConfig) -> Vec<Command> {
        match event {
            Event::Activate => self.on_activate(windows, config, ActivationMode::Forward),
            Event::ActivateBackward => self.on_activate(windows, config, ActivationMode::Backward),
            Event::ActivateLauncher => self.on_activate(windows, config, ActivationMode::Launcher),
            Event::ActivateLauncherBackward => {
                self.on_activate(windows, config, ActivationMode::LauncherBackward)
            }
            Event::ModifierReleased => self.on_modifier_released(),
            Event::Char(ch) => self.on_char(ch),
            Event::Backspace => self.on_backspace(),
            Event::SelectionDown => self.on_selection(Direction::Forward),
            Event::SelectionUp => self.on_selection(Direction::Backward),
            Event::Confirm => self.on_confirm(),
            Event::Escape | Event::Dismiss => self.on_escape(),
            Event::DwellTimeout => self.on_dwell_timeout(),
            Event::LaunchResult { request, outcome } => self.on_launch_result(request, outcome),
            Event::UnlockStatus { profile, status } => self.on_unlock_status(&profile, status),
        }
    }

    // -----------------------------------------------------------------------
    // Activation
    // -----------------------------------------------------------------------

    fn on_activate(
        &mut self,
        windows: &[Window],
        config: &WmConfig,
        mode: ActivationMode,
    ) -> Vec<Command> {
        // Take ownership of the current phase. For Idle this is a no-op
        // (replaced with Idle). For Armed/Picking we need ownership to
        // cycle selection and transition without borrow conflicts.
        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Idle => self.arm(Snapshot::build(windows, config, &self.mru), config, mode),
            // Re-activation via IPC (e.g. repeated Alt+Tab intercepted by
            // the compositor): cycle the selection within the family the
            // picker is narrowed to, show the picker so the user sees
            // feedback, and reset the modifier-poll grace timer to prevent
            // a premature commit.
            Phase::Armed {
                snap,
                selection,
                family,
                pending_launch,
                ..
            } => {
                let mut cmds = vec![snap.show_picker(family, selection, false)];
                cmds.extend(self.reactivate(snap, selection, family, pending_launch, None, mode));
                cmds
            }
            Phase::Picking {
                snap,
                selection,
                family,
                pending_launch,
                reveal,
            } => self.reactivate(snap, selection, family, pending_launch, reveal, mode),
            other @ (Phase::Launching | Phase::LaunchError | Phase::Unlocking { .. }) => {
                self.phase = other;
                Vec::new()
            }
        }
    }

    /// Enter Armed with `snap` for a fresh activation in `mode`.
    ///
    /// Launcher mode always activates — it's a launcher, not just a
    /// switcher, and zero windows is a valid state for launching apps — with
    /// a short dwell that lets the compositor grant keyboard exclusivity
    /// before the user's first keypress (`on_char` works in Armed, so fast
    /// typists are handled; `DwellTimeout` then transitions to Picking).
    /// The switcher modes require at least one target.
    fn arm(&mut self, snap: Snapshot, config: &WmConfig, mode: ActivationMode) -> Vec<Command> {
        let launcher = mode.is_launcher();
        if !launcher && !snap.has_targets() {
            return Vec::new();
        }
        let zero_window_launcher = launcher && !snap.has_targets();
        let dwell_ms = if launcher {
            config.overlay_delay_ms.min(100)
        } else {
            config.quick_switch_threshold_ms
        };
        self.phase = Phase::Armed {
            entered_at: Instant::now(),
            selection: snap.initial(mode.direction()),
            snap,
            family: None,
            dwell_ms,
            pending_launch: None,
        };
        vec![
            Command::ShowBorder {
                zero_window_launcher,
            },
            Command::Publish(EventKind::WmOverlayShown, SecurityLevel::Internal),
        ]
    }

    /// Cycle a re-activated overlay's selection in `mode`'s direction within
    /// `family`'s rows and enter Picking, the launches revealed as `reveal`
    /// says. An advance is recorded so the duplicate
    /// `SelectionDown`/`SelectionUp` from the keyboard handler is
    /// suppressed.
    fn reactivate(
        &mut self,
        snap: Snapshot,
        selection: usize,
        family: Option<char>,
        pending_launch: Option<LaunchRequest>,
        reveal: Option<usize>,
        mode: ActivationMode,
    ) -> Vec<Command> {
        let revealed = reveal.is_some();
        if !snap.rows(family, revealed).is_empty() {
            self.last_ipc_advance = Some(Instant::now());
        }
        let selection = snap.step(family, selection, mode.direction(), revealed);
        let cmds = vec![
            snap.update(family, selection, revealed),
            Command::ResetGrace,
        ];
        self.phase = Phase::Picking {
            snap,
            selection,
            family,
            pending_launch,
            reveal,
        };
        cmds
    }

    // -----------------------------------------------------------------------
    // Modifier released
    // -----------------------------------------------------------------------

    fn on_modifier_released(&mut self) -> Vec<Command> {
        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Armed {
                entered_at,
                dwell_ms,
                selection,
                family,
                snap,
                pending_launch,
            } => {
                // Pending launch takes priority over window activation.
                if let Some(launch) = pending_launch {
                    return self.launch_staged(launch);
                }

                if snap.windows.is_empty() {
                    let cmds = vec![snap.show_picker(family, selection, false)];
                    self.phase = Phase::Picking {
                        snap,
                        selection,
                        family,
                        pending_launch: None,
                        reveal: None,
                    };
                    return cmds;
                }

                let quick = entered_at.elapsed() < Duration::from_millis(u64::from(dwell_ms));
                if quick && selection == snap.initial_forward() && family.is_none() {
                    // Quick-switch: fast release, no interaction → MRU previous.
                    self.activate_index(snap.initial_forward(), &snap)
                } else {
                    // Slow release or user interacted: activate current selection.
                    self.activate_index(selection, &snap)
                }
            }
            Phase::Picking {
                selection,
                snap,
                pending_launch,
                family,
                reveal,
            } => {
                let revealed = reveal.is_some();
                // With nothing to launch and no window, the release leaves
                // the picker open.
                if pending_launch.is_none()
                    && snap.launch_at(selection, revealed).is_none()
                    && snap.windows.is_empty()
                {
                    self.phase = Phase::Picking {
                        snap,
                        selection,
                        family,
                        pending_launch,
                        reveal,
                    };
                    return Vec::new();
                }
                self.commit(&snap, selection, pending_launch, revealed)
            }
            other @ (Phase::Idle
            | Phase::Launching
            | Phase::LaunchError
            | Phase::Unlocking { .. }) => {
                self.phase = other;
                Vec::new()
            }
        }
    }

    /// Commit the picker: `pending_launch` first, then the launch of the
    /// launch row at `selection` when the launches are `revealed`,
    /// otherwise the window at `selection`. The one commit rule of the
    /// release and Enter.
    fn commit(
        &mut self,
        snap: &Snapshot,
        selection: usize,
        pending_launch: Option<LaunchRequest>,
        revealed: bool,
    ) -> Vec<Command> {
        match pending_launch.or_else(|| snap.launch_at(selection, revealed)) {
            Some(launch) => self.launch_staged(launch),
            None => self.activate_index(selection, snap),
        }
    }

    /// Activate window at `index`. Honors any selection including origin.
    fn activate_index(&mut self, index: usize, snap: &Snapshot) -> Vec<Command> {
        self.phase = Phase::Idle;
        self.last_ipc_advance = None;

        if let Some(w) = snap.windows.get(index) {
            tracing::info!(
                index,
                target = %w.id,
                app_id = %w.app_id,
                "activating window"
            );
            vec![
                Command::HideAndSync,
                Command::ActivateWindow { window: w.clone() },
                Command::Publish(EventKind::WmOverlayDismissed, SecurityLevel::Internal),
            ]
        } else {
            dismissed()
        }
    }

    /// Execute the staged `launch`: the commit of a release or Enter when
    /// the typed key names an app with no window.
    fn launch_staged(&mut self, launch: LaunchRequest) -> Vec<Command> {
        self.phase = Phase::Launching;
        self.last_ipc_advance = None;
        vec![Command::ShowLaunching, Command::LaunchApp(launch)]
    }

    // -----------------------------------------------------------------------
    // Dwell timeout — transition Armed → Picking
    // -----------------------------------------------------------------------

    fn on_dwell_timeout(&mut self) -> Vec<Command> {
        self.transition_armed_to_picking()
    }

    // -----------------------------------------------------------------------
    // Character input
    // -----------------------------------------------------------------------

    fn on_char(&mut self, ch: char) -> Vec<Command> {
        match &mut self.phase {
            Phase::Armed { .. } | Phase::Picking { .. } => {
                // Centralised key filter: `?` reveals the launches, app keys
                // are letters and digits. Every printable character passes
                // through the overlay and IPC layers; filtering here gives
                // every input path the same policy.
                if ch == REVEAL {
                    return self.toggle_reveal();
                }
                if !ch.is_alphanumeric() {
                    return Vec::new();
                }
                self.select_family(ch.to_ascii_lowercase())
            }
            Phase::Unlocking {
                unlock_mode: UnlockMode::Password,
                password_len,
                ..
            } => {
                *password_len += 1;
                vec![Command::PasswordChar(ch)]
            }
            Phase::LaunchError => {
                self.phase = Phase::Idle;
                dismissed()
            }
            Phase::Idle | Phase::Launching | Phase::Unlocking { .. } => Vec::new(),
        }
    }

    /// Narrow the picker to `key`'s family. The first press selects the
    /// family's most recent window other than the origin; pressing the key
    /// the picker is narrowed to again moves one window on within the
    /// family, as Alt+Tab does. A key without an open window stages its
    /// binding's launch; a key with neither changes nothing. Nothing
    /// commits here: the modifier release or Enter does, which leaves the
    /// user time to see the selection, widen with Backspace, or dismiss
    /// with Escape. From Armed, the picker is shown.
    fn select_family(&mut self, key: char) -> Vec<Command> {
        let revealed = matches!(
            self.phase,
            Phase::Picking {
                reveal: Some(_),
                ..
            }
        );
        let (Phase::Armed {
            snap,
            selection,
            family,
            pending_launch,
            ..
        }
        | Phase::Picking {
            snap,
            selection,
            family,
            pending_launch,
            ..
        }) = &mut self.phase
        else {
            return Vec::new();
        };
        let launch = match snap.family_entry(key) {
            Some(_) if *family == Some(key) => {
                *selection = snap.step(*family, *selection, Direction::Forward, revealed);
                None
            }
            Some(entry) => {
                *selection = entry;
                None
            }
            None => {
                let Some(launch) = staged_launch(key, &snap.key_bindings) else {
                    tracing::debug!(%key, "key names no open window and no launch");
                    return Vec::new();
                };
                // Revealed, the key's launch row is the one it selects.
                if revealed && let Some(row) = snap.launch_row(key) {
                    *selection = row;
                }
                Some(launch)
            }
        };
        *family = Some(key);
        let staged = launch.as_ref().map(|launch| launch.command.clone());
        *pending_launch = launch;
        let update = snap.update(Some(key), *selection, revealed);
        tracing::debug!(%key, selection = *selection, ?staged, "family selected");
        let mut cmds = if matches!(self.phase, Phase::Armed { .. }) {
            self.transition_armed_to_picking()
        } else {
            vec![update]
        };
        if let Some(command) = staged {
            cmds.push(Command::ShowLaunchStaged { command });
        }
        cmds
    }

    /// Show the armed overlay's picker at its family and selection and
    /// enter Picking; any other phase is left as it is.
    fn transition_armed_to_picking(&mut self) -> Vec<Command> {
        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Armed {
                snap,
                selection,
                family,
                pending_launch,
                ..
            } => {
                let cmds = vec![snap.show_picker(family, selection, false)];
                self.phase = Phase::Picking {
                    snap,
                    selection,
                    family,
                    pending_launch,
                    reveal: None,
                };
                cmds
            }
            other => {
                self.phase = other;
                Vec::new()
            }
        }
    }

    /// Reveal the launches after the picker's rows, or hide them again. A
    /// selected launch row hidden returns the selection to where it was
    /// before they were revealed. From Armed, the picker is shown revealed.
    fn toggle_reveal(&mut self) -> Vec<Command> {
        let mut cmds = self.transition_armed_to_picking();
        let Phase::Picking {
            snap,
            selection,
            family,
            reveal,
            ..
        } = &mut self.phase
        else {
            return cmds;
        };
        match reveal.take() {
            Some(before) if *selection >= snap.windows.len() => *selection = before,
            Some(_) => {}
            None => *reveal = Some(*selection),
        }
        tracing::debug!(revealed = reveal.is_some(), "launches revealed");
        cmds.push(snap.update(*family, *selection, reveal.is_some()));
        cmds
    }

    // -----------------------------------------------------------------------
    // Navigation — full-circle cycling, origin is just last in MRU order
    // -----------------------------------------------------------------------

    /// Check if a recent IPC re-activation already advanced the selection,
    /// making this keyboard-driven `SelectionDown`/`SelectionUp` redundant.
    /// The timestamp is consumed either way, so only one keyboard event is
    /// suppressed per re-activation and later Tab presses (without a
    /// matching IPC re-activation) work normally.
    fn is_reactivation_duplicate(&mut self) -> bool {
        self.last_ipc_advance
            .take()
            .is_some_and(|ts| ts.elapsed() < REACTIVATION_DEDUP)
    }

    /// Move the selection one row in `direction` within the family the
    /// picker is narrowed to; from Armed, the picker is shown.
    fn on_selection(&mut self, direction: Direction) -> Vec<Command> {
        if self.is_reactivation_duplicate() {
            return Vec::new();
        }
        match &mut self.phase {
            Phase::Armed {
                selection,
                snap,
                family,
                ..
            } => {
                *selection = snap.step(*family, *selection, direction, false);
                self.transition_armed_to_picking()
            }
            Phase::Picking {
                selection,
                snap,
                family,
                reveal,
                ..
            } => {
                let revealed = reveal.is_some();
                *selection = snap.step(*family, *selection, direction, revealed);
                vec![snap.update(*family, *selection, revealed)]
            }
            _ => Vec::new(),
        }
    }

    fn on_backspace(&mut self) -> Vec<Command> {
        match &mut self.phase {
            Phase::Unlocking {
                unlock_mode: UnlockMode::Password,
                password_len,
                ..
            } => {
                if *password_len > 0 {
                    *password_len -= 1;
                    vec![Command::PasswordBackspace]
                } else {
                    Vec::new()
                }
            }
            // Backspace widens the picker back to every window, keeping the
            // selection, and cancels a staged launch.
            Phase::Armed {
                family,
                pending_launch,
                ..
            } => {
                *family = None;
                *pending_launch = None;
                Vec::new()
            }
            Phase::Picking {
                family,
                selection,
                pending_launch,
                snap,
                reveal,
            } => {
                *family = None;
                *pending_launch = None;
                vec![snap.update(None, *selection, reveal.is_some())]
            }
            _ => Vec::new(),
        }
    }

    fn on_confirm(&mut self) -> Vec<Command> {
        // Handle Unlocking/Password first via mutable borrow.
        if let Phase::Unlocking {
            unlock_mode,
            profiles_to_unlock,
            current_index,
            ..
        } = &mut self.phase
            && *unlock_mode == UnlockMode::Password
        {
            let profile = profiles_to_unlock[*current_index].clone();
            *unlock_mode = UnlockMode::Verifying;
            // The executor shows "Verifying…" before the factor round-trip:
            // the commands of its result run before this list's next one.
            return vec![Command::SubmitPasswordUnlock { profile }];
        }

        match std::mem::replace(&mut self.phase, Phase::Idle) {
            unlocking @ Phase::Unlocking { .. } => {
                // Confirm during non-Password unlock modes is a no-op.
                self.phase = unlocking;
                Vec::new()
            }
            // Enter commits as the release does.
            Phase::Armed {
                selection,
                snap,
                pending_launch,
                ..
            } => self.commit(&snap, selection, pending_launch, false),
            Phase::Picking {
                selection,
                snap,
                pending_launch,
                reveal,
                ..
            } => self.commit(&snap, selection, pending_launch, reveal.is_some()),
            Phase::LaunchError => dismissed(),
            Phase::Idle | Phase::Launching => Vec::new(),
        }
    }

    fn on_escape(&mut self) -> Vec<Command> {
        self.last_ipc_advance = None;
        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Idle => Vec::new(),
            Phase::Unlocking { .. } => {
                let mut cmds = vec![Command::ClearPasswordBuffer];
                cmds.extend(dismissed());
                cmds
            }
            _ => dismissed(),
        }
    }

    // -----------------------------------------------------------------------
    // Launch result
    // -----------------------------------------------------------------------

    fn on_launch_result(&mut self, request: LaunchRequest, outcome: LaunchOutcome) -> Vec<Command> {
        if !matches!(self.phase, Phase::Launching) {
            return Vec::new();
        }

        let message = match outcome {
            // Started, or activated over D-Bus: the application presents
            // its window.
            LaunchOutcome::Launched { .. } | LaunchOutcome::Activated { .. } => {
                self.phase = Phase::Idle;
                return dismissed();
            }
            // Locked vaults: unlock them inline, then retry the launch.
            LaunchOutcome::NotLaunched(LaunchFailure::Denied(LaunchDenial::VaultsLocked {
                locked_profiles,
            })) if !locked_profiles.is_empty() => {
                let profile = locked_profiles[0].clone();
                self.phase = Phase::Unlocking {
                    profiles_to_unlock: locked_profiles,
                    current_index: 0,
                    password_len: 0,
                    unlock_mode: UnlockMode::Resolving,
                    retry: request,
                };
                return vec![Command::ResolveUnlock { profile }];
            }
            LaunchOutcome::NotLaunched(LaunchFailure::Unconfirmed(reason)) => {
                format!("launch not confirmed: {reason}")
            }
            LaunchOutcome::NotLaunched(failure) => failure.to_string(),
            // Some of it runs: the rest is what the user is told.
            LaunchOutcome::PartiallyLaunched { processes, failure } => {
                let noun = if processes.len() == 1 {
                    "process"
                } else {
                    "processes"
                };
                format!("started {} {noun}, then: {failure}", processes.len())
            }
        };
        self.phase = Phase::LaunchError;
        vec![Command::ShowLaunchError { message }]
    }

    // -----------------------------------------------------------------------
    // Unlock result handlers
    // -----------------------------------------------------------------------

    /// Act on where `profile`'s unlock stands. A status for any profile but
    /// the one being unlocked, or outside Unlocking, is stale and ignored.
    fn on_unlock_status(
        &mut self,
        profile: &TrustProfileName,
        status: UnlockStatus,
    ) -> Vec<Command> {
        if self.current_unlock_profile() != Some(profile) {
            return Vec::new();
        }
        match status {
            UnlockStatus::Unlocked => self.advance_to_next_profile_or_retry(),
            UnlockStatus::NeedsPassword { error } => {
                if let Phase::Unlocking {
                    password_len,
                    unlock_mode,
                    ..
                } = &mut self.phase
                {
                    *password_len = 0;
                    *unlock_mode = UnlockMode::Password;
                }
                let mut cmds = vec![
                    Command::ClearPasswordBuffer,
                    Command::ShowPasswordPrompt {
                        profile: profile.clone(),
                    },
                ];
                if let Some(message) = error {
                    cmds.push(Command::ShowUnlockError { message });
                }
                cmds
            }
            UnlockStatus::Failed { message } => {
                self.phase = Phase::LaunchError;
                vec![
                    Command::ClearPasswordBuffer,
                    Command::ShowLaunchError { message },
                ]
            }
        }
    }

    /// Advance to the next locked profile, or retry the original launch.
    fn advance_to_next_profile_or_retry(&mut self) -> Vec<Command> {
        let mut cmds = vec![Command::ClearPasswordBuffer];

        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Unlocking {
                profiles_to_unlock,
                current_index,
                retry,
                ..
            } => {
                let next_index = current_index + 1;
                if next_index < profiles_to_unlock.len() {
                    // More profiles to unlock.
                    let profile = profiles_to_unlock[next_index].clone();
                    self.phase = Phase::Unlocking {
                        profiles_to_unlock,
                        current_index: next_index,
                        password_len: 0,
                        unlock_mode: UnlockMode::Resolving,
                        retry,
                    };
                    cmds.push(Command::ResolveUnlock { profile });
                } else {
                    // All profiles unlocked — activate them, then retry the launch.
                    self.phase = Phase::Launching;
                    cmds.push(Command::ShowLaunching);
                    cmds.push(Command::ActivateProfiles {
                        profiles: profiles_to_unlock,
                    });
                    cmds.push(Command::LaunchApp(retry));
                }
            }
            other => {
                self.phase = other;
            }
        }

        cmds
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use core_config::WmKeyBinding;

    /// A controller whose MRU stack lives in a temporary directory; the
    /// directory lives as long as the returned guard.
    fn test_controller() -> (tempfile::TempDir, OverlayController) {
        let dir = tempfile::tempdir().unwrap();
        let ctrl = OverlayController::new(MruStore::new(dir.path().join("mru")));
        (dir, ctrl)
    }

    /// The configuration the Runtime gives the controller on a COSMIC
    /// desktop whose web browser is Edge and terminal Ghostty: the compiled
    /// bindings, the roles resolved, and the dynamic keys of `apps` (in the
    /// order opened).
    fn desktop_config(apps: &[&str]) -> WmConfig {
        let app = |role, id: &str, windows: &[&str]| core_types::DefaultApp {
            role,
            entry_id: id.to_owned(),
            window_app_ids: windows.iter().map(|&id| id.to_owned()).collect(),
        };
        let mut config = WmConfig::default().with_resolved(&core_types::ResolvedApps {
            roles: vec![
                app(
                    core_types::AppRole::WebBrowser,
                    "com.microsoft.Edge",
                    &["com.microsoft.Edge", "microsoft-edge"],
                ),
                app(
                    core_types::AppRole::Terminal,
                    "com.mitchellh.ghostty",
                    &["com.mitchellh.ghostty"],
                ),
            ],
            launches: Vec::new(),
        });
        let mut opened: Vec<String> = Vec::new();
        for app in apps {
            if !opened.iter().any(|known| known == app) {
                opened.push((*app).to_owned());
            }
        }
        config.key_bindings = hints::KeyRegistry::default().bindings(
            &opened,
            &config.key_bindings,
            &config.hint_keys,
        );
        config
    }

    /// The windows of `apps`, the last focused.
    fn windows_of(apps: &[&str]) -> Vec<Window> {
        apps.iter()
            .enumerate()
            .map(|(index, &app)| {
                Window::new(
                    core_types::WindowId::new(),
                    core_types::AppId::new(app),
                    format!("{app} {index}"),
                    index + 1 == apps.len(),
                )
            })
            .collect()
    }

    /// Through the controller, with the compiled bindings, the desktop's
    /// defaults, and dynamic keys: every key a badge shows narrows the
    /// picker to rows that hold its window, and every row a key narrows to
    /// shows that key. An app bound twice shows both keys; apps whose
    /// letters are all held take pool keys.
    #[test]
    fn badges_and_keys_agree() {
        let apps = [
            "microsoft-edge",
            "com.mitchellh.ghostty",
            "com.system76.CosmicTerm",
            "org.x.foot",
            "microsoft-edge",
        ];
        let config = desktop_config(&apps);
        let windows = windows_of(&apps);
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &windows, &config);
        let shown = ctrl.handle(Event::DwellTimeout, &windows, &config);
        let Some(Command::ShowPicker {
            windows: mut rows,
            hints: mut badges,
            ..
        }) = shown
            .into_iter()
            .find(|c| matches!(c, Command::ShowPicker { .. }))
        else {
            panic!("the picker is shown");
        };
        // The window entries; the launches after them are hidden until `?`.
        rows.truncate(windows.len());
        badges.truncate(windows.len());
        let badge_of = |app: &str| {
            rows.iter()
                .zip(&badges)
                .find(|(row, _)| row.app_id == app)
                .map(|(_, badge)| badge.as_str())
        };
        assert_eq!(
            badge_of("microsoft-edge"),
            Some("ew"),
            "e and the web-browser role"
        );
        assert_eq!(
            badge_of("com.mitchellh.ghostty"),
            Some("gt"),
            "g and the terminal role"
        );
        assert_eq!(
            badge_of("com.system76.CosmicTerm"),
            Some("h"),
            "every letter of cosmicterm is held; h is the first free pool key"
        );
        assert_eq!(badge_of("org.x.foot"), Some("j"), "f, o, and t are held");
        let narrowed = |ctrl: &mut OverlayController, key: char| -> Vec<usize> {
            let cmds = ctrl.handle(Event::Char(key), &windows, &config);
            ctrl.handle(Event::Backspace, &windows, &config);
            cmds.into_iter()
                .find_map(|c| match c {
                    Command::UpdatePicker {
                        family: Some(_),
                        rows,
                        ..
                    } => Some(rows),
                    _ => None,
                })
                .unwrap_or_default()
        };
        for (index, badge) in badges.iter().enumerate() {
            for key in badge.chars() {
                assert!(
                    narrowed(&mut ctrl, key).contains(&index),
                    "{key} on {badge:?} selects window {index}"
                );
            }
        }
        for key in 'a'..='z' {
            for index in narrowed(&mut ctrl, key) {
                assert!(
                    badges[index].contains(key),
                    "{key} selects window {index}, whose badge is {:?}",
                    badges[index]
                );
            }
        }
    }

    #[test]
    fn activation_orders_by_the_injected_mru_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = MruStore::new(dir.path().join("mru"));
        let windows = test_windows();
        // Ghostty is focused; firefox was focused before it, edge before
        // that, plus a closed window.
        store.save("closed-window");
        store.save(&windows[2].id.to_string());
        store.save(&windows[1].id.to_string());
        store.save(&windows[0].id.to_string());
        let mut ctrl = OverlayController::new(store.clone());
        ctrl.handle(Event::Activate, &windows, &test_config());
        let Phase::Armed { snap, .. } = &ctrl.phase else {
            panic!("expected Armed");
        };
        let order: Vec<&str> = snap.windows.iter().map(|w| w.app_id.as_str()).collect();
        // Origin (ghostty) rotated to the end; firefox is the switch target.
        assert_eq!(
            order,
            ["firefox", "microsoft-edge", "com.mitchellh.ghostty"]
        );
        assert_eq!(snap.origin_index, Some(2));
        assert_eq!(
            store.load().stack,
            [
                windows[0].id.to_string(),
                windows[1].id.to_string(),
                windows[2].id.to_string()
            ],
            "activation prunes entries for windows that no longer exist"
        );
    }

    /// The compositor's focused window is the origin even when daemon-wm
    /// did not focus it (pointer click, compositor shortcut): the window
    /// focused before it is the switch target.
    #[test]
    fn the_compositor_focused_window_is_the_origin() {
        let dir = tempfile::tempdir().unwrap();
        let store = MruStore::new(dir.path().join("mru"));
        let mut windows = test_windows();
        for (window, focused) in windows.iter_mut().zip([false, true, false]) {
            window.is_focused = focused;
        }
        // The stack holds ghostty, then edge; firefox, focused, has no
        // entry (its activation report has not been recorded).
        store.save(&windows[2].id.to_string());
        store.save(&windows[0].id.to_string());
        let mut ctrl = OverlayController::new(store.clone());
        ctrl.handle(Event::Activate, &windows, &test_config());
        let Phase::Armed {
            snap, selection, ..
        } = &ctrl.phase
        else {
            panic!("expected Armed");
        };
        let order: Vec<&str> = snap.windows.iter().map(|w| w.app_id.as_str()).collect();
        assert_eq!(
            order,
            ["com.mitchellh.ghostty", "microsoft-edge", "firefox"],
            "firefox (focused) is the origin; ghostty (focused before it) the target"
        );
        assert_eq!(snap.origin_index, Some(2));
        assert_eq!(*selection, 0);
        assert_eq!(
            store.load().stack,
            [windows[0].id.to_string(), windows[2].id.to_string()],
            "the snapshot writes no recency: activation reports do"
        );
    }

    /// With no focused window (an empty workspace) there is no origin: the
    /// most recently used window is the quick-switch target, not demoted.
    #[test]
    fn without_a_focused_window_the_most_recent_is_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let store = MruStore::new(dir.path().join("mru"));
        let mut windows = test_windows();
        for window in &mut windows {
            window.is_focused = false;
        }
        store.save(&windows[2].id.to_string());
        store.save(&windows[1].id.to_string());
        let mut ctrl = OverlayController::new(store);
        ctrl.handle(Event::Activate, &windows, &test_config());
        let Phase::Armed {
            snap, selection, ..
        } = &ctrl.phase
        else {
            panic!("expected Armed");
        };
        assert_eq!(snap.origin_index, None);
        assert_eq!(
            snap.windows[*selection].id, windows[1].id,
            "firefox, most recent"
        );
    }

    fn test_config() -> WmConfig {
        WmConfig {
            quick_switch_threshold_ms: 250,
            max_visible_windows: 20,
            hint_keys: "asdfghjkl".into(),
            key_bindings: [
                ("g", vec!["com.mitchellh.ghostty"], Some("ghostty")),
                ("f", vec!["firefox"], Some("firefox")),
                ("e", vec!["microsoft-edge"], Some("microsoft-edge")),
            ]
            .into_iter()
            .map(|(k, apps, launch)| {
                (
                    k.to_string(),
                    WmKeyBinding {
                        apps: apps.into_iter().map(String::from).collect(),
                        launch: launch.map(String::from),
                        ..WmKeyBinding::default()
                    },
                )
            })
            .collect(),
            ..Default::default()
        }
    }

    fn test_windows() -> Vec<Window> {
        [
            ("com.mitchellh.ghostty", "Terminal", true),
            ("firefox", "Firefox", false),
            ("microsoft-edge", "Edge", false),
        ]
        .into_iter()
        .map(|(app_id, title, focused)| {
            Window::new(
                core_types::WindowId::new(),
                core_types::AppId::new(app_id),
                title.into(),
                focused,
            )
        })
        .collect()
    }

    // === Forward activation ===

    #[test]
    fn activate_emits_show_border() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::Activate, &test_windows(), &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowBorder { .. })));
        assert!(!ctrl.is_idle());
    }

    #[test]
    fn activate_sets_dwell_deadline() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::Activate, &test_windows(), &test_config());
        assert!(ctrl.next_deadline().is_some());
    }

    #[test]
    fn forward_initial_selection_is_not_origin() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::Activate, &test_windows(), &test_config());
        if let Phase::Armed {
            selection, snap, ..
        } = &ctrl.phase
        {
            assert_ne!(
                Some(*selection),
                snap.origin_index,
                "forward should not default-select origin"
            );
        }
    }

    // === Backward activation ===

    #[test]
    fn backward_initial_selection_is_not_origin() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateBackward, &test_windows(), &test_config());
        if let Phase::Armed {
            selection, snap, ..
        } = &ctrl.phase
        {
            assert_ne!(
                Some(*selection),
                snap.origin_index,
                "backward should not default-select origin"
            );
        }
    }

    #[test]
    fn backward_activation_arms_and_its_release_activates() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let cmds = ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowBorder { .. })));
        // The selection is past the first row: a release activates it.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    // === Launcher activation ===

    #[test]
    fn launcher_enters_armed_with_short_dwell() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::ActivateLauncher, &test_windows(), &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowBorder { .. })));
        assert!(matches!(ctrl.phase, Phase::Armed { .. }));
        // Short dwell means a deadline is set.
        assert!(ctrl.next_deadline().is_some());
    }

    #[test]
    fn launcher_dwell_transitions_to_picking() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        let cmds = ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })));
        assert!(matches!(ctrl.phase, Phase::Picking { .. }));
    }

    #[test]
    fn launcher_initial_selection_is_not_origin() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &test_windows(), &test_config());
        if let Phase::Armed {
            selection, snap, ..
        } = &ctrl.phase
        {
            assert_ne!(Some(*selection), snap.origin_index);
        }
    }

    // === Quick-switch ===

    #[test]
    fn fast_release_quick_switches_to_non_origin() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::HideAndSync)));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    #[test]
    fn no_targets_is_noop_for_switcher() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::Activate, &[], &test_config());
        assert!(cmds.is_empty());
        assert!(ctrl.is_idle());
    }

    #[test]
    fn launcher_activates_with_zero_windows() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ShowBorder { .. })),
            "launcher must activate even with zero windows"
        );
        assert!(!ctrl.is_idle());
    }

    #[test]
    fn launcher_zero_windows_can_stage_launch() {
        let (_mru, mut ctrl) = test_controller();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &[], &config);
        // Type 'g' — no ghostty window, but launch binding exists.
        let cmds = ctrl.handle(Event::Char('g'), &[], &config);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ShowLaunchStaged { .. })),
            "must stage ghostty launch with zero windows, got: {cmds:?}"
        );
        // Alt release executes.
        let cmds = ctrl.handle(Event::ModifierReleased, &[], &config);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "ghostty"))
        );
    }

    // === Full-circle cycling reaches origin ===

    #[test]
    fn full_circle_cycling_visits_all_indices() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::DwellTimeout, &windows, &test_config());

        let snap_len = if let Phase::Picking { snap, .. } = &ctrl.phase {
            snap.windows.len()
        } else {
            panic!("expected Picking");
        };

        // Collect every selection index visited over a full cycle.
        let mut visited = std::collections::HashSet::new();
        for _ in 0..snap_len {
            if let Phase::Picking { selection, .. } = &ctrl.phase {
                visited.insert(*selection);
            }
            ctrl.handle(Event::SelectionDown, &windows, &test_config());
        }
        // After full cycle we're back at start — check that too.
        if let Phase::Picking { selection, .. } = &ctrl.phase {
            visited.insert(*selection);
        }

        // Every index must be reachable (including origin when it exists).
        assert_eq!(
            visited.len(),
            snap_len,
            "full-circle cycling must visit all {snap_len} indices, visited {visited:?}"
        );
    }

    // === Hint match selects, does NOT commit (commit on Alt release) ===

    #[test]
    fn hint_match_selects_origin_without_commit() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        // 'g' is the hint for ghostty (the origin/focused window).
        // Typing it SELECTS ghostty but does NOT commit.
        let cmds = ctrl.handle(Event::Char('g'), &windows, &test_config());
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. })),
            "hint match must NOT activate on keypress"
        );
        assert!(!ctrl.is_idle(), "must stay in Picking, not Idle");
        // Alt release commits the selection.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. })),
            "Alt release must commit the hint selection"
        );
        assert!(ctrl.is_idle());
    }

    // === Dwell timeout ===

    /// The selection the overlay displays after `cmds`: the last
    /// `ShowPicker`'s or `UpdatePicker`'s.
    fn displayed_selection(cmds: &[Command]) -> Option<usize> {
        cmds.iter().fold(None, |shown, cmd| match cmd {
            Command::ShowPicker { selection, .. } | Command::UpdatePicker { selection, .. } => {
                Some(*selection)
            }
            _ => shown,
        })
    }

    /// The rows the overlay displays after `cmds`: the last `ShowPicker`'s
    /// or `UpdatePicker`'s.
    fn displayed_rows(cmds: &[Command]) -> Option<Vec<usize>> {
        cmds.iter().fold(None, |shown, cmd| match cmd {
            Command::ShowPicker { rows, .. } | Command::UpdatePicker { rows, .. } => {
                Some(rows.clone())
            }
            _ => shown,
        })
    }

    // === `?` reveals the launches ===

    /// The test configuration's windows other than firefox: f launches it.
    fn without_firefox() -> Vec<Window> {
        vec![test_windows()[0].clone(), test_windows()[2].clone()]
    }

    #[test]
    fn question_mark_reveals_the_launches_after_the_windows_and_hides_them() {
        let (_mru, mut ctrl) = test_controller();
        let windows = without_firefox();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &windows, &config);
        let shown = ctrl.handle(Event::DwellTimeout, &windows, &config);
        assert_eq!(displayed_rows(&shown), Some(vec![0, 1]), "windows only");
        let Some(Command::ShowPicker {
            windows: entries,
            hints,
            ..
        }) = shown
            .iter()
            .find(|c| matches!(c, Command::ShowPicker { .. }))
        else {
            panic!("the picker is shown: {shown:?}");
        };
        assert_eq!(entries[2].app_id, "firefox", "the launch entry follows");
        assert_eq!(entries[2].title, "Firefox", "named in the title column");
        assert_eq!(hints[2], "f");
        let revealed = ctrl.handle(Event::Char('?'), &windows, &config);
        assert_eq!(
            displayed_rows(&revealed),
            Some(vec![0, 1, 2]),
            "{revealed:?}"
        );
        let hidden = ctrl.handle(Event::Char('?'), &windows, &config);
        assert_eq!(displayed_rows(&hidden), Some(vec![0, 1]), "{hidden:?}");
    }

    #[test]
    fn question_mark_in_armed_shows_the_picker_revealed() {
        let (_mru, mut ctrl) = test_controller();
        let windows = without_firefox();
        ctrl.handle(Event::Activate, &windows, &test_config());
        let cmds = ctrl.handle(Event::Char('?'), &windows, &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })),
            "{cmds:?}"
        );
        assert_eq!(displayed_rows(&cmds), Some(vec![0, 1, 2]));
        assert!(matches!(
            ctrl.phase,
            Phase::Picking {
                reveal: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn cycling_reaches_a_revealed_launch_and_the_release_launches_it() {
        let (_mru, mut ctrl) = test_controller();
        let windows = without_firefox();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &windows, &config);
        ctrl.handle(Event::DwellTimeout, &windows, &config);
        ctrl.handle(Event::Char('?'), &windows, &config);
        let mut visited = Vec::new();
        for _ in 0..3 {
            let cmds = ctrl.handle(Event::SelectionDown, &windows, &config);
            visited.push(displayed_selection(&cmds));
        }
        assert_eq!(
            visited,
            [Some(1), Some(2), Some(0)],
            "the launch row is a row"
        );
        ctrl.handle(Event::SelectionUp, &windows, &config);
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &config);
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "firefox")
            ),
            "{cmds:?}"
        );
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. })),
            "{cmds:?}"
        );
    }

    #[test]
    fn enter_on_a_revealed_launch_launches_it() {
        let (_mru, mut ctrl) = test_controller();
        let windows = without_firefox();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &windows, &config);
        ctrl.handle(Event::DwellTimeout, &windows, &config);
        ctrl.handle(Event::Char('?'), &windows, &config);
        ctrl.handle(Event::SelectionUp, &windows, &config);
        let cmds = ctrl.handle(Event::Confirm, &windows, &config);
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "firefox")
            ),
            "{cmds:?}"
        );
    }

    /// Hiding the launches with one selected returns the selection to where
    /// it was before `?`; a selected window stays selected.
    #[test]
    fn hiding_the_launches_restores_a_selection_on_one() {
        let (_mru, mut ctrl) = test_controller();
        let windows = without_firefox();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &windows, &config);
        ctrl.handle(Event::DwellTimeout, &windows, &config);
        let before = narrowed(&ctrl).1;
        ctrl.handle(Event::Char('?'), &windows, &config);
        ctrl.handle(Event::SelectionUp, &windows, &config);
        assert_eq!(narrowed(&ctrl).1, 2, "the launch row");
        let cmds = ctrl.handle(Event::Char('?'), &windows, &config);
        assert_eq!(displayed_selection(&cmds), Some(before));
        ctrl.handle(Event::Char('?'), &windows, &config);
        ctrl.handle(Event::SelectionDown, &windows, &config);
        let on_window = narrowed(&ctrl).1;
        assert!(on_window < windows.len());
        let cmds = ctrl.handle(Event::Char('?'), &windows, &config);
        assert_eq!(displayed_selection(&cmds), Some(on_window));
    }

    /// Revealed, a key without a window selects its launch row; the release
    /// launches it, as it does hidden.
    #[test]
    fn a_launch_key_selects_its_revealed_row() {
        let (_mru, mut ctrl) = test_controller();
        let windows = without_firefox();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &windows, &config);
        ctrl.handle(Event::DwellTimeout, &windows, &config);
        ctrl.handle(Event::Char('?'), &windows, &config);
        let cmds = ctrl.handle(Event::Char('f'), &windows, &config);
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                Command::UpdatePicker {
                    family: Some('f'),
                    rows,
                    selection: 2
                } if rows == &[2]
            )),
            "{cmds:?}"
        );
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &config);
        assert!(cmds.iter().any(
            |c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "firefox")
        ));
    }

    /// Hidden, a launch row is never committed, even when the selection
    /// indexes one (no windows: entry 0 is the first launch).
    #[test]
    fn a_hidden_launch_is_never_committed() {
        let (_mru, mut ctrl) = test_controller();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &[], &config);
        ctrl.handle(Event::DwellTimeout, &[], &config);
        let cmds = ctrl.handle(Event::Confirm, &[], &config);
        assert!(
            !cmds.iter().any(|c| matches!(c, Command::LaunchApp(_))),
            "{cmds:?}"
        );
    }

    /// With no window open, `?` reveals every launch and the release
    /// launches the selected one.
    #[test]
    fn with_no_windows_the_revealed_launches_are_the_rows() {
        let (_mru, mut ctrl) = test_controller();
        let config = test_config();
        ctrl.handle(Event::ActivateLauncher, &[], &config);
        ctrl.handle(Event::DwellTimeout, &[], &config);
        let cmds = ctrl.handle(Event::Char('?'), &[], &config);
        assert_eq!(displayed_rows(&cmds), Some(vec![0, 1, 2]), "e, f, g");
        ctrl.handle(Event::SelectionDown, &[], &config);
        let cmds = ctrl.handle(Event::ModifierReleased, &[], &config);
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "firefox")
            ),
            "{cmds:?}"
        );
    }

    /// A launch two keys stage is one row whose badge shows both keys.
    #[test]
    fn keys_that_launch_one_app_share_its_row() {
        let mut config = test_config();
        let firefox = config.key_bindings["f"].clone();
        config.key_bindings.insert("b".into(), firefox);
        let snap = Snapshot::with_origin(&without_firefox(), &config, None);
        assert_eq!(snap.launches.len(), 1);
        assert_eq!(snap.hints[2], "bf");
        assert_eq!(snap.launch_row('b'), Some(2));
        assert_eq!(snap.launch_row('f'), Some(2));
    }

    #[test]
    fn the_picker_shows_the_selection_the_release_activates() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        let Phase::Armed { selection, .. } = &ctrl.phase else {
            panic!("expected Armed");
        };
        let armed = *selection;
        assert_ne!(armed, 0, "backward activation starts past the first row");
        let cmds = ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        assert_eq!(displayed_selection(&cmds), Some(armed), "{cmds:?}");
    }

    #[test]
    fn dwell_timeout_shows_picker() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        let cmds = ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })));
        assert!(matches!(ctrl.phase, Phase::Picking { .. }));
    }

    // === Char input — stage launch or select, never commit on keypress ===

    #[test]
    fn char_stages_launch_when_no_window() {
        let (_mru, mut ctrl) = test_controller();
        let windows = vec![test_windows()[0].clone()]; // only ghostty
        ctrl.handle(Event::Activate, &windows, &test_config());
        // 'e' has no window → stages launch, does NOT execute.
        let cmds = ctrl.handle(Event::Char('e'), &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ShowLaunchStaged { .. })),
            "must show staged launch, got: {cmds:?}"
        );
        assert!(
            !cmds.iter().any(|c| matches!(c, Command::LaunchApp(_))),
            "must NOT execute launch on keypress"
        );
        assert!(matches!(ctrl.phase, Phase::Picking { .. }));
        // Alt release executes the staged launch.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "microsoft-edge")
            ),
            "Alt release must execute staged launch"
        );
    }

    #[test]
    fn char_selects_hint_without_commit() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        // 'e' matches edge window hint → selects, does NOT commit.
        let cmds = ctrl.handle(Event::Char('e'), &windows, &test_config());
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. })),
            "hint match must NOT activate on keypress"
        );
        assert!(!ctrl.is_idle());
        // Alt release commits.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    #[test]
    fn launcher_char_f_stages_launch_when_not_running() {
        let (_mru, mut ctrl) = test_controller();
        // Only ghostty and edge — no firefox window.
        let windows = vec![test_windows()[0].clone(), test_windows()[2].clone()];
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        assert!(matches!(ctrl.phase, Phase::Armed { .. }));
        // 'f' has no window → stages launch, does NOT execute.
        let cmds = ctrl.handle(Event::Char('f'), &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ShowLaunchStaged { .. })),
            "expected ShowLaunchStaged for firefox, got: {cmds:?}"
        );
        assert!(matches!(ctrl.phase, Phase::Picking { .. }));
        // Alt release executes.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "firefox"))
        );
    }

    #[test]
    fn launcher_char_f_selects_firefox_when_running() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows(); // includes firefox
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        // 'f' matches firefox hint → selects, does NOT commit.
        let cmds = ctrl.handle(Event::Char('f'), &windows, &test_config());
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. })),
            "hint match must NOT activate on keypress, got: {cmds:?}"
        );
        assert!(!ctrl.is_idle());
        // Alt release commits.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    #[test]
    fn backspace_cancels_staged_launch() {
        let (_mru, mut ctrl) = test_controller();
        let windows = vec![test_windows()[0].clone()]; // only ghostty
        ctrl.handle(Event::Activate, &windows, &test_config());
        ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        // Stage a launch.
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        assert!(matches!(
            ctrl.phase,
            Phase::Picking {
                pending_launch: Some(_),
                ..
            }
        ));
        // Backspace widens the picker and cancels the staged launch.
        ctrl.handle(Event::Backspace, &windows, &test_config());
        assert!(matches!(
            ctrl.phase,
            Phase::Picking {
                pending_launch: None,
                ..
            }
        ));
        // Alt release now activates a window, not a launch.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            !cmds.iter().any(|c| matches!(c, Command::LaunchApp(_))),
            "backspace must cancel staged launch"
        );
    }

    // === Families: a key narrows, cycling stays within the family ===

    /// Five windows in display order — ghostty, edge "Two", firefox, edge
    /// "Three", and the origin edge "One" — as a snapshot.
    fn family_snapshot() -> (Vec<Window>, Snapshot) {
        let windows: Vec<Window> = [
            ("com.mitchellh.ghostty", "Shell", false),
            ("microsoft-edge", "Two", false),
            ("firefox", "Web", false),
            ("microsoft-edge", "Three", false),
            ("microsoft-edge", "One", true),
        ]
        .into_iter()
        .map(|(app_id, title, focused)| {
            Window::new(
                core_types::WindowId::new(),
                core_types::AppId::new(app_id),
                title.into(),
                focused,
            )
        })
        .collect();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(4));
        (windows, snap)
    }

    /// The family the picker is narrowed to and the selected window.
    fn narrowed(ctrl: &OverlayController) -> (Option<char>, usize) {
        match &ctrl.phase {
            Phase::Armed {
                family, selection, ..
            }
            | Phase::Picking {
                family, selection, ..
            } => (*family, *selection),
            other => panic!("expected Armed or Picking, got {other:?}"),
        }
    }

    #[test]
    fn a_key_narrows_to_its_family_at_its_most_recent_other_window() {
        let (_mru, mut ctrl) = test_controller();
        let (windows, snap) = family_snapshot();
        ctrl.pick_with_snapshot(snap);
        let cmds = ctrl.handle(Event::Char('E'), &windows, &test_config());
        assert_eq!(narrowed(&ctrl), (Some('e'), 1), "edge \"Two\"");
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                Command::UpdatePicker {
                    family: Some('e'),
                    rows,
                    selection: 1
                } if rows == &[1, 3, 4]
            )),
            "the picker is told the family and its rows: {cmds:?}"
        );
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. })),
            "a key never commits"
        );
    }

    #[test]
    fn the_same_key_again_cycles_within_the_family_in_recency_order() {
        let (_mru, mut ctrl) = test_controller();
        let (windows, snap) = family_snapshot();
        ctrl.pick_with_snapshot(snap);
        let mut visited = Vec::new();
        for _ in 0..4 {
            ctrl.handle(Event::Char('e'), &windows, &test_config());
            visited.push(narrowed(&ctrl).1);
        }
        assert_eq!(visited, [1, 3, 4, 1], "Two, Three, the origin One, wrap");
    }

    #[test]
    fn alt_tab_and_alt_space_cycle_within_the_narrowed_family() {
        let (_mru, mut ctrl) = test_controller();
        let (windows, snap) = family_snapshot();
        ctrl.pick_with_snapshot(snap);
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        let mut visited = Vec::new();
        for event in [
            Event::Activate,
            Event::ActivateLauncher,
            Event::ActivateBackward,
            Event::ActivateLauncherBackward,
            Event::ActivateBackward,
        ] {
            let cmds = ctrl.handle(event, &windows, &test_config());
            let (family, selection) = narrowed(&ctrl);
            assert_eq!(family, Some('e'), "re-activation keeps the family");
            assert_eq!(displayed_selection(&cmds), Some(selection), "{cmds:?}");
            visited.push(selection);
        }
        assert_eq!(
            visited,
            [3, 4, 3, 1, 4],
            "forward, forward, back, back, wrap"
        );
    }

    #[test]
    fn the_arrow_keys_cycle_within_the_narrowed_family() {
        let (_mru, mut ctrl) = test_controller();
        let (windows, snap) = family_snapshot();
        ctrl.pick_with_snapshot(snap);
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        let mut visited = Vec::new();
        for event in [Event::SelectionDown, Event::SelectionUp, Event::SelectionUp] {
            ctrl.handle(event, &windows, &test_config());
            visited.push(narrowed(&ctrl).1);
        }
        assert_eq!(visited, [3, 1, 4], "down, up, up wrapping to the origin");
    }

    #[test]
    fn another_key_switches_family_and_backspace_widens() {
        let (_mru, mut ctrl) = test_controller();
        let (windows, snap) = family_snapshot();
        ctrl.pick_with_snapshot(snap);
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        ctrl.handle(Event::Char('f'), &windows, &test_config());
        assert_eq!(narrowed(&ctrl), (Some('f'), 2), "firefox");
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        assert_eq!(
            narrowed(&ctrl),
            (Some('e'), 1),
            "a switch re-enters at the family's most recent other window"
        );
        let cmds = ctrl.handle(Event::Backspace, &windows, &test_config());
        assert_eq!(narrowed(&ctrl), (None, 1), "widened, selection kept");
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                Command::UpdatePicker {
                    family: None,
                    rows,
                    selection: 1
                } if rows == &[0, 1, 2, 3, 4]
            )),
            "{cmds:?}"
        );
        ctrl.handle(Event::SelectionDown, &windows, &test_config());
        assert_eq!(
            narrowed(&ctrl),
            (None, 2),
            "cycling spans every window again"
        );
    }

    #[test]
    fn the_release_commits_the_window_cycled_to_in_the_family() {
        let (_mru, mut ctrl) = test_controller();
        let (windows, snap) = family_snapshot();
        ctrl.arm_with_snapshot(snap, 5000);
        let cmds = ctrl.handle(Event::Char('e'), &windows, &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })),
            "a key in Armed shows the picker: {cmds:?}"
        );
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        let activated = cmds.iter().find_map(|c| match c {
            Command::ActivateWindow { window } => Some(window.title.as_str()),
            _ => None,
        });
        assert_eq!(activated, Some("Three"), "{cmds:?}");
        assert!(ctrl.is_idle());
    }

    #[test]
    fn a_key_with_open_windows_replaces_a_staged_launch() {
        let (_mru, mut ctrl) = test_controller();
        // Ghostty and edge: no firefox window.
        let windows = vec![test_windows()[0].clone(), test_windows()[2].clone()];
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::Char('f'), &windows, &test_config());
        assert!(matches!(
            ctrl.phase,
            Phase::Picking {
                family: Some('f'),
                pending_launch: Some(_),
                ..
            }
        ));
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        assert!(matches!(
            ctrl.phase,
            Phase::Picking {
                family: Some('e'),
                pending_launch: None,
                ..
            }
        ));
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::ActivateWindow { window } if window.app_id.as_str() == "microsoft-edge")
            ),
            "{cmds:?}"
        );
    }

    #[test]
    fn a_key_without_windows_or_launch_changes_nothing() {
        let (_mru, mut ctrl) = test_controller();
        let (windows, snap) = family_snapshot();
        ctrl.pick_with_snapshot(snap);
        ctrl.handle(Event::Char('e'), &windows, &test_config());
        let cmds = ctrl.handle(Event::Char('z'), &windows, &test_config());
        assert!(cmds.is_empty(), "{cmds:?}");
        assert_eq!(narrowed(&ctrl), (Some('e'), 1));
    }

    // === Navigation shows picker ===

    #[test]
    fn tab_in_armed_shows_picker() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        let cmds = ctrl.handle(Event::SelectionDown, &windows, &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })));
        assert!(matches!(ctrl.phase, Phase::Picking { .. }));
    }

    // === Escape ===

    #[test]
    fn escape_from_armed_dismisses() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::Activate, &test_windows(), &test_config());
        let cmds = ctrl.handle(Event::Escape, &test_windows(), &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::Hide)));
        assert!(ctrl.is_idle());
    }

    #[test]
    fn escape_from_idle_is_noop() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::Escape, &[], &test_config());
        assert!(cmds.is_empty());
    }

    // === Confirm ===

    #[test]
    fn confirm_in_picking_activates() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        let cmds = ctrl.handle(Event::Confirm, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    // === Re-activation cycles all windows ===

    #[test]
    fn reactivate_transitions_armed_to_picking() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        let cmds = ctrl.handle(Event::Activate, &windows, &test_config());
        // Re-activation in Armed transitions to Picking with picker visible.
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })));
        assert!(cmds.iter().any(|c| matches!(c, Command::ResetGrace)));
        if let Phase::Picking {
            selection, snap, ..
        } = &ctrl.phase
        {
            assert!(*selection < snap.windows.len());
        } else {
            panic!("expected Picking after re-activation");
        }
    }

    // === Re-activation grace reset (prevents modifier poll premature commit) ===

    #[test]
    fn reactivate_armed_emits_reset_grace() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        let cmds = ctrl.handle(Event::Activate, &windows, &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ResetGrace)),
            "re-activation in Armed must emit ResetGrace to prevent modifier poll commit"
        );
    }

    #[test]
    fn reactivate_picking_emits_reset_grace() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        assert!(matches!(ctrl.phase, Phase::Picking { .. }));
        let cmds = ctrl.handle(Event::Activate, &windows, &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ResetGrace)),
            "re-activation in Picking must emit ResetGrace to prevent modifier poll commit"
        );
    }

    #[test]
    fn reactivate_launcher_emits_reset_grace() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        let cmds = ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ResetGrace)),
            "launcher re-activation must emit ResetGrace"
        );
    }

    #[test]
    fn reactivate_backward_emits_reset_grace() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        let cmds = ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ResetGrace)),
            "backward re-activation must emit ResetGrace"
        );
    }

    // === Rapid re-activation cycling (Alt+Space+Space+Space...) ===

    #[test]
    fn rapid_reactivation_cycles_all_windows() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());

        let snap_len = match &ctrl.phase {
            Phase::Armed { snap, .. } => snap.windows.len(),
            _ => panic!("expected Armed"),
        };

        // Simulate Alt+Space repeated — each re-activation should cycle
        // forward through all windows without committing.
        let mut visited = std::collections::HashSet::new();
        for _ in 0..snap_len {
            let cmds = ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
            // Must never commit (no ActivateWindow or HideAndSync).
            assert!(
                !cmds
                    .iter()
                    .any(|c| matches!(c, Command::ActivateWindow { .. } | Command::HideAndSync)),
                "re-activation must not commit"
            );
            if let Phase::Picking { selection, .. } = &ctrl.phase {
                visited.insert(*selection);
            }
        }

        assert_eq!(
            visited.len(),
            snap_len,
            "rapid re-activation must visit all {snap_len} windows, visited {visited:?}"
        );
    }

    #[test]
    fn rapid_reactivation_no_commit_until_modifier_released() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());

        // 20 rapid re-activations — none should commit.
        for i in 0..20 {
            let cmds = ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
            assert!(
                !cmds
                    .iter()
                    .any(|c| matches!(c, Command::ActivateWindow { .. })),
                "re-activation #{i} must not activate a window"
            );
            assert!(!ctrl.is_idle(), "must not return to Idle during cycling");
        }

        // Only ModifierReleased commits.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    #[test]
    fn rapid_reactivation_forward_then_backward() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());

        // Forward 3 times.
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        let sel_after_forward = match &ctrl.phase {
            Phase::Picking { selection, .. } => *selection,
            _ => panic!("expected Picking"),
        };

        // Backward 2 times (simulates adding Shift mid-cycle).
        ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        let sel_after_backward = match &ctrl.phase {
            Phase::Picking { selection, .. } => *selection,
            _ => panic!("expected Picking"),
        };

        // Net movement: 3 forward - 2 backward = 1 forward from initial.
        // Initial Armed selection is initial_forward(), first re-activation
        // cycles +1, so after 3 forward we're at initial+3, minus 2 backward = initial+1.
        assert_ne!(
            sel_after_forward, sel_after_backward,
            "backward must change selection from forward position"
        );
    }

    // === Release after interaction ===

    #[test]
    fn release_after_tab_activates_selection() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::Activate, &windows, &test_config());
        ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        ctrl.handle(Event::SelectionDown, &windows, &test_config());
        ctrl.handle(Event::SelectionDown, &windows, &test_config());
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
    }

    #[test]
    fn launcher_modifier_release_commits() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::SelectionDown, &windows, &test_config());
        // Releasing Alt commits the selection, same as Alt+Tab mode.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    /// Enter commits a staged launch, as the release does.
    #[test]
    fn confirm_executes_a_staged_launch() {
        let (_mru, mut ctrl) = test_controller();
        let windows = vec![test_windows()[0].clone()]; // no firefox window
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::Char('f'), &windows, &test_config());
        let cmds = ctrl.handle(Event::Confirm, &windows, &test_config());
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "firefox")
            ),
            "{cmds:?}"
        );
        assert!(matches!(ctrl.phase, Phase::Launching));
    }

    #[test]
    fn launcher_confirm_activates_selection() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::SelectionDown, &windows, &test_config());
        let cmds = ctrl.handle(Event::Confirm, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    // === Confirm on origin is valid (user navigated there) ===

    #[test]
    fn confirm_on_origin_is_valid() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        // DwellTimeout transitions Armed → Picking.
        ctrl.handle(Event::DwellTimeout, &windows, &test_config());

        // Navigate to origin by cycling all the way around.
        let snap_len = if let Phase::Picking { snap, .. } = &ctrl.phase {
            snap.windows.len()
        } else {
            panic!("expected Picking")
        };

        for _ in 0..snap_len {
            ctrl.handle(Event::SelectionDown, &windows, &test_config());
        }
        // After full circle we're back at the initial (non-origin) position.
        // Navigate one more step back to reach origin (which is last).
        ctrl.handle(Event::SelectionUp, &windows, &test_config());

        // Confirm — should activate whatever is selected, even if origin.
        let cmds = ctrl.handle(Event::Confirm, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. }))
        );
        assert!(ctrl.is_idle());
    }

    // ===================================================================
    // Snapshot unit tests — origin_index explicitly set
    // ===================================================================

    #[test]
    fn snapshot_initial_forward_skips_origin_at_0() {
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(0));
        assert_eq!(snap.initial_forward(), 1);
    }

    #[test]
    fn snapshot_initial_forward_returns_0_when_origin_elsewhere() {
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        assert_eq!(snap.initial_forward(), 0);
    }

    #[test]
    fn snapshot_initial_forward_returns_0_when_no_origin() {
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), None);
        assert_eq!(snap.initial_forward(), 0);
    }

    #[test]
    fn snapshot_initial_backward_skips_origin_at_last() {
        let windows = test_windows(); // 3 windows, last = index 2
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        assert_eq!(snap.initial_backward(), 1);
    }

    #[test]
    fn snapshot_initial_backward_returns_last_when_origin_elsewhere() {
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(0));
        assert_eq!(snap.initial_backward(), 2);
    }

    #[test]
    fn snapshot_initial_backward_returns_last_when_no_origin() {
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), None);
        assert_eq!(snap.initial_backward(), 2);
    }

    #[test]
    fn snapshot_has_targets_single_window_with_origin() {
        let single = vec![test_windows()[0].clone()];
        let snap = Snapshot::with_origin(&single, &test_config(), Some(0));
        assert!(
            snap.has_targets(),
            "single window is a valid target (user may be on a different workspace)"
        );
    }

    #[test]
    fn snapshot_has_targets_with_origin_and_others() {
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        assert!(snap.has_targets());
    }

    #[test]
    fn snapshot_has_targets_no_origin() {
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), None);
        assert!(snap.has_targets());
    }

    #[test]
    fn snapshot_has_targets_empty() {
        let empty: Vec<Window> = vec![];
        let snap = Snapshot::with_origin(&empty, &test_config(), None);
        assert!(!snap.has_targets());
    }

    // ===================================================================
    // Controller with injected origin — exercises origin-skipping paths
    // ===================================================================

    #[test]
    fn armed_with_origin_at_last_skips_origin_on_quick_switch() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        // Origin at index 2 (last) — typical after mru::reorder.
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        ctrl.arm_with_snapshot(snap, 250);

        // Fast release → quick-switch to index 0 (not origin at 2).
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        let activated = cmds.iter().find_map(|c| match c {
            Command::ActivateWindow { window, .. } => Some(window.clone()),
            _ => None,
        });
        assert!(activated.is_some(), "should activate a window");
        assert_eq!(
            activated.unwrap().id,
            windows[0].id,
            "should activate index 0, not origin"
        );
        assert!(ctrl.is_idle());
    }

    #[test]
    fn armed_with_origin_at_0_skips_origin_on_quick_switch() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        // Edge case: origin at index 0 — forward should skip to 1.
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(0));
        ctrl.arm_with_snapshot(snap, 250);

        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        let activated = cmds.iter().find_map(|c| match c {
            Command::ActivateWindow { window, .. } => Some(window.clone()),
            _ => None,
        });
        assert!(activated.is_some());
        assert_eq!(
            activated.unwrap().id,
            windows[1].id,
            "should activate index 1, skipping origin at 0"
        );
    }

    #[test]
    fn picking_with_origin_starts_at_non_origin() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        ctrl.pick_with_snapshot(snap);

        if let Phase::Picking {
            selection, snap, ..
        } = &ctrl.phase
        {
            assert_ne!(*selection, 2, "should not start at origin");
            assert_ne!(Some(*selection), snap.origin_index);
            assert_eq!(*selection, 0);
        } else {
            panic!("expected Picking");
        }
    }

    #[test]
    fn single_window_is_origin_still_activatable() {
        let single = vec![test_windows()[0].clone()];
        let snap = Snapshot::with_origin(&single, &test_config(), Some(0));
        assert!(snap.has_targets());
    }

    #[test]
    fn cycling_with_origin_visits_origin_too() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        ctrl.pick_with_snapshot(snap);

        let mut visited = std::collections::HashSet::new();
        for _ in 0..windows.len() {
            if let Phase::Picking { selection, .. } = &ctrl.phase {
                visited.insert(*selection);
            }
            ctrl.handle(Event::SelectionDown, &windows, &test_config());
        }
        if let Phase::Picking { selection, .. } = &ctrl.phase {
            visited.insert(*selection);
        }

        assert!(visited.contains(&2), "cycling must visit origin at index 2");
        assert_eq!(visited.len(), windows.len(), "must visit all indices");
    }

    // === Origin rotation in Snapshot::build layout ===

    #[test]
    fn origin_at_last_display_order() {
        // Simulates what build() does: origin rotated to end.
        // Given 3 windows [A=origin, B, C] after MRU reorder,
        // rotation produces [B, C, A] with origin_index = 2.
        let windows = test_windows(); // ghostty, vivaldi, edge
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        // Origin is at the end.
        assert_eq!(snap.origin_index, Some(2));
        // Forward selection starts at 0 (top of picker, not origin).
        assert_eq!(snap.initial_forward(), 0);
        // Backward selection starts at 1 (last non-origin).
        assert_eq!(snap.initial_backward(), 1);
    }

    #[test]
    fn origin_rotation_preserves_mru_order() {
        // After rotation: [MRU previous, ..., origin]
        // The non-origin windows maintain their relative MRU order.
        let windows = test_windows(); // ghostty(0), firefox(1), edge(2)
        // If ghostty is origin (index 0 pre-rotation), rotation produces:
        // [firefox, edge, ghostty] with origin_index = 2
        let mut rotated = windows.clone();
        let origin = rotated.remove(0);
        rotated.push(origin);
        let snap = Snapshot::with_origin(&rotated, &test_config(), Some(2));

        assert_eq!(snap.windows[0].app_id.as_str(), "firefox");
        assert_eq!(snap.windows[1].app_id.as_str(), "microsoft-edge");
        assert_eq!(snap.windows[2].app_id.as_str(), "com.mitchellh.ghostty");
        assert_eq!(snap.origin_index, Some(2));
    }

    #[test]
    fn origin_at_last_picker_top_is_switch_target() {
        // The top of the picker (index 0) should be the quick-switch
        // target, not the origin.
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        let (_mru, mut ctrl) = test_controller();
        ctrl.arm_with_snapshot(snap, 5000);

        // Quick-switch (fast release) should activate index 0.
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        let activated = cmds.iter().find_map(|c| match c {
            Command::ActivateWindow { window, .. } => Some(window),
            _ => None,
        });
        assert!(activated.is_some());
        assert_eq!(
            activated.unwrap().id,
            windows[0].id,
            "quick-switch should activate top of picker (index 0), not origin"
        );
    }

    // === In-flight direction change (Alt+Tab then Alt+Shift+Tab) ===

    #[test]
    fn armed_forward_then_backward_reverses() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows(); // 3 windows, origin at 2
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        ctrl.arm_with_snapshot(snap, 5000);

        // Initial forward selection is 0.
        if let Phase::Armed { selection, .. } = &ctrl.phase {
            assert_eq!(*selection, 0);
        }

        // Forward re-activation: selection moves to 1.
        ctrl.handle(Event::Activate, &windows, &test_config());
        if let Phase::Armed { selection, .. } = &ctrl.phase {
            assert_eq!(*selection, 1);
        }

        // Backward re-activation: selection moves back to 0.
        ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        if let Phase::Armed { selection, .. } = &ctrl.phase {
            assert_eq!(*selection, 0);
        }
    }

    #[test]
    fn picking_forward_then_backward_reverses() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        ctrl.pick_with_snapshot(snap);

        // Initial forward selection is 0.
        if let Phase::Picking { selection, .. } = &ctrl.phase {
            assert_eq!(*selection, 0);
        }

        // Forward re-activation: 0 → 1.
        ctrl.handle(Event::Activate, &windows, &test_config());
        if let Phase::Picking { selection, .. } = &ctrl.phase {
            assert_eq!(*selection, 1);
        }

        // Backward re-activation: 1 → 0.
        ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        if let Phase::Picking { selection, .. } = &ctrl.phase {
            assert_eq!(*selection, 0);
        }

        // Backward again: 0 → 2 (wraps).
        ctrl.handle(Event::ActivateBackward, &windows, &test_config());
        if let Phase::Picking { selection, .. } = &ctrl.phase {
            assert_eq!(*selection, 2);
        }
    }

    #[test]
    fn the_picker_is_told_each_moved_selection() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let snap = Snapshot::with_origin(&windows, &test_config(), Some(2));
        ctrl.pick_with_snapshot(snap);
        let cmds = ctrl.handle(Event::SelectionDown, &windows, &test_config());
        assert_eq!(displayed_selection(&cmds), Some(1), "{cmds:?}");
        // A re-activation moves it again, without the dedup window.
        ctrl.last_ipc_advance = None;
        let cmds = ctrl.handle(Event::Activate, &windows, &test_config());
        assert_eq!(displayed_selection(&cmds), Some(2), "{cmds:?}");
    }

    // ===================================================================
    // Vault unlock flow tests
    // ===================================================================

    /// Helper: drive the controller to `Phase::Launching` with a staged
    /// ghostty launch. Uses an empty window list so 'g' hits the launch
    /// binding (not a hint match).
    fn drive_to_launching(ctrl: &mut OverlayController, config: &WmConfig) {
        let no_windows: Vec<Window> = vec![];
        ctrl.handle(Event::ActivateLauncher, &no_windows, config);
        ctrl.handle(Event::Char('g'), &no_windows, config);
        let cmds = ctrl.handle(Event::ModifierReleased, &no_windows, config);
        assert!(
            matches!(ctrl.phase, Phase::Launching),
            "expected Phase::Launching after modifier release with staged launch, \
             phase={:?}, cmds={cmds:?}",
            ctrl.phase
        );
    }

    /// The launch `drive_to_launching` stages.
    fn ghostty_request() -> LaunchRequest {
        LaunchRequest {
            command: "ghostty".into(),
            tags: vec!["dev".into()],
            launch_args: vec![],
        }
    }

    /// Helper: construct a `VaultsLocked` `LaunchResult` event.
    fn vaults_locked_event(profiles: &[&str]) -> Event {
        Event::LaunchResult {
            request: ghostty_request(),
            outcome: LaunchOutcome::NotLaunched(LaunchFailure::Denied(
                LaunchDenial::VaultsLocked {
                    locked_profiles: profiles
                        .iter()
                        .map(|p| TrustProfileName::try_from(*p).unwrap())
                        .collect(),
                },
            )),
        }
    }

    /// Helper: the `UnlockStatus` event of `profile`.
    fn unlock_status(profile: &str, status: UnlockStatus) -> Event {
        Event::UnlockStatus {
            profile: TrustProfileName::try_from(profile).unwrap(),
            status,
        }
    }

    /// Helper: the status of a vault that requires its password.
    fn needs_password(profile: &str) -> Event {
        unlock_status(profile, UnlockStatus::NeedsPassword { error: None })
    }

    /// Helper: drive to `Phase::Unlocking` (Password mode) for a single profile.
    fn drive_to_password_prompt(
        ctrl: &mut OverlayController,
        windows: &[Window],
        config: &WmConfig,
        profile: &str,
    ) {
        drive_to_launching(ctrl, config);
        ctrl.handle(vaults_locked_event(&[profile]), windows, config);
        ctrl.handle(needs_password(profile), windows, config);
        assert!(
            matches!(
                ctrl.phase,
                Phase::Unlocking {
                    unlock_mode: UnlockMode::Password,
                    ..
                }
            ),
            "expected Phase::Unlocking(Password) for a vault requiring its password"
        );
    }

    #[test]
    fn vaults_locked_transitions_to_unlocking() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);

        let cmds = ctrl.handle(vaults_locked_event(&["default", "work"]), &windows, &config);

        assert!(
            matches!(ctrl.phase, Phase::Unlocking { .. }),
            "VaultsLocked must transition to Phase::Unlocking"
        );
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::ResolveUnlock { profile } if profile.as_ref() == "default")
            ),
            "VaultsLocked must resolve the first profile's unlock, got: {cmds:?}"
        );
    }

    #[test]
    fn a_vault_requiring_its_password_shows_the_prompt() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        ctrl.handle(vaults_locked_event(&["default"]), &windows, &config);

        let cmds = ctrl.handle(needs_password("default"), &windows, &config);

        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ShowPasswordPrompt { .. })),
            "a vault requiring its password must show the prompt, got: {cmds:?}"
        );
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, Command::ShowUnlockError { .. })),
            "a first prompt carries no error, got: {cmds:?}"
        );
        if let Phase::Unlocking { unlock_mode, .. } = &ctrl.phase {
            assert_eq!(*unlock_mode, UnlockMode::Password);
        } else {
            panic!("expected Phase::Unlocking");
        }
    }

    #[test]
    fn password_chars_tracked_in_unlock_phase() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_password_prompt(&mut ctrl, &windows, &config, "default");

        let cmds = ctrl.handle(Event::Char('p'), &windows, &config);
        assert!(cmds.iter().any(|c| matches!(c, Command::PasswordChar('p'))));

        let cmds = ctrl.handle(Event::Char('a'), &windows, &config);
        assert!(cmds.iter().any(|c| matches!(c, Command::PasswordChar('a'))));

        if let Phase::Unlocking { password_len, .. } = &ctrl.phase {
            assert_eq!(*password_len, 2);
        } else {
            panic!("expected Phase::Unlocking");
        }
    }

    #[test]
    fn confirm_during_password_emits_submit() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_password_prompt(&mut ctrl, &windows, &config, "default");
        ctrl.handle(Event::Char('p'), &windows, &config);

        let cmds = ctrl.handle(Event::Confirm, &windows, &config);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::SubmitPasswordUnlock { .. })),
            "Confirm during password must emit SubmitPasswordUnlock, got: {cmds:?}"
        );
    }

    #[test]
    fn successful_unlock_retries_launch() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_password_prompt(&mut ctrl, &windows, &config, "default");

        let cmds = ctrl.handle(
            unlock_status("default", UnlockStatus::Unlocked),
            &windows,
            &config,
        );

        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateProfiles { .. })),
            "successful unlock must activate profiles before retry, got: {cmds:?}"
        );
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "ghostty")),
            "successful unlock must retry original launch, got: {cmds:?}"
        );
        assert!(matches!(ctrl.phase, Phase::Launching));
    }

    #[test]
    fn multi_profile_sequential_unlock() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        ctrl.handle(vaults_locked_event(&["default", "work"]), &windows, &config);

        // First profile: the password is required, then unlocks it.
        ctrl.handle(needs_password("default"), &windows, &config);
        let cmds = ctrl.handle(
            unlock_status("default", UnlockStatus::Unlocked),
            &windows,
            &config,
        );

        // Must advance to second profile, NOT retry launch yet.
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ResolveUnlock { profile }
            if profile.as_ref() == "work")),
            "must advance to next locked profile, got: {cmds:?}"
        );
        if let Phase::Unlocking { current_index, .. } = &ctrl.phase {
            assert_eq!(*current_index, 1);
        } else {
            panic!("expected Phase::Unlocking at index 1");
        }

        // Second profile: the password is required, then unlocks it.
        ctrl.handle(needs_password("work"), &windows, &config);
        let cmds = ctrl.handle(
            unlock_status("work", UnlockStatus::Unlocked),
            &windows,
            &config,
        );

        // NOW activate profiles and retry the launch.
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateProfiles { .. })),
            "all profiles unlocked must activate profiles before retry, got: {cmds:?}"
        );
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "ghostty")),
            "all profiles unlocked must retry launch, got: {cmds:?}"
        );
        assert!(matches!(ctrl.phase, Phase::Launching));
    }

    #[test]
    fn wrong_password_resets_for_retry() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_password_prompt(&mut ctrl, &windows, &config, "default");
        ctrl.handle(Event::Char('x'), &windows, &config);

        let cmds = ctrl.handle(
            unlock_status(
                "default",
                UnlockStatus::NeedsPassword {
                    error: Some("Wrong password".into()),
                },
            ),
            &windows,
            &config,
        );

        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ClearPasswordBuffer))
        );
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ShowPasswordPrompt { .. }))
        );
        assert!(cmds.iter().any(
            |c| matches!(c, Command::ShowUnlockError { message } if message == "Wrong password")
        ));

        if let Phase::Unlocking {
            password_len,
            unlock_mode,
            ..
        } = &ctrl.phase
        {
            assert_eq!(*password_len, 0);
            assert_eq!(*unlock_mode, UnlockMode::Password);
        } else {
            panic!("expected Phase::Unlocking after wrong password");
        }
    }

    #[test]
    fn escape_during_unlock_dismisses_and_clears() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        ctrl.handle(vaults_locked_event(&["default"]), &windows, &config);

        let cmds = ctrl.handle(Event::Escape, &windows, &config);

        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ClearPasswordBuffer)),
            "escape during unlock must clear password buffer"
        );
        assert!(cmds.iter().any(|c| matches!(c, Command::Hide)));
        assert!(ctrl.is_idle());
    }

    #[test]
    fn an_unlock_the_overlay_cannot_provide_shows_why() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        ctrl.handle(vaults_locked_event(&["default"]), &windows, &config);
        let cmds = ctrl.handle(
            unlock_status(
                "default",
                UnlockStatus::Failed {
                    message: "requires fido2".into(),
                },
            ),
            &windows,
            &config,
        );
        assert!(
            cmds.iter().any(
                |c| matches!(c, Command::ShowLaunchError { message } if message == "requires fido2")
            ),
            "got: {cmds:?}"
        );
        assert!(matches!(ctrl.phase, Phase::LaunchError));
    }

    #[test]
    fn a_status_for_another_profile_is_ignored() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        ctrl.handle(vaults_locked_event(&["default", "work"]), &windows, &config);
        let cmds = ctrl.handle(
            unlock_status("work", UnlockStatus::Unlocked),
            &windows,
            &config,
        );
        assert!(cmds.is_empty(), "got: {cmds:?}");
        assert_eq!(
            ctrl.current_unlock_profile().map(AsRef::as_ref),
            Some("default")
        );
    }

    #[test]
    fn vaults_locked_naming_no_profile_shows_error() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        let cmds = ctrl.handle(vaults_locked_event(&[]), &windows, &config);

        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ShowLaunchError { .. })),
            "VaultsLocked naming no profile has nothing to unlock, got: {cmds:?}"
        );
        assert!(matches!(ctrl.phase, Phase::LaunchError));
    }

    #[test]
    fn failed_launch_shows_its_reason() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        let cmds = ctrl.handle(
            Event::LaunchResult {
                request: ghostty_request(),
                outcome: LaunchOutcome::NotLaunched(LaunchFailure::Failed(
                    "failed to spawn ghostty: No such file".into(),
                )),
            },
            &windows,
            &config,
        );
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                Command::ShowLaunchError { message } if message.contains("No such file")
            )),
            "got: {cmds:?}"
        );
    }

    fn ghostty_process() -> core_types::LaunchedProcess {
        core_types::LaunchedProcess {
            pid: Some(42),
            unit: "app-sesame-com.mitchellh.ghostty@1a.service".into(),
            uris: Vec::new(),
            state: core_types::ProcessState::Running,
        }
    }

    /// A launch that started only in part, and one whose start is not
    /// known, are told to the user: the overlay stays with the reason.
    #[test]
    fn partial_and_unconfirmed_launches_show_what_is_known() {
        let config = test_config();
        let windows = test_windows();
        for (outcome, shown) in [
            (
                LaunchOutcome::PartiallyLaunched {
                    processes: vec![ghostty_process()],
                    failure: LaunchFailure::Denied(LaunchDenial::ProgramNotFound {
                        program: "viewer".into(),
                    }),
                },
                "started 1 process, then: program 'viewer' not found",
            ),
            (
                LaunchOutcome::NotLaunched(LaunchFailure::Unconfirmed(
                    "no application report; its unit is stopped".into(),
                )),
                "launch not confirmed: no application report; its unit is stopped",
            ),
        ] {
            let (_mru, mut ctrl) = test_controller();
            drive_to_launching(&mut ctrl, &config);
            let cmds = ctrl.handle(
                Event::LaunchResult {
                    request: ghostty_request(),
                    outcome,
                },
                &windows,
                &config,
            );
            assert!(
                cmds.iter()
                    .any(|c| matches!(c, Command::ShowLaunchError { message } if message == shown)),
                "{shown}: {cmds:?}"
            );
            assert!(matches!(ctrl.phase, Phase::LaunchError));
        }
    }

    /// A started process and a D-Bus activation are both a launch: the
    /// overlay is dismissed, no error shown.
    #[test]
    fn successful_launch_dismisses() {
        let config = test_config();
        let windows = test_windows();
        for outcome in [
            LaunchOutcome::Launched {
                processes: vec![ghostty_process()],
            },
            LaunchOutcome::Activated {
                bus_name: "com.mitchellh.ghostty".into(),
            },
        ] {
            let (_mru, mut ctrl) = test_controller();
            drive_to_launching(&mut ctrl, &config);
            let cmds = ctrl.handle(
                Event::LaunchResult {
                    request: ghostty_request(),
                    outcome: outcome.clone(),
                },
                &windows,
                &config,
            );
            assert!(
                cmds.iter().any(|c| matches!(c, Command::Hide)),
                "{outcome:?}"
            );
            assert!(
                !cmds
                    .iter()
                    .any(|c| matches!(c, Command::ShowLaunchError { .. })),
                "{outcome:?}: {cmds:?}"
            );
            assert!(ctrl.is_idle());
        }
    }

    #[test]
    fn launch_result_in_wrong_phase_is_noop() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        // Controller is Idle — LaunchResult should be ignored.
        let cmds = ctrl.handle(vaults_locked_event(&["default"]), &windows, &config);

        assert!(cmds.is_empty());
        assert!(ctrl.is_idle());
    }

    #[test]
    fn profiles_activated_before_retry_launch_after_unlock() {
        // Regression: after unlocking all vaults, the retry launch would fail
        // with "denied-profile-not-active" because profiles were never activated.
        // The controller must emit ActivateProfiles BEFORE LaunchApp.
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        let config = test_config();

        drive_to_launching(&mut ctrl, &config);
        ctrl.handle(vaults_locked_event(&["alpha", "beta"]), &windows, &config);

        // Unlock both profiles: alpha with its password, beta without
        // interaction.
        ctrl.handle(needs_password("alpha"), &windows, &config);
        ctrl.handle(
            unlock_status("alpha", UnlockStatus::Unlocked),
            &windows,
            &config,
        );
        let cmds = ctrl.handle(
            unlock_status("beta", UnlockStatus::Unlocked),
            &windows,
            &config,
        );

        // Find positions to verify ordering.
        let activate_pos = cmds
            .iter()
            .position(|c| matches!(c, Command::ActivateProfiles { .. }));
        let launch_pos = cmds.iter().position(|c| matches!(c, Command::LaunchApp(_)));

        assert!(
            activate_pos.is_some(),
            "ActivateProfiles must be emitted before launch retry, got: {cmds:?}"
        );
        assert!(
            launch_pos.is_some(),
            "LaunchApp must be emitted for retry, got: {cmds:?}"
        );
        assert!(
            activate_pos.unwrap() < launch_pos.unwrap(),
            "ActivateProfiles must come before LaunchApp, got: {cmds:?}"
        );

        // Verify the profiles list contains both unlocked profiles.
        if let Some(Command::ActivateProfiles { profiles }) = cmds
            .iter()
            .find(|c| matches!(c, Command::ActivateProfiles { .. }))
        {
            assert_eq!(profiles.len(), 2);
            assert!(profiles.iter().any(|p| p.as_ref() == "alpha"));
            assert!(profiles.iter().any(|p| p.as_ref() == "beta"));
        }
    }

    // === Zero-window launcher mode ===

    #[test]
    fn launcher_zero_windows_emits_show_border_with_flag() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                Command::ShowBorder {
                    zero_window_launcher: true
                }
            )),
            "launcher with zero windows must set zero_window_launcher flag, got: {cmds:?}"
        );
        assert!(!ctrl.is_idle());
    }

    #[test]
    fn launcher_zero_windows_dwell_shows_picker() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        let cmds = ctrl.handle(Event::DwellTimeout, &[], &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })));
    }

    #[test]
    fn launcher_zero_windows_alt_release_is_noop_in_picking() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        ctrl.handle(Event::DwellTimeout, &[], &test_config());
        let cmds = ctrl.handle(Event::ModifierReleased, &[], &test_config());
        assert!(
            !cmds.iter().any(|c| matches!(
                c,
                Command::Hide | Command::HideAndSync | Command::ActivateWindow { .. }
            )),
            "Alt release in zero-window launcher should be no-op, got: {cmds:?}"
        );
        assert!(!ctrl.is_idle());
    }

    #[test]
    fn launcher_zero_windows_alt_release_in_armed_transitions_to_picking() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        let cmds = ctrl.handle(Event::ModifierReleased, &[], &test_config());
        assert!(
            cmds.iter().any(|c| matches!(c, Command::ShowPicker { .. })),
            "Alt release from Armed with zero windows should show picker, got: {cmds:?}"
        );
        assert!(!ctrl.is_idle());
    }

    #[test]
    fn launcher_zero_windows_escape_dismisses() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        ctrl.handle(Event::DwellTimeout, &[], &test_config());
        let cmds = ctrl.handle(Event::Escape, &[], &test_config());
        assert!(cmds.iter().any(|c| matches!(c, Command::Hide)));
        assert!(ctrl.is_idle());
    }

    #[test]
    fn launcher_zero_windows_char_stages_launch() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        ctrl.handle(Event::DwellTimeout, &[], &test_config());
        let cmds = ctrl.handle(Event::Char('g'), &[], &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ShowLaunchStaged { .. })),
            "typing configured key in zero-window launcher should stage launch, got: {cmds:?}"
        );
    }

    #[test]
    fn launcher_zero_windows_alt_release_executes_staged_launch() {
        let (_mru, mut ctrl) = test_controller();
        ctrl.handle(Event::ActivateLauncher, &[], &test_config());
        ctrl.handle(Event::DwellTimeout, &[], &test_config());
        ctrl.handle(Event::Char('g'), &[], &test_config());
        let cmds = ctrl.handle(Event::ModifierReleased, &[], &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::LaunchApp(LaunchRequest { command, .. }) if command == "ghostty")),
            "Alt release with staged launch should execute it, got: {cmds:?}"
        );
    }

    #[test]
    fn switcher_zero_windows_still_noop() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::Activate, &[], &test_config());
        assert!(cmds.is_empty(), "Alt+Tab with zero windows must be no-op");
        assert!(ctrl.is_idle());
    }

    #[test]
    fn launcher_with_windows_flag_is_false() {
        let (_mru, mut ctrl) = test_controller();
        let cmds = ctrl.handle(Event::ActivateLauncher, &test_windows(), &test_config());
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                Command::ShowBorder {
                    zero_window_launcher: false
                }
            )),
            "launcher with windows should NOT set zero_window_launcher, got: {cmds:?}"
        );
    }

    #[test]
    fn launcher_with_windows_alt_release_activates() {
        let (_mru, mut ctrl) = test_controller();
        let windows = test_windows();
        ctrl.handle(Event::ActivateLauncher, &windows, &test_config());
        ctrl.handle(Event::DwellTimeout, &windows, &test_config());
        let cmds = ctrl.handle(Event::ModifierReleased, &windows, &test_config());
        assert!(
            cmds.iter()
                .any(|c| matches!(c, Command::ActivateWindow { .. })),
            "Alt release with windows should activate, got: {cmds:?}"
        );
        assert!(ctrl.is_idle());
    }
}
