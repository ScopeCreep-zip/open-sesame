//! SCTK + wayland-client overlay surface for the window switcher.
//!
//! Manages the full overlay lifecycle: layer-shell surface creation, keyboard
//! input capture, background blur (SCTK `background_effect`), and rendering
//! dispatch. Runs on a dedicated thread with its own poll-based event loop;
//! the daemon drives it with [`OverlayCmd`] and hears from it through
//! [`OverlayEvent`].

pub mod activation;
pub mod app;
pub mod commands;
pub mod compositor;
pub mod event_loop;
pub mod keyboard;
pub mod poll;
pub mod render_frame;

use std::sync::mpsc;

// ---------------------------------------------------------------------------
// Channel types — main event loop <-> overlay thread
// ---------------------------------------------------------------------------

/// Commands sent from the tokio event loop to the overlay thread.
#[derive(Debug)]
pub enum OverlayCmd {
    ShowBorder,
    /// Show the picker as `PickerView` says: its rows, the selected one,
    /// and its caption. The first picker of an activation starts the
    /// activation (when none runs) and rearms its release; every later one
    /// is input.
    ShowPicker(PickerView),
    Hide,
    HideAndSync,
    ShowLaunching,
    ShowLaunchError {
        message: String,
    },
    ShowUnlockPrompt {
        profile: String,
        password_len: usize,
        error: Option<String>,
    },
    /// Unlock progress; the message names the profile.
    ShowUnlockProgress {
        message: String,
    },
    ResetGrace,
    ConfirmKeyboardInput,
    /// Request an `xdg_activation_v1` token for the application being
    /// launched, from the overlay's surface and its keyboard's latest
    /// serial; answered on `reply`, `None` when the compositor cannot
    /// issue one (`activation`).
    ActivationToken {
        reply: activation::TokenReply,
    },
    /// Replace every renderer-owned setting: a configuration application,
    /// acknowledged on `reply` once the renderer holds them, or a theme
    /// refresh from the desktop (`reply` `None`).
    Reconfigure {
        theme: Box<crate::render::OverlayTheme>,
        columns: crate::render::Columns,
        reply: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    },
    Quit,
}

/// Events sent from the overlay thread back to the tokio event loop.
#[derive(Debug, Clone)]
pub enum OverlayEvent {
    KeyChar(char),
    Backspace,
    SelectionDown,
    SelectionUp,
    Confirm,
    Escape,
    ModifierReleased,
    Dismiss,
    SurfaceUnmapped,
}

/// The picker as drawn, whatever shows it (the window rows, a family, the
/// revealed launches, a search): its rows from the top, the selected row's
/// index among them (`None` when no row is), what the card says without a
/// row, and the caption below the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerView {
    pub rows: Vec<PickerRow>,
    pub selection: Option<usize>,
    pub empty: String,
    pub caption: Option<Caption>,
}

/// One picker row as drawn: its badge (every key that selects or launches
/// it), its app name and title columns, the byte ranges of each a search
/// matched (none outside a search), and whether committing it launches the
/// app rather than focusing a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerRow {
    pub hint: String,
    pub app: String,
    pub title: String,
    pub app_matches: Vec<std::ops::Range<usize>>,
    pub title_matches: Vec<std::ops::Range<usize>>,
    pub launch: bool,
}

/// What the pill below the picker's card shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caption {
    /// The key the picker is narrowed to: its rows' badges take the matched
    /// colors.
    Family(char),
    /// A search's query, as typed, and how many items it matched of how
    /// many were searched.
    Query {
        text: String,
        matched: usize,
        total: usize,
    },
}

/// The overlay thread's command sender and event receiver.
pub type OverlayChannels = (
    mpsc::Sender<OverlayCmd>,
    tokio::sync::mpsc::Receiver<OverlayEvent>,
);

/// Spawn the SCTK overlay, themed and laid out by `config`, on a
/// dedicated thread.
///
/// # Errors
///
/// When the thread cannot be spawned.
pub fn spawn_overlay(config: &core_config::WmConfig) -> std::io::Result<OverlayChannels> {
    let (event_tx, event_rx) = tokio::sync::mpsc::channel::<OverlayEvent>(64);
    let (cmd_tx, cmd_rx) = mpsc::channel::<OverlayCmd>();
    let theme = crate::render::OverlayTheme::from_config(config);
    let columns = crate::render::Columns::of(config);
    std::thread::Builder::new()
        .name("overlay-sctk".into())
        .spawn(move || event_loop::run_sctk_overlay(&cmd_rx, &event_tx, theme, columns))?;
    Ok((cmd_tx, event_rx))
}
