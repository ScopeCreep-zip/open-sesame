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
    /// Arm the overlay: map its surface, which draws nothing and holds the
    /// keyboard, and start an activation.
    ShowBorder,
    /// Show the picker as `PickerView` says: its rows, the selected one,
    /// and its input line. The first picker of an activation starts the
    /// activation when none runs.
    ShowPicker(PickerView),
    /// Unmap the overlay's surface, which gives the keyboard back.
    Hide,
    /// Unmap the overlay's surface and report `SurfaceUnmapped`.
    HideAndSync,
    /// Show the card of a launch in progress: its application's row,
    /// marked launching.
    ShowLaunching(PickerView),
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
        theme: Box<crate::v1::render::OverlayTheme>,
        columns: crate::v1::render::Columns,
        reply: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    },
    Quit,
}

/// Events sent from the overlay thread back to the tokio event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayEvent {
    KeyChar(char),
    /// A letter or digit typed with Control held: the app key it names.
    Hint(char),
    Backspace,
    SelectionDown,
    SelectionUp,
    Confirm,
    /// Control+Enter: a new instance of the selected row's application.
    ConfirmNewInstance,
    /// Shift+Delete: forget the selected row's learned choice.
    Forget,
    Escape,
    ModifierReleased,
    Dismiss,
    SurfaceUnmapped,
}

/// The one card the overlay draws, whatever shows it (the window rows, a
/// family, the assigned hints, a search, help, a launch, an unlock): its
/// rows from the top, the selected row's index among them (`None` when no
/// row is), what the card says without a row, the key the rows are
/// narrowed to (their badges take the matched colors), and the input line
/// at the top of the card (none in the Alt+Tab picker).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerView {
    pub rows: Vec<PickerRow>,
    pub selection: Option<usize>,
    pub empty: String,
    pub family: Option<char>,
    pub input: Option<InputLine>,
}

impl PickerView {
    /// A card of no rows: its input line says `mode` and `text`, `status`
    /// at its right, and `body` is the card's text.
    #[must_use]
    pub fn notice(mode: &str, text: &str, status: &str, body: &str) -> Self {
        Self {
            rows: Vec::new(),
            selection: None,
            empty: body.to_owned(),
            family: None,
            input: Some(InputLine {
                mode: mode.to_owned(),
                text: text.to_owned(),
                ghost: String::new(),
                status: status.to_owned(),
            }),
        }
    }
}

/// The input line at the top of the card: what it is (`mode`: `›` the
/// launcher's command line, `/` a search, `?` the assigned hints, `??`
/// help, or a state's mark), the text typed, the dim text after it (the top
/// row's completion, or what to type while nothing is), and a status at its
/// right (counts, an answer pending).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputLine {
    pub mode: String,
    pub text: String,
    pub ghost: String,
    pub status: String,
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
pub fn spawn_overlay(config: &sesame_config::v1::WmConfig) -> std::io::Result<OverlayChannels> {
    let (event_tx, event_rx) = tokio::sync::mpsc::channel::<OverlayEvent>(64);
    let (cmd_tx, cmd_rx) = mpsc::channel::<OverlayCmd>();
    let theme = crate::v1::render::OverlayTheme::from_config(config);
    let columns = crate::v1::render::Columns::of(config);
    std::thread::Builder::new()
        .name("overlay-sctk".into())
        .spawn(move || event_loop::run_sctk_overlay(&cmd_rx, &event_tx, theme, columns))?;
    Ok((cmd_tx, event_rx))
}
