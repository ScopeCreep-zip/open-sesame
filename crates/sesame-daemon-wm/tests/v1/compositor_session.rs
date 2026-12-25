//! The window manager against the session's own compositor: the overlay
//! thread and the compositor backend, on the connection a running daemon
//! makes.
//!
//! Each test connects to the compositor `$WAYLAND_DISPLAY` names. A build
//! sandbox and a headless host have none, so they are ignored by default:
//!
//! ```text
//! cargo test -p sesame-daemon-wm --test v1_compositor_session -- --ignored
//! ```
//!
//! `mise run test:wm` runs them, and `mise run test:session` runs them where
//! the session has a compositor.

use sesame_daemon_wm::v1::render::{Columns, OverlayTheme};
use sesame_daemon_wm::v1::surface::wayland::{OverlayCmd, OverlayEvent, spawn_overlay};
use std::time::Duration;

/// How long the overlay thread may take to answer a command.
const ANSWERS_WITHIN: Duration = Duration::from_secs(10);

/// The overlay thread connects to the compositor and serves the daemon's
/// commands: it takes the renderer's settings, acknowledges a hide, and
/// ends at `Quit`. Without a compositor the thread ends before its first
/// command and the settings are never acknowledged.
#[tokio::test]
#[ignore = "connects to the session's compositor"]
async fn the_overlay_thread_serves_commands_on_the_compositor() {
    let config = sesame_config::v1::WmConfig::default();
    let (commands, mut events) = spawn_overlay(&config).expect("the overlay thread starts");

    let (reply, applied) = tokio::sync::oneshot::channel();
    commands
        .send(OverlayCmd::Reconfigure {
            theme: Box::new(OverlayTheme::from_config(&config)),
            columns: Columns::of(&config),
            reply: Some(reply),
        })
        .expect("the overlay thread takes commands");
    let applied = tokio::time::timeout(ANSWERS_WITHIN, applied)
        .await
        .expect("the settings are acknowledged in time")
        .expect("the overlay thread ended before it took the settings: no compositor answers at $WAYLAND_DISPLAY");
    assert_eq!(applied, Ok(()));

    commands
        .send(OverlayCmd::HideAndSync)
        .expect("the overlay thread takes commands");
    let hidden = tokio::time::timeout(ANSWERS_WITHIN, events.recv())
        .await
        .expect("the hide is acknowledged in time");
    assert_eq!(hidden, Some(OverlayEvent::SurfaceUnmapped));

    commands
        .send(OverlayCmd::Quit)
        .expect("the overlay thread takes commands");
    let ended = tokio::time::timeout(ANSWERS_WITHIN, events.recv())
        .await
        .expect("the overlay thread ends in time");
    assert_eq!(ended, None, "the thread ends at Quit and sends no event");
}

/// The compositor offers one of the two toplevel protocol sets, and its
/// backend lists the windows: what `sesame wm list` answers from.
#[test]
#[ignore = "connects to the session's compositor"]
fn the_compositor_backend_lists_windows() {
    let socket = sesame_layout::v1::Layout::from_process()
        .wayland_socket()
        .expect("$WAYLAND_DISPLAY and $XDG_RUNTIME_DIR name the compositor socket");
    let (activations, _reported) = tokio::sync::mpsc::unbounded_channel();
    let backend =
        sesame_platform_linux_bus::v1::compositor::detect_compositor(&socket, &activations)
            .expect("a compositor with the COSMIC or the wlr toplevel protocols");
    assert!(
        ["cosmic", "wlr"].contains(&backend.name()),
        "{}",
        backend.name()
    );
    backend.list_windows().expect("the window list");
}
