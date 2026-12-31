//! `sesame wm`: the window manager's windows, hints, switching, focus, and
//! the overlay with its resident fast path.

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_bus::v1::dialler::Dialler;
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{OverlayRequest, Reply, SecurityLevel, Window, WindowManagerRequest};

use super::helpers::{table, unexpected};
use super::ipc::{Bus, rpc};

/// The windows the window manager tracks, most recently used first.
async fn list_windows(client: &Dialler) -> anyhow::Result<Held<Reply, Vec<Window>>> {
    let request = WindowManagerRequest::WmListWindows;
    rpc(client, request, SecurityLevel::Internal)
        .await?
        .narrow(|reply| match reply {
            Reply::WmListWindows { windows } => Some(windows),
            _ => None,
        })
        .map_err(|other| unexpected(&other))
}

/// Ask the window manager to activate `window_id` (a window ID or app ID).
async fn activate(client: &Dialler, window_id: &str) -> anyhow::Result<()> {
    let request = WindowManagerRequest::WmActivateWindow {
        window_id: Identifier::new(window_id).context("the window is named by no identifier")?,
    };
    match &*rpc(client, request, SecurityLevel::Internal).await? {
        Reply::WmActivateWindow { success: true } => Ok(()),
        Reply::WmActivateWindow { success: false } => {
            anyhow::bail!("the window manager could not activate window '{window_id}'")
        }
        other => Err(unexpected(other)),
    }
}

/// Ask the window manager for the overlay `activation`. Its reply says the
/// request was taken, not that the overlay is shown.
async fn activate_overlay(client: &Dialler, activation: OverlayRequest) -> anyhow::Result<()> {
    let request = WindowManagerRequest::WmActivateOverlay { activation };
    match &*rpc(client, request, SecurityLevel::Internal).await? {
        Reply::WmActivateOverlay => Ok(()),
        other => Err(unexpected(other)),
    }
}

pub(crate) async fn cmd_wm_list(bus: &mut Bus) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let windows = list_windows(client).await?;
    if windows.is_empty() {
        println!("{}", "No windows tracked.".dimmed());
        return Ok(());
    }
    let mut table = table(&["ID", "App", "Title", "Focused"]);
    for w in &*windows {
        let focused = if w.is_focused {
            "yes".green().to_string()
        } else {
            String::new()
        };
        table.add_row(vec![
            w.id.to_string(),
            w.app_id.to_string(),
            w.title.to_string(),
            focused,
        ]);
    }
    println!("{table}");
    Ok(())
}

/// `sesame wm hints`: the rows of the picker's `?` (`WmHints`), each with
/// its keys, what it is, and whether a key focuses it or launches it.
pub(crate) async fn cmd_wm_hints(bus: &mut Bus) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let request = WindowManagerRequest::WmHints;
    let reply = rpc(client, request, SecurityLevel::Internal).await?;
    let Reply::WmHints { hints } = &*reply else {
        return Err(unexpected(&reply));
    };
    if hints.is_empty() {
        println!("{}", "No hint keys assigned.".dimmed());
        return Ok(());
    }
    let mut table = table(&["Keys", "App", "Title", "Key"]);
    for hint in hints {
        let action = if hint.open {
            "focuses".green().to_string()
        } else {
            "launches".to_string()
        };
        table.add_row(vec![
            hint.keys.as_str().to_uppercase(),
            hint.app.to_string(),
            hint.title.to_string(),
            action,
        ]);
    }
    println!("{table}");
    Ok(())
}

/// The window `sesame wm switch` targets in the most-recently-used list:
/// the previous window forward, the least recently used backward. `None`
/// with fewer than two windows (index 0 is the focused window).
fn switch_target(windows: &[Window], backward: bool) -> Option<&Window> {
    match windows.len() {
        0 | 1 => None,
        len if backward => windows.get(len - 1),
        _ => windows.get(1),
    }
}

pub(crate) async fn cmd_wm_switch(bus: &mut Bus, backward: bool) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let windows = list_windows(client).await?;
    let Some(target) = switch_target(&windows, backward) else {
        println!("{}", "No other window to switch to.".dimmed());
        return Ok(());
    };
    activate(client, &target.id.to_string()).await?;
    println!(
        "Switched to: {} ({})",
        target.title.as_str().green(),
        target.app_id
    );
    Ok(())
}

pub(crate) async fn cmd_wm_focus(bus: &mut Bus, window_id: &str) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    activate(client, window_id).await?;
    println!("Focused window: {}", window_id.green());
    Ok(())
}

/// The activation a fast-path datagram requests: its payload is the
/// request's id; any other payload, UTF-8 or not, is `None`.
fn datagram_request(payload: &[u8]) -> Option<OverlayRequest> {
    std::str::from_utf8(payload)
        .ok()
        .and_then(OverlayRequest::from_id)
}

/// Remove `path`; an already-absent file is not an error.
fn remove_if_present(path: &std::path::Path) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to remove {}", path.display())),
    }
}

/// The resident's claim: an exclusive `flock` on `lock_path`, held for the
/// resident's life and let go of by the kernel when it ends, however it
/// ends, so no process identifier is ever read back. `None` when another
/// resident holds it.
fn claim(lock_path: &std::path::Path) -> anyhow::Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)
        .with_context(|| format!("failed to open {}", lock_path.display()))?;
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to lock {}", lock_path.display())),
    }
}

/// Send `request` to the resident at `socket`: `Ok(true)` when sent,
/// `Ok(false)` when no resident listens there (the socket is absent, or a
/// resident that ended left it: the kernel refuses the datagram).
fn send_to_resident(socket: &std::path::Path, request: OverlayRequest) -> anyhow::Result<bool> {
    let sender =
        std::os::unix::net::UnixDatagram::unbound().context("failed to create datagram socket")?;
    match sender.send_to(request.id().as_bytes(), socket) {
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error).with_context(|| format!("failed to send to {}", socket.display())),
    }
}

pub(crate) async fn cmd_wm_overlay(
    bus: &mut Bus,
    launcher: bool,
    backward: bool,
) -> anyhow::Result<()> {
    let request = OverlayRequest::new(launcher, backward);

    // Fast path: send datagram to resident process (~2ms). The slow path
    // below is always correct; a fast-path error is reported, not fatal.
    match try_send_fast_path(bus.layout(), request) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => eprintln!(
            "{} overlay fast path unavailable: {e:#}",
            "WARN:".yellow().bold()
        ),
    }

    // Slow path: join the bus and ask the window manager.
    let client = bus.joined().await?;
    activate_overlay(client, request).await?;

    // Spawn resident in background for next invocation.
    if let Err(e) = spawn_resident() {
        eprintln!(
            "{} overlay fast path not started: {e:#}",
            "WARN:".yellow().bold()
        );
    }
    Ok(())
}

/// Send an overlay command to the resident fast-path process via Unix
/// datagram: whether a resident took it ([`send_to_resident`]).
fn try_send_fast_path(layout: &Layout, request: OverlayRequest) -> anyhow::Result<bool> {
    let (_, socket) = layout.wm_fast_path_files()?;
    send_to_resident(&socket, request)
}

/// Fork a resident fast-path process in the background.
fn spawn_resident() -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("failed to resolve the sesame executable")?;
    std::process::Command::new(exe)
        .args(["wm", "overlay-resident"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("failed to spawn overlay resident")?;
    Ok(())
}

/// Resident fast-path process: holds a session with the hub, listens for
/// datagrams, and asks the window manager for each overlay one names.
///
/// One resident at a time: the one holding the claim ([`claim`]); a second
/// started meanwhile ends at once. Under the claim, a socket at the path
/// is one a resident that ended left, and is replaced.
///
/// Ends when an activation is not taken, on a datagram error, or after
/// `OVERLAY_RESIDENT_IDLE_TIMEOUT` idle; its socket is removed on every
/// end, and the kernel lets go of its claim. The session is left by the
/// run.
pub(crate) async fn cmd_wm_overlay_resident(bus: &mut Bus) -> anyhow::Result<()> {
    let (lock_path, sock_path) = bus.layout().wm_fast_path_files()?;
    let Some(_claim) = claim(&lock_path)? else {
        return Ok(());
    };

    // Bind datagram socket with 0600 permissions.
    remove_if_present(&sock_path)?;
    let dgram = tokio::net::UnixDatagram::bind(&sock_path)
        .with_context(|| format!("failed to bind {}", sock_path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let served = serve_datagrams(bus, &dgram).await;
    finish(served, remove_if_present(&sock_path))
}

/// The resident's loop: each datagram's activation asked of the window
/// manager on the run's one session.
async fn serve_datagrams(bus: &mut Bus, dgram: &tokio::net::UnixDatagram) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let mut buf = [0u8; 64];
    loop {
        match tokio::time::timeout(
            sesame_types::v1::OVERLAY_RESIDENT_IDLE_TIMEOUT,
            dgram.recv(&mut buf),
        )
        .await
        {
            Ok(Ok(n)) => {
                let Some(request) = datagram_request(&buf[..n]) else {
                    tracing::warn!(len = n, "unknown overlay datagram ignored");
                    continue;
                };
                activate_overlay(client, request)
                    .await
                    .context("resident overlay activation failed")?;
            }
            Ok(Err(e)) => {
                return Err(anyhow::Error::new(e).context("resident datagram receive failed"));
            }
            Err(_idle) => return Ok(()),
        }
    }
}

/// An operation's failure together with the teardown's that followed it.
#[derive(Debug)]
struct TeardownFailure {
    operation: anyhow::Error,
    teardown: anyhow::Error,
}

impl std::fmt::Display for TeardownFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:#}; teardown also failed: {:#}",
            self.operation, self.teardown
        )
    }
}

impl std::error::Error for TeardownFailure {}

/// The operation's outcome after its teardown: either failure alone, or both
/// when both failed.
fn finish(operation: anyhow::Result<()>, teardown: anyhow::Result<()>) -> anyhow::Result<()> {
    match (operation, teardown) {
        (Ok(()), result) | (result, Ok(())) => result,
        (Err(operation), Err(teardown)) => Err(TeardownFailure {
            operation,
            teardown,
        }
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::{AppId, WindowId};

    use super::{
        OverlayRequest, Window, claim, datagram_request, finish, send_to_resident, switch_target,
    };

    fn window(title: &str) -> Window {
        Window::new(WindowId::new(), AppId::new(title).unwrap(), title, false)
    }

    #[test]
    fn switch_targets_previous_forward_and_oldest_backward() {
        let windows = [window("focused"), window("previous"), window("oldest")];
        let title = |backward| switch_target(&windows, backward).unwrap().title.as_str();
        assert_eq!(title(false), "previous");
        assert_eq!(title(true), "oldest");
        assert!(switch_target(&windows[..1], false).is_none());
        assert!(switch_target(&[], true).is_none());
    }

    /// The claim has one holder at a time, and is free again once its
    /// holder lets go of it, without reading anything back.
    #[test]
    fn a_resident_claim_has_one_holder_and_is_let_go_at_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wm-fast.lock");
        let first = claim(&path).unwrap().expect("a free claim is taken");
        assert!(claim(&path).unwrap().is_none(), "a held claim is refused");
        drop(first);
        assert!(
            claim(&path).unwrap().is_some(),
            "a claim let go of is taken again"
        );
    }

    /// No resident is the socket's own answer: an absent socket, and one a
    /// resident that ended left, are each no resident; a listening one
    /// takes the request's id.
    #[test]
    fn a_resident_is_what_the_socket_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wm-fast.sock");
        let request = OverlayRequest::ALL[0];
        assert!(!send_to_resident(&path, request).unwrap(), "absent");
        drop(std::os::unix::net::UnixDatagram::bind(&path).unwrap());
        assert!(
            !send_to_resident(&path, request).unwrap(),
            "left by an ended resident"
        );
        std::fs::remove_file(&path).unwrap();
        let listening = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        assert!(send_to_resident(&path, request).unwrap());
        let mut received = [0_u8; 64];
        let length = listening.recv(&mut received).unwrap();
        assert_eq!(datagram_request(&received[..length]), Some(request));
    }

    #[test]
    fn datagrams_carry_request_ids() {
        for request in OverlayRequest::ALL {
            assert_eq!(datagram_request(request.id().as_bytes()), Some(request));
        }
        assert_eq!(datagram_request(b""), None);
        assert_eq!(datagram_request(b"overlay-sideways"), None);
        assert_eq!(datagram_request(&[0xFF, 0xFE]), None);
    }

    #[test]
    fn a_failure_and_its_teardowns_failure_are_both_reported() {
        assert!(finish(Ok(()), Ok(())).is_ok());
        let alone = finish(Err(anyhow::anyhow!("activation")), Ok(())).unwrap_err();
        assert_eq!(alone.to_string(), "activation");
        let teardown = finish(Ok(()), Err(anyhow::anyhow!("socket"))).unwrap_err();
        assert_eq!(teardown.to_string(), "socket");
        let both = finish(
            Err(anyhow::anyhow!("activation")),
            Err(anyhow::anyhow!("socket")),
        )
        .unwrap_err();
        assert_eq!(both.to_string(), "activation; teardown also failed: socket");
    }
}
