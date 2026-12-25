//! Service notifications retain `NOTIFY_SOCKET` across reloads and watchdog
//! keepalives. Without a notification socket, sending is a no-op.

use sd_notify::NotifyState;

/// Announce startup or reload completion.
pub fn notify_ready() {
    match sd_notify::notify(&[NotifyState::Ready]) {
        Ok(()) => tracing::info!("sd_notify: READY=1 sent successfully"),
        Err(e) => tracing::error!(
            errno = e.raw_os_error(),
            "sd_notify: failed to send READY=1"
        ),
    }
}

/// Send the reload state and its mandatory monotonic timestamp together.
/// Follow with [`notify_ready`] when the reload completes.
pub fn notify_reloading() {
    let now = match NotifyState::monotonic_usec_now() {
        Ok(now) => now,
        Err(e) => {
            tracing::error!(
                errno = e.raw_os_error(),
                "sd_notify: CLOCK_MONOTONIC unreadable, RELOADING=1 not sent"
            );
            return;
        }
    };
    tracing::info!(?now, "sd_notify: sending RELOADING=1");
    match sd_notify::notify(&[NotifyState::Reloading, now]) {
        Ok(()) => tracing::info!("sd_notify: RELOADING=1 sent successfully"),
        Err(e) => tracing::error!(
            errno = e.raw_os_error(),
            "sd_notify: failed to send RELOADING=1"
        ),
    }
}

/// Send a watchdog keepalive to systemd.
pub fn notify_watchdog() {
    if let Err(e) = sd_notify::notify(&[NotifyState::Watchdog]) {
        tracing::warn!(errno = e.raw_os_error(), "sd_notify: watchdog ping failed");
    }
}

/// The manager's keepalive deadline interval, absent when no watchdog is active.
#[must_use]
pub fn watchdog_limit() -> Option<std::time::Duration> {
    sd_notify::watchdog_enabled()
}

/// Update the daemon's status string visible in `systemctl status`.
pub fn notify_status(status: &str) {
    if let Err(e) = sd_notify::notify(&[NotifyState::Status(status)]) {
        tracing::warn!(errno = e.raw_os_error(), "sd_notify: status update failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "identify the isolated notification sender"
    )]
    fn reloading_sends_the_state_and_a_monotonic_timestamp() {
        const TEST: &str = "v1::notify::tests::reloading_sends_the_state_and_a_monotonic_timestamp";
        if std::env::var_os("SESAME_NOTIFY_TEST").is_some() {
            notify_reloading();
            notify_ready();
            notify_watchdog();
            notify_status("running");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let server = UnixDatagram::bind(&path).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--test-threads=1"])
            .env("SESAME_NOTIFY_TEST", "1")
            .env("NOTIFY_SOCKET", &path)
            .status()
            .unwrap();
        assert!(status.success(), "child test failed: {status}");
        server.set_nonblocking(true).unwrap();
        let receive = || {
            let mut buf = [0; 256];
            let n = server.recv(&mut buf).unwrap();
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .trim_end()
                .to_owned()
        };
        let msg = receive();
        let mut lines = msg.lines();
        assert_eq!(lines.next(), Some("RELOADING=1"));
        let usec = lines
            .next()
            .unwrap()
            .strip_prefix("MONOTONIC_USEC=")
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(usec > 0);
        assert_eq!(lines.next(), None);
        assert_eq!(receive(), "READY=1");
        assert_eq!(receive(), "WATCHDOG=1");
        assert_eq!(receive(), "STATUS=running");
    }
}
