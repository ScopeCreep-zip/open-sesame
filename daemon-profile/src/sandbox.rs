//! The SIGHUP handler `Type=notify-reload` requires. daemon-profile's
//! sandbox is the one it declares (`core_daemon::sandbox::declared`),
//! applied by `core_daemon::confine`.

/// Register a SIGHUP handler (required for `Type=notify-reload`).
///
/// systemd verifies a SIGHUP handler is installed before the first
/// `READY=1` notification; without it, systemd aborts startup with
/// `SERVICE_FAILURE_PROTOCOL`. The handler must be registered before
/// `notify_ready()` is called. The event loop reloads configuration on
/// each SIGHUP (`systemctl reload`).
///
/// # Errors
///
/// When the handler cannot be registered.
#[cfg(unix)]
pub(crate) fn register_sighup() -> std::io::Result<tokio::signal::unix::Signal> {
    use tokio::signal::unix::{SignalKind, signal};
    signal(SignalKind::hangup())
}
