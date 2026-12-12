//! Daemon lifecycle shared by every PDS daemon.
//!
//! - [`startup`]: the process layout, its directories, and the loaded
//!   configuration.
//! - [`init_logging`]: the tracing subscriber for a [`LogFormat`];
//!   [`init_cli_logging`] for the `sesame` CLI.
//! - [`Shutdown`]: SIGINT and SIGTERM.
//! - [`watch_config`]: configuration hot-reload with a coalescing reload
//!   channel.
//! - [`EventLoop`]: the loop every daemon in session with the hub waits in
//!   (watchdog, the requests it serves, reloads, termination, its own
//!   events).
//! - [`DaemonIdentity`], [`connect_bus`], [`announce_started`],
//!   [`announce_stopped`]: the session with the hub
//!   (`sesame_bus::v1::dialler::Dialler`) and the lifecycle announcements.
//!   A request is answered through the answer it is owed
//!   ([`Wake::Asked`]), given by [`answer`] or [`refuse`]; an event is
//!   told with [`tell`].
//! - [`confine`]: the daemon's confinement, applied before any other
//!   thread starts, with its process's posture read first; [`sandbox`]
//!   (Linux) is its capabilities, their Landlock grants derived from the
//!   layout, and their system call tables.
//! - [`credential_store`]: the platform's credential store, connected.

mod bus;
mod config_watch;
mod event_loop;
mod logging;
mod posture;
mod reload;
#[cfg(target_os = "linux")]
pub mod sandbox;
mod signals;

pub use bus::{
    DaemonIdentity, announce_started, announce_stopped, answer, connect_bus, refuse, tell,
};
pub use config_watch::{ConfigWatch, watch_config};
pub use event_loop::{EventLoop, Wake};
pub use logging::{LogFormat, init_cli_logging, init_logging};
pub use posture::process_posture;
pub use reload::{ConfigApplicationState, Reload};
pub use signals::{Shutdown, ShutdownSignal};

use anyhow::Context;
use sesame_layout::v1::Layout;
use sesame_types::v1::{BoxFuture, CredentialStore};
use std::sync::Arc;

/// The platform's credential store, connected: the Secret Service (or,
/// sandboxed, the Secret portal) on Linux. `None` when the platform has no
/// implementation yet or the store cannot be reached; the reason is
/// logged, and the platform keyring factor has no backend.
///
/// The connection future is boxed: the Secret Service handshake is a deep
/// state machine, and inlined into a caller's future (the window manager's event
/// loop) it exceeds the compiler's layout query depth.
#[must_use]
pub fn credential_store() -> BoxFuture<'static, Option<Arc<dyn CredentialStore>>> {
    Box::pin(async {
        #[cfg(target_os = "linux")]
        {
            match sesame_platform_linux::v1::keyring::SecretServiceStore::connect().await {
                Ok(store) => Some(Arc::new(store) as Arc<dyn CredentialStore>),
                Err(e) => {
                    tracing::info!(error = %e, "platform credential store unavailable");
                    None
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            tracing::info!("this platform has no credential store implementation");
            None
        }
    })
}

/// A daemon's build: the profile daemon's monitors are in its desktop build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Build {
    Headless,
    Desktop,
}

/// Confine this process as `daemon` declares, under `config`'s floor, and
/// return what it runs confined by: on Linux the sandbox of its declared
/// capabilities (`sandbox::apply`; its unit's hardening only for a daemon
/// that declares none); on any other platform no in-process sandbox
/// exists, which is logged. Called on the process's only thread, before
/// the async runtime starts. The process's posture is read first, while
/// the uid map and the account database are reachable. The result and the
/// posture are what the daemon announces ([`announce_started`]).
///
/// # Errors
///
/// When the process's posture cannot be read or the sandbox cannot be
/// applied: the daemon does not run.
pub fn confine(
    layout: &Layout,
    config: &sesame_config::v1::Config,
    daemon: sesame_types::v1::Daemon,
    build: Build,
) -> anyhow::Result<sesame_types::v1::Confinement> {
    let process = posture::fix(layout).context("the process posture is not read")?;
    tracing::info!(%daemon, %process, "process posture");
    #[cfg(target_os = "linux")]
    {
        sandbox::apply(layout, config, daemon, build)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (layout, config, build);
        tracing::warn!(%daemon, "this platform has no in-process sandbox");
        Ok(sesame_types::v1::Confinement::Unsupported)
    }
}

/// The process layout with its configuration, cache, and runtime
/// directories created, and the configuration loaded from it.
///
/// # Errors
///
/// When a directory cannot be placed or created, or the configuration
/// cannot be loaded.
pub fn startup() -> anyhow::Result<(Layout, sesame_config::v1::Config)> {
    let layout = Layout::from_process();
    layout
        .bootstrap()
        .context("failed to bootstrap directories")?;
    let config = sesame_config::v1::load_config(&layout).context("failed to load config")?;
    Ok((layout, config))
}
