//! Daemon lifecycle shared by every PDS daemon.
//!
//! - [`startup`]: the daemon's process started (as a service where the
//!   helper runs it, hardened otherwise), the process layout, its
//!   directories, and the loaded configuration.
//! - [`prepare_resources`]: the open-file limit and the locked-memory
//!   limit the configuration states, with its floor, and secure memory
//!   initialized under them.
//! - [`init_logging`]: the tracing subscriber for a [`LogFormat`];
//!   [`init_cli_logging`] for the `sesame` CLI.
//! - [`service`]: the daemon as a service of the system's service manager
//!   where the storage helper runs it.
//! - [`Shutdown`]: SIGINT and SIGTERM; [`reload_signal`]: SIGHUP.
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
pub mod service;
mod signals;

pub use bus::{
    DaemonIdentity, announce_started, announce_stopped, answer, connect_bus, refuse, tell,
};
pub use config_watch::{ConfigWatch, watch_config};
pub use event_loop::{EventLoop, Wake, Watchdog};
pub use logging::{LogFormat, init_cli_logging, init_logging};
pub use posture::process_posture;
pub use reload::{ConfigApplicationState, Reload};
#[cfg(unix)]
pub use signals::reload_signal;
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
/// The namespace and process protections that are not in effect are part
/// of the posture, logged with it. One a floor names (`[global.sandbox]
/// require_unit`, `require_process`) is an error naming the layers that
/// set the floor. A process another process of its user attaches to is
/// logged as a warning where no floor names it.
///
/// # Errors
///
/// When the process's posture cannot be read, a protection a floor names
/// is not in effect, or the sandbox cannot be applied: the daemon does not
/// run.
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
        use sesame_config::v1::FloorOrigins;
        let sandbox = &config.global.sandbox;
        sesame_platform_linux::v1::security::hold_process_to_floor(
            &sandbox.require_process,
            &process.process_unenforced,
        )
        .with_context(|| {
            format!(
                "{daemon} does not start: the floor is {}",
                FloorOrigins::describe(&config.floors.sandbox_require_process)
            )
        })?;
        sesame_platform_linux::v1::unit::hold_to_floor(
            &sandbox.require_unit,
            &process.unit_unenforced,
        )
        .with_context(|| {
            format!(
                "{daemon} does not start: the floor is {}",
                FloorOrigins::describe(&config.floors.sandbox_require_unit)
            )
        })?;
        if !process.process_unenforced.is_empty() {
            tracing::warn!(
                %daemon,
                unenforced = %sesame_types::v1::ProcessProtection::describe(&process.process_unenforced),
                "the process runs without a process protection: [global.sandbox] \
                 require_process makes it a floor"
            );
        }
        sandbox::apply(layout, config, daemon, build)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (layout, config, build);
        tracing::warn!(%daemon, "this platform has no in-process sandbox");
        Ok(sesame_types::v1::Confinement::Unsupported)
    }
}

/// Hold this process to `nofile` open files and to the locked memory
/// `config` states (`[global.memory]`), then initialize secure memory
/// under that limit (`sesame_types::v1::init_secure_memory`). The one
/// statement of both for every daemon: the limit's default is the
/// `LimitMEMLOCK=` of the daemon units, and secure memory reads the limit
/// it is initialized under, so the two are one call in this order.
///
/// Called once the configuration is loaded and before anything else the
/// daemon does: the process's first secure allocation is made here, on
/// its only thread, before its sandbox and before it holds a secret.
///
/// # Errors
///
/// When the locked-memory limit the process then holds is below the
/// configuration's floor (`require_locked`), naming the layers that set
/// it: the daemon does not run below its floor.
pub fn prepare_resources(config: &sesame_config::v1::Config, nofile: u64) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use sesame_platform_linux::v1::security::{ResourceLimits, apply_resource_limits};
        let memory = config.global.memory;
        apply_resource_limits(&ResourceLimits {
            nofile,
            memlock_bytes: memory.asked().bytes(),
            memlock_floor_bytes: memory.require_locked.bytes(),
        })
        .with_context(|| {
            format!(
                "the floor is {}",
                sesame_config::v1::FloorOrigins::describe(&config.floors.memory_require_locked)
            )
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, nofile);
    }
    sesame_types::v1::init_secure_memory();
    Ok(())
}

/// Start `daemon`'s process, once its logging is initialized and before
/// anything else it does, on its only thread and outside any async
/// runtime: where the storage helper has the system's service manager run
/// the daemon, this process stands for that service and the call does not
/// return ([`service::enter`]). Otherwise the process is hardened, and the
/// call returns the process layout with its configuration, cache, and
/// runtime directories created, and the configuration loaded from it.
///
/// # Errors
///
/// When the service could not be entered, a directory cannot be placed or
/// created, or the configuration cannot be loaded.
pub fn startup(
    daemon: sesame_types::v1::Daemon,
) -> anyhow::Result<(Layout, sesame_config::v1::Config)> {
    tracing::info!(%daemon, "starting");
    service::enter(daemon).with_context(|| format!("{daemon} is not started as a service"))?;
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::security::harden_process();
    let layout = Layout::from_process();
    layout
        .bootstrap()
        .context("failed to bootstrap directories")?;
    let config = sesame_config::v1::load_config(&layout).context("failed to load config")?;
    Ok((layout, config))
}
