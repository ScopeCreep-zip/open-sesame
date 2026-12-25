//! Daemon lifecycle shared by every PDS daemon.
//!
//! - [`startup`]: the daemon's process started (as a service where the
//!   helper runs it, hardened otherwise), the process layout, its
//!   directories, and the loaded configuration.
//! - [`prepare_resources`]: the open-file limit and the locked-memory
//!   limit the configuration states, with its floor, and secure memory
//!   initialized under them.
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
//!   thread starts, with its process's enforcement read first; [`sandbox`]
//!   (Linux) is its capabilities, their Landlock grants derived from the
//!   layout, and their system call tables.
//! - [`credential_store`]: the platform's credential store, connected.

mod bus;
mod config_watch;
mod enforcement;
mod event_loop;
mod reload;
#[cfg(target_os = "linux")]
pub mod sandbox;
pub mod service;
mod signals;

pub use bus::{
    DaemonIdentity, announce_started, announce_stopped, answer, connect_bus, refuse, tell,
};
pub use config_watch::{ConfigWatch, watch_config};
pub use enforcement::process_enforcement;
pub use event_loop::{EventLoop, Wake, Watchdog};
pub use reload::{ConfigApplicationState, Reload};
pub use sesame_bus::v1::carried::Refusal;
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
pub fn credential_store() -> BoxFuture<'static, Option<Arc<dyn CredentialStore>>> {
    Box::pin(async {
        #[cfg(target_os = "linux")]
        {
            match sesame_platform_linux_bus::v1::keyring::SecretServiceStore::connect().await {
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
/// the async runtime starts. The process's enforcement is read first, while
/// the uid map and the account database are reachable. The result and the
/// enforcement are what the daemon announces ([`announce_started`]).
///
/// The namespace, process and helper protections that are not in effect
/// are part of the enforcement, logged with it. One that a floor of
/// `[global.sandbox]` names, `require_process`, `require_unit` or
/// `require_helper`, is an error that names the layers that set the floor.
/// Every floor of the enforcement is held here and nowhere else.
///
/// # Errors
///
/// When the process's enforcement cannot be read, a protection a floor names
/// is not in effect, or the sandbox cannot be applied: the daemon does not
/// run.
pub fn confine(
    layout: &Layout,
    config: &sesame_config::v1::Config,
    daemon: sesame_types::v1::Daemon,
    build: Build,
) -> anyhow::Result<sesame_types::v1::Confinement> {
    #[cfg(target_os = "linux")]
    {
        sandbox::apply(layout, config, daemon, build)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = build;
        fix_process(layout, config, daemon)?;
        tracing::warn!(%daemon, "In-process sandbox unsupported on this platform");
        Ok(sesame_types::v1::Confinement::Unsupported)
    }
}

fn fix_process(
    layout: &Layout,
    config: &sesame_config::v1::Config,
    daemon: sesame_types::v1::Daemon,
) -> anyhow::Result<()> {
    let process = enforcement::fix(layout).context("Failed to read process enforcement")?;
    tracing::info!(%daemon, process = %process.fields(daemon), "process enforcement");
    let sandbox = &config.global.sandbox;
    sandbox
        .require_process
        .hold(&process.process_unenforced, &process.namespace())
        .and_then(|()| {
            sandbox
                .require_unit
                .hold(&process.unit_unenforced, process.manager())
        })
        .and_then(|()| {
            sandbox
                .require_helper
                .hold(&process.helper_unenforced, process.manager())
        })
        .map_err(|below| anyhow::anyhow!("Failed to start {daemon}. {below}"))?;
    if !process.process_unenforced.is_empty() {
        tracing::warn!(
            %daemon,
            unenforced = %sesame_types::v1::names(&process.process_unenforced),
            namespace = %process.namespace(),
            detail = %sesame_types::v1::describe(&process.process_unenforced),
            "process protections not enforced"
        );
    }
    Ok(())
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
/// When the locked-memory limit the process then holds is below
/// `require_locked`, the configuration's floor, with the line
/// `Minimum::unmet` returns: the daemon does not run below its floor.
pub fn prepare_resources(config: &sesame_config::v1::Config, nofile: u64) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use sesame_platform_linux::v1::security::{ResourceLimits, apply_resource_limits};
        let memory = &config.global.memory;
        apply_resource_limits(&ResourceLimits {
            nofile,
            memlock_bytes: memory.asked().bytes(),
            memlock_floor_bytes: memory.require_locked.level().bytes(),
        })
        .map_err(|below| anyhow::anyhow!(memory.require_locked.unmet(&below.to_string())))?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, nofile);
    }
    sesame_types::v1::init_secure_memory();
    Ok(())
}

/// Start `daemon`'s process, once `sesame_logging::v1::install` has
/// installed its subscriber and before anything else it does, on its only
/// thread and outside any async
/// runtime: where the storage helper has the system's service manager run
/// the daemon, this process stands for that service and the call does not
/// return ([`service::enter`]). Otherwise the process is hardened, and the
/// call returns the process layout with its configuration, cache, and
/// runtime directories created, and the configuration loaded from it.
///
/// The helper protections that are not in effect for this process are
/// stated to its enforcement, which [`confine`] reads and holds to the
/// configuration's floors.
///
/// # Errors
///
/// When the service could not be entered, a directory cannot be placed or
/// created, or the configuration cannot be loaded.
pub fn startup(
    daemon: sesame_types::v1::Daemon,
    owner: &Arc<sesame_types::v1::exact::driver::Governance>,
) -> anyhow::Result<(Layout, sesame_config::v1::Config)> {
    let helper_unenforced =
        service::enter(daemon, owner).with_context(|| format!("Failed to start {daemon}"))?;
    // Stated once by the process that runs the daemon: the process that
    // stands for a service does not return from `enter`, and the service's
    // own executes itself once inside it before it does.
    tracing::info!(%daemon, "starting");
    enforcement::state_helper(helper_unenforced);
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::security::harden_process();
    let layout = Layout::from_process();
    layout.bootstrap().context("Failed to create directories")?;
    let config = sesame_config::v1::load_config(&layout).context("Failed to load configuration")?;
    Ok((layout, config))
}
