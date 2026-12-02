//! The daemons' sandbox: capabilities, each owning its Landlock grants and
//! its system calls, written per architecture.
//!
//! A daemon declares the [`Capability`]s its work uses and nothing else:
//! [`apply`] derives the Landlock rules from `core_layout::Layout` (the same
//! derivation the daemon opens its files by) and the seccomp allowlist from
//! the running architecture's table: [`runtime_calls`], the calls every
//! sandboxed daemon makes, and each capability's [`Capability::calls`].
//!
//! The tables are written per architecture (`x86_64.rs`, `aarch64.rs`),
//! never translated from one to the other: a libc function makes a
//! different system call where the generic table (aarch64) lacks the
//! legacy one (`access` is `faccessat` there). Every entry names why it is
//! listed ([`Need`]): a capability probe that fails without it, or the code
//! path that makes it. Any other Linux architecture has no table and does
//! not build. Both tables are data on every host (`cargo xtask
//! sandbox-docs` renders them); the running architecture's is applied.
//!
//! Each daemon's capabilities are declared here once ([`declared`]): the
//! daemon applies them, and the documentation is generated from them.

pub mod aarch64;
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
use aarch64 as table;
#[cfg(target_arch = "x86_64")]
use x86_64 as table;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "the daemons' seccomp allowlists are written for x86_64 and aarch64; \
     another architecture needs its own table in core-daemon/src/sandbox"
);

pub mod probe;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Context;
use core_layout::Layout;
use core_types::{Confinement, SandboxPosture};
use platform_linux::sandbox::{FsAccess, LandlockRule, SeccompProfile};

use crate::Build;

/// Why a system call is in a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// The capability's probe ([`probe`]; `core-daemon/tests/sandbox_probes.rs`
    /// and daemon-wm's) is killed without it: a removal run proves it on
    /// every CI architecture.
    Probe,
    /// The code path that makes it, which no probe runs (a compositor's
    /// overlay, an evdev device, a kernel fallback).
    Path(&'static str),
}

/// One allowed system call and why it is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call {
    pub name: &'static str,
    pub need: Need,
}

/// A call a probe proves.
const fn probe(name: &'static str) -> Call {
    Call {
        name,
        need: Need::Probe,
    }
}

/// A call `why` names the code path of.
const fn path(name: &'static str, why: &'static str) -> Call {
    Call {
        name,
        need: Need::Path(why),
    }
}

/// A unit of a daemon's work that needs access: its Landlock grants
/// ([`Capability::rules`]) and the system calls beyond the runtime's
/// ([`Capability::calls`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// The bus client: the per-daemon keys (read), the bus endpoint (read),
    /// and the bus socket (connect).
    BusClient,
    /// The bus server (daemon-profile): the PDS runtime directory, where it
    /// binds the bus socket and publishes the keys and endpoint.
    BusServer,
    /// The configuration directory (read) and the declared read roots.
    ConfigRead,
    /// The configuration directory (read-write) and the declared read
    /// roots.
    ConfigWrite,
    /// The systemd notification socket, when it is a filesystem socket.
    Notify,
    /// Every SSH agent socket candidate and the ends of its symlink.
    SshAgent,
    /// The system D-Bus socket (zbus).
    SystemBus,
    /// A Wayland client: the compositor socket, and the directories
    /// libwayland-client is loaded from (the system library directories and
    /// the deployment root).
    Wayland,
    /// Receiving a clipboard selection through a pipe (wl-clipboard-rs).
    SelectionReceive,
    /// daemon-wm's overlay: COSMIC theme configuration, user data,
    /// fontconfig, `/proc`, and the system shared data (fonts, XKB rules).
    Overlay,
    /// The PDS cache directory (read-write).
    Cache,
    /// daemon-wm's most-recently-used stack, rewritten in place under a lock.
    MruStack,
    /// An `SQLite` database (rusqlite's bundled `SQLCipher`).
    Sqlite,
    /// Owner-only directories (`core_layout::file::create_private_dir`).
    PrivateDirs,
    /// Atomic file publication and removal (`core_layout::file::write`,
    /// `core_layout::file::remove`).
    AtomicFiles,
    /// Keyboard capture: the evdev device nodes (with device ioctls) and
    /// their sysfs metadata.
    Evdev,
}

impl Capability {
    /// Every capability.
    pub const ALL: [Self; 16] = [
        Self::BusClient,
        Self::BusServer,
        Self::ConfigRead,
        Self::ConfigWrite,
        Self::Notify,
        Self::SshAgent,
        Self::SystemBus,
        Self::Wayland,
        Self::SelectionReceive,
        Self::Overlay,
        Self::Cache,
        Self::MruStack,
        Self::Sqlite,
        Self::PrivateDirs,
        Self::AtomicFiles,
        Self::Evdev,
    ];

    /// The system calls this capability makes beyond [`runtime_calls`], on
    /// the running architecture.
    #[must_use]
    pub fn calls(self) -> &'static [Call] {
        table::calls(self)
    }

    /// What this capability grants, as the sandbox documentation lists it.
    #[must_use]
    pub const fn grants(self) -> &'static str {
        match self {
            Self::BusClient => {
                "`<runtime>/pds/keys` (read), `<runtime>/pds/bus.endpoint` (read), `<runtime>/pds/bus.sock` (connect)"
            }
            Self::BusServer => {
                "`<runtime>/pds` (read-write: the bus socket, the keys, the endpoint)"
            }
            Self::ConfigRead => {
                "`~/.config/pds` (read); the deployment root `/nix/store`, `/etc/pds`, and `SESAME_CONFIG_READ_ROOTS` (read)"
            }
            Self::ConfigWrite => {
                "`~/.config/pds` (read-write); the deployment root `/nix/store`, `/etc/pds`, and `SESAME_CONFIG_READ_ROOTS` (read)"
            }
            Self::Notify => {
                "the systemd notification socket (`$NOTIFY_SOCKET`), when it is a filesystem socket that exists"
            }
            Self::SshAgent => {
                "every SSH agent socket candidate (`$SSH_AUTH_SOCK`, `~/.ssh/agent.sock`) and its directory; for a symlink, its target and the target's directory"
            }
            Self::SystemBus => {
                "the system D-Bus socket (`$DBUS_SYSTEM_BUS_ADDRESS`, or `/var/run/dbus/system_bus_socket`)"
            }
            Self::Wayland => {
                "the compositor socket (`$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`, connect); `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/nix/store` (read: libwayland-client)"
            }
            Self::SelectionReceive => "no path: a pipe the compositor's source client writes",
            Self::Overlay => {
                "`~/.config/cosmic`, user data, `/etc/fonts`, `/proc`, `/usr/share` (read: theme, fonts, XKB rules)"
            }
            Self::Cache => "`~/.cache/open-sesame` (read-write)",
            Self::MruStack => "no path beyond the cache directory",
            Self::Sqlite => "no path beyond the database's directory",
            Self::PrivateDirs | Self::AtomicFiles => {
                "no path beyond the writable directory it works in"
            }
            Self::Evdev => {
                "`/dev/input` (read, with device ioctls); `/sys/class/input`, `/sys/devices` (read)"
            }
        }
    }
}

/// What a daemon's sandbox is made of.
#[derive(Debug, Clone, Copy)]
pub struct Declared {
    /// In every build and session.
    pub always: &'static [Capability],
    /// Added in a desktop build.
    pub desktop: &'static [Capability],
    /// Added in a desktop build within a Wayland session
    /// (`$WAYLAND_DISPLAY` set).
    pub wayland_session: &'static [Capability],
}

impl Declared {
    /// The capabilities of `build`, in or out of a Wayland session.
    #[must_use]
    pub fn capabilities(&self, build: Build, wayland_session: bool) -> Vec<Capability> {
        let mut capabilities = self.always.to_vec();
        if build == Build::Desktop {
            capabilities.extend_from_slice(self.desktop);
            if wayland_session {
                capabilities.extend_from_slice(self.wayland_session);
            }
        }
        capabilities
    }
}

/// The capabilities `daemon` declares; `None` for daemon-launcher, which
/// applies no in-process sandbox: its work is on the session bus, where
/// the user's service manager runs any command it is asked to.
#[must_use]
pub const fn declared(daemon: core_types::Daemon) -> Option<Declared> {
    use Capability::{
        AtomicFiles, BusClient, BusServer, Cache, ConfigRead, ConfigWrite, Evdev, MruStack, Notify,
        Overlay, PrivateDirs, SelectionReceive, Sqlite, SshAgent, SystemBus, Wayland,
    };
    const fn always(capabilities: &'static [Capability]) -> Declared {
        Declared {
            always: capabilities,
            desktop: &[],
            wayland_session: &[],
        }
    }
    Some(match daemon {
        core_types::Daemon::Profile => Declared {
            always: &[BusServer, ConfigWrite, Notify, PrivateDirs, AtomicFiles],
            desktop: &[SystemBus],
            wayland_session: &[Wayland],
        },
        core_types::Daemon::Secrets => {
            always(&[BusClient, ConfigWrite, Notify, PrivateDirs, Sqlite])
        }
        core_types::Daemon::Wm => always(&[
            BusClient, Wayland, ConfigRead, SshAgent, Notify, Overlay, Cache, MruStack,
        ]),
        core_types::Daemon::Clipboard => always(&[
            BusClient,
            ConfigRead,
            Notify,
            Wayland,
            SelectionReceive,
            Cache,
            Sqlite,
        ]),
        core_types::Daemon::Input => always(&[BusClient, ConfigRead, Notify, Evdev]),
        core_types::Daemon::Snippets => always(&[BusClient, ConfigRead, Notify]),
        core_types::Daemon::Launcher => return None,
    })
}

impl Capability {
    /// The Landlock rules of this capability, derived from `layout`.
    ///
    /// # Errors
    ///
    /// When a location cannot be placed, or a path's presence or a
    /// symlink's target cannot be determined.
    pub fn rules(self, layout: &Layout) -> anyhow::Result<Vec<LandlockRule>> {
        Ok(match self {
            Self::BusClient => vec![
                rule(layout.keys_dir()?, FsAccess::ReadOnly),
                rule(layout.bus_endpoint_file()?, FsAccess::ReadOnly),
                rule(layout.bus_socket()?, FsAccess::ReadWriteFile),
            ],
            Self::BusServer => vec![rule(layout.runtime_dir()?, FsAccess::ReadWrite)],
            Self::ConfigRead => config_rules(layout, FsAccess::ReadOnly)?,
            Self::ConfigWrite => config_rules(layout, FsAccess::ReadWrite)?,
            Self::Notify => match layout.notify_socket_path() {
                Some(path) if present(&path)? => vec![rule(path, FsAccess::ReadWriteFile)],
                Some(_) | None => Vec::new(),
            },
            Self::SshAgent => ssh_agent_rules(layout)?,
            Self::SystemBus => vec![rule(layout.system_bus_socket()?, FsAccess::ReadWriteFile)],
            Self::Wayland => {
                let mut rules = vec![rule(layout.wayland_socket()?, FsAccess::ReadWriteFile)];
                rules.extend(
                    layout
                        .system_library_dirs()
                        .iter()
                        .chain(std::iter::once(&layout.deployment_root().to_path_buf()))
                        .map(|dir| rule(dir.clone(), FsAccess::ReadOnly)),
                );
                rules
            }
            Self::Overlay => {
                let mut rules = vec![
                    rule(layout.cosmic_config_dir()?, FsAccess::ReadOnly),
                    rule(
                        layout
                            .user_data_base()
                            .context("cannot place the user data directory")?
                            .to_path_buf(),
                        FsAccess::ReadOnly,
                    ),
                ];
                rules.extend(
                    [
                        layout.fontconfig_dir(),
                        layout.proc_root(),
                        layout.system_share_dir(),
                    ]
                    .into_iter()
                    .flatten()
                    .map(|dir| rule(dir.to_path_buf(), FsAccess::ReadOnly)),
                );
                rules
            }
            Self::Cache => vec![rule(layout.cache_dir()?, FsAccess::ReadWrite)],
            Self::Evdev => {
                let mut rules: Vec<LandlockRule> = layout
                    .input_device_dir()
                    .map(|dir| rule(dir.to_path_buf(), FsAccess::ReadDevice))
                    .into_iter()
                    .collect();
                rules.extend(
                    layout
                        .input_sysfs_dirs()
                        .iter()
                        .map(|dir| rule(dir.clone(), FsAccess::ReadOnly)),
                );
                rules
            }
            Self::SelectionReceive
            | Self::MruStack
            | Self::Sqlite
            | Self::PrivateDirs
            | Self::AtomicFiles => Vec::new(),
        })
    }
}

/// The system calls every sandboxed daemon makes, on the running
/// architecture: file and memory primitives, threads, the tokio event
/// loop, the configuration watch, Unix sockets (the bus client and the
/// systemd notification), signals, and secure memory.
#[must_use]
pub fn runtime_calls() -> &'static [Call] {
    table::RUNTIME
}

/// The calls allowed with `capabilities`: the runtime's and each
/// capability's, sorted and each once. Each capability lists every call
/// its work makes beyond the runtime's, so two may list the same one
/// (`fsync` for `SQLite`, owner-only directories, and atomic files).
#[must_use]
pub fn allowed_calls(capabilities: &[Capability]) -> BTreeSet<&'static str> {
    runtime_calls()
        .iter()
        .chain(capabilities.iter().flat_map(|c| c.calls()))
        .map(|call| call.name)
        .collect()
}

/// The Landlock rules of `capabilities`, in their order.
///
/// # Errors
///
/// The [`Capability::rules`] errors.
pub fn landlock_rules(
    layout: &Layout,
    capabilities: &[Capability],
) -> anyhow::Result<Vec<LandlockRule>> {
    let mut rules = Vec::new();
    for capability in capabilities {
        rules.extend(
            capability
                .rules(layout)
                .with_context(|| format!("the {capability:?} grant"))?,
        );
    }
    Ok(rules)
}

/// The number of threads of this process (`<proc>/self/task`).
fn thread_count(layout: &Layout) -> anyhow::Result<usize> {
    let tasks = layout
        .proc_root()
        .context("this platform has no process filesystem")?
        .join("self")
        .join("task");
    Ok(std::fs::read_dir(&tasks)
        .with_context(|| format!("failed to list {}", tasks.display()))?
        .count())
}

/// Confine this process as `name`: the Landlock rules of `capabilities`
/// with the floor `required`, then the seccomp filter of `allowed`, and
/// the posture the kernel applied. The one confinement path: [`apply`]
/// runs it for a daemon, and a capability probe's child ([`probe`]) for
/// its work.
///
/// Landlock restricts the calling thread and the threads it starts
/// afterwards, never a thread that already exists, so this runs while the
/// process has exactly one thread: a second thread is an error, not a
/// partial sandbox.
///
/// # Errors
///
/// When the threads cannot be counted, there is more than one, a grant
/// cannot be placed, the kernel does not enforce a protection of
/// `required`, or either layer cannot be applied.
fn apply_capabilities(
    layout: &Layout,
    required: &[core_types::SandboxProtection],
    name: &str,
    capabilities: &[Capability],
    allowed: BTreeSet<&str>,
) -> anyhow::Result<SandboxPosture> {
    let threads = thread_count(layout)?;
    anyhow::ensure!(
        threads == 1,
        "{name} has {threads} threads; the sandbox is applied while it has one, \
         so that no thread runs outside it"
    );
    let rules = landlock_rules(layout, capabilities)?;
    let allowed_calls: Vec<String> = allowed.into_iter().map(str::to_owned).collect();
    let seccomp = SeccompProfile {
        daemon_name: name.to_owned(),
        allowed_syscalls: allowed_calls.clone(),
    };
    let landlock = platform_linux::sandbox::apply_sandbox(&rules, required, &seccomp)
        .with_context(|| format!("{name} refuses to start"))?;
    Ok(SandboxPosture {
        architecture: std::env::consts::ARCH.to_owned(),
        capabilities: capabilities.iter().map(|c| format!("{c:?}")).collect(),
        landlock,
        required: required.to_vec(),
        allowed_calls,
    })
}

/// Apply `daemon`'s sandbox: the capabilities it [`declared`] for `build`
/// (and a Wayland session when `layout` has one), with the floor of
/// `config` (`[global.sandbox] require`) and their [`allowed_calls`]. It
/// runs in `main` before the async runtime, the configuration watcher, or
/// any other thread starts, so every thread of the daemon is sandboxed. A
/// daemon that declares no sandbox (daemon-launcher) runs under its unit
/// only, and nothing is applied.
///
/// # Errors
///
/// When the threads cannot be counted or there is more than one, a grant
/// cannot be placed, the kernel does not enforce a protection of the
/// floor, or either layer cannot be applied: the daemon does not run below
/// its floor or unsandboxed.
pub fn apply(
    layout: &Layout,
    config: &core_config::Config,
    daemon: core_types::Daemon,
    build: Build,
) -> anyhow::Result<Confinement> {
    let Some(declared) = declared(daemon) else {
        tracing::info!(%daemon, "no in-process sandbox declared: confined by its unit only");
        return Ok(Confinement::UnitOnly);
    };
    let capabilities = declared.capabilities(build, layout.environment().wayland_display.is_some());
    let posture = apply_capabilities(
        layout,
        &config.global.sandbox.require,
        daemon.name(),
        &capabilities,
        allowed_calls(&capabilities),
    )?;
    tracing::info!(
        %daemon,
        architecture = %posture.architecture,
        landlock = %posture.landlock.enforcement,
        unenforced = ?posture.landlock.unenforced,
        ?capabilities,
        allowed_calls = posture.allowed_calls.len(),
        "sandbox applied"
    );
    Ok(Confinement::Sandboxed(posture))
}

fn rule(path: PathBuf, access: FsAccess) -> LandlockRule {
    LandlockRule { path, access }
}

/// Whether `path` names a filesystem entry (a dangling symlink counts).
fn present(path: &Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

/// The configuration directory with `access`, and read access to the
/// declared stable deployment roots, including system policy.
fn config_rules(layout: &Layout, access: FsAccess) -> anyhow::Result<Vec<LandlockRule>> {
    let mut rules = vec![rule(layout.config_dir()?, access)];
    rules.extend(
        layout
            .config_read_roots()?
            .into_iter()
            .map(|dir| rule(dir, FsAccess::ReadOnly)),
    );
    Ok(rules)
}

/// Every SSH agent socket candidate: the candidate and its directory, and,
/// when the candidate is a symlink (forwarded agents rotate per session
/// behind a stable link), its resolved target and the target's directory.
/// Landlock checks the resolved inode, so both ends of the link are
/// granted.
fn ssh_agent_rules(layout: &Layout) -> anyhow::Result<Vec<LandlockRule>> {
    let mut seen = BTreeSet::new();
    let mut rules = Vec::new();
    let mut grant = |path: PathBuf, access: FsAccess| -> anyhow::Result<()> {
        if present(&path)? && seen.insert(path.clone()) {
            rules.push(rule(path, access));
        }
        Ok(())
    };
    for candidate in layout.ssh_agent_sockets() {
        if let Some(dir) = candidate.parent() {
            grant(dir.to_path_buf(), FsAccess::ReadOnly)?;
        }
        grant(candidate.clone(), FsAccess::ReadWriteFile)?;
        match std::fs::canonicalize(&candidate) {
            Ok(target) => {
                if let Some(dir) = target.parent() {
                    grant(dir.to_path_buf(), FsAccess::ReadOnly)?;
                }
                grant(target, FsAccess::ReadWriteFile)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to resolve {}", candidate.display()));
            }
        }
    }
    Ok(rules)
}
