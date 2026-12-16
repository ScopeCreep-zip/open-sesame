//! The daemons' sandbox: capabilities, each owning its Landlock grants and
//! its system calls, written per architecture.
//!
//! A daemon declares the [`Capability`]s its work uses and nothing else:
//! [`apply`] derives the Landlock rules from `sesame_layout::v1::Layout` (the same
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
     another architecture needs its own table in crates/sesame-daemon/src/v1/sandbox"
);

pub mod probe;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Context;
use sesame_layout::v1::Layout;
use sesame_platform_linux::v1::sandbox::{
    FsAccess, IoUringAllowance, LandlockRule, SeccompProfile, Violation,
};
use sesame_types::v1::{Confinement, Daemon, SandboxEnforcement};

use crate::v1::Build;

/// Why a system call is in a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// The capability's probe ([`probe`]; `sesame-daemon/tests/v1/sandbox_probes.rs`
    /// and the window manager's) makes it: a removal run's child is refused exactly
    /// this call, named by the parent, on every CI architecture.
    Probe,
    /// The code path that makes it, which no probe runs (a compositor's
    /// overlay, a kernel fallback).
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
    /// The bus client: the daemon's own key directory (read), the bus
    /// endpoint (read), and the bus socket (connect).
    BusClient,
    /// The bus server (the profile daemon): the PDS runtime directory, where it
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
    /// A Wayland client: the compositor socket. libwayland-client is loaded
    /// before the sandbox applies (`sesame_platform_linux::v1::sandbox::apply_sandbox`),
    /// so no library directory is granted.
    Wayland,
    /// Receiving a clipboard selection through a pipe (wl-clipboard-rs).
    SelectionReceive,
    /// The window manager's overlay: COSMIC theme configuration, user data,
    /// fontconfig, `/proc`, and the system shared data (fonts, XKB rules).
    Overlay,
    /// The PDS cache directory (read-write).
    Cache,
    /// The window manager's most-recently-used stack, rewritten in place under a lock.
    MruStack,
    /// An `SQLite` database (rusqlite's bundled `SQLCipher`).
    Sqlite,
    /// Owner-only directories (`sesame_layout::v1::file::create_private_dir`).
    PrivateDirs,
    /// Atomic file publication and removal (`sesame_layout::v1::file::write`,
    /// `sesame_layout::v1::file::remove`).
    AtomicFiles,
    /// The authenticated audit log beyond custody of its files
    /// ([`Capability::Custody`]): the storage helper's socket, where its
    /// checkpoints are retained when the helper holds them, the system
    /// journal's socket, which witnesses each checkpoint, and the copy of
    /// a log to its recovery archive.
    AuditLog,
    /// Custody of a directory and its files
    /// (`sesame_platform_unix::v1::custody`): opened without following a
    /// link, verified on the descriptor, locked, published by rename. The
    /// directory is one another capability grants.
    Custody,
}

impl Capability {
    /// Every capability.
    pub const ALL: [Self; 17] = [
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
        Self::AuditLog,
        Self::Custody,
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
                "`<runtime>/pds/keys/<daemon>` (read: the daemon's own key and no other principal's), `<runtime>/pds/bus.endpoint` (read), `<runtime>/pds/bus.sock` (connect); `/sys/devices/system/cpu`, `/proc/self/task` (read: the transport's worker placement and heartbeat reports); where the kernel admits io_uring rings, rings that receive, send and poll and nothing else"
            }
            Self::BusServer => {
                "`<runtime>/pds` (read-write: the bus socket, the keys, the endpoint); `/sys/devices/system/cpu`, `/proc/self/task` (read: the transport's worker placement and heartbeat reports); where the kernel admits io_uring rings, rings that receive, send and poll and nothing else"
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
                "the compositor socket (`$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`, connect); libwayland-client is loaded before the sandbox"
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
            Self::AuditLog => {
                "the storage helper's socket (connect), when it exists; the system journal's socket (`/run/systemd/journal/socket`, connect: the witness of each checkpoint), when it exists; the audit log's files are in the configuration directory, which the configuration capability grants"
            }
            Self::Custody => "no path beyond the directory it keeps",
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

/// The capabilities `daemon` declares; `None` for the launcher, which
/// applies no in-process sandbox: its work is on the session bus, where
/// the user's service manager runs any command it is asked to.
#[must_use]
pub const fn declared(daemon: sesame_types::v1::Daemon) -> Option<Declared> {
    use Capability::{
        AtomicFiles, AuditLog, BusClient, BusServer, Cache, ConfigRead, ConfigWrite, Custody,
        MruStack, Notify, Overlay, PrivateDirs, SelectionReceive, Sqlite, SshAgent, SystemBus,
        Wayland,
    };
    const fn always(capabilities: &'static [Capability]) -> Declared {
        Declared {
            always: capabilities,
            desktop: &[],
            wayland_session: &[],
        }
    }
    Some(match daemon {
        sesame_types::v1::Daemon::Profile => Declared {
            always: &[
                BusServer,
                ConfigWrite,
                Notify,
                PrivateDirs,
                AtomicFiles,
                Custody,
                AuditLog,
            ],
            desktop: &[SystemBus],
            wayland_session: &[Wayland],
        },
        // Custody: a vault's enrollment is read from the vault directory it
        // holds, and the record of profile transitions is kept under it.
        sesame_types::v1::Daemon::Secrets => {
            always(&[BusClient, ConfigWrite, Notify, PrivateDirs, Sqlite, Custody])
        }
        sesame_types::v1::Daemon::Wm => always(&[
            BusClient, Wayland, ConfigRead, SshAgent, Notify, Overlay, Cache, MruStack,
        ]),
        sesame_types::v1::Daemon::Clipboard => always(&[
            BusClient,
            ConfigRead,
            Notify,
            Wayland,
            SelectionReceive,
            Cache,
            Sqlite,
        ]),
        // The snippets daemon's store is the hub's; no configuration claims
        // an input device, so the input daemon opens none.
        sesame_types::v1::Daemon::Input | sesame_types::v1::Daemon::Snippets => {
            always(&[BusClient, ConfigRead, Notify])
        }
        sesame_types::v1::Daemon::Launcher => return None,
    })
}

impl Capability {
    /// The Landlock rules of this capability for `daemon`, derived from
    /// `layout`.
    ///
    /// The bus client's are `daemon`'s own key directory and no other
    /// principal's (`Layout::principal_keys_dir`): its session re-reads its
    /// key there at each rotation, and it can read neither the user's key
    /// nor another daemon's, so it cannot dial as either.
    ///
    /// # Errors
    ///
    /// When a location cannot be placed, or a path's presence or a
    /// symlink's target cannot be determined.
    pub fn rules(self, layout: &Layout, daemon: Daemon) -> anyhow::Result<Vec<LandlockRule>> {
        Ok(match self {
            Self::BusClient => {
                let mut rules = vec![
                    rule(
                        layout.principal_keys_dir(daemon.name())?,
                        FsAccess::ReadOnly,
                    ),
                    rule(layout.bus_endpoint_file()?, FsAccess::ReadOnly),
                    rule(layout.bus_socket()?, FsAccess::ReadWriteFile),
                ];
                rules.extend(session_reads()?);
                rules
            }
            Self::BusServer => {
                let mut rules = vec![rule(layout.runtime_dir()?, FsAccess::ReadWrite)];
                rules.extend(session_reads()?);
                rules
            }
            Self::ConfigRead => config_rules(layout, FsAccess::ReadOnly)?,
            Self::ConfigWrite => config_rules(layout, FsAccess::ReadWrite)?,
            Self::Notify => match layout.notify_socket_path() {
                Some(path) if present(&path)? => vec![rule(path, FsAccess::ReadWriteFile)],
                Some(_) | None => Vec::new(),
            },
            Self::SshAgent => ssh_agent_rules(layout)?,
            Self::SystemBus => vec![rule(layout.system_bus_socket()?, FsAccess::ReadWriteFile)],
            Self::Wayland => vec![rule(layout.wayland_socket()?, FsAccess::ReadWriteFile)],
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
            // The helper is socket-activated: its socket exists from the
            // helper's installation on, before any daemon starts. Where it
            // does not, the audit log's checkpoints are the account's own,
            // in the configuration directory. The system journal's socket
            // is the witness of each checkpoint, connected to once when
            // the log opens.
            Self::AuditLog => {
                let mut rules = Vec::new();
                for socket in [layout.storage_helper_socket(), layout.journal_socket()]
                    .into_iter()
                    .flatten()
                {
                    if present(socket)? {
                        rules.push(rule(socket.to_path_buf(), FsAccess::ReadWriteFile));
                    }
                }
                rules
            }
            Self::SelectionReceive
            | Self::MruStack
            | Self::Sqlite
            | Self::PrivateDirs
            | Self::AtomicFiles
            | Self::Custody => Vec::new(),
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

/// What every `io_uring` ring of a process with `capabilities` may run: the
/// bus's transport's statement for a process in session with the bus
/// (`sesame_bus::v1::confinement`), nothing for any other. No other
/// capability's work uses `io_uring`.
#[must_use]
pub fn io_uring_allowance(capabilities: &[Capability]) -> IoUringAllowance {
    let in_session = capabilities
        .iter()
        .any(|capability| matches!(capability, Capability::BusClient | Capability::BusServer));
    if in_session {
        IoUringAllowance {
            operations: sesame_bus::v1::confinement::io_uring_operations(),
            registrations: sesame_bus::v1::confinement::io_uring_registrations(),
            flags: sesame_bus::v1::confinement::io_uring_flags(),
        }
    } else {
        IoUringAllowance::NONE
    }
}

/// The Landlock rules of `capabilities` for `daemon`, in their order.
///
/// # Errors
///
/// The [`Capability::rules`] errors.
pub fn landlock_rules(
    layout: &Layout,
    daemon: Daemon,
    capabilities: &[Capability],
) -> anyhow::Result<Vec<LandlockRule>> {
    let mut rules = Vec::new();
    for capability in capabilities {
        rules.extend(
            capability
                .rules(layout, daemon)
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

/// Confine this process as `daemon`: the Landlock rules of `capabilities`
/// with the floor `required`, then their `io_uring` allowance
/// ([`io_uring_allowance`]) where the process runs rings
/// (`sesame_bus::v1::confinement::runs_on_rings`), then the seccomp filter
/// of `allowed` refusing every other call as `violation` says, and the enforcement the kernel
/// applied. The one confinement path: [`apply`] runs it for a
/// daemon ([`Violation::KillProcess`]), and a capability probe's child
/// ([`probe`]) for its work ([`Violation::Notify`]: the same allowlist,
/// each refusal named by the parent).
///
/// Landlock and the `io_uring` restriction hold for the calling thread and
/// the threads it starts afterwards, never a thread that already exists,
/// so this runs while the process has exactly one thread: a second thread
/// is an error, not a partial sandbox.
///
/// # Errors
///
/// When the threads cannot be counted, there is more than one, a grant
/// cannot be placed, the kernel does not enforce a protection of
/// `required`, or either layer cannot be applied.
fn apply_capabilities(
    layout: &Layout,
    required: &sesame_types::v1::Floor<sesame_types::v1::SandboxProtection>,
    daemon: Daemon,
    capabilities: &[Capability],
    allowed: BTreeSet<&str>,
    violation: Violation,
) -> anyhow::Result<SandboxEnforcement> {
    let name = daemon.name();
    let threads = thread_count(layout)?;
    anyhow::ensure!(
        threads == 1,
        "{name} has {threads} threads; the sandbox is applied while it has one, \
         so that no thread runs outside it"
    );
    let rules = landlock_rules(layout, daemon, capabilities)?;
    let allowed_calls: Vec<String> = allowed.into_iter().map(str::to_owned).collect();
    let seccomp = SeccompProfile {
        daemon_name: name.to_owned(),
        allowed_syscalls: allowed_calls.clone(),
        violation,
    };
    // A process whose kernel refuses rings has no ring to restrict.
    let io_uring = io_uring_allowance(capabilities);
    let kernel = sesame_platform_linux::v1::sandbox::apply_sandbox(
        &rules,
        required,
        sesame_bus::v1::confinement::runs_on_rings().then_some(&io_uring),
        &seccomp,
    )
    .with_context(|| format!("{name} refuses to start"))?;
    Ok(SandboxEnforcement {
        architecture: std::env::consts::ARCH.to_owned(),
        capabilities: capabilities.iter().map(|c| format!("{c:?}")).collect(),
        kernel,
        required: required.protections().to_vec(),
        allowed_calls,
    })
}

/// Apply `daemon`'s sandbox: the capabilities it [`declared`] for `build`
/// (and a Wayland session when `layout` has one), with the floor of
/// `config` (`[global.sandbox] require`) and their [`allowed_calls`]. It
/// runs in `main` before the async runtime, the configuration watcher, or
/// any other thread starts, so every thread of the daemon is sandboxed. A
/// daemon that declares no sandbox (the launcher) runs under its unit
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
    config: &sesame_config::v1::Config,
    daemon: sesame_types::v1::Daemon,
    build: Build,
) -> anyhow::Result<Confinement> {
    let Some(declared) = declared(daemon) else {
        tracing::info!(%daemon, "no in-process sandbox declared: confined by its unit only");
        return Ok(Confinement::UnitOnly);
    };
    let capabilities = declared.capabilities(build, layout.environment().wayland_display.is_some());
    let enforcement = apply_capabilities(
        layout,
        &config.global.sandbox.require,
        daemon,
        &capabilities,
        allowed_calls(&capabilities),
        Violation::KillProcess,
    )?;
    tracing::info!(
        %daemon,
        architecture = %enforcement.architecture,
        landlock = %enforcement.kernel.landlock,
        unenforced = ?enforcement.kernel.unenforced,
        ?capabilities,
        allowed_calls = enforcement.allowed_calls.len(),
        "sandbox applied"
    );
    Ok(Confinement::Sandboxed(enforcement))
}

fn rule(path: PathBuf, access: FsAccess) -> LandlockRule {
    LandlockRule { path, access }
}

/// Read access to each directory a session of the bus's transport reads
/// files under that exists (`sesame_bus::v1::confinement::reads`: the
/// machine's processor topology, and this process's threads). The
/// transport names them itself and opens them by those names, so they are
/// granted as it states them. Without one, the session does without what
/// it holds.
fn session_reads() -> anyhow::Result<Vec<LandlockRule>> {
    let mut rules = Vec::new();
    for directory in sesame_bus::v1::confinement::reads() {
        let directory = PathBuf::from(directory);
        if present(&directory)? {
            rules.push(rule(directory, FsAccess::ReadOnly));
        }
    }
    Ok(rules)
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
