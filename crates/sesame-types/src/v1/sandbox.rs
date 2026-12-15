//! The conditions a daemon starts and runs under, on every platform.
//!
//! One contract, [`Condition`], for every kind: a name, what it does where
//! it is in effect, and what it requires of the host. A platform lists its
//! kinds and reads each member by its effect. Nothing here asks the
//! operating system.
//!
//! - [`SandboxProtection`]: the kernel sandbox.
//! - [`UnitProtection`]: the service unit's namespaces.
//! - [`ProcessProtection`]: the process against the user's others.
//! - [`HelperProtection`]: what the storage helper gives the host.
//! - [`PeerAttestation`]: what the helper's transport uses of the kernel.
//!
//! The first four are [`Floored`]. The configuration names members to
//! require them, under the keys `require`, `require_unit`,
//! `require_process` and `require_helper` of `[global.sandbox]`. A
//! [`Floor`] holds what is not in effect to them and states a failure as
//! one line: the policy key, the layers that set it, the measured cause,
//! and each protection that is off. A setting ordered from least to most
//! strict is a [`Level`], and its floor a [`Minimum`]. Both floors state a
//! failure through one builder. Each daemon's [`Confinement`], as it
//! applied it, and its [`ProcessPosture`] travel in its `DaemonStarted`
//! announcement and are reported by `sesame status`.

use serde::{Deserialize, Serialize};

/// What a condition requires of a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provision {
    /// The operating system's kernel, from the release `since` on.
    Release {
        system: &'static str,
        since: &'static str,
    },
    /// A setting of the daemon's unit that the system's service manager
    /// applies, written as the unit states it: `PrivateNetwork=yes`.
    Setting(&'static str),
    /// The change that puts it in effect, as an imperative.
    Action(&'static str),
}

impl Provision {
    /// The Linux kernel from release `since` on.
    #[must_use]
    pub const fn linux(since: &'static str) -> Self {
        Self::Release {
            system: "Linux",
            since,
        }
    }

    /// What the host must have, `None` where the action alone states it:
    /// `Linux 7.1`, `PrivateNetwork=yes`.
    #[must_use]
    pub fn requirement(self) -> Option<String> {
        match self {
            Self::Release { system, since } => Some(format!("{system} {since}")),
            Self::Setting(setting) => Some(setting.to_owned()),
            Self::Action(_) => None,
        }
    }

    /// The change that puts the condition in effect, as an imperative
    /// without a period: `Run Linux 7.1 or later`.
    #[must_use]
    pub fn action(self) -> String {
        match self {
            Self::Release { system, since } => format!("Run {system} {since} or later"),
            Self::Setting(setting) => {
                format!("Run the daemon as a system service with {setting}")
            }
            Self::Action(action) => action.to_owned(),
        }
    }
}

/// One condition a daemon starts and runs under: the contract of every
/// kind on every platform. A kind is an enum whose members a platform's
/// probe reads by their effect. `sesame status` reports what is not in
/// effect, and the configuration names a member to require it.
pub trait Condition: Copy + Ord + std::fmt::Debug + 'static {
    /// Every member, in the kind's own order.
    const ALL: &'static [Self];

    /// Its name in the configuration and in every report, in kebab case.
    fn name(self) -> &'static str;

    /// What it does where it is in effect, in plain words for a reader who
    /// does not know the mechanism. Positive, present tense, no period.
    fn enforces(self) -> &'static str;

    /// What it requires of the host.
    fn provision(self) -> Provision;

    /// The unit protections that mediate the same access where this one
    /// is not in effect. None for most.
    #[must_use]
    fn covered_by(self) -> &'static [UnitProtection] {
        &[]
    }

    /// The change that puts it in effect or covers it, as one imperative
    /// sentence: `Run Linux 7.1 or later, or run the daemon as a system
    /// service with InaccessiblePaths=%t/bus.`
    #[must_use]
    fn action(self) -> String {
        let cover: Vec<String> = self
            .covered_by()
            .iter()
            .map(|unit| match unit.provision() {
                Provision::Setting(setting) => setting.to_owned(),
                other => other.action(),
            })
            .collect();
        if cover.is_empty() {
            format!("{}.", self.provision().action())
        } else {
            format!(
                "{}, or run the daemon as a system service with {}.",
                self.provision().action(),
                cover.join(" and ")
            )
        }
    }

    /// The member named `name`.
    #[must_use]
    fn named(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|member| member.name() == name)
    }
}

/// A kind of condition the configuration can make a floor: a daemon below
/// it does not start, and the doctor fails.
pub trait Floored: Condition {
    /// The key of `[global.sandbox]` that names the kind's floor.
    const FLOOR: &'static str;
}

/// Each of `conditions` that is not in effect, in this order: its name
/// and state, what it requires, what it does when on, and the change that
/// turns it on. `pathname-sockets is off. Requires Linux 7.1. When on:
/// Landlock limits the daemon to the Unix sockets its rules grant. Run
/// Linux 7.1 or later, or run the daemon as a system service with
/// InaccessiblePaths=%t/bus.` Empty for none. The reporter states the
/// measured cause beside it: the release the host runs.
#[must_use]
pub fn describe<C: Condition>(conditions: &[C]) -> String {
    conditions
        .iter()
        .map(|condition| {
            let requires = condition
                .provision()
                .requirement()
                .map_or_else(String::new, |required| format!(" Requires {required}."));
            format!(
                "{} is off.{requires} When on: {}. {}",
                condition.name(),
                condition.enforces(),
                condition.action()
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `conditions` by name, separated by commas; `none` when empty.
#[must_use]
pub fn names<C: Condition>(conditions: &[C]) -> String {
    if conditions.is_empty() {
        "none".to_owned()
    } else {
        conditions
            .iter()
            .map(|condition| condition.name())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// The members `stated` names, separated by commas; none for `none` and
/// for nothing. The reading of what [`names`] writes.
///
/// # Errors
///
/// The first name that is no member of the kind.
pub fn named<C: Condition>(stated: &str) -> Result<Vec<C>, String> {
    if stated == "none" {
        return Ok(Vec::new());
    }
    stated
        .split(',')
        .filter(|name| !name.is_empty())
        .map(|name| C::named(name).ok_or_else(|| name.to_owned()))
        .collect()
}

/// Each kind is printed as its name.
macro_rules! printed_by_name {
    ($($kind:ty),+ $(,)?) => {$(
        impl std::fmt::Display for $kind {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(Condition::name(*self))
            }
        }
    )+};
}

printed_by_name!(
    SandboxProtection,
    UnitProtection,
    ProcessProtection,
    HelperProtection,
    PeerAttestation
);

/// A restriction of the daemons' kernel sandbox, introduced by one Linux
/// release: Landlock's, each by the ABI that introduced it, and the
/// restriction of what a task's `io_uring` rings run. The configuration
/// names it in kebab case (`pathname-sockets`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxProtection {
    /// File system access control (Landlock ABI 1).
    Filesystem,
    /// Linking and renaming files across directories (`Refer`, ABI 2).
    Reparenting,
    /// Truncating files (`Truncate`, ABI 3).
    Truncation,
    /// TCP bind and connect (ABI 4).
    Tcp,
    /// Device `ioctl(2)` (`IoctlDev`, ABI 5).
    DeviceIoctl,
    /// Abstract Unix sockets and signals outside the sandbox (scopes,
    /// ABI 6).
    Scopes,
    /// The `io_uring` operations and registrations every ring of a daemon
    /// may use: a restriction its task holds, which the kernel copies onto
    /// each ring the task and its threads create
    /// (`IORING_REGISTER_RESTRICTIONS` with no ring).
    IoUringOperations,
    /// Connecting to pathname Unix sockets (`ResolveUnix`, ABI 9).
    PathnameSockets,
    /// UDP bind, connect, and send (ABI 10).
    Udp,
}

impl Floored for SandboxProtection {
    const FLOOR: &'static str = "require";
}

/// In the order of the Linux releases that introduced them.
impl Condition for SandboxProtection {
    const ALL: &'static [Self] = &[
        Self::Filesystem,
        Self::Reparenting,
        Self::Truncation,
        Self::Tcp,
        Self::DeviceIoctl,
        Self::Scopes,
        Self::IoUringOperations,
        Self::PathnameSockets,
        Self::Udp,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Reparenting => "reparenting",
            Self::Truncation => "truncation",
            Self::Tcp => "tcp",
            Self::DeviceIoctl => "device-ioctl",
            Self::Scopes => "scopes",
            Self::IoUringOperations => "io-uring-operations",
            Self::PathnameSockets => "pathname-sockets",
            Self::Udp => "udp",
        }
    }

    /// The first Linux release that enforces it.
    fn provision(self) -> Provision {
        Provision::linux(match self {
            Self::Filesystem => "5.13",
            Self::Reparenting => "5.19",
            Self::Truncation => "6.2",
            Self::Tcp => "6.7",
            Self::DeviceIoctl => "6.10",
            Self::Scopes => "6.12",
            Self::IoUringOperations => "7.0",
            Self::PathnameSockets => "7.1",
            Self::Udp => "7.2",
        })
    }

    fn enforces(self) -> &'static str {
        match self {
            Self::Filesystem => "Landlock limits the daemon to the files its rules grant",
            Self::Reparenting => {
                "Landlock limits linking and renaming files to within one directory"
            }
            Self::Truncation => "Landlock limits truncating to the files its rules grant",
            Self::Tcp => "Landlock blocks TCP bind and connect",
            Self::DeviceIoctl => {
                "Landlock limits device ioctl commands to the devices its rules grant"
            }
            Self::Scopes => {
                "Landlock blocks abstract Unix sockets and signals that leave the sandbox"
            }
            Self::IoUringOperations => {
                "The kernel limits every io_uring ring to the operations the daemon declares"
            }
            Self::PathnameSockets => {
                "Landlock limits the daemon to the Unix sockets its rules grant"
            }
            Self::Udp => "Landlock blocks UDP bind, connect and send",
        }
    }

    /// The namespace that mediates the same access: read-only mounts for
    /// file access, the masked socket for the session bus, and a network
    /// namespace for the sockets a ring creates.
    fn covered_by(self) -> &'static [UnitProtection] {
        match self {
            Self::Filesystem => &[UnitProtection::System, UnitProtection::Home],
            Self::PathnameSockets => &[UnitProtection::SessionBus],
            Self::IoUringOperations => &[UnitProtection::Network],
            Self::Reparenting
            | Self::Truncation
            | Self::Tcp
            | Self::DeviceIoctl
            | Self::Scopes
            | Self::Udp => &[],
        }
    }
}

/// What a service manager's mount or network namespace gives a daemon's
/// process, read by its effect. The system's service manager builds the
/// namespaces of a unit that states the setting. A user's builds them in
/// a user namespace that user owns (systemd `src/core/exec-invoke.c`,
/// `exec_needs_cap_sys_admin`), which costs [`ProcessProtection::Untraceable`],
/// and starts the unit without them where it cannot. The configuration
/// names each in kebab case (`session-bus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitProtection {
    /// The mount of the file system's root read-only.
    System,
    /// The mount of the account's home directory read-only.
    Home,
    /// The session D-Bus socket out of reach.
    SessionBus,
    /// A network namespace holding the loopback interface alone.
    Network,
}

impl Floored for UnitProtection {
    const FLOOR: &'static str = "require_unit";
}

impl Condition for UnitProtection {
    const ALL: &'static [Self] = &[Self::System, Self::Home, Self::SessionBus, Self::Network];

    fn name(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Home => "home",
            Self::SessionBus => "session-bus",
            Self::Network => "network",
        }
    }

    /// The unit setting of systemd.exec(5) that gives it.
    fn provision(self) -> Provision {
        Provision::Setting(match self {
            Self::System => "ProtectSystem=strict",
            Self::Home => "ProtectHome=read-only",
            Self::SessionBus => "InaccessiblePaths=%t/bus",
            Self::Network => "PrivateNetwork=yes",
        })
    }

    fn enforces(self) -> &'static str {
        match self {
            Self::System => "The root file system is read-only for the daemon",
            Self::Home => "The home directory is read-only for the daemon",
            Self::SessionBus => "The session D-Bus socket is hidden from the daemon",
            Self::Network => "The daemon has a network namespace with loopback only",
        }
    }
}

/// What the kernel gives a daemon's process against the user's other
/// processes, read by its effect. The configuration names it in kebab
/// case (`untraceable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProcessProtection {
    /// No other process of the user attaches to the daemon (ptrace(2)):
    /// the process is not dumpable, and its user namespace is the initial
    /// one or Yama refuses every attach. In a user namespace the user
    /// owns, any process of that user holds `CAP_SYS_PTRACE` over the
    /// daemon (`security/commoncap.c`, `cap_capable`), which waives the
    /// refusal of a process that is not dumpable (`kernel/ptrace.c`,
    /// `__ptrace_may_access`) and Yama's first two scopes.
    Untraceable,
}

impl Floored for ProcessProtection {
    const FLOOR: &'static str = "require_process";
}

impl Condition for ProcessProtection {
    const ALL: &'static [Self] = &[Self::Untraceable];

    fn name(self) -> &'static str {
        match self {
            Self::Untraceable => "untraceable",
        }
    }

    /// Either of the two states in which the kernel refuses the attach.
    fn provision(self) -> Provision {
        match self {
            Self::Untraceable => Provision::Action(
                "Run the daemon in the initial user namespace, or set \
                 kernel.yama.ptrace_scope=3",
            ),
        }
    }

    fn enforces(self) -> &'static str {
        match self {
            Self::Untraceable => {
                "The kernel blocks other processes of the user from attaching a debugger to \
                 the daemon"
            }
        }
    }
}

/// What the storage helper gives a host, read from the hello it answers.
/// The configuration names each in kebab case, as `descriptor-refusal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HelperProtection {
    /// A helper serves this host: it holds the audit checkpoints apart
    /// from the account, and has the system's service manager run the
    /// daemons.
    Serving,
    /// The service manager sets the options of the helper's listener, so
    /// every connection is made with them. Where it does not, the helper
    /// sets them on each connection before it admits it.
    ListenerOptions,
    /// The kernel refuses a descriptor sent to the helper at its sender,
    /// where it has [`PeerAttestation::DescriptorRefusal`].
    DescriptorRefusal,
}

impl Floored for HelperProtection {
    const FLOOR: &'static str = "require_helper";
}

impl Condition for HelperProtection {
    const ALL: &'static [Self] = &[
        Self::Serving,
        Self::ListenerOptions,
        Self::DescriptorRefusal,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::ListenerOptions => "listener-options",
            Self::DescriptorRefusal => PeerAttestation::DescriptorRefusal.name(),
        }
    }

    fn provision(self) -> Provision {
        match self {
            Self::Serving => Provision::Action(
                "Install the storage helper on a kernel with peer-pidfd, pidfs and \
                 pidfd-information",
            ),
            // `PassPIDFD=` and `AcceptFileDescriptors=` of systemd.socket(5).
            Self::ListenerOptions => Provision::Release {
                system: "systemd",
                since: "258",
            },
            Self::DescriptorRefusal => PeerAttestation::DescriptorRefusal.provision(),
        }
    }

    fn enforces(self) -> &'static str {
        match self {
            Self::Serving => {
                "The storage helper holds the audit checkpoints and runs the daemons as system \
                 services"
            }
            Self::ListenerOptions => {
                "The service manager sets the peer identity options on the helper's socket"
            }
            Self::DescriptorRefusal => PeerAttestation::DescriptorRefusal.enforces(),
        }
    }
}

/// What the storage helper's Linux transport uses of the kernel to hold a
/// connection to the process that made it. Each is a definition of the
/// kernel's user API, first present in the release its provision names
/// and absent in the release before: `SO_PEERPIDFD` and `SO_PASSPIDFD` of
/// `include/uapi/asm-generic/socket.h`, `PID_FS_MAGIC` of
/// `include/uapi/linux/magic.h`, `PIDFD_GET_INFO` of
/// `include/uapi/linux/pidfd.h`, and `SO_PASSRIGHTS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeerAttestation {
    /// A pidfd for the process that connected, and one with every record
    /// for the process that sent it.
    PeerPidfd,
    /// The file system of pidfds, whose inode names one process for the
    /// boot.
    Pidfs,
    /// A pidfd's own account of its process: its identifier, credentials
    /// and control group.
    PidfdInformation,
    /// A descriptor sent to the helper refused at its sender.
    DescriptorRefusal,
}

impl PeerAttestation {
    /// Whether the helper serves no connection without it. Without one
    /// that is not required it serves, and states what it lacks.
    #[must_use]
    pub const fn required(self) -> bool {
        !matches!(self, Self::DescriptorRefusal)
    }

    /// The first release of the kernel with every required member: the
    /// newest of their provisions, the members being in release order.
    #[must_use]
    pub fn minimum_release() -> &'static str {
        Self::ALL
            .iter()
            .rev()
            .find(|member| member.required())
            .map_or("", |member| match member.provision() {
                Provision::Release { since, .. } => since,
                Provision::Setting(_) | Provision::Action(_) => "",
            })
    }
}

/// In the order of the Linux releases that introduced them.
impl Condition for PeerAttestation {
    const ALL: &'static [Self] = &[
        Self::PeerPidfd,
        Self::Pidfs,
        Self::PidfdInformation,
        Self::DescriptorRefusal,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::PeerPidfd => "peer-pidfd",
            Self::Pidfs => "pidfs",
            Self::PidfdInformation => "pidfd-information",
            Self::DescriptorRefusal => "descriptor-refusal",
        }
    }

    fn provision(self) -> Provision {
        Provision::linux(match self {
            Self::PeerPidfd => "6.5",
            Self::Pidfs => "6.9",
            Self::PidfdInformation => "6.13",
            Self::DescriptorRefusal => "6.16",
        })
    }

    fn enforces(self) -> &'static str {
        match self {
            Self::PeerPidfd => "The kernel identifies the process that connects by pidfd",
            Self::Pidfs => "The kernel gives each pidfd an inode that names one process",
            Self::PidfdInformation => "The kernel reports the credentials of a pidfd's process",
            Self::DescriptorRefusal => {
                "The kernel blocks file descriptors sent to the helper's socket"
            }
        }
    }
}

/// How much of a Landlock ruleset the kernel enforces, as
/// `landlock_restrict_self(2)` reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LandlockEnforcement {
    /// Every right and scope the ruleset requests: the kernel lacks no
    /// protection.
    FullyEnforced,
    /// The rights and scopes of the kernel's ABI; the rest are named by
    /// [`KernelPosture::unenforced`].
    PartiallyEnforced,
    /// None: the kernel has no Landlock.
    NotEnforced,
}

impl LandlockEnforcement {
    /// Its name: `fully-enforced`, `partially-enforced`, `not-enforced`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FullyEnforced => "fully-enforced",
            Self::PartiallyEnforced => "partially-enforced",
            Self::NotEnforced => "not-enforced",
        }
    }
}

impl std::fmt::Display for LandlockEnforcement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What the running kernel enforced of a daemon's sandbox: its Landlock
/// ruleset as `landlock_restrict_self(2)` reported it, and every
/// protection it does not enforce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelPosture {
    pub landlock: LandlockEnforcement,
    /// The protections the running kernel does not enforce, in the order
    /// of [`SandboxProtection::ALL`].
    pub unenforced: Vec<SandboxProtection>,
}

/// A daemon's in-process sandbox, as the daemon applied it at startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPosture {
    /// The architecture whose system call table the filter was built from.
    pub architecture: String,
    /// The capabilities the daemon declares, by name.
    pub capabilities: Vec<String>,
    pub kernel: KernelPosture,
    /// The configured floor (`[global.sandbox] require`) it was applied
    /// under.
    pub required: Vec<SandboxProtection>,
    /// The system calls its seccomp filter admits, sorted; any other kills
    /// the process.
    pub allowed_calls: Vec<String>,
}

/// What a daemon runs confined by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confinement {
    /// Landlock and seccomp, applied in-process before any other thread
    /// started, under its unit's hardening.
    Sandboxed(SandboxPosture),
    /// Its unit's hardening only: the daemon declares no in-process sandbox
    /// (sesame-daemon-launcher, whose work is on the session bus).
    UnitOnly,
    /// No in-process sandbox exists on this platform.
    Unsupported,
}

impl Confinement {
    /// Its kind: `sandboxed`, `unit-only`, `unsupported`.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Sandboxed(_) => "sandboxed",
            Self::UnitOnly => "unit-only",
            Self::Unsupported => "unsupported",
        }
    }
}

/// The I/O a daemon's bus sessions run on: one `io_uring` ring per
/// connection task, or blocking reads and writes where the kernel refuses
/// rings (the bus's transport decides once per process).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportIo {
    Ring,
    Blocking {
        /// Why: the errno and the controls that answer with it, or a target
        /// without `io_uring`.
        cause: String,
    },
}

/// The user namespace a daemon's process runs in (`user_namespaces(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserNamespace {
    /// The initial namespace, by the inode of `/proc/self/ns/user`: no
    /// unprivileged process holds a capability over the daemon.
    Initial,
    /// Another namespace, mapping `mapped` uids (`/proc/self/uid_map`):
    /// the one a per-user service manager makes for a unit with a mount
    /// or network namespace setting maps one, and its owner's processes
    /// hold every capability over the daemon.
    Private { mapped: u64 },
    /// The namespace is not read: the kernel or a security module refused
    /// the process `/proc/self/ns/user`, and its uid map is the initial
    /// namespace's or is refused too. The daemon logs the refusal and runs.
    Unread,
    /// The platform has no user namespaces.
    Unsupported,
}

/// What a daemon's process runs under beside its confinement, read before
/// its sandbox applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessPosture {
    pub transport_io: TransportIo,
    pub user_namespace: UserNamespace,
    /// The home directory custody's user policy is bounded at, as the
    /// account database records it; `None`: custody judges every directory
    /// from `/`.
    pub custody_home: Option<std::path::PathBuf>,
    /// The unit protections that are not in effect in the process, in the
    /// order of [`UnitProtection::ALL`].
    pub unit_unenforced: Vec<UnitProtection>,
    /// The process protections that are not in effect, in the order of
    /// [`ProcessProtection::ALL`].
    pub process_unenforced: Vec<ProcessProtection>,
    /// The helper protections that are not in effect for the process, in
    /// the order of [`HelperProtection::ALL`]: every one for a process the
    /// user's service manager runs, and for a service the storage helper
    /// started, those the helper stated to it.
    pub helper_unenforced: Vec<HelperProtection>,
}

/// The protections of `floor` among `unenforced`, each once, in the
/// protections' own order: what runs without what the configuration
/// requires. The one comparison of every floor of `[global.sandbox]`.
fn below_floor<P: Floored>(floor: &[P], unenforced: &[P]) -> Vec<P> {
    let mut below: Vec<P> = floor
        .iter()
        .copied()
        .filter(|protection| unenforced.contains(protection))
        .collect();
    below.sort_unstable();
    below.dedup();
    below
}

/// The configuration layers that set a floor, as one phrase: `set by
/// <path>, <path>`, or `the default` for a floor no layer sets.
#[must_use]
pub fn set_by(layers: &[std::path::PathBuf]) -> String {
    if layers.is_empty() {
        return "default".to_owned();
    }
    layers
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// One floor of `[global.sandbox]`: the protections of one kind that any
/// configuration layer names, and the layers that name any. A file states
/// it as the list of names. The loader raises it from every layer, so it
/// only tightens. Every reader of a floor holds this one object: the
/// platform that applies a sandbox, a daemon at its start, the doctor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Floor<P: Floored> {
    protections: Vec<P>,
    /// The layers that name a protection, in loading order. Stated by the
    /// loader, never read from a file.
    #[serde(skip)]
    origins: Vec<std::path::PathBuf>,
}

impl<P: Floored> Default for Floor<P> {
    fn default() -> Self {
        Self {
            protections: Vec::new(),
            origins: Vec::new(),
        }
    }
}

impl<P: Floored> Floor<P> {
    /// The protections the floor names: as one file states them, or, of a
    /// loaded configuration, each once in the kind's own order.
    #[must_use]
    pub fn protections(&self) -> &[P] {
        &self.protections
    }

    /// The layers that set it, as the one phrase [`set_by`] returns.
    #[must_use]
    pub fn origin(&self) -> String {
        set_by(&self.origins)
    }

    /// Add what the layer at `path` states to the floor, in the kind's
    /// own order, and record the layer where it states any.
    pub fn raise(&mut self, path: &std::path::Path, stated: &Self) {
        for protection in &stated.protections {
            if !self.protections.contains(protection) {
                self.protections.push(*protection);
            }
        }
        if !stated.protections.is_empty() {
            self.origins.push(path.to_path_buf());
        }
        self.protections.sort_unstable();
    }

    /// The protections of the floor among `unenforced`, each once, in the
    /// kind's own order.
    #[must_use]
    pub fn below(&self, unenforced: &[P]) -> Vec<P> {
        below_floor(&self.protections, unenforced)
    }

    /// Hold what is not in effect to the floor: the one statement of
    /// every floor's failure.
    ///
    /// # Errors
    ///
    /// What `unenforced` holds of the floor, as sentences in this order:
    /// the policy key and the protections it names that are off, the
    /// layers that set it, `measured`, and each protection as [`describe`]
    /// states it. `measured` is the fact the reporter read on this host,
    /// as a sentence: `Host runs Linux 6.8.12.` Empty where it read none.
    pub fn hold(&self, unenforced: &[P], measured: &str) -> Result<(), String> {
        let below = self.below(unenforced);
        if below.is_empty() {
            return Ok(());
        }
        Err(unmet(
            &format!("[global.sandbox] {}", P::FLOOR),
            "names",
            &names(&below),
            &self.origin(),
            &[measured, &describe(&below)],
        ))
    }
}

/// The one statement of a floor's failure, as sentences in this order: the
/// policy key with what it states, the layers that state it, then each of
/// `rest` that is not empty. `Policy [global.audit] custody is require.
/// Source: /etc/pds/policy.toml.`
fn unmet(key: &str, verb: &str, what: &str, origin: &str, rest: &[&str]) -> String {
    [
        format!("Policy {key} {verb} {what}."),
        format!("Source: {origin}."),
    ]
    .into_iter()
    .chain(
        rest.iter()
            .filter(|sentence| !sentence.is_empty())
            .map(|sentence| (*sentence).to_owned()),
    )
    .collect::<Vec<_>>()
    .join(" ")
}

/// A setting whose values are ordered from least to most strict and that
/// the configuration makes a floor: the strictest any layer states.
pub trait Level: Copy + Ord + Default + std::fmt::Display + 'static {
    /// The table and key that state the floor: `[global.audit] custody`.
    const FLOOR: &'static str;

    /// The change that puts a host at this level, as an imperative
    /// sentence that states the level's own value: `Set LimitMEMLOCK=64M
    /// or more in the system's user@.service.` Empty for a level every
    /// host is at.
    fn remedy(self) -> String;
}

/// One floor of a [`Level`]: the strictest level any configuration layer
/// states, and the layers that state one above the default. A file states
/// it as the level. The loader raises it from every layer, so it only
/// tightens. Every reader of the floor holds this one object, as every
/// reader of a set of protections holds a [`Floor`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Minimum<L: Level> {
    level: L,
    /// The layers that state a level above the default, in loading order.
    /// Stated by the loader, never read from a file.
    #[serde(skip)]
    origins: Vec<std::path::PathBuf>,
}

impl<L: Level> Minimum<L> {
    /// The level the floor is at.
    #[must_use]
    pub fn level(&self) -> L {
        self.level
    }

    /// The layers that set it, as the one phrase [`set_by`] returns.
    #[must_use]
    pub fn origin(&self) -> String {
        set_by(&self.origins)
    }

    /// Raise the floor to what the layer at `path` states, and record the
    /// layer where it states a level above the default.
    pub fn raise(&mut self, path: &std::path::Path, stated: &Self) {
        if stated.level > L::default() {
            self.origins.push(path.to_path_buf());
            self.level = self.level.max(stated.level);
        }
    }

    /// The floor's failure for a host that `held` states, as sentences in
    /// this order: the floor's key and its level, the layers that set it,
    /// `held`, and the level's remedy.
    #[must_use]
    pub fn unmet(&self, held: &str) -> String {
        unmet(
            L::FLOOR,
            "is",
            &self.level.to_string(),
            &self.origin(),
            &[held, &self.level.remedy()],
        )
    }
}

/// The floor at `level` that no layer set: a test's.
impl<L: Level> From<L> for Minimum<L> {
    fn from(level: L) -> Self {
        Self {
            level,
            origins: Vec::new(),
        }
    }
}

/// The floor that names `protections` and that no layer set: a test's.
impl<P: Floored> From<&[P]> for Floor<P> {
    fn from(protections: &[P]) -> Self {
        let mut floor = Self {
            protections: protections.to_vec(),
            origins: Vec::new(),
        };
        floor.protections.sort_unstable();
        floor.protections.dedup();
        floor
    }
}

/// Space-separated `key=value` fields: `io=ring namespace=initial
/// custody-home=/home/alice unit-unenforced=system,home
/// process-unenforced=none helper-unenforced=listener-options`.
impl std::fmt::Display for ProcessPosture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.transport_io {
            TransportIo::Ring => f.write_str("io=ring")?,
            TransportIo::Blocking { .. } => f.write_str("io=blocking")?,
        }
        match self.user_namespace {
            UserNamespace::Initial => f.write_str(" namespace=initial")?,
            UserNamespace::Private { mapped } => write!(f, " namespace=private:{mapped}")?,
            UserNamespace::Unread => f.write_str(" namespace=unread")?,
            UserNamespace::Unsupported => f.write_str(" namespace=unsupported")?,
        }
        match &self.custody_home {
            Some(home) => write!(f, " custody-home={}", home.display())?,
            None => f.write_str(" custody-home=none")?,
        }
        write!(
            f,
            " unit-unenforced={} process-unenforced={} helper-unenforced={}",
            names(&self.unit_unenforced),
            names(&self.process_unenforced),
            names(&self.helper_unenforced)
        )
    }
}

impl ProcessPosture {
    /// Which service manager runs the daemon, as the sentence a report
    /// states beside a unit or helper protection that is off: the measured
    /// cause. The system's runs it where the storage helper serves it.
    #[must_use]
    pub fn manager(&self) -> &'static str {
        if self.helper_unenforced.contains(&HelperProtection::Serving) {
            "The user service manager runs the daemon."
        } else {
            "The system service manager runs the daemon."
        }
    }

    /// The user namespace the daemon runs in, as the sentence a report
    /// states beside a process protection that is off: the measured cause.
    #[must_use]
    pub fn namespace(&self) -> String {
        match self.user_namespace {
            UserNamespace::Initial => "The daemon runs in the initial user namespace.".to_owned(),
            UserNamespace::Private { mapped } => {
                format!("The daemon runs in a user namespace of its user that maps {mapped} uid.")
            }
            UserNamespace::Unread => "The daemon's user namespace is unread.".to_owned(),
            UserNamespace::Unsupported => "The platform has user namespaces off.".to_owned(),
        }
    }
}

/// What a daemon runs under, as it announced it: its confinement and its
/// process's posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonPosture {
    pub confinement: Confinement,
    pub process: ProcessPosture,
}

/// One line of space-separated `key=value` fields after the kind
/// (sesame-daemon-snippets on Linux 7.2, `x86_64`):
/// `sandboxed architecture=x86_64 landlock=fully-enforced unenforced=none
/// required=none seccomp-calls=53 capabilities=BusClient,ConfigRead,Notify`.
impl std::fmt::Display for Confinement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())?;
        if let Self::Sandboxed(posture) = self {
            write!(
                f,
                " architecture={} landlock={} unenforced={} required={} seccomp-calls={} \
                 capabilities={}",
                posture.architecture,
                posture.kernel.landlock,
                names(&posture.kernel.unenforced),
                names(&posture.required),
                posture.allowed_calls.len(),
                posture.capabilities.join(",")
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One protection, as a configuration names it.
    #[derive(Debug, Deserialize)]
    struct One {
        p: SandboxProtection,
    }

    #[test]
    fn configuration_names_are_the_serde_names() {
        for protection in SandboxProtection::ALL.iter().copied() {
            let toml = format!("p = \"{}\"", protection.name());
            let parsed: One = toml::from_str(&toml).unwrap();
            assert_eq!(parsed.p, protection);
        }
    }

    #[test]
    fn an_unknown_name_lists_the_accepted_ones() {
        let error = toml::from_str::<One>("p = \"sockets\"")
            .unwrap_err()
            .to_string();
        assert!(error.contains("pathname-sockets"), "{error}");
    }

    #[test]
    fn a_confinement_is_one_line_of_fields() {
        let posture = SandboxPosture {
            architecture: "aarch64".into(),
            capabilities: vec!["BusClient".into(), "ConfigRead".into()],
            kernel: KernelPosture {
                landlock: LandlockEnforcement::PartiallyEnforced,
                unenforced: vec![SandboxProtection::PathnameSockets, SandboxProtection::Udp],
            },
            required: vec![],
            allowed_calls: vec!["read".into(), "write".into(), "ioctl".into()],
        };
        assert_eq!(
            Confinement::Sandboxed(posture).to_string(),
            "sandboxed architecture=aarch64 landlock=partially-enforced \
             unenforced=pathname-sockets,udp required=none seccomp-calls=3 \
             capabilities=BusClient,ConfigRead"
        );
        assert_eq!(Confinement::UnitOnly.to_string(), "unit-only");
        assert_eq!(Confinement::Unsupported.to_string(), "unsupported");
    }

    #[test]
    fn a_process_posture_is_one_line_of_fields() {
        let posture = ProcessPosture {
            transport_io: TransportIo::Blocking {
                cause: "io_uring_setup returned ENOSYS".into(),
            },
            user_namespace: UserNamespace::Private { mapped: 1 },
            custody_home: Some("/home/alice".into()),
            unit_unenforced: vec![],
            process_unenforced: vec![ProcessProtection::Untraceable],
            helper_unenforced: HelperProtection::ALL.to_vec(),
        };
        assert_eq!(
            posture.to_string(),
            "io=blocking namespace=private:1 custody-home=/home/alice unit-unenforced=none \
             process-unenforced=untraceable \
             helper-unenforced=serving,listener-options,descriptor-refusal"
        );
        let posture = ProcessPosture {
            transport_io: TransportIo::Ring,
            user_namespace: UserNamespace::Initial,
            custody_home: None,
            unit_unenforced: vec![UnitProtection::System, UnitProtection::Network],
            process_unenforced: vec![],
            helper_unenforced: vec![HelperProtection::ListenerOptions],
        };
        assert_eq!(
            posture.to_string(),
            "io=ring namespace=initial custody-home=none \
             unit-unenforced=system,network process-unenforced=none \
             helper-unenforced=listener-options"
        );
    }

    #[test]
    fn protections_are_in_abi_order() {
        let mut sorted = SandboxProtection::ALL.to_vec();
        sorted.sort();
        assert_eq!(sorted, SandboxProtection::ALL);
    }

    /// Every kind's members are in their own order, each is found by its
    /// name, and a list of names is read back as the members it was
    /// written from.
    #[test]
    fn every_kind_names_its_members_once_and_reads_its_own_writing() {
        fn held<C: Condition>() {
            let mut sorted = C::ALL.to_vec();
            sorted.sort();
            sorted.dedup();
            assert_eq!(sorted, C::ALL, "in order, each once");
            for member in C::ALL.iter().copied() {
                assert_eq!(C::named(member.name()), Some(member));
                // What a member does is stated positively, as a clause
                // the report ends with a period.
                let enforces = member.enforces();
                assert!(
                    !enforces.is_empty() && !enforces.ends_with('.'),
                    "{enforces}"
                );
                assert!(
                    !enforces.contains(" not ") && !enforces.contains(" no "),
                    "{enforces}"
                );
                assert!(member.action().ends_with('.'), "{}", member.action());
            }
            assert_eq!(named::<C>(&names(C::ALL)).unwrap(), C::ALL);
            assert_eq!(names::<C>(&[]), "none");
            assert!(named::<C>("none").unwrap().is_empty());
            assert!(named::<C>("").unwrap().is_empty());
            assert_eq!(named::<C>("no-such-member"), Err("no-such-member".into()));
        }
        held::<SandboxProtection>();
        held::<UnitProtection>();
        held::<ProcessProtection>();
        held::<HelperProtection>();
        held::<PeerAttestation>();
        // The helper runs without the member that refuses a descriptor
        // alone, so its kernel is the newest of the others'.
        let optional: Vec<_> = PeerAttestation::ALL
            .iter()
            .filter(|member| !member.required())
            .collect();
        assert_eq!(optional, [&PeerAttestation::DescriptorRefusal]);
        assert_eq!(PeerAttestation::minimum_release(), "6.13");
        let floors = [
            SandboxProtection::FLOOR,
            UnitProtection::FLOOR,
            ProcessProtection::FLOOR,
            HelperProtection::FLOOR,
        ];
        assert_eq!(
            floors,
            [
                "require",
                "require_unit",
                "require_process",
                "require_helper"
            ]
        );
    }

    /// A floor's failure states the policy key and what it names that is
    /// off, the layers that set it, what the reporter measured, then each
    /// protection with what it requires, what it does when on, and the
    /// change that turns it on. A floor that is met states nothing.
    #[test]
    fn a_floors_failure_names_its_key_its_origin_and_what_is_below_it() {
        use UnitProtection::{Home, Network, System};
        /// The floor a layer `a` raises to `protections`.
        fn raised<P: Floored>(protections: &[P]) -> Floor<P> {
            let mut floor = Floor::default();
            floor.raise(std::path::Path::new("a"), &Floor::from(protections));
            floor
        }
        assert_eq!(raised(&[System]).hold(&[Network], ""), Ok(()));
        let unset = Floor::<UnitProtection>::default();
        assert_eq!(unset.hold(UnitProtection::ALL, ""), Ok(()));
        assert_eq!(unset.origin(), "default");
        // A layer that states none raises nothing and is no origin.
        let mut stated_none = raised(&[System]);
        stated_none.raise(std::path::Path::new("b"), &Floor::default());
        assert_eq!(stated_none, raised(&[System]));
        let floor = raised(&[Network, System, Network]);
        assert_eq!(floor.protections(), [System, Network]);
        assert_eq!(floor.below(&[Network, Home]), [Network]);
        let failure = floor.hold(&[System, Home, Network], "").unwrap_err();
        assert_eq!(
            failure,
            "Policy [global.sandbox] require_unit names system,network. Source: a. system is \
             off. Requires ProtectSystem=strict. When on: The root file system is read-only for \
             the daemon. Run the daemon as a system service with ProtectSystem=strict. network \
             is off. Requires PrivateNetwork=yes. When on: The daemon has a network namespace \
             with loopback only. Run the daemon as a system service with PrivateNetwork=yes."
        );
        // A condition whose action alone states what it needs has no
        // requirement sentence. The measured fact follows the source.
        assert_eq!(
            Floor::from(ProcessProtection::ALL)
                .hold(
                    ProcessProtection::ALL,
                    "Daemon runs in a user namespace its user owns."
                )
                .unwrap_err(),
            "Policy [global.sandbox] require_process names untraceable. Source: default. Daemon \
             runs in a user namespace its user owns. untraceable is off. When on: The kernel \
             blocks other processes of the user from attaching a debugger to the daemon. Run \
             the daemon in the initial user namespace, or set kernel.yama.ptrace_scope=3."
        );
        // A kernel protection a namespace covers states the cover as the
        // second way to the same result.
        assert_eq!(
            raised(&[SandboxProtection::PathnameSockets])
                .hold(
                    &[SandboxProtection::PathnameSockets],
                    "Host runs Linux 6.8.12."
                )
                .unwrap_err(),
            "Policy [global.sandbox] require names pathname-sockets. Source: a. Host runs Linux \
             6.8.12. pathname-sockets is off. Requires Linux 7.1. When on: Landlock limits the \
             daemon to the Unix sockets its rules grant. Run Linux 7.1 or later, or run the \
             daemon as a system service with InaccessiblePaths=%t/bus."
        );
        assert_eq!(
            SandboxProtection::Filesystem.action(),
            "Run Linux 5.13 or later, or run the daemon as a system service with \
             ProtectSystem=strict and ProtectHome=read-only."
        );
        assert_eq!(SandboxProtection::Udp.action(), "Run Linux 7.2 or later.");
        assert_eq!(
            raised(HelperProtection::ALL)
                .hold(
                    &[
                        HelperProtection::ListenerOptions,
                        HelperProtection::DescriptorRefusal
                    ],
                    ""
                )
                .unwrap_err(),
            "Policy [global.sandbox] require_helper names listener-options,descriptor-refusal. \
             Source: a. listener-options is off. Requires systemd 258. When on: The service \
             manager sets the peer identity options on the helper's socket. Run systemd 258 or \
             later. descriptor-refusal is off. Requires Linux 6.16. When on: The kernel blocks \
             file descriptors sent to the helper's socket. Run Linux 6.16 or later."
        );
    }

    /// The unit's and the process's protections, as a configuration names
    /// them.
    #[derive(Debug, Deserialize)]
    struct Stated {
        unit: UnitProtection,
        process: ProcessProtection,
    }

    #[test]
    fn a_unit_or_process_protections_configuration_name_is_its_serde_name() {
        for unit in UnitProtection::ALL.iter().copied() {
            for process in ProcessProtection::ALL.iter().copied() {
                let toml = format!("unit = \"{unit}\"\nprocess = \"{process}\"\n");
                let stated: Stated = toml::from_str(&toml).unwrap();
                assert_eq!((stated.unit, stated.process), (unit, process));
                assert_eq!(unit.to_string(), unit.name());
                assert_eq!(process.to_string(), process.name());
            }
        }
        let unknown = toml::from_str::<Stated>("unit = \"bus\"\nprocess = \"untraceable\"\n")
            .unwrap_err()
            .to_string();
        assert!(unknown.contains("session-bus"), "{unknown}");
        // A protection of one kind is no name of another's.
        assert!(toml::from_str::<Stated>("unit = \"untraceable\"\nprocess = \"home\"\n").is_err());
        assert_eq!(describe::<UnitProtection>(&[]), "");
        assert_eq!(
            describe(&[PeerAttestation::Pidfs]),
            "pidfs is off. Requires Linux 6.9. When on: The kernel gives each pidfd an inode \
             that names one process. Run Linux 6.9 or later."
        );
    }

    /// A process is below the floor by what the floor names among what is
    /// not in effect, each once and in the protections' own order.
    #[test]
    fn a_process_is_below_the_floor_by_what_the_floor_names_and_it_lacks() {
        use SandboxProtection::{Filesystem, PathnameSockets, Scopes, Udp};
        use UnitProtection::{Home, Network, SessionBus, System};
        assert!(below_floor(&[], &[System, Network]).is_empty());
        assert!(below_floor(&[SessionBus], &[System, Network]).is_empty());
        assert!(below_floor(&[System, Home], &[]).is_empty());
        assert_eq!(
            below_floor(&[Network, Home, System, Network], &[System, Network]),
            [System, Network]
        );
        assert_eq!(
            below_floor(
                &[Udp, PathnameSockets, Filesystem],
                &[Scopes, PathnameSockets, Udp]
            ),
            [PathnameSockets, Udp]
        );
        assert!(below_floor(&[Filesystem], &[Udp]).is_empty());
        assert!(below_floor(&[], SandboxProtection::ALL).is_empty());
        assert_eq!(
            below_floor(
                &[ProcessProtection::Untraceable],
                &[ProcessProtection::Untraceable]
            ),
            [ProcessProtection::Untraceable]
        );
    }
}
