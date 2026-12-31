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
//! Each kind is declared once with its numbers, its configuration names and
//! the set of its members (`members!`). Conditions that are or are not in
//! effect are always such a set: each member at most once, in the kind's
//! own order, with one encoding.
//!
//! The first four are [`Floored`]. The configuration names members to
//! require them, under the keys `require`, `require_unit`,
//! `require_process` and `require_helper` of `[global.sandbox]`. A
//! [`Floor`] holds what is not in effect to them and states a failure as
//! one line: the policy key, the layers that set it, the measured cause,
//! and each protection that is off. A setting ordered from least to most
//! strict is a [`Level`], and its floor a [`Minimum`]. Both floors state a
//! failure through one builder. Each daemon's [`Confinement`], as it
//! applied it, and its [`ProcessEnforcement`] travel in its `DaemonStarted`
//! announcement and are reported by `sesame status`.

use super::MemberSet;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
// A floor's level is read from the configuration, whose format is TOML.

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

    /// The action that enforces the condition, as an imperative without a
    /// period: `Run Linux 7.1 or later`.
    #[must_use]
    pub fn remediation(self) -> String {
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
    /// The set of the kind's members: what is, or is not, in effect.
    type Set: MemberSet<Member = Self>;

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
    fn covered_by(self) -> UnitProtections {
        UnitProtections::EMPTY
    }

    /// The action that enforces it, as one imperative sentence: `Run Linux
    /// 7.1 or later.` It clears the finding.
    #[must_use]
    fn remediation(self) -> String {
        format!("{}.", self.provision().remediation())
    }

    /// The action that mediates the same access while it is not enforced,
    /// as one imperative sentence: `Run the daemon as a system service with
    /// InaccessiblePaths=%t/bus.` The finding stands and its exposure is
    /// reduced. `None` where no unit protection covers it.
    #[must_use]
    fn mitigation(self) -> Option<String> {
        let covers: Vec<String> = self
            .covered_by()
            .members()
            .map(|unit| match unit.provision() {
                Provision::Setting(setting) => setting.to_owned(),
                other => other.remediation(),
            })
            .collect();
        (!covers.is_empty()).then(|| {
            format!(
                "Run the daemon as a system service with {}.",
                covers.join(" and ")
            )
        })
    }

    /// The member named `name`.
    #[must_use]
    fn named(name: &str) -> Option<Self>;
}

/// A kind of condition the configuration can make a floor: a daemon below
/// it does not start, and the doctor fails.
pub trait Floored: Condition {
    /// The key of `[global.sandbox]` that names the kind's floor.
    const FLOOR: &'static str;
}

/// Each of `conditions` that is not enforced, as labelled statements: its
/// state, its control, its remediation, and its mitigation where a unit
/// protection covers it. `pathname-sockets: not enforced. Control: Landlock
/// limits the daemon to the Unix sockets its rules grant. Remediation: Run
/// Linux 7.1 or later. Mitigation: Run the daemon as a system service with
/// InaccessiblePaths=%t/bus.` Empty for none. The reporter states the
/// measured cause first: the release the host runs.
///
/// The labels are a compliance report's: the control is what the mechanism
/// enforces, the remediation clears the finding, and the mitigation
/// reduces its exposure while it stands.
#[must_use]
pub fn describe<S: MemberSet<Member: Condition>>(conditions: S) -> String {
    conditions
        .members()
        .map(|condition| {
            let mitigation = condition
                .mitigation()
                .map_or_else(String::new, |mitigation| {
                    format!(" Mitigation: {mitigation}")
                });
            format!(
                "{}: not enforced. Control: {}. Remediation: {}{mitigation}",
                condition.name(),
                condition.enforces(),
                condition.remediation()
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `conditions` by name, separated by commas; `none` when empty.
#[must_use]
pub fn names<S: MemberSet<Member: Condition>>(conditions: S) -> String {
    if conditions.is_empty() {
        "none".to_owned()
    } else {
        conditions
            .members()
            .map(Condition::name)
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// How many of the conditions `of` are enforced where `unenforced` are
/// not, as the fields every report states a kind by: `<kind>-enforced`
/// with the count enforced over the count expected, and
/// `<kind>-not-enforced` with the names of the rest, only where there is
/// one. `unit-enforced=3/3`, `kernel-enforced=7/9
/// kernel-not-enforced=pathname-sockets,udp`. A condition outside `of` is
/// no part of either field.
///
/// The words are the ones the mechanisms use of themselves: Landlock
/// reports a ruleset fully, partially or not enforced, and `AppArmor` a
/// profile in enforce mode.
#[must_use]
pub fn enforced<S: MemberSet<Member: Condition>>(kind: &str, of: S, unenforced: S) -> String {
    let rest = of.intersection(unenforced);
    let counted = format!("{kind}-enforced={}/{}", of.len() - rest.len(), of.len());
    if rest.is_empty() {
        counted
    } else {
        format!("{counted} {kind}-not-enforced={}", names(rest))
    }
}

/// The members `stated` names, separated by commas; none for `none` and
/// for nothing. The reading of what [`names`] writes.
///
/// # Errors
///
/// The first name that is no member of the kind.
pub fn named<C: Condition>(stated: &str) -> Result<C::Set, String> {
    if stated == "none" {
        return Ok(C::Set::default());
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

members!(
    /// Protections of the kernel sandbox, in the order of the Linux releases
    /// that introduced them.
    SandboxProtections,
    /// A restriction of the daemons' kernel sandbox, introduced by one Linux
    /// release: Landlock's, each by the ABI that introduced it, and the
    /// restriction of what a task's `io_uring` rings run. The configuration
    /// names it in kebab case (`pathname-sockets`).
    SandboxProtection,
    "sandbox protection",
    /// File system access control (Landlock ABI 1).
    Filesystem = 0 => "filesystem",
    /// Linking and renaming files across directories (`Refer`, ABI 2).
    Reparenting = 1 => "reparenting",
    /// Truncating files (`Truncate`, ABI 3).
    Truncation = 2 => "truncation",
    /// TCP bind and connect (ABI 4).
    Tcp = 3 => "tcp",
    /// Device `ioctl(2)` (`IoctlDev`, ABI 5).
    DeviceIoctl = 4 => "device-ioctl",
    /// Abstract Unix sockets and signals outside the sandbox (scopes,
    /// ABI 6).
    Scopes = 5 => "scopes",
    /// The `io_uring` operations and registrations every ring of a daemon
    /// may use: a restriction its task holds, which the kernel copies onto
    /// each ring the task and its threads create
    /// (`IORING_REGISTER_RESTRICTIONS` with no ring).
    IoUringOperations = 6 => "io-uring-operations",
    /// Connecting to pathname Unix sockets (`ResolveUnix`, ABI 9).
    PathnameSockets = 7 => "pathname-sockets",
    /// UDP bind, connect, and send (ABI 10).
    Udp = 8 => "udp",
);

impl Floored for SandboxProtection {
    const FLOOR: &'static str = "require";
}

/// In the order of the Linux releases that introduced them.
impl Condition for SandboxProtection {
    type Set = SandboxProtections;
    configuration_names!(@condition SandboxProtection);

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
    fn covered_by(self) -> UnitProtections {
        UnitProtections::of(match self {
            Self::Filesystem => &[UnitProtection::System, UnitProtection::Home],
            Self::PathnameSockets => &[UnitProtection::SessionBus],
            Self::IoUringOperations => &[UnitProtection::Network],
            Self::Reparenting
            | Self::Truncation
            | Self::Tcp
            | Self::DeviceIoctl
            | Self::Scopes
            | Self::Udp => &[],
        })
    }
}

members!(
    /// Protections of a daemon's service unit.
    UnitProtections,
    /// What a service manager's mount or network namespace gives a daemon's
    /// process, read by its effect. The system's service manager builds the
    /// namespaces of a unit that states the setting. A user's builds them in
    /// a user namespace that user owns (systemd `src/core/exec-invoke.c`,
    /// `exec_needs_cap_sys_admin`), which costs [`ProcessProtection::Untraceable`],
    /// and starts the unit without them where it cannot. The configuration
    /// names each in kebab case (`session-bus`).
    UnitProtection,
    "unit protection",
    /// The mount of the file system's root read-only.
    System = 0 => "system",
    /// The mount of the account's home directory read-only.
    Home = 1 => "home",
    /// The session D-Bus socket out of reach.
    SessionBus = 2 => "session-bus",
    /// A network namespace holding the loopback interface alone.
    Network = 3 => "network",
);

impl Floored for UnitProtection {
    const FLOOR: &'static str = "require_unit";
}

impl Condition for UnitProtection {
    type Set = UnitProtections;
    configuration_names!(@condition UnitProtection);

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

members!(
    /// Protections of a daemon's process against the user's others.
    ProcessProtections,
    /// What the kernel gives a daemon's process against the user's other
    /// processes, read by its effect. The configuration names it in kebab
    /// case (`untraceable`).
    ProcessProtection,
    "process protection",
    /// No other process of the user attaches to the daemon (ptrace(2)):
    /// the process is not dumpable, and its user namespace is the initial
    /// one or Yama refuses every attach. In a user namespace the user
    /// owns, any process of that user holds `CAP_SYS_PTRACE` over the
    /// daemon (`security/commoncap.c`, `cap_capable`), which waives the
    /// refusal of a process that is not dumpable (`kernel/ptrace.c`,
    /// `__ptrace_may_access`) and Yama's first two scopes.
    Untraceable = 0 => "untraceable",
);

impl Floored for ProcessProtection {
    const FLOOR: &'static str = "require_process";
}

impl Condition for ProcessProtection {
    type Set = ProcessProtections;
    configuration_names!(@condition ProcessProtection);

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

members!(
    /// Protections the storage helper gives a host.
    HelperProtections,
    /// What the storage helper gives a host, read from the hello it answers.
    /// The configuration names each in kebab case, as `descriptor-refusal`.
    HelperProtection,
    "helper protection",
    /// A helper serves this host: it holds the audit checkpoints apart
    /// from the account, and has the system's service manager run the
    /// daemons.
    Serving = 0 => "serving",
    /// The service manager sets the options of the helper's listener, so
    /// every connection is made with them. Where it does not, the helper
    /// sets them on each connection before it admits it.
    ListenerOptions = 1 => "listener-options",
    /// The kernel refuses a descriptor sent to the helper at its sender,
    /// where it has [`PeerAttestation::DescriptorRefusal`].
    DescriptorRefusal = 2 => "descriptor-refusal",
);

impl Floored for HelperProtection {
    const FLOOR: &'static str = "require_helper";
}

impl Condition for HelperProtection {
    type Set = HelperProtections;
    configuration_names!(@condition HelperProtection);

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

members!(
    /// What a kernel gives the helper's transport, in the order of the Linux
    /// releases that introduced each.
    PeerAttestations,
    /// What the storage helper's Linux transport uses of the kernel to hold a
    /// connection to the process that made it. Each is a definition of the
    /// kernel's user API, first present in the release its provision names
    /// and absent in the release before: `SO_PEERPIDFD` and `SO_PASSPIDFD` of
    /// `include/uapi/asm-generic/socket.h`, `PID_FS_MAGIC` of
    /// `include/uapi/linux/magic.h`, `PIDFD_GET_INFO` of
    /// `include/uapi/linux/pidfd.h`, and `SO_PASSRIGHTS`.
    PeerAttestation,
    "peer attestation",
    /// A pidfd for the process that connected, and one with every record
    /// for the process that sent it.
    PeerPidfd = 0 => "peer-pidfd",
    /// The file system of pidfds, whose inode names one process for the
    /// boot.
    Pidfs = 1 => "pidfs",
    /// A pidfd's own account of its process: its identifier, credentials
    /// and control group.
    PidfdInformation = 2 => "pidfd-information",
    /// A descriptor sent to the helper refused at its sender.
    DescriptorRefusal = 3 => "descriptor-refusal",
);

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

// The helper floor names the same kernel control as the peer attestation.
const _: () = {
    let helper = HelperProtection::DescriptorRefusal.name().as_bytes();
    let peer = PeerAttestation::DescriptorRefusal.name().as_bytes();
    assert!(helper.len() == peer.len());
    let mut index = 0;
    while index < helper.len() {
        assert!(helper[index] == peer[index]);
        index += 1;
    }
};

/// In the order of the Linux releases that introduced them.
impl Condition for PeerAttestation {
    type Set = PeerAttestations;
    configuration_names!(@condition PeerAttestation);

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum LandlockEnforcement {
    /// Every right and scope the ruleset requests: the kernel lacks no
    /// protection.
    #[cbor(n = 0)]
    FullyEnforced,
    /// The rights and scopes of the kernel's ABI; the rest are named by
    /// [`KernelEnforcement::unenforced`].
    #[cbor(n = 1)]
    PartiallyEnforced,
    /// None: the kernel has no Landlock.
    #[cbor(n = 2)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct KernelEnforcement {
    #[cbor(n = 0)]
    pub landlock: LandlockEnforcement,
    /// The protections the running kernel does not enforce.
    #[cbor(n = 1)]
    pub unenforced: SandboxProtections,
}

/// Each requires a seccomp table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Architecture {
    #[cbor(n = 0)]
    X86_64,
    #[cbor(n = 1)]
    Aarch64,
}

impl Architecture {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

/// A daemon's in-process sandbox, as the daemon applied it at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct SandboxEnforcement {
    /// The architecture whose system call table the filter was built from.
    #[cbor(n = 0)]
    pub architecture: Architecture,
    /// The capabilities the daemon declares.
    #[cbor(n = 1)]
    pub capabilities: super::DaemonCapabilities,
    #[cbor(n = 2)]
    pub kernel: KernelEnforcement,
    /// The configured floor (`[global.sandbox] require`) it was applied
    /// under.
    #[cbor(n = 3)]
    pub required: SandboxProtections,
    /// Number of distinct system calls its seccomp filter admits.
    #[cbor(n = 4)]
    pub allowed_calls: u16,
}

/// What a daemon runs confined by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Confinement {
    /// Landlock and seccomp, applied in-process before any other thread
    /// started, under its unit's hardening.
    #[cbor(n = 0)]
    Sandboxed(SandboxEnforcement),
    /// Its unit's hardening only: the daemon declares no in-process sandbox
    /// (sesame-daemon-launcher, whose work is on the session bus).
    #[cbor(n = 1)]
    UnitOnly,
    /// No in-process sandbox exists on this platform.
    #[cbor(n = 2)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum RingRefusal {
    #[cbor(n = 0)]
    Unsupported,
    #[cbor(n = 1)]
    Absent,
    #[cbor(n = 2)]
    Forbidden,
    #[cbor(n = 3)]
    Lacking,
}

impl RingRefusal {
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Unsupported => "this platform has no io_uring",
            Self::Absent => "io_uring_setup returned ENOSYS",
            Self::Forbidden => "io_uring is forbidden by host policy",
            Self::Lacking => "the kernel lacks required io_uring features",
        }
    }
}

/// The I/O a daemon's bus sessions run on: one `io_uring` ring per
/// connection task, or blocking reads and writes where the kernel refuses
/// rings (the bus's transport decides once per process).
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum TransportIo {
    #[cbor(n = 0)]
    Ring,
    #[cbor(n = 1)]
    Blocking {
        #[cbor(n = 0)]
        refusal: RingRefusal,
    },
}

/// The user namespace a daemon's process runs in (`user_namespaces(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum UserNamespace {
    /// The initial namespace, by the inode of `/proc/self/ns/user`: no
    /// unprivileged process holds a capability over the daemon.
    #[cbor(n = 0)]
    Initial,
    /// Another namespace, mapping `mapped` uids (`/proc/self/uid_map`):
    /// the one a per-user service manager makes for a unit with a mount
    /// or network namespace setting maps one, and its owner's processes
    /// hold every capability over the daemon.
    #[cbor(n = 1)]
    Private {
        #[cbor(n = 0)]
        mapped: u64,
    },
    /// The namespace is not read: the kernel or a security module refused
    /// the process `/proc/self/ns/user`, and its uid map is the initial
    /// namespace's or is refused too. The daemon logs the refusal and runs.
    #[cbor(n = 2)]
    Unread,
    /// The platform has no user namespaces.
    #[cbor(n = 3)]
    Unsupported,
}

/// What a daemon's process runs under beside its confinement, read before
/// its sandbox applies.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ProcessEnforcement {
    #[cbor(n = 0)]
    pub transport_io: TransportIo,
    #[cbor(n = 1)]
    pub user_namespace: UserNamespace,
    /// The home directory custody's user policy is bounded at, as the
    /// account database records it, in its exact spelling; `None`: custody
    /// judges every directory from `/`.
    #[cbor(n = 2)]
    pub custody_home: Option<super::exact::NativePath>,
    /// The unit protections that are not in effect in the process.
    #[cbor(n = 3)]
    pub unit_unenforced: UnitProtections,
    /// The process protections that are not in effect.
    #[cbor(n = 4)]
    pub process_unenforced: ProcessProtections,
    /// The helper protections that are not in effect for the process:
    /// every one for a process the user's service manager runs, and for a
    /// service the storage helper started, those the helper stated to it.
    #[cbor(n = 5)]
    pub helper_unenforced: HelperProtections,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Floor<P: Floored> {
    protections: P::Set,
    /// The layers that name a protection, in loading order. Stated by the
    /// loader, never read from a file.
    origins: Vec<std::path::PathBuf>,
}

impl<P: Floored> Default for Floor<P> {
    fn default() -> Self {
        Self::stated(P::Set::default())
    }
}

impl<P: Floored> Floor<P> {
    /// What one configuration layer states, before [`Self::raise`]
    /// attributes it to its layer and merges it into policy.
    #[must_use]
    pub fn stated(protections: P::Set) -> Self {
        Self {
            protections,
            origins: Vec::new(),
        }
    }

    /// The protections the floor names.
    #[must_use]
    pub fn protections(&self) -> P::Set {
        self.protections
    }

    /// The layers that set it, as the one phrase [`set_by`] returns.
    #[must_use]
    pub fn origin(&self) -> String {
        set_by(&self.origins)
    }

    /// Add what the layer at `path` states to the floor, and record the
    /// layer where it states any.
    pub fn raise(&mut self, path: &std::path::Path, stated: &Self) {
        self.protections = self.protections.union(stated.protections);
        if !stated.protections.is_empty() {
            self.origins.push(path.to_path_buf());
        }
    }

    /// The protections of the floor among `unenforced`: what runs without
    /// what the configuration requires. The one comparison of every floor
    /// of `[global.sandbox]`.
    #[must_use]
    pub fn below(&self, unenforced: P::Set) -> P::Set {
        self.protections.intersection(unenforced)
    }

    /// Hold what is not in effect to the floor: the one statement of
    /// every floor's failure.
    ///
    /// # Errors
    ///
    /// What `unenforced` holds of the floor, as labelled statements in
    /// this order: `Policy:` the key and the protections it includes that
    /// are not enforced, `Source:` the layers that set it, `Cause:`
    /// `measured`, and each protection as [`describe`] states it.
    /// `measured` is the fact the reporter read on this host, as a
    /// sentence: `Host runs Linux 6.8.12.` Empty where it read none.
    pub fn hold(&self, unenforced: P::Set, measured: &str) -> Result<(), String> {
        let below = self.below(unenforced);
        if below.is_empty() {
            return Ok(());
        }
        Err(unmet(
            &format!("[global.sandbox] {} includes {}", P::FLOOR, names(below)),
            &self.origin(),
            measured,
            &describe(below),
        ))
    }
}

/// The one statement of a floor's failure, as labelled statements in this
/// order: `Policy:` the key with what it states, `Source:` the layers that
/// state it, `Cause:` the measured fact where there is one, then `rest`.
/// `Policy: [global.audit] custody=require. Source: /etc/pds/policy.toml.`
/// `cause` and `rest` are whole sentences, or empty.
fn unmet(policy: &str, origin: &str, cause: &str, rest: &str) -> String {
    let cause = if cause.is_empty() {
        String::new()
    } else {
        format!("Cause: {cause}")
    };
    [
        format!("Policy: {policy}."),
        format!("Source: {origin}."),
        cause,
        rest.to_owned(),
    ]
    .into_iter()
    .filter(|statement| !statement.is_empty())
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
/// states, and the layers that state one above the default. The loader
/// raises it from every layer, so it only tightens. Every reader of the
/// floor holds this one object, as every reader of a set of protections
/// holds a [`Floor`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Minimum<L: Level> {
    level: L,
    /// The layers that state a level above the default, in loading order.
    /// Stated by the loader, never read from a file.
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

    /// The floor's failure for a host that `held` states, as labelled
    /// statements in this order: `Policy:` the floor's key and its level,
    /// `Source:` the layers that set it, `Cause:` `held`, and
    /// `Remediation:` the level's remedy.
    #[must_use]
    pub fn unmet(&self, held: &str) -> String {
        let remedy = self.level.remedy();
        let remediation = if remedy.is_empty() {
            String::new()
        } else {
            format!("Remediation: {remedy}")
        };
        unmet(
            &format!("{}={}", L::FLOOR, self.level),
            &self.origin(),
            held,
            &remediation,
        )
    }
}

/// The floor at `level` that no layer is recorded for: what one layer states
/// before it is raised into the configuration's.
impl<L: Level> From<L> for Minimum<L> {
    fn from(level: L) -> Self {
        Self {
            level,
            origins: Vec::new(),
        }
    }
}

impl ProcessEnforcement {
    /// The enforcement of `daemon`'s process as one line of space-separated
    /// `key=value` fields, each kind of protection as [`enforced`] states
    /// it: `io=ring user-namespace=initial custody-home=/home/alice
    /// unit-enforced=1/3 unit-not-enforced=system,home process-enforced=1/1
    /// helper-enforced=2/3 helper-not-enforced=listener-options`.
    ///
    /// The unit protections counted are those `daemon`'s service declares,
    /// [`Daemon::unit_protections`](super::Daemon::unit_protections): one
    /// it does not declare is no part of the line.
    #[must_use]
    pub fn fields(&self, daemon: super::Daemon) -> String {
        let io = match &self.transport_io {
            TransportIo::Ring => "ring",
            TransportIo::Blocking { .. } => "blocking",
        };
        let namespace = match self.user_namespace {
            UserNamespace::Initial => "initial".to_owned(),
            UserNamespace::Private { mapped } => format!("private:{mapped}"),
            UserNamespace::Unread => "unread".to_owned(),
            UserNamespace::Unsupported => "unsupported".to_owned(),
        };
        let home = self
            .custody_home
            .as_ref()
            .map_or_else(|| "unbounded".to_owned(), |home| home.display().to_string());
        format!(
            "io={io} user-namespace={namespace} custody-home={home} {} {} {}",
            enforced("unit", daemon.unit_protections(), self.unit_unenforced),
            enforced("process", ProcessProtections::ALL, self.process_unenforced),
            enforced("helper", HelperProtections::ALL, self.helper_unenforced)
        )
    }

    /// Which service manager runs the daemon, as the sentence a report
    /// states beside a unit or helper protection that is off: the measured
    /// cause. The system's runs it where the storage helper serves it.
    #[must_use]
    pub fn manager(&self) -> &'static str {
        if self.helper_unenforced.contains(HelperProtection::Serving) {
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
/// process's enforcement.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DaemonEnforcement {
    #[cbor(n = 0)]
    pub confinement: Confinement,
    #[cbor(n = 1)]
    pub process: ProcessEnforcement,
}

impl Confinement {
    /// The kind as a field, and for a sandbox what the kernel enforces of
    /// it, as [`enforced`] states it: `confinement=sandboxed
    /// landlock=fully-enforced kernel-enforced=9/9`,
    /// `confinement=unit-only`. What `sesame status` prints for each
    /// daemon.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Sandboxed(enforcement) => format!(
                "confinement={} landlock={} {}",
                self.kind(),
                enforcement.kernel.landlock,
                enforced(
                    "kernel",
                    SandboxProtections::ALL,
                    enforcement.kernel.unenforced
                )
            ),
            Self::UnitOnly | Self::Unsupported => format!("confinement={}", self.kind()),
        }
    }
}

/// The [`summary`](Confinement::summary), then for a sandbox the floor it
/// was applied under, how many system calls its filter admits, and its
/// capabilities. sesame-daemon-snippets on Linux 7.2: `confinement=sandboxed
/// landlock=fully-enforced kernel-enforced=9/9 floor=unset
/// seccomp-calls=53 capabilities=BusClient,ConfigRead,Notify`. The
/// architecture is the host's, which `platform.architecture` reports once.
impl std::fmt::Display for Confinement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.summary())?;
        if let Self::Sandboxed(enforcement) = self {
            let floor = if enforcement.required.is_empty() {
                "unset".to_owned()
            } else {
                names(enforcement.required)
            };
            write!(
                f,
                " floor={floor} seccomp-calls={} capabilities={}",
                enforcement.allowed_calls,
                enforcement
                    .capabilities
                    .names()
                    .collect::<Vec<_>>()
                    .join(",")
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::NativePath;
    use crate::v1::exact::test_seams::{refuses, vector, wire_cases};

    fn kernel(members: &[SandboxProtection]) -> SandboxProtections {
        SandboxProtections::of(members)
    }

    fn units(members: &[UnitProtection]) -> UnitProtections {
        UnitProtections::of(members)
    }

    fn helpers(members: &[HelperProtection]) -> HelperProtections {
        HelperProtections::of(members)
    }

    #[test]
    fn a_set_of_protections_is_the_integer_of_its_members_bits() {
        vector(&HelperProtections::ALL, &[0x07]);
        vector(&HelperProtections::EMPTY, &[0x00]);
        vector(
            &helpers(&[
                HelperProtection::DescriptorRefusal,
                HelperProtection::Serving,
                HelperProtection::Serving,
            ]),
            &[0x05],
        );
        // Nine kernel protections: bits 0 to 8.
        vector(&SandboxProtections::ALL, &[0x19, 0x01, 0xff]);
        vector(&ProcessProtections::ALL, &[0x01]);
        vector(&UnitProtections::ALL, &[0x0f]);
        vector(&PeerAttestations::ALL, &[0x0f]);
        // A bit no member has, and a list of members in a set's place.
        refuses::<HelperProtections>(&[0x08]);
        refuses::<SandboxProtections>(&[0x19, 0x02, 0x00]);
        refuses::<ProcessProtections>(&[0x02]);
        refuses::<HelperProtections>(&[0x83, 0x00, 0x01, 0x02]);
        // A repeat is a mistake where a set is declared member by member.
        assert_eq!(
            HelperProtections::new([HelperProtection::Serving; 2]),
            Err("repeated helper protection")
        );
        let serving = HelperProtections::from(HelperProtection::Serving);
        assert_eq!(serving.len(), 1);
        assert_eq!(HelperProtections::ALL.intersection(serving), serving);
        assert_eq!(serving.union(HelperProtections::EMPTY), serving);
        assert!(HelperProtections::EMPTY.is_empty());
    }

    #[test]
    fn configuration_names_are_separate_from_wire_variants() {
        for protection in SandboxProtection::ALL.iter().copied() {
            assert_eq!(
                SandboxProtection::named(protection.name()),
                Some(protection)
            );
            // The name as a text is no protection on the wire.
            let name = protection.name().as_bytes();
            let mut text = vec![0x60 | u8::try_from(name.len()).unwrap()];
            text.extend_from_slice(name);
            refuses::<SandboxProtection>(&text);
        }
        assert_eq!(SandboxProtection::named("sockets"), None);
    }

    #[test]
    fn a_confinement_is_its_number_and_a_sandbox_its_closed_record() {
        // [0, {0: 1, 1: 16, 2: {0: 1, 1: 256}, 3: 32, 4: 31}]: notify is
        // capability bit 4, udp protection bit 8 and scopes bit 5.
        wire_cases(&[
            (
                &[
                    0x82, 0x00, 0xa5, 0x00, 0x01, 0x01, 0x10, 0x02, 0xa2, 0x00, 0x01, 0x01, 0x19,
                    0x01, 0x00, 0x03, 0x18, 0x20, 0x04, 0x18, 0x1f,
                ][..],
                Confinement::Sandboxed(SandboxEnforcement {
                    architecture: Architecture::Aarch64,
                    capabilities: crate::v1::DaemonCapabilities::new([
                        crate::v1::DaemonCapability::Notify,
                    ])
                    .unwrap(),
                    kernel: KernelEnforcement {
                        landlock: LandlockEnforcement::PartiallyEnforced,
                        unenforced: kernel(&[SandboxProtection::Udp]),
                    },
                    required: kernel(&[SandboxProtection::Scopes]),
                    allowed_calls: 31,
                }),
            ),
            (&[0x01], Confinement::UnitOnly),
            (&[0x02], Confinement::Unsupported),
        ]);
        // A sandbox without its kernel report, and one with a sixth field.
        refuses::<Confinement>(&[
            0x82, 0x00, 0xa4, 0x00, 0x01, 0x01, 0x10, 0x03, 0x00, 0x04, 0x00,
        ]);
        refuses::<Confinement>(&[
            0x82, 0x00, 0xa6, 0x00, 0x01, 0x01, 0x10, 0x02, 0xa2, 0x00, 0x00, 0x01, 0x00, 0x03,
            0x00, 0x04, 0x00, 0x05, 0x00,
        ]);
    }

    #[test]
    fn a_process_report_keeps_its_home_as_bytes_or_omits_it() {
        let report = |custody_home| ProcessEnforcement {
            transport_io: TransportIo::Blocking {
                refusal: RingRefusal::Absent,
            },
            user_namespace: UserNamespace::Private { mapped: 1 },
            custody_home,
            unit_unenforced: UnitProtections::EMPTY,
            process_unenforced: ProcessProtections::ALL,
            helper_unenforced: HelperProtections::ALL,
        };
        // {0: [1, {0: 1}], 1: [1, {0: 1}], 2: h'/home/alice', 3: 0, 4: 1,
        //  5: 7}
        let io = [0x82, 0x01, 0xa1, 0x00, 0x01];
        let rest = [0x03, 0x00, 0x04, 0x01, 0x05, 0x07];
        vector(
            &report(Some(NativePath::new("/home/alice").unwrap())),
            &[
                &[0xa6, 0x00][..],
                &io,
                &[0x01],
                &io,
                b"\x02\x4b/home/alice",
                &rest,
            ]
            .concat(),
        );
        vector(
            &report(None),
            &[&[0xa5, 0x00][..], &io, &[0x01], &io, &rest].concat(),
        );
        vector(
            &DaemonEnforcement {
                confinement: Confinement::UnitOnly,
                process: report(None),
            },
            &[
                &[0xa2, 0x00, 0x01, 0x01, 0xa5, 0x00][..],
                &io,
                &[0x01],
                &io,
                &rest,
            ]
            .concat(),
        );
        // A home as a text, and an empty one.
        refuses::<ProcessEnforcement>(
            &[
                &[0xa6, 0x00][..],
                &io,
                &[0x01],
                &io,
                b"\x02\x6b/home/alice",
                &rest,
            ]
            .concat(),
        );
        refuses::<ProcessEnforcement>(
            &[&[0xa6, 0x00][..], &io, &[0x01], &io, &[0x02, 0x40], &rest].concat(),
        );
    }

    #[test]
    fn a_confinement_is_one_line_of_fields() {
        let enforcement = SandboxEnforcement {
            architecture: Architecture::Aarch64,
            capabilities: crate::v1::DaemonCapabilities::new([
                crate::v1::DaemonCapability::BusClient,
                crate::v1::DaemonCapability::ConfigRead,
            ])
            .unwrap(),
            kernel: KernelEnforcement {
                landlock: LandlockEnforcement::PartiallyEnforced,
                unenforced: kernel(&[SandboxProtection::PathnameSockets, SandboxProtection::Udp]),
            },
            required: SandboxProtections::EMPTY,
            allowed_calls: 3,
        };
        let partial = Confinement::Sandboxed(enforcement);
        assert_eq!(
            partial.summary(),
            "confinement=sandboxed landlock=partially-enforced kernel-enforced=7/9 \
             kernel-not-enforced=pathname-sockets,udp"
        );
        assert_eq!(
            partial.to_string(),
            "confinement=sandboxed landlock=partially-enforced kernel-enforced=7/9 \
             kernel-not-enforced=pathname-sockets,udp floor=unset seccomp-calls=3 \
             capabilities=BusClient,ConfigRead"
        );
        let whole = Confinement::Sandboxed(SandboxEnforcement {
            kernel: KernelEnforcement {
                landlock: LandlockEnforcement::FullyEnforced,
                unenforced: SandboxProtections::EMPTY,
            },
            required: kernel(&[SandboxProtection::Udp, SandboxProtection::Filesystem]),
            ..enforcement
        });
        assert_eq!(
            whole.to_string(),
            "confinement=sandboxed landlock=fully-enforced kernel-enforced=9/9 \
             floor=filesystem,udp seccomp-calls=3 capabilities=BusClient,ConfigRead"
        );
        assert_eq!(Confinement::UnitOnly.to_string(), "confinement=unit-only");
        assert_eq!(
            Confinement::Unsupported.summary(),
            "confinement=unsupported"
        );
    }

    /// A kind is stated by how many of the protections expected are
    /// enforced, and names the rest only where there is one. One that is
    /// not enforced and not expected is no part of it.
    #[test]
    fn a_kind_is_stated_by_its_count_enforced_and_what_is_not() {
        use UnitProtection::{Home, Network, SessionBus, System};
        assert_eq!(
            enforced("unit", units(&[System, Home]), UnitProtections::EMPTY),
            "unit-enforced=2/2"
        );
        assert_eq!(
            enforced(
                "unit",
                units(&[System, Home]),
                units(&[SessionBus, Network])
            ),
            "unit-enforced=2/2"
        );
        assert_eq!(
            enforced("unit", UnitProtections::ALL, units(&[Network, Home])),
            "unit-enforced=2/4 unit-not-enforced=home,network"
        );
        assert_eq!(
            enforced(
                "process",
                ProcessProtections::EMPTY,
                ProcessProtections::EMPTY
            ),
            "process-enforced=0/0"
        );
    }

    #[test]
    fn a_process_enforcement_is_one_line_of_fields() {
        let enforcement = ProcessEnforcement {
            transport_io: TransportIo::Blocking {
                refusal: RingRefusal::Absent,
            },
            user_namespace: UserNamespace::Private { mapped: 1 },
            custody_home: Some(NativePath::new("/home/alice").unwrap()),
            unit_unenforced: UnitProtections::EMPTY,
            process_unenforced: ProcessProtections::ALL,
            helper_unenforced: HelperProtections::ALL,
        };
        assert_eq!(
            enforcement.fields(crate::v1::Daemon::Secrets),
            "io=blocking user-namespace=private:1 custody-home=/home/alice unit-enforced=4/4 \
             process-enforced=0/1 process-not-enforced=untraceable helper-enforced=0/3 \
             helper-not-enforced=serving,listener-options,descriptor-refusal"
        );
        let enforcement = ProcessEnforcement {
            transport_io: TransportIo::Ring,
            user_namespace: UserNamespace::Initial,
            custody_home: None,
            unit_unenforced: units(&[UnitProtection::System, UnitProtection::Network]),
            process_unenforced: ProcessProtections::EMPTY,
            helper_unenforced: helpers(&[HelperProtection::ListenerOptions]),
        };
        // The secrets daemon declares a network namespace and the launcher
        // none: the same process counts it for the one alone.
        assert_eq!(
            enforcement.fields(crate::v1::Daemon::Secrets),
            "io=ring user-namespace=initial custody-home=unbounded unit-enforced=2/4 \
             unit-not-enforced=system,network process-enforced=1/1 helper-enforced=2/3 \
             helper-not-enforced=listener-options"
        );
        assert_eq!(
            enforcement.fields(crate::v1::Daemon::Launcher),
            "io=ring user-namespace=initial custody-home=unbounded unit-enforced=1/2 \
             unit-not-enforced=system process-enforced=1/1 helper-enforced=2/3 \
             helper-not-enforced=listener-options"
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
                for action in std::iter::once(member.remediation()).chain(member.mitigation()) {
                    assert!(action.ends_with('.'), "{action}");
                }
            }
            // A set reads its members in the kind's order, and its names
            // are read back as the set they were written from.
            let every: C::Set = C::ALL.iter().copied().collect();
            assert_eq!(every.members().collect::<Vec<_>>(), C::ALL);
            assert_eq!(every.len(), C::ALL.len());
            assert_eq!(named::<C>(&names(every)), Ok(every));
            assert_eq!(names(C::Set::default()), "none");
            for empty in ["none", ""] {
                assert_eq!(named::<C>(empty), Ok(C::Set::default()));
            }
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
        fn raised<P: Floored>(protections: P::Set) -> Floor<P> {
            let mut floor = Floor::default();
            floor.raise(std::path::Path::new("a"), &Floor::stated(protections));
            floor
        }
        let unit = raised::<UnitProtection>;
        assert_eq!(unit(units(&[System])).hold(units(&[Network]), ""), Ok(()));
        let unset = Floor::<UnitProtection>::default();
        assert_eq!(unset.hold(UnitProtections::ALL, ""), Ok(()));
        assert_eq!(unset.origin(), "default");
        // A layer that states none raises nothing and is no origin.
        let mut stated_none = unit(units(&[System]));
        stated_none.raise(std::path::Path::new("b"), &Floor::default());
        assert_eq!(stated_none, unit(units(&[System])));
        let floor = unit(units(&[Network, System, Network]));
        assert_eq!(floor.protections(), units(&[System, Network]));
        assert_eq!(floor.below(units(&[Network, Home])), units(&[Network]));
        let failure = floor.hold(units(&[System, Home, Network]), "").unwrap_err();
        assert_eq!(
            failure,
            "Policy: [global.sandbox] require_unit includes system,network. Source: a. system: \
             not enforced. Control: The root file system is read-only for the daemon. \
             Remediation: Run the daemon as a system service with ProtectSystem=strict. network: \
             not enforced. Control: The daemon has a network namespace with loopback only. \
             Remediation: Run the daemon as a system service with PrivateNetwork=yes."
        );
        // A condition whose action alone states what it needs has no
        // requirement sentence. The measured fact follows the source.
        assert_eq!(
            Floor::<ProcessProtection>::stated(ProcessProtections::ALL)
                .hold(
                    ProcessProtections::ALL,
                    "Daemon runs in a user namespace its user owns."
                )
                .unwrap_err(),
            "Policy: [global.sandbox] require_process includes untraceable. Source: default. \
             Cause: Daemon runs in a user namespace its user owns. untraceable: not enforced. \
             Control: The kernel blocks other processes of the user from attaching a debugger \
             to the daemon. Remediation: Run the daemon in the initial user namespace, or set \
             kernel.yama.ptrace_scope=3."
        );
        // A kernel protection a namespace covers states the cover as the
        // second way to the same result.
        let sockets = kernel(&[SandboxProtection::PathnameSockets]);
        assert_eq!(
            raised::<SandboxProtection>(sockets)
                .hold(sockets, "Host runs Linux 6.8.12.")
                .unwrap_err(),
            "Policy: [global.sandbox] require includes pathname-sockets. Source: a. Cause: Host \
             runs Linux 6.8.12. pathname-sockets: not enforced. Control: Landlock limits the \
             daemon to the Unix sockets its rules grant. Remediation: Run Linux 7.1 or later. \
             Mitigation: Run the daemon as a system service with InaccessiblePaths=%t/bus."
        );
        assert_eq!(
            SandboxProtection::Filesystem.remediation(),
            "Run Linux 5.13 or later."
        );
        assert_eq!(
            SandboxProtection::Filesystem.mitigation().as_deref(),
            Some(
                "Run the daemon as a system service with ProtectSystem=strict and \
                 ProtectHome=read-only."
            )
        );
        assert_eq!(
            SandboxProtection::Udp.remediation(),
            "Run Linux 7.2 or later."
        );
        assert_eq!(SandboxProtection::Udp.mitigation(), None);
        assert_eq!(
            raised::<HelperProtection>(HelperProtections::ALL)
                .hold(
                    helpers(&[
                        HelperProtection::ListenerOptions,
                        HelperProtection::DescriptorRefusal
                    ]),
                    ""
                )
                .unwrap_err(),
            "Policy: [global.sandbox] require_helper includes \
             listener-options,descriptor-refusal. Source: a. listener-options: not enforced. \
             Control: The service manager sets the peer identity options on the helper's socket. \
             Remediation: Run systemd 258 or later. descriptor-refusal: not enforced. Control: \
             The kernel blocks file descriptors sent to the helper's socket. Remediation: Run \
             Linux 6.16 or later."
        );
    }

    #[test]
    fn unit_and_process_names_are_scoped_to_their_condition_kind() {
        for unit in UnitProtection::ALL.iter().copied() {
            for process in ProcessProtection::ALL.iter().copied() {
                assert_eq!(UnitProtection::named(unit.name()), Some(unit));
                assert_eq!(ProcessProtection::named(process.name()), Some(process));
                assert_eq!(unit.to_string(), unit.name());
                assert_eq!(process.to_string(), process.name());
            }
        }
        assert_eq!(UnitProtection::named("bus"), None);
        // A protection of one kind is no name of another's.
        assert_eq!(UnitProtection::named("untraceable"), None);
        assert_eq!(ProcessProtection::named("home"), None);
        assert_eq!(describe(UnitProtections::EMPTY), "");
        assert_eq!(
            describe(PeerAttestations::from(PeerAttestation::Pidfs)),
            "pidfs: not enforced. Control: The kernel gives each pidfd an inode that names one \
             process. Remediation: Run Linux 6.9 or later."
        );
    }

    /// A process is below the floor by what the floor names among what is
    /// not in effect: a set, so each once and in the kind's own order
    /// however either was stated.
    #[test]
    fn a_process_is_below_the_floor_by_what_the_floor_names_and_it_lacks() {
        use SandboxProtection::{Filesystem, PathnameSockets, Scopes, Udp};
        use UnitProtection::{Home, Network, SessionBus, System};
        let below = |floor: &[UnitProtection], unenforced: &[UnitProtection]| {
            Floor::<UnitProtection>::stated(units(floor)).below(units(unenforced))
        };
        assert_eq!(below(&[], &[System, Network]), UnitProtections::EMPTY);
        assert_eq!(
            below(&[SessionBus], &[System, Network]),
            UnitProtections::EMPTY
        );
        assert_eq!(below(&[System, Home], &[]), UnitProtections::EMPTY);
        assert_eq!(
            below(&[Network, Home, System, Network], &[System, Network])
                .members()
                .collect::<Vec<_>>(),
            [System, Network]
        );
        let kernel_floor =
            Floor::<SandboxProtection>::stated(kernel(&[Udp, PathnameSockets, Filesystem]));
        assert_eq!(
            kernel_floor
                .below(kernel(&[Scopes, PathnameSockets, Udp]))
                .members()
                .collect::<Vec<_>>(),
            [PathnameSockets, Udp]
        );
        assert_eq!(
            Floor::<SandboxProtection>::stated(kernel(&[Filesystem])).below(kernel(&[Udp])),
            SandboxProtections::EMPTY
        );
        assert_eq!(
            Floor::<SandboxProtection>::default().below(SandboxProtections::ALL),
            SandboxProtections::EMPTY
        );
        assert_eq!(
            Floor::<ProcessProtection>::stated(ProcessProtections::ALL)
                .below(ProcessProtections::ALL),
            ProcessProtections::ALL
        );
    }
}
