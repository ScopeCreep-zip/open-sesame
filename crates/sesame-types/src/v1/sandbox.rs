//! The conditions a daemon runs under: the protections of its kernel
//! sandbox ([`SandboxProtection`]), of its service unit's namespaces
//! ([`UnitProtection`]) and of its process ([`ProcessProtection`]). Each
//! is read by its effect and reported, and the configuration can require
//! any of them (`[global.sandbox] require`, `require_unit`,
//! `require_process`). Each daemon's [`Confinement`], as it applied it,
//! and its [`ProcessPosture`] travel in its `DaemonStarted` announcement
//! and are reported by `sesame status`.

use serde::{Deserialize, Serialize};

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

impl SandboxProtection {
    /// Every protection, in the order of the Linux releases that
    /// introduced them.
    pub const ALL: [Self; 9] = [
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

    /// Its name in the configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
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
    #[must_use]
    pub const fn since_linux(self) -> &'static str {
        match self {
            Self::Filesystem => "5.13",
            Self::Reparenting => "5.19",
            Self::Truncation => "6.2",
            Self::Tcp => "6.7",
            Self::DeviceIoctl => "6.10",
            Self::Scopes => "6.12",
            Self::IoUringOperations => "7.0",
            Self::PathnameSockets => "7.1",
            Self::Udp => "7.2",
        }
    }

    /// What a sandboxed process can do on a kernel that does not enforce
    /// it.
    #[must_use]
    pub const fn unenforced(self) -> &'static str {
        match self {
            Self::Filesystem => "Landlock is absent: every file, socket, and port is open",
            Self::Reparenting => "files can be linked or renamed across directories",
            Self::Truncation => "files can be truncated",
            Self::Tcp => "TCP ports can be bound and connected",
            Self::DeviceIoctl => "device ioctl commands are unrestricted",
            Self::Scopes => "abstract Unix sockets and processes outside the sandbox are reachable",
            Self::IoUringOperations => {
                "an io_uring ring runs every operation, creating sockets of any family around \
                 the seccomp filter's AF_UNIX rule"
            }
            Self::PathnameSockets => {
                "every pathname Unix socket is reachable, the session D-Bus bus (systemd \
                 StartTransientUnit runs commands outside the sandbox) among them"
            }
            Self::Udp => "UDP ports can be bound, connected, and sent to",
        }
    }

    /// `protections` as one line: each one's name, consequence, and the
    /// Linux release that enforces it.
    #[must_use]
    pub fn describe(protections: &[Self]) -> String {
        protections
            .iter()
            .map(|p| {
                format!(
                    "{} ({}; Linux {})",
                    p.name(),
                    p.unenforced(),
                    p.since_linux()
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl std::fmt::Display for SandboxProtection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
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

impl UnitProtection {
    /// Every protection.
    pub const ALL: [Self; 4] = [Self::System, Self::Home, Self::SessionBus, Self::Network];

    /// Its name in the configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Home => "home",
            Self::SessionBus => "session-bus",
            Self::Network => "network",
        }
    }

    /// The unit setting that gives it (systemd.exec(5)).
    #[must_use]
    pub const fn directive(self) -> &'static str {
        match self {
            Self::System => "ProtectSystem=strict",
            Self::Home => "ProtectHome=read-only",
            Self::SessionBus => "InaccessiblePaths= on the session bus socket",
            Self::Network => "PrivateNetwork=yes",
        }
    }

    /// What the daemon's process can do where it is not in effect.
    #[must_use]
    pub const fn unenforced(self) -> &'static str {
        match self {
            Self::System => {
                "the file system is writable wherever the account may write and Landlock grants"
            }
            Self::Home => {
                "the home directory is writable wherever the account may write and Landlock \
                 grants"
            }
            Self::SessionBus => {
                "the session D-Bus socket is reachable wherever Landlock does not mediate \
                 pathname sockets (systemd StartTransientUnit runs commands outside the sandbox)"
            }
            Self::Network => "the host's network interfaces are in the daemon's namespace",
        }
    }

    /// `protections` as one line: each one's name, consequence, and the
    /// unit setting that gives it.
    #[must_use]
    pub fn describe(protections: &[Self]) -> String {
        protections
            .iter()
            .map(|p| format!("{} ({}; {})", p.name(), p.unenforced(), p.directive()))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl std::fmt::Display for UnitProtection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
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

impl ProcessProtection {
    /// Every protection.
    pub const ALL: [Self; 1] = [Self::Untraceable];

    /// Its name in the configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Untraceable => "untraceable",
        }
    }

    /// What another process of the user can do where it is not in effect.
    #[must_use]
    pub const fn unenforced(self) -> &'static str {
        match self {
            Self::Untraceable => {
                "any process of the user attaches to the daemon and reads its keys and the \
                 factors it is given, with no audit entry"
            }
        }
    }

    /// `protections` as one line: each one's name and consequence.
    #[must_use]
    pub fn describe(protections: &[Self]) -> String {
        protections
            .iter()
            .map(|p| format!("{} ({})", p.name(), p.unenforced()))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl std::fmt::Display for ProcessProtection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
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
}

/// The protections of `floor` among `unenforced`, each once, in the
/// protections' own order: what runs without what the configuration
/// requires. The one comparison of every floor of `[global.sandbox]`.
#[must_use]
pub fn below_floor<P: Copy + Ord>(floor: &[P], unenforced: &[P]) -> Vec<P> {
    let mut below: Vec<P> = floor
        .iter()
        .copied()
        .filter(|protection| unenforced.contains(protection))
        .collect();
    below.sort_unstable();
    below.dedup();
    below
}

/// Space-separated `key=value` fields: `io=ring namespace=initial
/// custody-home=/home/alice unit-unenforced=system,home
/// process-unenforced=none`.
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
            " unit-unenforced={} process-unenforced={}",
            names(&self.unit_unenforced),
            names(&self.process_unenforced)
        )
    }
}

/// `named` by name, comma-separated; `none` when empty.
fn names<P: std::fmt::Display>(named: &[P]) -> String {
    if named.is_empty() {
        "none".to_owned()
    } else {
        named
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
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
        for protection in SandboxProtection::ALL {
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
        };
        assert_eq!(
            posture.to_string(),
            "io=blocking namespace=private:1 custody-home=/home/alice unit-unenforced=none \
             process-unenforced=untraceable"
        );
        let posture = ProcessPosture {
            transport_io: TransportIo::Ring,
            user_namespace: UserNamespace::Initial,
            custody_home: None,
            unit_unenforced: vec![UnitProtection::System, UnitProtection::Network],
            process_unenforced: vec![],
        };
        assert_eq!(
            posture.to_string(),
            "io=ring namespace=initial custody-home=none \
             unit-unenforced=system,network process-unenforced=none"
        );
    }

    #[test]
    fn protections_are_in_abi_order() {
        let mut sorted = SandboxProtection::ALL;
        sorted.sort();
        assert_eq!(sorted, SandboxProtection::ALL);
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
        let mut sorted = UnitProtection::ALL;
        sorted.sort();
        assert_eq!(sorted, UnitProtection::ALL);
        for unit in UnitProtection::ALL {
            for process in ProcessProtection::ALL {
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
        let described = UnitProtection::describe(&[UnitProtection::System]);
        assert!(described.contains("ProtectSystem=strict"), "{described}");
        let described = ProcessProtection::describe(&ProcessProtection::ALL);
        assert!(described.starts_with("untraceable ("), "{described}");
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
        assert!(below_floor(&[], &SandboxProtection::ALL).is_empty());
        assert_eq!(
            below_floor(
                &[ProcessProtection::Untraceable],
                &[ProcessProtection::Untraceable]
            ),
            [ProcessProtection::Untraceable]
        );
    }
}
