//! Filesystem and syscall sandboxing via Landlock, `io_uring` restrictions
//! and seccomp-bpf.
//!
//! [`restrict_io_uring`] precedes transport selection. [`apply_sandbox`]
//! then applies Landlock before the final seccomp allowlist.
//!
//! Landlock: unprivileged filesystem, network, and IPC sandboxing. The
//! ruleset requests every access right and scope of Landlock ABI 10
//! (Linux 7.2) best-effort, as the kernel's Landlock documentation and the
//! landlock crate prescribe: the running kernel enforces the part it
//! supports, so a newer kernel tightens the sandbox with no change here
//! and an older one runs under its own subset. What the kernel does not
//! enforce is a `sesame_types::v1::SandboxProtection` reported by
//! [`kernel_gaps`], at startup and by `sesame status --doctor`; the
//! protections a configuration requires (`[global.sandbox] require`) are a
//! hard requirement, and a kernel lacking one is refused. Below ABI 9
//! (Linux 7.1) Landlock does not mediate `connect(2)` to pathname Unix
//! sockets: a sandboxed process reaches every such socket on the system,
//! the session D-Bus bus (and through it systemd's `StartTransientUnit`)
//! among them, where no mount namespace hides it
//! (`sesame_types::v1::UnitProtection::SessionBus`).
//! `io_uring`: a seccomp filter sees `io_uring_enter`, never the operations a
//! ring runs, and an operation creates a socket of any family through the
//! kernel's own path (`IORING_OP_SOCKET`, `io_uring/net.c` `io_socket`).
//! [`restrict_io_uring`] registers the task's restriction
//! ([`IoUringAllowance`], Linux 7.0), which the kernel copies onto every
//! ring the process creates afterwards; a kernel without it is the
//! protection `IoUringOperations` unenforced. A policy refusal of task
//! registration closes ring access before the transport probes it.
//! seccomp-bpf: syscall filtering via libseccomp (C library); sockets of
//! any family but `AF_UNIX` are refused. A refused call kills a daemon
//! ([`Violation::KillProcess`]); in a capability probe's child it is told
//! to the parent's [`Supervisor`], which names it ([`Violation::Notify`]).
//!
//! Libraries this crate loads with `dlopen(3)` (libwayland-client, desktop
//! builds) are loaded by the caller before [`apply_sandbox`]: a
//! confined process never resolves a library, so no grant names a library
//! directory.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus,
    PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus,
    Scope,
};
use rustix::io_uring::{IoringOp, IoringRegisterOp, IoringSqeFlags};
use sesame_types::v1::{
    Floor, KernelEnforcement, LandlockEnforcement, SandboxProtection, SandboxProtections, describe,
};

/// The Landlock ABI the ruleset is written against: every right and scope
/// it defines is requested. Raising it requests the next ABI's rights; the
/// `SandboxProtection` table then names them (a test checks that the table
/// covers every requested right).
const SANDBOX_ABI: ABI = ABI::V10;

/// The Landlock rights and scopes that make `protection`; `None` for the
/// protection that is not Landlock's (`IoUringOperations`).
fn landlock_rights(
    protection: SandboxProtection,
) -> Option<(BitFlags<AccessFs>, BitFlags<AccessNet>, BitFlags<Scope>)> {
    let none = (BitFlags::EMPTY, BitFlags::EMPTY, BitFlags::EMPTY);
    Some(match protection {
        SandboxProtection::Filesystem => (AccessFs::from_all(ABI::V1), none.1, none.2),
        SandboxProtection::Reparenting => (AccessFs::Refer.into(), none.1, none.2),
        SandboxProtection::Truncation => (AccessFs::Truncate.into(), none.1, none.2),
        SandboxProtection::Tcp => (none.0, AccessNet::from_all(ABI::V4), none.2),
        SandboxProtection::DeviceIoctl => (AccessFs::IoctlDev.into(), none.1, none.2),
        SandboxProtection::Scopes => (none.0, none.1, Scope::from_all(ABI::V6)),
        SandboxProtection::IoUringOperations => return None,
        SandboxProtection::PathnameSockets => (AccessFs::ResolveUnix.into(), none.1, none.2),
        SandboxProtection::Udp => (
            none.0,
            AccessNet::BindUdp | AccessNet::ConnectSendUdp,
            none.2,
        ),
    })
}

/// `ruleset` also handling `protection`'s Landlock rights under its
/// current compatibility level; `ruleset` as it is for a protection that
/// is not Landlock's.
fn handle(ruleset: Ruleset, protection: SandboxProtection) -> Result<Ruleset, RulesetError> {
    let Some((fs, net, scope)) = landlock_rights(protection) else {
        return Ok(ruleset);
    };
    let ruleset = if fs.is_empty() {
        ruleset
    } else {
        ruleset.handle_access(fs)?
    };
    let ruleset = if net.is_empty() {
        ruleset
    } else {
        ruleset.handle_access(net)?
    };
    if scope.is_empty() {
        Ok(ruleset)
    } else {
        ruleset.scope(scope)
    }
}

/// Whether the running kernel enforces `protection`: for a Landlock
/// protection, a ruleset handling its rights as a hard requirement can be
/// built; for `IoUringOperations`, the kernel takes a task's `io_uring`
/// restriction ([`io_uring_restrictable`]). Restricts nothing.
fn enforced(protection: SandboxProtection) -> bool {
    match protection {
        SandboxProtection::IoUringOperations => io_uring_restrictable(),
        _ => handle(
            Ruleset::default().set_compatibility(CompatLevel::HardRequirement),
            protection,
        )
        .is_ok(),
    }
}

/// The protections the running kernel does not enforce: none on Linux 7.2
/// or later, every Landlock protection without Landlock. Restricts nothing.
#[must_use]
pub fn kernel_gaps() -> SandboxProtections {
    SandboxProtections::ALL
        .members()
        .filter(|protection| !enforced(*protection))
        .collect()
}

/// The release of the running kernel, from `uname(2)`, as the sentence a
/// report states beside what the kernel lacks: `Host runs Linux 6.8.12.`
/// The measured cause of every [`kernel_gaps`] member.
#[must_use]
pub fn running_kernel() -> String {
    format!(
        "Host runs Linux {}.",
        rustix::system::uname().release().to_string_lossy()
    )
}

/// The enforcement [`apply_landlock`] reports on a kernel with `gaps`,
/// which the gaps that are not Landlock's do not change.
#[must_use]
pub fn landlock_enforcement(gaps: SandboxProtections) -> LandlockEnforcement {
    if !gaps.members().any(|gap| landlock_rights(gap).is_some()) {
        LandlockEnforcement::FullyEnforced
    } else if gaps.contains(SandboxProtection::Filesystem) {
        LandlockEnforcement::NotEnforced
    } else {
        LandlockEnforcement::PartiallyEnforced
    }
}

/// Filesystem access rights for Landlock rules.
#[derive(Debug, Clone, Copy)]
pub enum FsAccess {
    ReadOnly,
    /// `ReadOnly` plus `ioctl(2)` on the character and block devices
    /// beneath: Landlock decides device ioctls (`IoctlDev`, ABI 5) when the
    /// device is opened, and `ReadOnly` excludes them, so a device read
    /// through its ioctls (evdev's `EVIOCG*` metadata queries) needs this.
    ReadDevice,
    ReadWrite,
    /// Read-write for non-directory paths (sockets, regular files).
    /// Excludes directory-only flags (`ReadDir`, `MakeDir`, etc.) that would
    /// cause landlock to report `PartiallyEnforced` on non-directory fds.
    ReadWriteFile,
    Execute,
}

/// A single Landlock filesystem rule: path + access rights.
#[derive(Debug, Clone)]
pub struct LandlockRule {
    pub path: std::path::PathBuf,
    pub access: FsAccess,
}

/// Apply the Landlock sandbox with `rules` to the calling thread and the
/// threads it starts afterwards: every protection of `required` as a hard
/// requirement, and every other right and scope of Landlock ABI 10 that the
/// kernel supports. Returns what the kernel enforces: the enforcement
/// `landlock_restrict_self(2)` reported, and the protections the kernel
/// lacks ([`kernel_gaps`]).
///
/// Where the kernel enforces the scopes, the sandboxed process can neither
/// connect to an abstract-namespace Unix socket nor signal a process
/// created outside its domain; where it enforces `ResolveUnix`, it reaches
/// only the pathname sockets granted by a rule (`NOTIFY_SOCKET` of the user
/// service manager is `$XDG_RUNTIME_DIR/systemd/notify`). The status is
/// logged with the kernel's ABI and, below full enforcement, what is not
/// enforced.
///
/// Sets `PR_SET_NO_NEW_PRIVS` before `landlock_restrict_self()`. Once
/// applied, the thread cannot gain additional access.
///
/// # Errors
///
/// When the kernel does not enforce a protection of `required`, with the
/// line `Floor::hold` returns, before anything is restricted. When the
/// ruleset cannot be built or applied: a rule's path cannot be opened or
/// inspected, or a Landlock system call fails. A kernel's other missing
/// rights are not an error.
pub fn apply_landlock(
    rules: &[LandlockRule],
    required: &Floor<SandboxProtection>,
) -> sesame_types::v1::Result<KernelEnforcement> {
    let abi = SANDBOX_ABI;
    let gaps = kernel_gaps();
    required
        .hold(gaps, &running_kernel())
        .map_err(sesame_types::v1::Error::Platform)?;
    let landlock_error = |what: &str, e: RulesetError| {
        sesame_types::v1::Error::Platform(format!("landlock {what} failed: {e}"))
    };
    // The floor as a hard requirement, then everything else best-effort:
    // the landlock crate's pattern for a minimum with opportunistic
    // additions (`Compatible::set_compatibility`).
    let mut ruleset = required
        .protections()
        .members()
        .try_fold(
            Ruleset::default().set_compatibility(CompatLevel::HardRequirement),
            handle,
        )
        .map(|r| r.set_compatibility(CompatLevel::BestEffort))
        .and_then(|r| r.handle_access(AccessFs::from_all(abi)))
        .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
        .and_then(|r| r.scope(Scope::from_all(abi)))
        .and_then(Ruleset::create)
        .map_err(|e| landlock_error("ruleset", e))?;

    // File-only access flags: the landlock crate stats each PathBeneath fd and
    // returns PartiallyEnforced if directory-only flags (ReadDir, MakeDir, etc.)
    // are applied to non-directory inodes. We must strip them ourselves.
    let access_file: landlock::BitFlags<AccessFs> = AccessFs::from_file(abi);

    for rule in rules {
        let mut access = match rule.access {
            FsAccess::ReadOnly => AccessFs::from_read(abi),
            FsAccess::ReadDevice => AccessFs::from_read(abi) | AccessFs::IoctlDev,
            FsAccess::ReadWrite => AccessFs::from_all(abi),
            FsAccess::ReadWriteFile => AccessFs::from_file(abi),
            FsAccess::Execute => AccessFs::Execute.into(),
        };
        // Skip rules for paths that don't exist yet (e.g., vaults directory
        // before `sesame init` creates it). Landlock denies access to any path
        // not in the ruleset, so omitting a missing path is strictly more
        // restrictive than granting it — not a security degradation. A path
        // whose existence cannot be determined is an error, not absent.
        let exists = rule.path.try_exists().map_err(|e| {
            sesame_types::v1::Error::Platform(format!(
                "landlock: cannot check {}: {e}",
                rule.path.display()
            ))
        })?;
        if !exists {
            tracing::info!(
                path = %rule.path.display(),
                "landlock: skipping rule for non-existent path"
            );
            continue;
        }
        let path_fd = PathFd::new(&rule.path).map_err(|e| {
            sesame_types::v1::Error::Platform(format!(
                "landlock PathFd::new({}) failed: {e}",
                rule.path.display()
            ))
        })?;
        // fstat the already-open fd to avoid TOCTOU vs the crate's internal stat.
        // Strip directory-only flags on non-directory inodes to prevent the crate's
        // PathBeneath::try_compat_inner from returning PartiallyEnforced.
        let stat = rustix::fs::fstat(&path_fd).map_err(|e| {
            sesame_types::v1::Error::Platform(format!(
                "landlock fstat({}) failed: {e}",
                rule.path.display()
            ))
        })?;
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Directory {
            access &= access_file;
        }
        ruleset = ruleset
            .add_rule(PathBeneath::new(path_fd, access))
            .map_err(|e| landlock_error(&format!("add_rule({})", rule.path.display()), e))?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| landlock_error("restrict_self", e))?;
    Ok(KernelEnforcement {
        landlock: reported_enforcement(&status, gaps),
        unenforced: gaps,
    })
}

/// The `io_uring` operations, registrations and submission flags every ring
/// a confined process creates may use (`IORING_RESTRICTION_*`,
/// `include/uapi/linux/io_uring.h`), in rustix's types, whose
/// `io_uring_restriction` is checked against the kernel's layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoUringAllowance {
    pub operations: &'static [IoringOp],
    pub registrations: &'static [IoringRegisterOp],
    pub flags: IoringSqeFlags,
}

impl IoUringAllowance {
    /// No operation and no registration: every ring of the process refuses
    /// everything (a restriction of no entries restricts both,
    /// `io_uring/register.c` `io_parse_restrictions`).
    pub const NONE: Self = Self {
        operations: &[],
        registrations: &[],
        flags: IoringSqeFlags::empty(),
    };
}

/// `struct io_uring_task_restriction`'s fixed part
/// (`include/uapi/linux/io_uring.h`, Linux 7.0), which no binding in this
/// graph carries: `flags`, `nr_res`, `resv[3]`, followed by `nr_res`
/// `io_uring_restriction` entries.
#[repr(C)]
#[derive(Clone, Copy)]
struct TaskRestriction {
    flags: u16,
    nr_res: u16,
    resv: [u32; 3],
}

/// One 16-byte unit of the registration's argument: the header, then each
/// entry, laid out as the kernel's flexible array has them.
#[repr(C)]
#[derive(Clone, Copy)]
union TaskRestrictionSlot {
    header: TaskRestriction,
    entry: rustix::io_uring::io_uring_restriction,
}

const _: () = assert!(
    size_of::<TaskRestriction>() == 16
        && size_of::<rustix::io_uring::io_uring_restriction>() == 16
        && size_of::<TaskRestrictionSlot>() == 16,
    "the kernel's entries follow its 16-byte header"
);

/// What the kernel answered a task's `io_uring` restriction with.
enum TaskRestricted {
    Registered,
    /// Linux before 7.0: no ring-less registration of restrictions
    /// (`EINVAL` from 6.13, `EBADF` before it).
    Unsupported,
    /// No `io_uring` in this kernel: no ring can be created to restrict.
    NoIoUring,
}

/// `io_uring_register(-1, IORING_REGISTER_RESTRICTIONS, argument, 1)`,
/// classified.
///
/// # Errors
///
/// The kernel's other refusals.
fn register_task_restriction(
    argument: *const TaskRestrictionSlot,
) -> rustix::io::Result<TaskRestricted> {
    let opcode = IoringRegisterOp::RegisterRestrictions as libc::c_uint;
    // SAFETY: the kernel reads the header and `nr_res` entries at
    // `argument`, which the caller keeps alive for the call, or faults on
    // a null pointer without reading.
    #[expect(
        unsafe_code,
        reason = "a ring-less io_uring registration has no safe binding"
    )]
    let answered =
        unsafe { libc::syscall(libc::SYS_io_uring_register, -1_i32, opcode, argument, 1_u32) };
    if answered == 0 {
        return Ok(TaskRestricted::Registered);
    }
    match rustix::io::Errno::from_io_error(&std::io::Error::last_os_error()) {
        Some(rustix::io::Errno::INVAL | rustix::io::Errno::BADF) => Ok(TaskRestricted::Unsupported),
        Some(rustix::io::Errno::NOSYS) => Ok(TaskRestricted::NoIoUring),
        Some(errno) => Err(errno),
        None => Err(rustix::io::Errno::IO),
    }
}

/// Whether this kernel takes a task's `io_uring` restriction, or has no
/// `io_uring` to restrict: asked with no restriction, which a kernel that
/// takes one refuses having read nothing (`io_uring/register.c`
/// `io_register_restrictions_task`: `EPERM` when the task holds one
/// already, `EACCES` without `no_new_privs`, else `EFAULT` copying the
/// null header). Any other answer is not taken for one. Restricts nothing.
fn io_uring_restrictable() -> bool {
    use rustix::io::Errno;
    match register_task_restriction(std::ptr::null()) {
        Ok(TaskRestricted::Registered | TaskRestricted::NoIoUring)
        | Err(Errno::PERM | Errno::ACCESS | Errno::FAULT) => true,
        Ok(TaskRestricted::Unsupported) | Err(_) => false,
    }
}

/// The policy in force before the transport's first setup probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingPolicy {
    Restricted,
    Disabled,
    Unsupported,
}

/// Restrict every `io_uring` ring this process creates from now on to
/// `allowance`: the restriction is registered for the calling task, which
/// the kernel copies to each thread it starts and onto each ring created
/// (`io_uring/tctx.c` `__io_uring_fork`, `io_uring/io_uring.c`
/// `io_uring_create`), and which cannot be replaced (`EPERM`). Sets
/// `no_new_privs`, which the kernel requires of an unprivileged task. Call
/// it while the calling thread is the process's only thread.
///
/// A policy refusal closes all three ring calls before the transport
/// chooses its backend. Older kernels report the missing restriction to
/// the configured floor through [`kernel_gaps`].
///
/// # Errors
///
/// `sesame_types::v1::Error::Platform` when `allowance` names operations
/// but no registration (the kernel would leave registrations
/// unrestricted), `no_new_privs` cannot be set, registration fails for
/// another reason or ring access cannot be closed.
pub fn restrict_io_uring(allowance: &IoUringAllowance) -> sesame_types::v1::Result<RingPolicy> {
    use rustix::io_uring::{
        IoringRestrictionOp, io_uring_restriction, register_or_sqe_op_or_sqe_flags_union as Union,
    };

    let platform =
        |what: String| sesame_types::v1::Error::Platform(format!("io_uring restriction: {what}"));
    if allowance.registrations.is_empty() && !allowance.operations.is_empty() {
        return Err(platform(
            "an allowance naming operations names a registration too, or registrations are left unrestricted"
                .to_owned(),
        ));
    }
    let entry = |opcode, union| {
        let mut restriction = io_uring_restriction::default();
        restriction.opcode = opcode;
        restriction.register_or_sqe_op_or_sqe_flags = union;
        TaskRestrictionSlot { entry: restriction }
    };
    let mut entries: Vec<TaskRestrictionSlot> = Vec::new();
    if *allowance != IoUringAllowance::NONE {
        entries.extend(
            allowance
                .operations
                .iter()
                .map(|&sqe_op| entry(IoringRestrictionOp::SqeOp, Union { sqe_op })),
        );
        entries.extend(
            allowance
                .registrations
                .iter()
                .map(|&register_op| entry(IoringRestrictionOp::RegisterOp, Union { register_op })),
        );
        entries.push(entry(
            IoringRestrictionOp::SqeFlagsAllowed,
            Union {
                sqe_flags: allowance.flags,
            },
        ));
    }
    let nr_res = u16::try_from(entries.len()).map_err(|_| {
        platform(format!(
            "{} entries exceed the kernel's count",
            entries.len()
        ))
    })?;
    let mut argument = Vec::with_capacity(entries.len() + 1);
    argument.push(TaskRestrictionSlot {
        header: TaskRestriction {
            flags: 0,
            nr_res,
            resv: [0; 3],
        },
    });
    argument.extend(entries);

    rustix::thread::set_no_new_privs(true)
        .map_err(|errno| platform(format!("no_new_privs: {errno}")))?;
    match register_task_restriction(argument.as_ptr()) {
        Ok(TaskRestricted::Registered) => {
            tracing::info!(
                operations = ?allowance.operations,
                registrations = ?allowance.registrations,
                "io_uring: restriction registered"
            );
            Ok(RingPolicy::Restricted)
        }
        refusal @ (Ok(TaskRestricted::NoIoUring)
        | Err(rustix::io::Errno::PERM | rustix::io::Errno::ACCESS)) => {
            // A container can allow setup but deny task registration. A
            // permanent errno filter makes Rekindle's first setup probe
            // select blocking I/O and also covers inherited descriptors.
            use libseccomp::{ScmpAction, ScmpFilterContext, ScmpSyscall};
            let errno = refusal.map_or_else(rustix::io::Errno::raw_os_error, |_| libc::ENOSYS);
            let failed = |e| platform(format!("cannot disable rings: {e}"));
            let mut filter = ScmpFilterContext::new(ScmpAction::Allow).map_err(failed)?;
            filter.set_ctl_tsync(true).map_err(failed)?;
            for name in RING_CALLS {
                let syscall = ScmpSyscall::from_name(name).map_err(failed)?;
                filter
                    .add_rule(ScmpAction::Errno(errno), syscall)
                    .map_err(failed)?;
            }
            filter.load().map_err(failed)?;
            tracing::warn!(
                errno,
                "io_uring: task registration unavailable, ring calls disabled"
            );
            Ok(RingPolicy::Disabled)
        }
        Ok(TaskRestricted::Unsupported) => Ok(RingPolicy::Unsupported),
        Err(errno) => Err(platform(format!("refused: {errno}"))),
    }
}

/// The enforcement `landlock_restrict_self(2)` reported in `status`,
/// logged with the kernel's Landlock ABI and, below full enforcement,
/// what the kernel lacks (`gaps`).
fn reported_enforcement(
    status: &landlock::RestrictionStatus,
    gaps: SandboxProtections,
) -> LandlockEnforcement {
    let kernel_abi = match status.landlock {
        LandlockStatus::Available {
            kernel_abi: Some(newer),
            ..
        } => newer.to_string(),
        LandlockStatus::Available { effective_abi, .. } => effective_abi.to_string(),
        LandlockStatus::NotEnabled => "not enabled at boot".to_owned(),
        LandlockStatus::NotImplemented => "not built into the kernel".to_owned(),
    };
    match status.ruleset {
        RulesetStatus::FullyEnforced => {
            tracing::info!(%kernel_abi, "landlock: fully enforced");
            LandlockEnforcement::FullyEnforced
        }
        RulesetStatus::PartiallyEnforced => {
            tracing::warn!(
                %kernel_abi,
                kernel = %running_kernel(),
                unenforced = %sesame_types::v1::names(gaps),
                detail = %describe(gaps),
                "landlock: partially enforced"
            );
            LandlockEnforcement::PartiallyEnforced
        }
        RulesetStatus::NotEnforced => {
            tracing::warn!(
                %kernel_abi,
                kernel = %running_kernel(),
                unenforced = %sesame_types::v1::names(gaps),
                detail = %describe(gaps),
                "landlock: not enforced"
            );
            LandlockEnforcement::NotEnforced
        }
    }
}

/// What the seccomp filter does with a call outside its allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// The process is killed (`SECCOMP_RET_KILL_PROCESS`): every daemon.
    KillProcess,
    /// The calling thread waits while the filter's listener is told the
    /// call (`SECCOMP_RET_USER_NOTIF`, Linux 5.7 with `TSYNC`): a
    /// capability probe's child, whose parent names each refused call and
    /// ends the child ([`Supervisor`]). The allowlist is the same; only
    /// what a refusal yields differs. The filter starts with the
    /// [`START_GATE`] call.
    Notify,
}

/// The call a [`Violation::Notify`] filter's process makes as soon as the
/// filter is loaded: in no allowlist, so it is refused, and the thread
/// waits until the [`Supervisor`] holds the listener and lets the call
/// continue (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`). Nothing the process does
/// after it runs unwatched, and a call refused before it is the harness's
/// own, never the work's ([`Refused::during_work`]).
pub const START_GATE: &str = "getppid";

/// Predefined seccomp-bpf profile for a daemon.
///
/// Each daemon declares its required syscall set. The profile is translated
/// to a seccomp filter that refuses every other call as `violation` says.
/// `socket` and `socketpair` are admitted only for `AF_UNIX`: every socket
/// a daemon opens is Unix-domain (the bus, Wayland, SSH agents, D-Bus,
/// systemd notification), so no daemon reaches the network.
#[derive(Debug, Clone)]
pub struct SeccompProfile {
    pub daemon_name: String,
    pub allowed_syscalls: Vec<String>,
    pub violation: Violation,
}

/// The number of system call `name` on the running architecture.
///
/// libseccomp resolves a name the architecture's table lacks (`access` on
/// aarch64) to a negative pseudo-number, for which a filter rule matches
/// nothing; that is refused here, as is a name no architecture has.
///
/// # Errors
///
/// `sesame_types::v1::Error::Platform` naming `name` when it is not a system call
/// of this architecture.
pub fn native_syscall(name: &str) -> sesame_types::v1::Result<i32> {
    let syscall = libseccomp::ScmpSyscall::from_name(name).map_err(|e| {
        sesame_types::v1::Error::Platform(format!("seccomp: unknown system call '{name}': {e}"))
    })?;
    let number = syscall.as_raw_syscall();
    if number < 0 {
        return Err(sesame_types::v1::Error::Platform(format!(
            "seccomp: '{name}' is not a system call of {} (libseccomp pseudo-number {number})",
            std::env::consts::ARCH
        )));
    }
    Ok(number)
}

/// Apply a seccomp-bpf syscall filter to every thread of the process.
///
/// Must be called AFTER `apply_landlock()` — landlock setup requires
/// syscalls that seccomp would block.
///
/// Every allowed name is a system call of the running architecture
/// ([`native_syscall`]) and appears once: an allowlist written for another
/// architecture, or one that repeats a call, is refused before anything is
/// loaded.
///
/// Under [`Violation::KillProcess`] a syscall outside the allow-list kills
/// the whole process (`SECCOMP_RET_KILL_PROCESS`). Killing only the
/// offending thread would leave the daemon running without it, and
/// returning an error (`Errno`, `Log`) would let a compromised process probe
/// the allow-list. No signal handler runs; the kernel records the kill with
/// the syscall number in the audit log (`type=SECCOMP`) when `kill_process`
/// is listed in `/proc/sys/kernel/seccomp/actions_logged`. Under
/// [`Violation::Notify`] the calling thread waits for the filter's
/// listener, which libseccomp keeps open for the life of the process
/// (`state.notify_fd`, src/system.c) and the parent takes
/// ([`Supervisor::attach`]); the first call after the load is
/// [`START_GATE`], which returns once the parent holds the listener. A
/// call made through another architecture's ABI kills the process under
/// either.
///
/// The filter is synchronized onto every existing thread (`TSYNC`): threads
/// started before this call (the async runtime's workers and blocking pool)
/// are filtered too, and a thread that cannot be synchronized fails the
/// load.
///
/// # Errors
///
/// `sesame_types::v1::Error::Platform` when a name is not a system call of this
/// architecture, a name repeats, a [`Violation::Notify`] allowlist admits
/// [`START_GATE`], or the filter cannot be built or loaded; the daemon must
/// not start unfiltered.
pub fn apply_seccomp(profile: &SeccompProfile) -> sesame_types::v1::Result<()> {
    use libseccomp::{ScmpAction, ScmpFilterContext, ScmpSyscall, scmp_cmp};

    /// The calls that create sockets, admitted for `AF_UNIX` (argument 0)
    /// only.
    const SOCKET_CALLS: [&str; 2] = ["socket", "socketpair"];

    let mut seen = std::collections::BTreeSet::new();
    for name in &profile.allowed_syscalls {
        native_syscall(name)?;
        if !seen.insert(name.as_str()) {
            return Err(sesame_types::v1::Error::Platform(format!(
                "seccomp: '{name}' is listed twice in the {} allowlist",
                profile.daemon_name
            )));
        }
    }
    if profile.violation == Violation::Notify && seen.contains(START_GATE) {
        return Err(sesame_types::v1::Error::Platform(format!(
            "seccomp: the {} allowlist admits the start gate '{START_GATE}', which a notifying \
             filter must refuse",
            profile.daemon_name
        )));
    }

    let unix_only = [scmp_cmp!($arg0 == u64::from(rustix::net::AddressFamily::UNIX.as_raw()))];

    let filter_error = |what: &str, e: libseccomp::error::SeccompError| {
        sesame_types::v1::Error::Platform(format!("seccomp {what} failed: {e}"))
    };
    let refusal = match profile.violation {
        Violation::KillProcess => ScmpAction::KillProcess,
        Violation::Notify => ScmpAction::Notify,
    };
    let mut filter = ScmpFilterContext::new(refusal).map_err(|e| filter_error("init", e))?;
    filter
        .set_act_badarch(ScmpAction::KillProcess)
        .map_err(|e| filter_error("bad-architecture action", e))?;
    filter
        .set_ctl_tsync(true)
        .map_err(|e| filter_error("thread synchronization", e))?;

    for syscall_name in &profile.allowed_syscalls {
        let syscall = ScmpSyscall::from_name(syscall_name).map_err(|e| {
            sesame_types::v1::Error::Platform(format!(
                "seccomp unknown syscall '{syscall_name}': {e}"
            ))
        })?;
        let conditions: &[_] = if SOCKET_CALLS.contains(&syscall_name.as_str()) {
            &unix_only
        } else {
            &[]
        };
        filter
            .add_rule_conditional(ScmpAction::Allow, syscall, conditions)
            .map_err(|e| {
                sesame_types::v1::Error::Platform(format!(
                    "seccomp add_rule({syscall_name}) failed: {e}"
                ))
            })?;
    }

    filter.load().map_err(|e| filter_error("load", e))?;
    if profile.violation == Violation::Notify {
        // The start gate: waits until the supervisor holds the listener.
        let _parent = rustix::process::getppid();
    }

    tracing::info!(
        daemon = %profile.daemon_name,
        allowed_count = profile.allowed_syscalls.len(),
        violation = ?profile.violation,
        "seccomp: filter loaded on every thread"
    );

    Ok(())
}

/// How a filter listener's descriptor reads in `/proc/<pid>/fd`: the
/// anonymous inode the kernel names "seccomp notify" (kernel/seccomp.c,
/// `init_listener`).
const LISTENER_LINK: &str = "anon_inode:seccomp notify";

/// A call a probe child's filter refused ([`Violation::Notify`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The system call, by its name on this architecture (its number when
    /// libseccomp has no name for it).
    pub call: String,
    /// The thread that made it, and the thread's name (`comm`).
    pub thread: u32,
    pub thread_name: String,
    /// Where it was made: the calling instruction, then the return-address
    /// candidates on the thread's stack, nearest first (a stack scan, not
    /// an unwind); why it could not be read otherwise.
    pub trace: Result<Vec<Frame>, String>,
    /// Whether it was made after the [`START_GATE`] returned, by the work;
    /// `false` for a call the harness made between the filter's load and
    /// the gate.
    pub during_work: bool,
}

/// One address of a [`Refused`] call's trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub address: u64,
    /// The executable file mapping it falls in, and its offset from the
    /// file's load bias.
    pub location: Option<(String, u64)>,
    /// Its function and source line, once [`Refused::symbolize`] looked it
    /// up.
    pub symbol: Option<String>,
}

impl Refused {
    /// Look up each frame's function and source line with binutils'
    /// `addr2line`, where it is installed. It reads each file's debug
    /// information, seconds for a debug test binary: a caller symbolizes
    /// only the refusals it shows.
    pub fn symbolize(&mut self) {
        if let Ok(frames) = &mut self.trace {
            symbolize(frames);
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (thread {} {}{})",
            self.call,
            self.thread,
            self.thread_name,
            if self.during_work {
                ""
            } else {
                ", before the work started"
            }
        )?;
        let frames = match &self.trace {
            Ok(frames) => frames,
            Err(why) => return write!(f, "\n      <{why}>"),
        };
        for (i, frame) in frames.iter().enumerate() {
            let role = if i == 0 { "pc" } else { "ret?" };
            match &frame.location {
                Some((file, offset)) => write!(f, "\n      {role} {file}+{offset:#x}")?,
                None => write!(f, "\n      {role} {:#x}", frame.address)?,
            }
            if let Some(symbol) = &frame.symbol {
                write!(f, " {symbol}")?;
            }
        }
        Ok(())
    }
}

/// One executable mapping of a process (`/proc/<pid>/maps`).
#[derive(Debug)]
struct Mapping {
    start: u64,
    end: u64,
    /// The file's load bias: the start of its mapping at file offset 0.
    bias: u64,
    path: String,
}

/// The stack bytes a trace scans above the stack pointer.
const STACK_SCAN: usize = 64 << 10;
/// The return-address candidates a trace keeps.
const TRACE_FRAMES: usize = 48;

/// Where thread `tid`, waiting in a refused call at `pc`, made it: `pc`,
/// then every word of the stack above its stack pointer
/// (`<proc_root>/<tid>/syscall`, read through `<proc_root>/<tid>/mem`)
/// that falls in an executable file mapping (`<proc_root>/<tid>/maps`),
/// nearest first. This is a stack scan, not an unwind: a word that points
/// into code is a return-address candidate. Each is located in its file
/// from the file's load bias; nothing is symbolized here
/// ([`Refused::symbolize`]). A step that cannot be read is the error.
fn trace(proc_root: &Path, tid: u32, pc: u64) -> Result<Vec<Frame>, String> {
    let task = proc_root.join(tid.to_string());
    let maps = std::fs::read_to_string(task.join("maps"))
        .map(|maps| executable_mappings(&maps))
        .map_err(|e| format!("maps unreadable: {e}"))?;
    let stack = stack_pointer(&task)
        .and_then(|sp| read_stack(&task, sp))
        .map_err(|e| format!("stack unreadable: {e}"))?;
    let (words, _) = stack.as_chunks::<8>();
    let mapping = |address: u64| maps.iter().find(|m| (m.start..m.end).contains(&address));
    Ok(std::iter::once(pc)
        .chain(
            words
                .iter()
                .copied()
                .map(u64::from_ne_bytes)
                .filter(|&word| mapping(word).is_some())
                .take(TRACE_FRAMES),
        )
        .map(|address| Frame {
            address,
            location: mapping(address)
                .and_then(|m| Some((m.path.clone(), address.checked_sub(m.bias)?))),
            symbol: None,
        })
        .collect())
}

/// The executable file mappings of `maps`, each with its file's load bias
/// (a mapping whose bias would fall below address 0 is left out).
fn executable_mappings(maps: &str) -> Vec<Mapping> {
    let parse = |line: &str| -> Option<(u64, u64, bool, u64, String)> {
        let mut fields = line.split_whitespace();
        let (start, end) = fields.next()?.split_once('-')?;
        let perms = fields.next()?;
        let offset = u64::from_str_radix(fields.next()?, 16).ok()?;
        let path = fields.nth(2)?.to_owned();
        Some((
            u64::from_str_radix(start, 16).ok()?,
            u64::from_str_radix(end, 16).ok()?,
            perms.contains('x'),
            offset,
            path,
        ))
    };
    let all: Vec<_> = maps.lines().filter_map(parse).collect();
    all.iter()
        .filter(|(_, _, exec, _, path)| *exec && path.starts_with('/'))
        .filter_map(|(start, end, _, offset, path)| {
            let bias = match all.iter().find(|(_, _, _, o, p)| *o == 0 && p == path) {
                Some((first, ..)) => *first,
                None => start.checked_sub(*offset)?,
            };
            Some(Mapping {
                start: *start,
                end: *end,
                bias,
                path: path.clone(),
            })
        })
        .collect()
}

/// The stack pointer of a thread waiting in a system call: the second to
/// last field of `<task>/syscall`.
fn stack_pointer(task: &Path) -> Result<u64, String> {
    let syscall = std::fs::read_to_string(task.join("syscall")).map_err(|e| e.to_string())?;
    let fields: Vec<&str> = syscall.split_whitespace().collect();
    let sp = fields
        .len()
        .checked_sub(2)
        .and_then(|i| fields.get(i))
        .ok_or_else(|| format!("no stack pointer in {syscall:?}"))?;
    u64::from_str_radix(sp.trim_start_matches("0x"), 16).map_err(|e| format!("{sp}: {e}"))
}

/// Up to [`STACK_SCAN`] bytes of the stack from `sp` (`<task>/mem`).
/// The scan ends at the first byte it cannot read (the end
/// of the stack's mapping).
fn read_stack(task: &Path, sp: u64) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::os::unix::fs::FileExt;
    let mem = std::fs::File::open(task.join("mem")).map_err(|e| e.to_string())?;
    let mut bytes = zeroize::Zeroizing::new(vec![0u8; STACK_SCAN]);
    let mut filled = 0usize;
    while filled < bytes.len() {
        let offset = u64::try_from(filled)
            .ok()
            .and_then(|count| sp.checked_add(count))
            .ok_or_else(|| "stack address overflow".to_owned())?;
        match mem.read_at(&mut bytes[filled..], offset) {
            Ok(0) | Err(_) if filled > 0 => break,
            Ok(0) => return Err("empty stack read".to_owned()),
            Ok(n) => filled += n,
            Err(e) => return Err(format!("stack at {sp:#x}: {e}")),
        }
    }
    bytes.truncate(filled);
    Ok(bytes)
}

/// Each located frame's function and source line, by binutils' `addr2line`
/// over its file (a return address is looked up one byte back, inside its
/// call; one at offset 0 has no byte back and is not looked up); left
/// `None` where `addr2line` is unavailable.
fn symbolize(frames: &mut [Frame]) {
    let mut files: Vec<String> = frames
        .iter()
        .filter_map(|frame| frame.location.as_ref().map(|(file, _)| file.clone()))
        .collect();
    files.sort_unstable();
    files.dedup();
    for file in files {
        let lookups: Vec<(usize, u64)> = (0..frames.len())
            .filter_map(|i| {
                let (of, offset) = frames[i].location.as_ref()?;
                (*of == file).then_some(())?;
                Some((i, offset.checked_sub(u64::from(i > 0))?))
            })
            .collect();
        let Ok(output) = std::process::Command::new("addr2line")
            .args(["-f", "-C", "-e", &file])
            .args(lookups.iter().map(|(_, offset)| format!("{offset:#x}")))
            .output()
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = text.lines().collect();
        for (k, &(i, _)) in lookups.iter().enumerate() {
            if let (Some(function), Some(line)) = (lines.get(2 * k), lines.get(2 * k + 1)) {
                frames[i].symbol = Some(format!("{function} at {line}"));
            }
        }
    }
}

/// The parent of a [`Violation::Notify`] child, holding the child's filter
/// listener: every call the filter refuses is received, named, and ends the
/// child.
#[derive(Debug)]
pub struct Supervisor {
    listener: OwnedFd,
    child: OwnedFd,
}

impl Supervisor {
    /// Take the filter listener of child process `pid` once the child has
    /// loaded its [`Violation::Notify`] filter: its descriptors
    /// (`<proc_root>/<pid>/fd`) are read every millisecond until one is the
    /// listener (`anon_inode:seccomp notify`), which is duplicated into this
    /// process (`pidfd_getfd(2)`, ptrace access to the child: a parent has
    /// it under Yama `ptrace_scope` 0 and 1). The child runs nothing for this:
    /// it waits in [`START_GATE`]. `None` when the child exits first (its
    /// sandbox did not apply).
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the child cannot be opened, its
    /// descriptors cannot be read while it runs, it has no listener by
    /// `deadline`, or its listener cannot be duplicated. The caller ends the
    /// child: a refused call waits for a response no one will send.
    pub fn attach(
        pid: u32,
        proc_root: &Path,
        deadline: std::time::Instant,
    ) -> sesame_types::v1::Result<Option<Self>> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        use rustix::process::{Pid, PidfdFlags, PidfdGetfdFlags, pidfd_getfd, pidfd_open};
        const INTERVAL: Timespec = Timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        let platform = |what: String| {
            sesame_types::v1::Error::Platform(format!("seccomp listener of child {pid}: {what}"))
        };
        let raw = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| platform("not a process ID".to_owned()))?;
        let child = pidfd_open(raw, PidfdFlags::empty())
            .map_err(|e| platform(format!("pidfd_open: {e}")))?;
        let fds = proc_root.join(pid.to_string()).join("fd");
        loop {
            // A pidfd reads ready once its process has exited.
            let mut exited = [PollFd::new(&child, PollFlags::IN)];
            let gone = match poll(&mut exited, Some(&INTERVAL)) {
                Ok(ready) => ready > 0,
                Err(rustix::io::Errno::INTR) => false,
                Err(e) => return Err(platform(format!("pidfd poll: {e}"))),
            };
            if gone {
                return Ok(None);
            }
            if std::time::Instant::now() >= deadline {
                return Err(platform(
                    "no filter listener among its descriptors by the deadline".to_owned(),
                ));
            }
            let entries =
                std::fs::read_dir(&fds).map_err(|e| platform(format!("{}: {e}", fds.display())))?;
            for entry in entries {
                let entry = entry.map_err(|e| platform(format!("{}: {e}", fds.display())))?;
                let listener = std::fs::read_link(entry.path())
                    .is_ok_and(|target| target.as_os_str() == LISTENER_LINK);
                if !listener {
                    continue;
                }
                let number: RawFd = entry.file_name().to_string_lossy().parse().map_err(|e| {
                    platform(format!("descriptor {}: {e}", entry.file_name().display()))
                })?;
                let listener = pidfd_getfd(&child, number, PidfdGetfdFlags::empty())
                    .map_err(|e| platform(format!("pidfd_getfd({number}): {e}")))?;
                return Ok(Some(Self { listener, child }));
            }
        }
    }

    /// Receive every call the child's filter refuses until the child is
    /// reaped (the listener then reports `POLLHUP`). The first
    /// [`START_GATE`] call is let continue, which starts the work. Every
    /// other refused call is named (the thread's `comm` from `proc_root` and
    /// its trace, read while the thread waits), marked as made before or
    /// during the work, and the child is killed. No response is sent to a
    /// refused call: it never returns, so the child cannot run past it. Runs
    /// alongside the child's reaping.
    ///
    /// libseccomp reports every failed receive as `ECANCELED`
    /// (src/system.c, `sys_notify_receive`), a notification whose thread
    /// died before it was received among them: a failed receive records and
    /// kills nothing, and the listener is polled again.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the listener cannot be polled,
    /// receiving fails eight times in a row, or the start gate cannot be
    /// answered.
    pub fn watch(self, proc_root: &Path) -> sesame_types::v1::Result<Vec<Refused>> {
        use libseccomp::{ScmpNotifReq, ScmpNotifResp, ScmpNotifRespFlags};
        use rustix::event::{PollFd, PollFlags, poll};
        let mut refused = Vec::new();
        let mut started = false;
        let mut failed_receives = 0usize;
        loop {
            let mut fds = [PollFd::new(&self.listener, PollFlags::IN)];
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    return Err(sesame_types::v1::Error::Platform(format!(
                        "seccomp listener poll failed: {e}"
                    )));
                }
            }
            if !fds[0].revents().contains(PollFlags::IN) {
                // POLLHUP: no task of the filter remains.
                return Ok(refused);
            }
            let request = match ScmpNotifReq::receive(self.listener.as_raw_fd()) {
                Ok(request) => {
                    failed_receives = 0;
                    request
                }
                Err(e) => {
                    failed_receives += 1;
                    if failed_receives >= RECEIVE_ATTEMPTS {
                        return Err(sesame_types::v1::Error::Platform(format!(
                            "seccomp listener receive failed {failed_receives} times in a row: \
                             {e}"
                        )));
                    }
                    continue;
                }
            };
            let syscall = request.data.syscall;
            let call = syscall
                .get_name()
                .unwrap_or_else(|_| format!("#{}", syscall.as_raw_syscall()));
            if !started && call == START_GATE {
                ScmpNotifResp::new_continue(request.id, ScmpNotifRespFlags::empty())
                    .respond(self.listener.as_raw_fd())
                    .map_err(|e| {
                        sesame_types::v1::Error::Platform(format!("start gate not answered: {e}"))
                    })?;
                started = true;
                continue;
            }
            let thread_name =
                std::fs::read_to_string(proc_root.join(request.pid.to_string()).join("comm"))
                    .map_or_else(|e| format!("<{e}>"), |name| name.trim_end().to_owned());
            // Read while the thread waits in the refused call.
            let trace = trace(proc_root, request.pid, request.data.instr_pointer);
            refused.push(Refused {
                call,
                thread: request.pid,
                thread_name,
                trace,
                during_work: started,
            });
            // A child already gone (ESRCH) needs no signal.
            let _ = rustix::process::pidfd_send_signal(&self.child, rustix::process::Signal::KILL);
        }
    }
}

/// The failed receives in a row after which [`Supervisor::watch`] reports
/// the listener as failing: a dead thread's notification fails one receive
/// and is gone, so only a failing listener repeats.
const RECEIVE_ATTEMPTS: usize = 8;

/// Calls unavailable to a transport running on blocking descriptors.
pub const RING_CALLS: [&str; 3] = ["io_uring_setup", "io_uring_register", "io_uring_enter"];

/// Apply Landlock and the final seccomp filter after the caller has
/// restricted ring access, selected its transport and loaded its libraries.
///
/// Landlock and the `io_uring` restriction hold for the calling thread and
/// the threads it starts later, not threads that already exist: call this
/// while the calling thread is the process's only thread
/// (`sesame_daemon::v1::sandbox` checks). A kernel that takes no `io_uring`
/// restriction (before Linux 7.0) runs without it, named among the
/// protections returned as not enforced; one the configuration requires is
/// refused before anything is restricted.
///
/// # Errors
///
/// When the kernel does not enforce a protection of `required`, or a
/// layer cannot be applied. Callers treat errors as fatal: the daemon does
/// not start below its floor or unsandboxed.
pub fn apply_sandbox(
    landlock_rules: &[LandlockRule],
    required: &Floor<SandboxProtection>,
    seccomp_profile: &SeccompProfile,
) -> sesame_types::v1::Result<KernelEnforcement> {
    let kernel = apply_landlock(landlock_rules, required)?;
    apply_seccomp(seccomp_profile)?;
    Ok(kernel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::ExitStatus;

    #[test]
    fn stack_scan_keeps_only_complete_mapped_addresses() {
        let root = tempfile::tempdir().unwrap();
        let task = root.path().join("7");
        std::fs::create_dir(&task).unwrap();
        std::fs::write(task.join("maps"), "1000-2000 r-xp 0 00:00 1 /probe\n").unwrap();
        std::fs::write(task.join("syscall"), "0 0x1 0x1000").unwrap();
        let mut stack = vec![0];
        stack.extend(0x2000_u64.to_ne_bytes());
        stack.extend(0x1001_u64.to_ne_bytes());
        stack.extend(&0x1002_u64.to_ne_bytes()[..7]);
        std::fs::write(task.join("mem"), stack).unwrap();
        let frames = trace(root.path(), 7, 0x1000).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].address, 0x1000);
        assert_eq!(frames[1].location, Some(("/probe".into(), 1)));
    }

    /// Marks the re-run child and carries what it acts on.
    const CHILD: &str = "PDS_SANDBOX_TEST_CHILD";

    /// A child's exit code: the operation under test succeeded, or was
    /// refused.
    const PERMITTED: i32 = 10;
    const DENIED: i32 = 11;

    const UNGRANTED: &str =
        "v1::sandbox::tests::an_ungranted_pathname_socket_is_refused_where_enforced";
    const GRANTED: &str = "v1::sandbox::tests::a_granted_pathname_socket_is_reachable";
    const FAMILIES: &str = "v1::sandbox::tests::only_unix_domain_sockets_can_be_created";
    const ABSTRACT: &str =
        "v1::sandbox::tests::an_abstract_socket_outside_the_domain_is_refused_where_enforced";
    const STATUS: &str = "v1::sandbox::tests::the_status_is_the_kernels_coverage";
    const DEVICE: &str = "v1::sandbox::tests::device_ioctls_need_the_device_read_grant";
    const IO_URING: &str =
        "v1::sandbox::tests::a_ring_created_after_the_io_uring_restriction_is_held_to_it";

    /// A child's exit code: the kernel took no `io_uring` restriction.
    const UNRESTRICTED: i32 = 12;

    /// A child's exit code: the kernel refuses this process every
    /// `io_uring` ring.
    const NO_RING: i32 = 13;

    /// The child exit code of each status `apply_landlock` returns.
    const FULL: i32 = 20;
    const PARTIAL: i32 = 21;
    const NONE: i32 = 22;

    /// The child's exit code for `protection`'s operation: refused where the
    /// kernel enforces it, permitted where it does not.
    fn expected(protection: SandboxProtection) -> i32 {
        if enforced(protection) {
            DENIED
        } else {
            PERMITTED
        }
    }

    /// The calls the seccomp child makes after the filter loads: socket
    /// creation, `bind`, the fd check std makes on a new socket (`fcntl`),
    /// and what process exit and the allocator use.
    const CHILD_SYSCALLS: &[&str] = &[
        "socket",
        "socketpair",
        "bind",
        "fcntl",
        "close",
        "write",
        "brk",
        "mmap",
        "munmap",
        "madvise",
        "futex",
        "rt_sigprocmask",
        "sigaltstack",
        "exit",
        "exit_group",
    ];

    #[expect(
        clippy::disallowed_methods,
        reason = "PDS_SANDBOX_TEST_CHILD is this module's test marker"
    )]
    fn child_input() -> Option<PathBuf> {
        std::env::var_os(CHILD).map(PathBuf::from)
    }

    /// Re-run the test `name` as a child given `input`. Both layers apply
    /// to the process for good, so each test sandboxes a child.
    fn run_child(name: &str, input: &Path) -> ExitStatus {
        std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(CHILD, input)
            .status()
            .expect("run child test")
    }

    /// In the child: connect to `socket` under `rules`, exiting with
    /// whether the connection was permitted.
    fn connect_under(rules: &[LandlockRule], socket: &Path) -> ! {
        apply_landlock(rules, &Floor::default()).expect("landlock applies");
        std::process::exit(match UnixStream::connect(socket) {
            Ok(_) => PERMITTED,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => DENIED,
            Err(e) => panic!("connect {}: {e}", socket.display()),
        })
    }

    /// No rule can grant an abstract socket: where the kernel enforces the
    /// scopes (Linux 6.12), every daemon runs with the abstract-socket scope
    /// (Xwayland and some session buses listen on abstract addresses).
    #[test]
    fn an_abstract_socket_outside_the_domain_is_refused_where_enforced() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;

        if let Some(name) = child_input() {
            let addr = SocketAddr::from_abstract_name(name.as_os_str().as_encoded_bytes())
                .expect("abstract address");
            apply_landlock(&[], &Floor::default()).expect("landlock applies");
            std::process::exit(match UnixStream::connect_addr(&addr) {
                Ok(_) => PERMITTED,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => DENIED,
                Err(e) => panic!("connect @{}: {e}", name.display()),
            });
        }
        let name = format!("pds-sandbox-test-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).expect("abstract address");
        let _server = UnixListener::bind_addr(&addr).expect("bind abstract server");
        assert_eq!(
            run_child(ABSTRACT, Path::new(&name)).code(),
            Some(expected(SandboxProtection::Scopes))
        );
    }

    /// The child exit code of `enforcement`.
    fn code_of(enforcement: LandlockEnforcement) -> i32 {
        match enforcement {
            LandlockEnforcement::FullyEnforced => FULL,
            LandlockEnforcement::PartiallyEnforced => PARTIAL,
            LandlockEnforcement::NotEnforced => NONE,
        }
    }

    /// `apply_landlock` succeeds on every kernel without a floor, its
    /// enforcement is the one `landlock_enforcement` predicts from the
    /// kernel's gaps, and the gaps it reports are the kernel's.
    #[test]
    fn the_status_is_the_kernels_coverage() {
        if child_input().is_some() {
            let kernel = apply_landlock(&[], &Floor::default()).expect("landlock applies");
            assert_eq!(kernel.unenforced, kernel_gaps());
            std::process::exit(code_of(kernel.landlock));
        }
        let gaps = kernel_gaps();
        assert_eq!(
            run_child(STATUS, Path::new("status")).code(),
            Some(code_of(landlock_enforcement(gaps))),
            "gaps: {}",
            sesame_types::v1::names(gaps)
        );
    }

    /// A floor the kernel meets is enforced as a hard requirement; one it
    /// does not meet is refused before anything is restricted, naming the
    /// unmet protections.
    #[test]
    fn a_floor_is_enforced_or_refused() {
        let gaps = kernel_gaps();
        let met: SandboxProtections = SandboxProtections::ALL
            .members()
            .filter(|protection| !gaps.contains(*protection))
            .collect();
        assert_eq!(
            Floor::<SandboxProtection>::stated(met).hold(gaps, &running_kernel()),
            Ok(())
        );
        let floor = met.members().try_fold(
            Ruleset::default().set_compatibility(CompatLevel::HardRequirement),
            handle,
        );
        assert!(floor.is_ok(), "{floor:?}");
        if let Some(missing) = gaps.members().next() {
            let unmet = Floor::stated(SandboxProtections::from(missing));
            let error = apply_landlock(&[], &unmet).unwrap_err().to_string();
            assert!(
                error.contains(&format!(
                    "Policy: [global.sandbox] require includes {missing}. Source: default. \
                     Cause: {}",
                    running_kernel()
                )),
                "{error}"
            );
        }
    }

    /// A name the running architecture's table lacks is refused, not
    /// silently dropped: `access` exists on `x86_64` and not on aarch64, and
    /// `faccessat` on both.
    #[test]
    fn only_native_system_calls_resolve() {
        assert!(native_syscall("faccessat").unwrap() >= 0);
        let legacy = native_syscall("access");
        #[cfg(target_arch = "x86_64")]
        assert!(legacy.unwrap() >= 0);
        #[cfg(target_arch = "aarch64")]
        assert!(
            legacy
                .unwrap_err()
                .to_string()
                .contains("not a system call of aarch64")
        );
        assert!(native_syscall("no_such_call").is_err());
    }

    #[test]
    fn denied_registration_blocks_ring_creation() {
        use libseccomp::{ScmpAction, ScmpFilterContext, ScmpSyscall};
        use rustix::io_uring::{io_uring_params, io_uring_setup};

        if child_input().is_some() {
            let mut policy = ScmpFilterContext::new(ScmpAction::Allow).unwrap();
            policy
                .add_rule(
                    ScmpAction::Errno(libc::EPERM),
                    ScmpSyscall::from_name("io_uring_register").unwrap(),
                )
                .unwrap();
            policy.load().unwrap();
            assert_eq!(
                restrict_io_uring(&IoUringAllowance::NONE).unwrap(),
                RingPolicy::Disabled
            );
            let mut params = io_uring_params::default();
            // SAFETY: the output buffer lives through the call.
            #[expect(unsafe_code, reason = "the kernel fills the supplied parameters")]
            let created = unsafe { io_uring_setup(4, &mut params) };
            assert_eq!(created.unwrap_err(), rustix::io::Errno::PERM);
            std::process::exit(DENIED);
        }
        assert_eq!(
            run_child(
                "v1::sandbox::tests::denied_registration_blocks_ring_creation",
                Path::new("denied"),
            )
            .code(),
            Some(DENIED)
        );
    }

    #[test]
    fn a_repeated_name_is_refused_before_loading() {
        let error = apply_seccomp(&SeccompProfile {
            daemon_name: "repeat-test".into(),
            allowed_syscalls: vec!["read".into(), "read".into()],
            violation: Violation::KillProcess,
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("'read' is listed twice"), "{error}");
    }

    #[test]
    fn the_enforcement_is_what_the_landlock_gaps_leave() {
        use SandboxProtection::Udp;
        assert_eq!(
            landlock_enforcement(SandboxProtections::EMPTY),
            LandlockEnforcement::FullyEnforced
        );
        assert_eq!(
            landlock_enforcement(SandboxProtections::from(Udp)),
            LandlockEnforcement::PartiallyEnforced
        );
        // The one gap that is not Landlock's leaves Landlock whole.
        assert_eq!(
            landlock_enforcement(SandboxProtections::from(
                SandboxProtection::IoUringOperations
            )),
            LandlockEnforcement::FullyEnforced
        );
        assert_eq!(
            landlock_enforcement(SandboxProtections::ALL),
            LandlockEnforcement::NotEnforced
        );
    }

    /// The table names every right and scope the ruleset requests, each
    /// once: a raised `SANDBOX_ABI` fails here until its rights are named.
    /// The `io_uring` restriction alone is no Landlock right.
    #[test]
    fn the_protections_are_every_requested_right_once() {
        let (mut fs, mut net, mut scope) = (
            BitFlags::<AccessFs>::EMPTY,
            BitFlags::<AccessNet>::EMPTY,
            BitFlags::<Scope>::EMPTY,
        );
        for protection in SandboxProtection::ALL.iter().copied() {
            let Some((f, n, s)) = landlock_rights(protection) else {
                assert_eq!(protection, SandboxProtection::IoUringOperations);
                continue;
            };
            assert!(
                (fs & f).is_empty() && (net & n).is_empty() && (scope & s).is_empty(),
                "{protection:?} repeats a right"
            );
            assert!(
                !(f.is_empty() && n.is_empty() && s.is_empty()),
                "{protection:?} has no right"
            );
            fs |= f;
            net |= n;
            scope |= s;
        }
        assert_eq!(fs, AccessFs::from_all(SANDBOX_ABI));
        assert_eq!(net, AccessNet::from_all(SANDBOX_ABI));
        assert_eq!(scope, Scope::from_all(SANDBOX_ABI));
    }

    /// A kernel enforces a Landlock protection only with every earlier one
    /// (each ABI includes the previous): its Landlock gaps are a suffix of
    /// the Landlock protections. Landlock can be left out of a kernel the
    /// `io_uring` restriction is in, so that one is not in the order.
    #[test]
    fn the_landlock_gaps_are_the_protections_after_the_kernels_last() {
        let landlock = |protections: SandboxProtections| -> Vec<SandboxProtection> {
            protections
                .members()
                .filter(|protection| landlock_rights(*protection).is_some())
                .collect()
        };
        let gaps = landlock(kernel_gaps());
        let all = landlock(SandboxProtections::ALL);
        assert_eq!(gaps.as_slice(), &all[all.len() - gaps.len()..]);
    }

    /// A ring a process created before its `io_uring` restriction takes a
    /// registration the restriction leaves out; a ring created after it is
    /// refused one (`EACCES`): the kernel copies the task's restriction
    /// onto the rings it creates. Where the kernel takes no restriction,
    /// `restrict_io_uring` refuses to report a restriction it did not make.
    /// Where a seccomp filter or `kernel.io_uring_disabled` refuses every
    /// ring, the child exits `NO_RING`.
    #[test]
    fn a_ring_created_after_the_io_uring_restriction_is_held_to_it() {
        use rustix::io_uring::{io_uring_params, io_uring_register, io_uring_setup};

        /// A ring of four entries, or the kernel's refusal of it.
        #[expect(unsafe_code, reason = "the kernel fills the parameters it is given")]
        fn created() -> rustix::io::Result<OwnedFd> {
            let mut params = io_uring_params::default();
            // SAFETY: `params` lives for the call, which writes it.
            unsafe { io_uring_setup(4, &mut params) }
        }
        /// Whether the kernel refuses this process every ring.
        fn refused(answer: &rustix::io::Result<OwnedFd>) -> bool {
            matches!(
                answer,
                Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM | rustix::io::Errno::ACCESS)
            )
        }

        if let Some(allowance) = child_input() {
            /// A registration the allowance does not name, with no argument:
            /// a personality of this process's credentials.
            #[expect(unsafe_code, reason = "a ring and a registration with no argument")]
            fn registered(ring: &OwnedFd) -> rustix::io::Result<u32> {
                // SAFETY: the registration reads and writes no memory.
                unsafe {
                    io_uring_register(
                        ring,
                        IoringRegisterOp::RegisterPersonality,
                        std::ptr::null(),
                        0,
                    )
                }
            }
            fn ring() -> OwnedFd {
                created().expect("a ring is created")
            }
            let first = created();
            if refused(&first) {
                std::process::exit(NO_RING);
            }
            let before = first.expect("a ring is created");
            assert!(
                registered(&before).is_ok(),
                "an unrestricted ring registers"
            );
            let allowance = if allowance == Path::new("none") {
                IoUringAllowance::NONE
            } else {
                IoUringAllowance {
                    operations: &[IoringOp::Nop],
                    registrations: &[IoringRegisterOp::RegisterEnableRings],
                    flags: IoringSqeFlags::empty(),
                }
            };
            match restrict_io_uring(&allowance).unwrap() {
                RingPolicy::Unsupported => std::process::exit(UNRESTRICTED),
                RingPolicy::Disabled => {
                    assert!(refused(&created()));
                    std::process::exit(DENIED);
                }
                RingPolicy::Restricted => {}
            }
            let after = ring();
            assert!(
                registered(&before).is_ok(),
                "a ring created before is not restricted"
            );
            std::process::exit(match registered(&after) {
                Err(rustix::io::Errno::ACCESS) => DENIED,
                Ok(_) | Err(_) => PERMITTED,
            });
        }
        let expected = if refused(&created()) {
            NO_RING
        } else if enforced(SandboxProtection::IoUringOperations) {
            DENIED
        } else {
            UNRESTRICTED
        };
        for allowance in ["some", "none"] {
            assert_eq!(
                run_child(IO_URING, Path::new(allowance)).code(),
                Some(expected),
                "allowance {allowance}"
            );
        }
    }

    /// The child opens `/dev/null` for reading under a rule granting it
    /// `ReadOnly` (given `read`) or `ReadDevice` (given `device`) and
    /// issues `FS_IOC_GETFLAGS`, which Landlock forwards to the device
    /// driver (not one of the ioctls it always permits): `/dev/null`
    /// answers `ENOTTY` when the ioctl reaches it, and Landlock `EACCES`
    /// when it refuses it.
    #[test]
    fn device_ioctls_need_the_device_read_grant() {
        if let Some(phase) = child_input() {
            let access = if phase == Path::new("device") {
                FsAccess::ReadDevice
            } else {
                FsAccess::ReadOnly
            };
            let rule = LandlockRule {
                path: PathBuf::from("/dev/null"),
                access,
            };
            apply_landlock(&[rule], &Floor::default()).expect("landlock applies");
            let device = std::fs::File::open("/dev/null").expect("/dev/null opens for reading");
            std::process::exit(match rustix::fs::ioctl_getflags(&device) {
                Err(rustix::io::Errno::ACCESS) => DENIED,
                Ok(_) | Err(_) => PERMITTED,
            });
        }
        assert_eq!(
            run_child(DEVICE, Path::new("read")).code(),
            Some(expected(SandboxProtection::DeviceIoctl)),
            "a read-only grant refuses device ioctls where the kernel enforces them"
        );
        assert_eq!(
            run_child(DEVICE, Path::new("device")).code(),
            Some(PERMITTED),
            "the device read grant admits device ioctls"
        );
    }

    #[test]
    fn an_ungranted_pathname_socket_is_refused_where_enforced() {
        if let Some(socket) = child_input() {
            connect_under(&[], &socket);
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("server.sock");
        let _server = UnixListener::bind(&socket).expect("bind server");
        assert_eq!(
            run_child(UNGRANTED, &socket).code(),
            Some(expected(SandboxProtection::PathnameSockets))
        );
    }

    #[test]
    fn a_granted_pathname_socket_is_reachable() {
        if let Some(socket) = child_input() {
            let rule = LandlockRule {
                path: socket.clone(),
                access: FsAccess::ReadWriteFile,
            };
            connect_under(&[rule], &socket);
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("server.sock");
        let _server = UnixListener::bind(&socket).expect("bind server");
        assert_eq!(run_child(GRANTED, &socket).code(), Some(PERMITTED));
    }

    /// The child creates an `AF_UNIX` socket, then (given `inet`) an
    /// `AF_INET` one. The `unix` run proves the filter admits everything
    /// before the `AF_INET` call, so the `inet` run's kill is that call.
    #[test]
    fn only_unix_domain_sockets_can_be_created() {
        if let Some(phase) = child_input() {
            apply_seccomp(&SeccompProfile {
                daemon_name: "sandbox-test".into(),
                allowed_syscalls: CHILD_SYSCALLS.iter().map(|s| (*s).to_owned()).collect(),
                violation: Violation::KillProcess,
            })
            .expect("seccomp loads");
            drop(UnixDatagram::unbound().expect("an AF_UNIX socket is created"));
            if phase == Path::new("unix") {
                std::process::exit(PERMITTED);
            }
            let inet = std::net::UdpSocket::bind("127.0.0.1:0");
            std::process::exit(if inet.is_ok() { PERMITTED } else { DENIED });
        }
        assert_eq!(
            run_child(FAMILIES, Path::new("unix")).code(),
            Some(PERMITTED),
            "the filter admits the child's calls up to the AF_INET socket"
        );
        let status = run_child(FAMILIES, Path::new("inet"));
        assert_eq!(
            status.signal(),
            Some(rustix::process::Signal::SYS.as_raw()),
            "socket(AF_INET) kills the process: {status}"
        );
    }
}
