//! Process-level security hardening.
//!
//! Called early in daemon startup before any key material is loaded.

use rustix::process::{DumpableBehavior, Resource, Rlimit};

/// Disable core dumps and mark the process as non-dumpable.
///
/// - `PR_SET_DUMPABLE(0)`: refuses a ptrace attach to a process that holds
///   no `CAP_SYS_PTRACE` over this one's user namespace ([`untraceable`]
///   reads whether another process of the user holds it). Also prevents
///   core dumps from containing process memory.
/// - `RLIMIT_CORE(0,0)`: Belt-and-suspenders with `PR_SET_DUMPABLE`.
///   Prevents core files even if dumpable is re-enabled by setuid.
///
/// Logs errors via tracing but does not fail — these are best-effort hardening.
/// A daemon should still apply Landlock/seccomp even if these calls fail.
pub fn harden_process() {
    if let Err(e) = rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable) {
        tracing::error!(
            error = %e,
            "prctl(PR_SET_DUMPABLE, 0) failed — process may be ptrace-attachable"
        );
    }
    if let Err(e) = rustix::process::setrlimit(Resource::Core, fixed(0)) {
        tracing::error!(
            error = %e,
            "setrlimit(RLIMIT_CORE, 0) failed — core dumps may still be enabled"
        );
    }
    tracing::debug!("process hardening applied: non-dumpable, no core dumps");
}

/// Yama's scope under which no process attaches to another
/// (`security/yama/yama_lsm.c`, `YAMA_SCOPE_NO_ATTACH`).
const YAMA_SCOPE_NO_ATTACH: &str = "3";

/// Whether the kernel refuses another process of this process's user an
/// attach to it (ptrace(2)).
///
/// It does where Yama refuses every attach, and otherwise where the
/// process is not dumpable and runs in the initial user namespace. In a
/// user namespace its user owns, every process of that user holds
/// `CAP_SYS_PTRACE` over it (`security/commoncap.c`, `cap_capable`), which
/// waives the refusal of a process that is not dumpable (`kernel/ptrace.c`,
/// `__ptrace_may_access`) and Yama's scopes 1 and 2.
///
/// `initial_user_namespace` is `None` where the namespace is not read, and
/// `ptrace_scope` is the text of `/proc/sys/kernel/yama/ptrace_scope`,
/// `None` where the kernel has no Yama. What is not read protects nothing.
#[must_use]
pub fn untraceable(initial_user_namespace: Option<bool>, ptrace_scope: Option<&str>) -> bool {
    let dumpable = rustix::process::dumpable_behavior();
    if let Err(error) = &dumpable {
        tracing::warn!(%error, "prctl(PR_GET_DUMPABLE) failed: the process is reported traceable");
    }
    refuses_attach(dumpable.ok(), initial_user_namespace, ptrace_scope)
}

/// [`untraceable`] of a process whose dumpable flag is `dumpable`.
fn refuses_attach(
    dumpable: Option<DumpableBehavior>,
    initial_user_namespace: Option<bool>,
    ptrace_scope: Option<&str>,
) -> bool {
    ptrace_scope.map(str::trim) == Some(YAMA_SCOPE_NO_ATTACH)
        || (dumpable == Some(DumpableBehavior::NotDumpable) && initial_user_namespace == Some(true))
}

/// The process runs without process protections its floor names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessBelowFloor {
    /// The protections of the floor that are not in effect, in the
    /// protections' own order.
    pub unmet: Vec<sesame_types::v1::ProcessProtection>,
}

impl std::fmt::Display for ProcessBelowFloor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the process runs without process protections the floor names \
             ([global.sandbox] require_process): {}; a unit of a user's service manager that \
             states a mount or network namespace setting runs in a user namespace that user \
             owns (systemd.exec(5), PrivateUsers=), and kernel.yama.ptrace_scope = 3 refuses \
             every attach on the host",
            sesame_types::v1::ProcessProtection::describe(&self.unmet)
        )
    }
}

impl std::error::Error for ProcessBelowFloor {}

/// Hold a process running without `unenforced` to `floor`.
///
/// # Errors
///
/// [`ProcessBelowFloor`] when `floor` names a protection of `unenforced`.
pub fn hold_process_to_floor(
    floor: &[sesame_types::v1::ProcessProtection],
    unenforced: &[sesame_types::v1::ProcessProtection],
) -> Result<(), ProcessBelowFloor> {
    let unmet = sesame_types::v1::below_floor(floor, unenforced);
    if unmet.is_empty() {
        Ok(())
    } else {
        Err(ProcessBelowFloor { unmet })
    }
}

/// A limit whose soft and hard values are both `value`.
fn fixed(value: u64) -> Rlimit {
    Rlimit {
        current: Some(value),
        maximum: Some(value),
    }
}

/// Resource limits for a daemon, applied via setrlimit (POSIX).
///
/// This makes resource limits application-owned rather than solely relying
/// on systemd `LimitNOFILE=`/`LimitMEMLOCK=`. On platforms without systemd
/// (macOS launchd, Windows Task Scheduler, bare metal), the application
/// still enforces its own resource boundaries.
pub struct ResourceLimits {
    /// Maximum open file descriptors (`RLIMIT_NOFILE`).
    pub nofile: u64,
    /// What the locked-memory limit (`RLIMIT_MEMLOCK`) is asked to be, in
    /// bytes.
    pub memlock_bytes: u64,
    /// The least soft locked-memory limit the process runs with, in bytes.
    /// Zero is no floor.
    pub memlock_floor_bytes: u64,
}

/// The process holds a locked-memory limit below its floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedMemoryBelowFloor {
    /// The soft limit the process holds after asking, in bytes.
    pub held: u64,
    /// Its hard limit, in bytes; `None` is unlimited.
    pub hard: Option<u64>,
    /// The floor, in bytes.
    pub floor: u64,
}

impl std::fmt::Display for LockedMemoryBelowFloor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the locked-memory limit (RLIMIT_MEMLOCK) is {} bytes, below the floor of {} bytes \
             ([global.memory] require_locked); the hard limit is {}, which only a privileged \
             party raises: for a user unit, LimitMEMLOCK= of the system's user@.service",
            self.held,
            self.floor,
            shown(self.hard)
        )
    }
}

impl std::error::Error for LockedMemoryBelowFloor {}

/// Whether a process holding the soft limit `held` is below `floor`. An
/// unlimited limit is below no floor.
fn below_floor(held: &Rlimit, floor: u64) -> Option<LockedMemoryBelowFloor> {
    let soft = held.current?;
    (soft < floor).then_some(LockedMemoryBelowFloor {
        held: soft,
        hard: held.maximum,
        floor,
    })
}

/// A limit's value as a log field: the number, or `unlimited`.
fn shown(value: Option<u64>) -> String {
    value.map_or_else(|| "unlimited".to_owned(), |value| value.to_string())
}

/// What a process that may not have `wanted` as its hard limit sets
/// instead, its limits being `held`: the soft limit raised to `wanted` or
/// to the hard limit, whichever is less, and the hard limit left as it is.
/// An unprivileged process may lower its hard limit and may not raise it
/// (setrlimit(2), `EPERM`).
fn within_hard(wanted: u64, held: &Rlimit) -> Rlimit {
    Rlimit {
        current: Some(held.maximum.map_or(wanted, |hard| hard.min(wanted))),
        maximum: held.maximum,
    }
}

/// Set `resource`'s soft and hard limits to `wanted`, and log what the
/// process held before and holds after, by `name`.
///
/// Where the kernel refuses that, the process may not raise its hard
/// limit: the soft limit is raised as far as the hard limit allows
/// ([`within_hard`]) and the shortfall is a warning carrying the limit
/// asked for, the limits held before, the limits held now and the
/// kernel's refusal. A unit's `Limit*=` is applied by the service manager
/// before this runs and is what `soft_before` and `hard_before` show: a
/// per-user manager cannot give a unit more than its own hard limit.
///
/// Returns the limits the process holds afterwards.
fn apply(resource: Resource, name: &'static str, wanted: u64) -> Rlimit {
    let before = rustix::process::getrlimit(resource);
    let (soft_before, hard_before) = (shown(before.current), shown(before.maximum));
    let Err(refused) = rustix::process::setrlimit(resource, fixed(wanted)) else {
        tracing::info!(
            limit = name,
            value = wanted,
            soft_before,
            hard_before,
            "resource limit set"
        );
        return fixed(wanted);
    };
    let capped = rustix::process::setrlimit(resource, within_hard(wanted, &before));
    let after = rustix::process::getrlimit(resource);
    tracing::warn!(
        limit = name,
        wanted,
        soft_before,
        hard_before,
        soft = shown(after.current),
        hard = shown(after.maximum),
        refused = %refused,
        capped = capped.as_ref().map_or_else(ToString::to_string, |()| "soft limit raised to the hard limit".to_owned()),
        "resource limit below what was asked: the process may not raise its hard limit"
    );
    after
}

/// Apply resource limits via setrlimit.
///
/// Called in daemon startup before secure memory is initialized and before
/// the sandbox. A limit the kernel does not grant in full is logged with
/// what the process runs under instead.
///
/// # Errors
///
/// [`LockedMemoryBelowFloor`] when the locked-memory limit the process
/// then holds is below `limits.memlock_floor_bytes`: the daemon does not
/// run below its floor.
pub fn apply_resource_limits(limits: &ResourceLimits) -> Result<(), LockedMemoryBelowFloor> {
    apply(Resource::Nofile, "RLIMIT_NOFILE", limits.nofile);
    let held = apply(Resource::Memlock, "RLIMIT_MEMLOCK", limits.memlock_bytes);
    below_floor(&held, limits.memlock_floor_bytes).map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    // SECURITY INVARIANT: an attach by another process of the user is
    // refused under Yama's scope 3, or for a process that is not dumpable
    // in the initial user namespace, and in no other case.
    #[test]
    fn an_attach_is_refused_by_yama_or_by_the_flag_in_the_initial_namespace() {
        use DumpableBehavior::{Dumpable, NotDumpable};
        let no = Some(NotDumpable);
        assert!(refuses_attach(no, Some(true), Some("0\n")));
        assert!(refuses_attach(no, Some(true), None));
        // A namespace the user owns waives the flag and scopes 1 and 2.
        for scope in ["0\n", "1\n", "2\n"] {
            assert!(!refuses_attach(no, Some(false), Some(scope)), "{scope}");
        }
        // A namespace that is not read protects nothing.
        assert!(!refuses_attach(no, None, Some("1\n")));
        assert!(!refuses_attach(Some(Dumpable), Some(true), Some("2\n")));
        assert!(!refuses_attach(None, Some(true), Some("0\n")));
        // Scope 3 refuses every attach.
        assert!(refuses_attach(Some(Dumpable), Some(false), Some("3\n")));
        assert!(refuses_attach(None, None, Some("3")));
    }

    #[test]
    fn the_process_floor_is_met_or_refused_naming_what_is_not_in_effect() {
        use sesame_types::v1::ProcessProtection::Untraceable;
        assert_eq!(hold_process_to_floor(&[], &[Untraceable]), Ok(()));
        assert_eq!(hold_process_to_floor(&[Untraceable], &[]), Ok(()));
        let refused = hold_process_to_floor(&[Untraceable], &[Untraceable]).unwrap_err();
        assert_eq!(refused.unmet, [Untraceable]);
        let said = refused.to_string();
        for named in ["require_process", "untraceable", "ptrace_scope = 3"] {
            assert!(said.contains(named), "{named}: {said}");
        }
    }

    // SECURITY INVARIANT: after harden_process() the process is not
    // dumpable: no core dump holds its memory.
    #[test]
    fn harden_process_disables_dumpable() {
        harden_process();
        assert_eq!(
            rustix::process::dumpable_behavior().unwrap(),
            DumpableBehavior::NotDumpable,
            "process must be non-dumpable after harden_process()"
        );
    }

    /// A process that may not raise its hard limit raises its soft limit
    /// to it, or to what was asked when that is less, and leaves the hard
    /// limit as it holds it; with no hard limit, it has what was asked.
    #[test]
    fn a_refused_limit_is_capped_at_the_hard_limit_held() {
        const MIB: u64 = 1 << 20;
        let held = Rlimit {
            current: Some(MIB),
            maximum: Some(8 * MIB),
        };
        assert_eq!(
            within_hard(64 * MIB, &held),
            Rlimit {
                current: Some(8 * MIB),
                maximum: Some(8 * MIB)
            }
        );
        assert_eq!(
            within_hard(4 * MIB, &held),
            Rlimit {
                current: Some(4 * MIB),
                maximum: Some(8 * MIB)
            }
        );
        let unlimited = Rlimit {
            current: Some(MIB),
            maximum: None,
        };
        assert_eq!(
            within_hard(64 * MIB, &unlimited),
            Rlimit {
                current: Some(64 * MIB),
                maximum: None
            }
        );
        assert_eq!(shown(None), "unlimited");
        assert_eq!(shown(Some(8 * MIB)), "8388608");
    }

    /// A process below its floor is refused naming what it holds, its hard
    /// limit and the floor; one at the floor, one with no floor and one
    /// with no limit are not.
    #[test]
    fn a_limit_below_the_floor_is_refused_naming_what_is_held() {
        const MIB: u64 = 1 << 20;
        let held = Rlimit {
            current: Some(8 * MIB),
            maximum: Some(8 * MIB),
        };
        let refused = below_floor(&held, 64 * MIB).expect("eight is below sixty-four");
        assert_eq!(
            refused,
            LockedMemoryBelowFloor {
                held: 8 * MIB,
                hard: Some(8 * MIB),
                floor: 64 * MIB
            }
        );
        let said = refused.to_string();
        for named in ["8388608", "67108864", "require_locked", "user@.service"] {
            assert!(said.contains(named), "{named}: {said}");
        }
        assert_eq!(below_floor(&held, 8 * MIB), None);
        assert_eq!(below_floor(&held, 0), None);
        let unlimited = Rlimit {
            current: None,
            maximum: None,
        };
        assert_eq!(below_floor(&unlimited, 64 * MIB), None);
    }

    // SECURITY INVARIANT: After harden_process(), RLIMIT_CORE must be zero
    // (both soft and hard limits). This prevents core dumps even if dumpable
    // is re-enabled by setuid (belt-and-suspenders).
    #[test]
    fn harden_process_sets_rlimit_core_zero() {
        harden_process();
        assert_eq!(rustix::process::getrlimit(Resource::Core), fixed(0));
    }
}
