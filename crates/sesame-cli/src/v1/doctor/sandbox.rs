//! Sandbox checks: every daemon's confinement as it announced it, against
//! the confinement it declares. Its process: the I/O of its bus sessions,
//! its user namespace, custody's home bound, and the unit, process and
//! helper protections that are not enforced, each stated with its measured
//! cause and held to the configured floors. The seccomp mode and
//! `no_new_privs` bit of every running daemon.
//!
//! The words are the mechanisms' own. `AppArmor` reports confinement and
//! profiles in enforce mode, Landlock a ruleset fully, partially or not
//! enforced, and proc(5) the seccomp modes disabled, strict and filter.

use sesame_layout::v1::Layout;
use sesame_types::v1::{
    Confinement, Daemon, DaemonEnforcement, HubStatus, KernelEnforcement, SandboxProtections,
    TransportIo, UnitProtections,
};

use super::probe;
use super::{Check, Status};
use crate::v1::status::enforcement_of;

const CATEGORY: &str = "sandbox";

/// The kind of confinement `daemon` declares: `sandboxed` when
/// `sesame_daemon::v1::sandbox::declared` returns its capabilities,
/// `unit-only` when it declares none, `unsupported` where no in-process
/// sandbox exists.
fn declared_kind(daemon: Daemon) -> &'static str {
    #[cfg(target_os = "linux")]
    {
        if sesame_daemon::v1::sandbox::declared(daemon).is_some() {
            "sandboxed"
        } else {
            "unit-only"
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = daemon;
        "unsupported"
    }
}

/// The verdict on `daemon` reporting `reported`: the status, the value,
/// and the description. `reported` is `None` for a daemon that is not
/// connected to the bus. `sesame status` marks each daemon's line with the
/// same status.
///
/// A daemon that declares a sandbox passes with every kernel protection
/// enforced and warns with one that is not. A confinement a daemon
/// declares without a sandbox is a condition of that daemon, and no
/// verdict: the launcher's, and every daemon's where the platform has
/// none.
pub(crate) fn confinement_verdict(
    daemon: Daemon,
    reported: Option<&Confinement>,
) -> (Status, String, String) {
    let declared = declared_kind(daemon);
    let Some(confinement) = reported else {
        return (
            Status::Fail,
            "confinement=not-connected".into(),
            format!(
                "Cause: {daemon} holds no hub session and reports no confinement. Remediation: \
                 `systemctl --user start {}`.",
                daemon.unit()
            ),
        );
    };
    if confinement.kind() != declared {
        return (
            Status::Fail,
            confinement.to_string(),
            format!(
                "Cause: {daemon} declares {declared} and reports {}. Remediation: reinstall \
                 the package.",
                confinement.kind()
            ),
        );
    }
    let (status, description) = match confinement {
        Confinement::Sandboxed(enforcement) => kernel_verdict(enforcement.kernel),
        Confinement::UnitOnly => (
            Status::Info,
            "Rationale: the launcher applies no in-process sandbox by design. The user service \
             manager starts each application on the launcher's request over the session bus; a \
             filter on the launcher process confines no application. Control: the unit \
             protections of the launcher service."
                .to_owned(),
        ),
        Confinement::Unsupported => (
            Status::Info,
            "Cause: this platform has no in-process sandbox. Control on Linux: Landlock and \
             seccomp."
                .to_owned(),
        ),
    };
    (status, confinement.to_string(), description)
}

/// The verdict on a sandboxed daemon's kernel: a pass only when the kernel
/// enforces every protection the daemon asked of it. What each protection
/// that is not enforced requires, does when enforced, and the change that
/// enforces it are stated once, by `platform.kernel`.
fn kernel_verdict(kernel: KernelEnforcement) -> (Status, String) {
    if kernel.unenforced.is_empty() {
        (
            Status::Pass,
            "Expected: the kernel enforces every sandbox protection. Warn: any sandbox \
             protection not enforced."
                .to_owned(),
        )
    } else {
        (
            Status::Warn,
            format!(
                "Cause: the kernel does not enforce {}; Landlock is {}. See: platform.kernel.",
                sesame_types::v1::names(kernel.unenforced),
                kernel.landlock
            ),
        )
    }
}

/// The floors `[global.sandbox]` states in `layout`'s configuration as it
/// is now, which a process is held to.
///
/// # Errors
///
/// The configuration is not loaded.
pub(crate) fn floors(layout: &Layout) -> anyhow::Result<sesame_config::v1::SandboxConfig> {
    use anyhow::Context;
    sesame_config::v1::load_config(layout)
        .map(|config| config.global.sandbox)
        .context("cannot load the configuration that states the floors")
}

/// The unit protections `daemon`'s service declares that cover a kernel
/// protection which is not enforced for a daemon of `enforcement`, as
/// `Condition::covered_by` names them. Where one of these is not enforced
/// either, neither layer is.
///
/// - A sandboxed daemon: the covers of each protection its kernel does
///   not enforce. `io-uring-operations` counts only where the daemon runs
///   rings, which it states as `io=ring`.
/// - A daemon that declares no in-process sandbox: the covers of every
///   kernel protection.
///
/// A unit protection the service does not declare covers nothing: it is
/// not enforced by declaration, which `Daemon::unit_protections` states.
fn covers(daemon: Daemon, enforcement: &DaemonEnforcement) -> UnitProtections {
    use sesame_types::v1::Condition;
    use sesame_types::v1::SandboxProtection::IoUringOperations;
    let unenforced: SandboxProtections = match &enforcement.confinement {
        Confinement::Sandboxed(sandbox) => sandbox
            .kernel
            .unenforced
            .members()
            .filter(|protection| {
                *protection != IoUringOperations
                    || enforcement.process.transport_io == TransportIo::Ring
            })
            .collect(),
        Confinement::UnitOnly | Confinement::Unsupported => SandboxProtections::ALL,
    };
    unenforced
        .members()
        .fold(UnitProtections::EMPTY, |covers, protection| {
            covers.union(protection.covered_by())
        })
        .intersection(daemon.unit_protections())
}

/// What a process with no finding states: what is expected of it, and
/// what warns and fails.
const PROCESS_EXPECTED: &str = "Expected: every unit protection of the service, every process \
                                 protection and every helper protection enforced. Warn: a \
                                 process protection not enforced; a unit protection of the \
                                 service not enforced without kernel sandbox coverage; custody \
                                 unbounded. Fail: a protection below a [global.sandbox] floor.";

/// The verdict on `daemon`'s process: the worst of its findings, the value
/// as one line of fields, and each finding as
/// `sesame_types::v1::describe` states it, after the measured cause.
///
/// - A process protection that is not enforced warns.
/// - A unit protection that is not enforced warns where [`covers`] names
///   it: the kernel protection it covers is not enforced either. It is no
///   finding otherwise.
/// - A protection a floor names fails, with the line `Floor::hold`
///   returns.
/// - A helper protection that is not enforced is a condition of the host,
///   and no verdict: only its floor fails it.
/// - A layer the platform lacks is no finding: custody is Unix's.
pub(crate) fn process_verdict(
    daemon: Daemon,
    enforcement: &DaemonEnforcement,
    floors: &sesame_config::v1::SandboxConfig,
) -> (Status, String, String) {
    use sesame_types::v1::{describe, names};
    let process = &enforcement.process;
    let mut status = Status::Pass;
    let mut notes = Vec::new();
    if let TransportIo::Blocking { refusal } = &process.transport_io {
        notes.push(format!(
            "Bus session I/O: blocking. Cause: {}.",
            refusal.description()
        ));
    }
    if let Err(below) = floors
        .require_process
        .hold(process.process_unenforced, &process.namespace())
    {
        status = Status::Fail;
        notes.push(below);
    } else if !process.process_unenforced.is_empty() {
        status = Status::Warn;
        notes.push(format!(
            "Cause: {} {} See: platform.ptrace_scope.",
            process.namespace(),
            describe(process.process_unenforced)
        ));
    }
    if let Err(below) = floors
        .require_unit
        .hold(process.unit_unenforced, process.manager())
    {
        status = Status::Fail;
        notes.push(below);
    }
    let helper_floor = floors
        .require_helper
        .hold(process.helper_unenforced, process.manager());
    if let Err(below) = &helper_floor {
        status = Status::Fail;
        notes.push(below.clone());
    }
    // The covers of what the kernel does not enforce that the unit does
    // not enforce either.
    let neither = covers(daemon, enforcement).intersection(process.unit_unenforced);
    if !neither.is_empty() {
        status = status.max(Status::Warn);
        notes.push(format!(
            "Cause: neither the kernel sandbox nor the unit enforces {}. {} {} See: \
             platform.storage_helper.",
            names(neither),
            process.manager(),
            describe(neither)
        ));
    }
    if helper_floor.is_ok() && !process.helper_unenforced.is_empty() {
        status = status.max(Status::Info);
        notes.push(format!(
            "Cause: the storage helper does not enforce {}. {} See: platform.storage_helper.",
            names(process.helper_unenforced),
            process.manager()
        ));
    }
    if cfg!(unix) && process.custody_home.is_none() {
        status = status.max(Status::Warn);
        notes.push(
            "Cause: the account database names no usable home directory. Impact: custody is \
             unbounded and judges every directory from the root."
                .to_owned(),
        );
    }
    if status == Status::Pass {
        notes.push(PROCESS_EXPECTED.to_owned());
    }
    (status, process.fields(daemon), notes.join(" "))
}

/// A `sandbox.<daemon>.confinement` and a `sandbox.<daemon>.process` check
/// per expected daemon, from what the hub reports in `Reply::Status`, the
/// process judged under the configured floor.
fn confinement_checks(
    hub: Result<&HubStatus, &anyhow::Error>,
    layout: &Layout,
    expected: probe::Expected<'_>,
) -> Vec<Check> {
    let daemons = match expected {
        Ok(daemons) => daemons,
        Err(error) => return vec![Check::probe_failed("sandbox.confinement", CATEGORY, error)],
    };
    let floor = match floors(layout) {
        Ok(floor) => floor,
        Err(error) => return vec![Check::probe_failed("sandbox.floor", CATEGORY, &error)],
    };
    let report = match hub {
        Ok(hub) => &hub.enforcement,
        Err(error) => return vec![Check::probe_failed("sandbox.bus", CATEGORY, error)],
    };
    daemons
        .iter()
        .flat_map(|&daemon| {
            let reported = enforcement_of(report, daemon);
            let (status, value, description) =
                confinement_verdict(daemon, reported.map(|enforcement| &enforcement.confinement));
            let confinement = Check::new(
                format!("sandbox.{}.confinement", daemon.short_name()),
                CATEGORY,
                status,
                value,
                description,
            );
            let process = reported.map(|enforcement| {
                let (status, value, description) = process_verdict(daemon, enforcement, &floor);
                Check::new(
                    format!("sandbox.{}.process", daemon.short_name()),
                    CATEGORY,
                    status,
                    value,
                    description,
                )
            });
            std::iter::once(confinement).chain(process)
        })
        .collect()
}

/// One property of a confined process: a `/proc/<pid>/status` field, read
/// as proc(5) names its values.
struct Property {
    id: &'static str,
    /// The field of the check's value.
    key: &'static str,
    /// The field of `/proc/<pid>/status`.
    field: &'static str,
    /// The field's values, each with its name; the first is the one a
    /// confined daemon holds.
    values: &'static [(&'static str, &'static str)],
    /// The status when a daemon lacks the property.
    missing: Status,
    /// What the property does when enforced.
    enforces: &'static str,
    /// The change that enforces it, as an imperative sentence.
    action: &'static str,
}

impl Property {
    /// The name of the value a confined daemon holds.
    fn expected(&self) -> &'static str {
        self.values.first().map_or("", |value| value.1)
    }

    /// The name of the field's value `raw`; `raw` itself for one proc(5)
    /// does not name.
    fn named<'v>(&self, raw: &'v str) -> &'v str {
        self.values
            .iter()
            .find(|value| value.0 == raw)
            .map_or(raw, |value| value.1)
    }
}

const PROPERTIES: [Property; 2] = [
    Property {
        id: "sandbox.seccomp",
        key: "seccomp",
        field: "Seccomp",
        values: &[("2", "filter"), ("1", "strict"), ("0", "disabled")],
        missing: Status::Fail,
        enforces: "The seccomp filter limits each daemon to the system calls it declares.",
        action: "Restart the daemon and read its journal for the filter's load.",
    },
    Property {
        id: "sandbox.no_new_privs",
        key: "no-new-privs",
        field: "NoNewPrivs",
        values: &[("1", "set"), ("0", "unset")],
        missing: Status::Warn,
        enforces: "The kernel blocks each daemon from gaining privileges through setuid \
                   programs and file capabilities.",
        action: "Set NoNewPrivileges=yes in the daemon's unit.",
    },
];

/// The daemons among `pids` whose `property` does not hold, each with the
/// name of the value it holds, and how many of `pids` were read. A daemon
/// that exited between listing and reading is not read.
fn lacking(
    layout: &Layout,
    pids: &[(&'static str, u32)],
    property: &Property,
) -> anyhow::Result<(Vec<String>, usize)> {
    let mut lacking = Vec::new();
    let mut read = 0;
    for &(name, pid) in pids {
        let Some(status) = probe::proc_file(layout, &format!("{pid}/status"))? else {
            continue;
        };
        read += 1;
        match probe::status_field(&status, property.field) {
            Some(value) if property.named(value) == property.expected() => {}
            Some(value) => lacking.push(format!("{name}:{}", property.named(value))),
            None => lacking.push(format!("{name}:absent")),
        }
    }
    Ok((lacking, read))
}

/// The value is `<key>=<expected> daemons=<holding>/<read>`, and
/// `lacking=<daemon>:<its value>,...` where a daemon lacks the property.
/// The description states what the property does when enforced, the
/// criterion, and the change where a daemon lacks it.
fn property_check(layout: &Layout, pids: &[(&'static str, u32)], property: &Property) -> Check {
    let (key, expected) = (property.key, property.expected());
    match lacking(layout, pids, property) {
        Err(e) => Check::probe_failed(property.id, CATEGORY, &e),
        Ok((lacking, read)) if lacking.is_empty() => Check::new(
            property.id,
            CATEGORY,
            Status::Pass,
            format!("{key}={expected} daemons={read}/{read}"),
            format!(
                "Control: {} Expected: every running daemon at {key}={expected}.",
                property.enforces
            ),
        ),
        Ok((lacking, read)) => Check::new(
            property.id,
            CATEGORY,
            property.missing,
            format!(
                "{key}={expected} daemons={}/{read} lacking={}",
                read - lacking.len(),
                lacking.join(",")
            ),
            format!(
                "Control: {} Expected: every running daemon at {key}={expected}. Remediation: \
                 {}",
                property.enforces, property.action
            ),
        ),
    }
}

pub(super) fn checks(
    hub: Result<&HubStatus, &anyhow::Error>,
    layout: &Layout,
    expected: probe::Expected<'_>,
) -> Vec<Check> {
    let mut checks = confinement_checks(hub, layout, expected);
    checks.extend(PROPERTIES.iter().map(|property| {
        match probe::inspectable_daemons(expected, property.id, CATEGORY) {
            Err(check) => check,
            Ok(pids) => property_check(layout, &pids, property),
        }
    }));
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::LandlockEnforcement;

    /// A daemon is named with the value it holds, as proc(5) names it, and
    /// one that exited is not counted.
    #[test]
    fn unconfined_daemons_are_named_with_the_mode_they_hold() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        for (pid, status) in [(10, "Seccomp:\t2\nNoNewPrivs:\t1\n"), (11, "Seccomp:\t0\n")] {
            let dir = layout.proc_root().unwrap().join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("status"), status).unwrap();
        }
        let pids = [("wm", 10), ("secrets", 11), ("gone", 12)];
        let seccomp = property_check(&layout, &pids, &PROPERTIES[0]);
        assert_eq!(seccomp.status, Status::Fail);
        assert_eq!(
            seccomp.value,
            "seccomp=filter daemons=1/2 lacking=secrets:disabled"
        );
        assert_eq!(
            seccomp.description,
            "Control: The seccomp filter limits each daemon to the system calls it declares. \
             Expected: every running daemon at seccomp=filter. Remediation: Restart the daemon \
             and read its journal for the filter's load."
        );
        let nnp = property_check(&layout, &pids, &PROPERTIES[1]);
        assert_eq!(nnp.status, Status::Warn);
        assert_eq!(
            nnp.value,
            "no-new-privs=set daemons=1/2 lacking=secrets:absent"
        );
        let confined = property_check(&layout, &pids[..1], &PROPERTIES[0]);
        assert_eq!(
            (confined.status, confined.value.as_str()),
            (Status::Pass, "seccomp=filter daemons=1/1")
        );
        assert!(
            confined.description.ends_with("at seccomp=filter."),
            "{}",
            confined.description
        );
        // A value proc(5) does not name is stated as it is read.
        assert_eq!(PROPERTIES[0].named("7"), "7");
        assert_eq!(PROPERTIES[0].named("1"), "strict");
    }

    fn sandboxed(enforcement: LandlockEnforcement) -> Confinement {
        Confinement::Sandboxed(sesame_types::v1::SandboxEnforcement {
            architecture: sesame_types::v1::Architecture::X86_64,
            capabilities: sesame_types::v1::DaemonCapabilities::new([
                sesame_types::v1::DaemonCapability::BusClient,
            ])
            .unwrap(),
            kernel: sesame_types::v1::KernelEnforcement {
                landlock: enforcement,
                unenforced: match enforcement {
                    LandlockEnforcement::FullyEnforced => SandboxProtections::EMPTY,
                    _ => sesame_types::v1::SandboxProtection::Udp.into(),
                },
            },
            required: SandboxProtections::EMPTY,
            allowed_calls: 1,
        })
    }

    /// A daemon is judged against what it declares: absent or of another
    /// kind fails; a declared sandbox passes only fully enforced; the
    /// launcher, which declares none, is a condition and no verdict.
    #[cfg(target_os = "linux")]
    #[test]
    fn confinement_is_judged_against_the_declaration() {
        let verdict = |daemon, reported: Option<Confinement>| {
            confinement_verdict(daemon, reported.as_ref()).0
        };
        let (status, value, description) = confinement_verdict(Daemon::Secrets, None);
        assert_eq!(
            (status, value.as_str()),
            (Status::Fail, "confinement=not-connected")
        );
        assert!(
            description.contains("`systemctl --user start open-sesame-secrets.service`"),
            "{description}"
        );
        assert_eq!(
            verdict(Daemon::Secrets, Some(Confinement::UnitOnly)),
            Status::Fail,
            "a daemon declaring a sandbox reporting none"
        );
        assert_eq!(
            verdict(
                Daemon::Launcher,
                Some(sandboxed(LandlockEnforcement::FullyEnforced))
            ),
            Status::Fail,
            "a daemon reporting a sandbox it does not declare"
        );
        let (status, _, description) = confinement_verdict(
            Daemon::Secrets,
            Some(&sandboxed(LandlockEnforcement::FullyEnforced)),
        );
        assert_eq!(status, Status::Pass);
        assert!(
            description.starts_with("Expected: the kernel enforces every sandbox protection."),
            "{description}"
        );
        let (status, value, description) = confinement_verdict(
            Daemon::Wm,
            Some(&sandboxed(LandlockEnforcement::PartiallyEnforced)),
        );
        assert_eq!(status, Status::Warn);
        assert_eq!(
            value,
            "confinement=sandboxed landlock=partially-enforced kernel-enforced=8/9 \
             kernel-not-enforced=udp floor=unset seccomp-calls=1 capabilities=BusClient"
        );
        assert!(description.contains("platform.kernel"), "{description}");
        // What a daemon declares is no warning: a host where every daemon
        // runs as declared has none.
        let (status, value, description) =
            confinement_verdict(Daemon::Launcher, Some(&Confinement::UnitOnly));
        assert_eq!(
            (status, value.as_str()),
            (Status::Info, "confinement=unit-only")
        );
        assert!(
            description
                .starts_with("Rationale: the launcher applies no in-process sandbox by design."),
            "{description}"
        );
    }

    use sesame_types::v1::{
        Floor, HelperProtection, HelperProtections, ProcessProtection, ProcessProtections,
        UnitProtection, UserNamespace,
    };

    /// Floors of the sets `unit` and `process` name, no other set.
    fn floors(
        unit: &[UnitProtection],
        process: &[ProcessProtection],
    ) -> sesame_config::v1::SandboxConfig {
        sesame_config::v1::SandboxConfig {
            require_unit: Floor::stated(UnitProtections::of(unit)),
            require_process: Floor::stated(ProcessProtections::of(process)),
            ..sesame_config::v1::SandboxConfig::default()
        }
    }

    /// A sandboxed daemon the storage helper serves with every helper
    /// protection, whose kernel does not enforce `unenforced`, running in
    /// `user_namespace` without `unit` and `process`.
    fn enforcement(
        unenforced: &[sesame_types::v1::SandboxProtection],
        user_namespace: UserNamespace,
        unit: &[UnitProtection],
        process: &[ProcessProtection],
    ) -> DaemonEnforcement {
        DaemonEnforcement {
            confinement: Confinement::Sandboxed(sesame_types::v1::SandboxEnforcement {
                architecture: sesame_types::v1::Architecture::X86_64,
                capabilities: sesame_types::v1::DaemonCapabilities::new([
                    sesame_types::v1::DaemonCapability::BusClient,
                ])
                .unwrap(),
                kernel: sesame_types::v1::KernelEnforcement {
                    landlock: LandlockEnforcement::PartiallyEnforced,
                    unenforced: SandboxProtections::of(unenforced),
                },
                required: SandboxProtections::EMPTY,
                allowed_calls: 1,
            }),
            process: sesame_types::v1::ProcessEnforcement {
                transport_io: TransportIo::Ring,
                user_namespace,
                custody_home: Some(
                    sesame_types::v1::exact::NativePath::new("/home/alice").unwrap(),
                ),
                unit_unenforced: UnitProtections::of(unit),
                process_unenforced: ProcessProtections::of(process),
                helper_unenforced: HelperProtections::EMPTY,
            },
        }
    }

    /// The secrets daemon, which declares every unit protection.
    fn verdict(
        enforcement: &DaemonEnforcement,
        floors: &sesame_config::v1::SandboxConfig,
    ) -> (Status, String, String) {
        process_verdict(Daemon::Secrets, enforcement, floors)
    }

    /// A process with everything enforced passes and states the criterion
    /// it passed. Blocking I/O is stated and is no finding. Without
    /// custody's home bound it warns.
    #[test]
    fn a_process_with_every_protection_enforced_passes_and_states_its_criterion() {
        let whole = enforcement(&[], UserNamespace::Initial, &[], &[]);
        let (status, value, description) = verdict(&whole, &floors(&[], &[]));
        assert_eq!(status, Status::Pass, "{description}");
        assert_eq!(
            value,
            "io=ring user-namespace=initial custody-home=/home/alice unit-enforced=4/4 \
             process-enforced=1/1 helper-enforced=3/3"
        );
        assert_eq!(description, PROCESS_EXPECTED);

        let mut blocking = whole.clone();
        blocking.process.transport_io = TransportIo::Blocking {
            refusal: sesame_types::v1::RingRefusal::Absent,
        };
        let (status, value, description) = verdict(&blocking, &floors(&[], &[]));
        assert_eq!(status, Status::Pass);
        assert!(value.starts_with("io=blocking "), "{value}");
        assert_eq!(
            description,
            format!(
                "Bus session I/O: blocking. Cause: io_uring_setup returned ENOSYS. \
                 {PROCESS_EXPECTED}"
            )
        );

        let mut unbounded = whole;
        unbounded.process.custody_home = None;
        let (status, value, description) = verdict(&unbounded, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(value.contains(" custody-home=unbounded "), "{value}");
        assert!(
            description.contains("Impact: custody is unbounded"),
            "{description}"
        );
    }

    /// The form a user's service manager gives on a kernel that enforces
    /// the whole sandbox: no unit and no helper protection enforced. It is
    /// a condition and no verdict: each unit protection covers a kernel
    /// protection that is enforced, and the helper's are the host's. A
    /// floor that names a helper protection fails it with the floor's own
    /// line after the measured cause.
    #[test]
    fn a_process_the_users_manager_runs_is_a_condition_and_fails_below_the_helper_floor() {
        let mut users = enforcement(&[], UserNamespace::Initial, &UnitProtection::ALL, &[]);
        users.process.helper_unenforced = HelperProtections::ALL;
        let (status, value, description) = verdict(&users, &floors(&[], &[]));
        assert_eq!(status, Status::Info, "{description}");
        assert_eq!(
            value,
            "io=ring user-namespace=initial custody-home=/home/alice unit-enforced=0/4 \
             unit-not-enforced=system,home,session-bus,network process-enforced=1/1 \
             helper-enforced=0/3 helper-not-enforced=serving,listener-options,descriptor-refusal"
        );
        assert_eq!(
            description,
            "Cause: the storage helper does not enforce \
             serving,listener-options,descriptor-refusal. The user service manager runs the \
             daemon. See: platform.storage_helper."
        );
        let floored = sesame_config::v1::SandboxConfig {
            require_helper: Floor::stated(HelperProtection::Serving.into()),
            ..sesame_config::v1::SandboxConfig::default()
        };
        let (status, _, description) = verdict(&users, &floored);
        assert_eq!(status, Status::Fail);
        assert_eq!(
            description,
            "Policy: [global.sandbox] require_helper includes serving. Source: default. Cause: \
             The user service manager runs the daemon. serving: not enforced. Control: The \
             storage helper holds the audit checkpoints and runs the daemons as system \
             services. Remediation: Install the storage helper on a kernel with peer-pidfd, \
             pidfs and pidfd-information."
        );
    }

    /// A process whose `untraceable` is not enforced warns with the
    /// namespace it runs in, what the protection does when enforced, and
    /// the change that enforces it. Under a floor that names the
    /// protection it fails with the floor's own line.
    #[test]
    fn a_traceable_process_warns_and_fails_below_the_process_floor() {
        use ProcessProtection::Untraceable;
        let owned = enforcement(
            &[],
            UserNamespace::Private { mapped: 1 },
            &[],
            &[Untraceable],
        );
        let (status, value, description) = verdict(&owned, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(
            value.contains(" process-enforced=0/1 process-not-enforced=untraceable "),
            "{value}"
        );
        assert_eq!(
            description,
            "Cause: The daemon runs in a user namespace of its user that maps 1 uid. \
             untraceable: not enforced. Control: The kernel blocks other processes of the user \
             from attaching a debugger to the daemon. Remediation: Run the daemon in the \
             initial user namespace, or set kernel.yama.ptrace_scope=3. See: \
             platform.ptrace_scope."
        );
        let unread = enforcement(&[], UserNamespace::Unread, &[], &[Untraceable]);
        let (status, _, description) = verdict(&unread, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(
            description.contains("The daemon's user namespace is unread."),
            "{description}"
        );

        let (status, _, description) = verdict(&owned, &floors(&[], &[Untraceable]));
        assert_eq!(status, Status::Fail);
        let floors_line = floors(&[], &[Untraceable])
            .require_process
            .hold(Untraceable.into(), &owned.process.namespace())
            .unwrap_err();
        assert!(
            floors_line.starts_with(
                "Policy: [global.sandbox] require_process includes untraceable. Source: \
                 default. Cause: The daemon runs in a user namespace of its user that maps 1 \
                 uid. untraceable: not enforced."
            ),
            "{floors_line}"
        );
        assert_eq!(description, floors_line);
    }

    /// A unit protection that is not enforced warns only where the kernel
    /// protection it covers is not enforced either, with its setting and
    /// the check that reports the helper. One the floor names fails
    /// whatever the kernel enforces.
    #[test]
    fn a_unit_protection_warns_where_it_is_the_one_control_and_fails_below_the_floor() {
        use UnitProtection::{Home, Network, SessionBus, System};
        use sesame_types::v1::SandboxProtection::{
            Filesystem, IoUringOperations, PathnameSockets, Udp,
        };
        let on = |kernel: &[_], transport_io| {
            let mut reported =
                enforcement(kernel, UserNamespace::Initial, &UnitProtection::ALL, &[]);
            reported.process.transport_io = transport_io;
            verdict(&reported, &floors(&[], &[]))
        };
        let without = |kernel: &[_]| on(kernel, TransportIo::Ring);
        // A process the kernel refuses rings creates none to restrict.
        let blocking = TransportIo::Blocking {
            refusal: sesame_types::v1::RingRefusal::Forbidden,
        };
        assert_eq!(on(&[IoUringOperations], blocking).0, Status::Pass);
        // A kernel protection no unit protection covers.
        assert_eq!(without(&[Udp]).0, Status::Pass);
        assert_eq!(
            without(&[PathnameSockets]).2,
            "Cause: neither the kernel sandbox nor the unit enforces session-bus. The system \
             service manager runs the daemon. session-bus: not enforced. Control: The session \
             D-Bus socket is hidden from the daemon. Remediation: Run the daemon as a system \
             service with InaccessiblePaths=%t/bus. See: platform.storage_helper."
        );
        for (kernel, named, others) in [
            (
                PathnameSockets,
                "InaccessiblePaths=",
                ["PrivateNetwork=yes", "ProtectSystem=strict"],
            ),
            (
                IoUringOperations,
                "PrivateNetwork=yes",
                ["InaccessiblePaths=", "ProtectSystem=strict"],
            ),
            (
                Filesystem,
                "ProtectHome=read-only",
                ["InaccessiblePaths=", "PrivateNetwork=yes"],
            ),
        ] {
            let (status, _, description) = without(&[kernel]);
            assert_eq!(status, Status::Warn, "{kernel}");
            assert!(description.contains(named), "{kernel}: {description}");
            for other in others {
                assert!(!description.contains(other), "{kernel}: {description}");
            }
        }
        // With the cover enforced, the same kernel protection is no finding.
        let hidden = enforcement(
            &[PathnameSockets],
            UserNamespace::Initial,
            &[System, Home, Network],
            &[],
        );
        assert_eq!(verdict(&hidden, &floors(&[], &[])).0, Status::Pass);

        let whole = enforcement(&[], UserNamespace::Initial, &[System, Home, Network], &[]);
        let (status, _, description) = verdict(&whole, &floors(&[SessionBus], &[]));
        assert_eq!(status, Status::Pass, "{description}");
        let (status, _, description) = verdict(&whole, &floors(&[SessionBus, Network], &[]));
        assert_eq!(status, Status::Fail);
        assert!(
            description.contains(
                "Policy: [global.sandbox] require_unit includes network. Source: default. \
                 Cause: The system service manager runs the daemon. network: not enforced."
            ) && description.contains("PrivateNetwork=yes")
                && !description.contains("InaccessiblePaths="),
            "{description}"
        );
    }

    /// The launcher declares no sandbox and the system and home
    /// protections alone. As a system service with both enforced it
    /// passes: the session bus and the network are not its service's to
    /// hide, and neither is named. Under the user's service manager the
    /// two it declares are the one control, and their absence warns.
    #[test]
    fn the_launcher_is_held_to_the_unit_protections_it_declares() {
        use UnitProtection::{Network, SessionBus};
        let mut launcher = enforcement(&[], UserNamespace::Initial, &[SessionBus, Network], &[]);
        launcher.confinement = Confinement::UnitOnly;
        let (status, value, description) =
            process_verdict(Daemon::Launcher, &launcher, &floors(&[], &[]));
        assert_eq!(status, Status::Pass, "{description}");
        assert!(value.contains(" unit-enforced=2/2 "), "{value}");
        assert!(
            !description.contains("session-bus") && !description.contains("PrivateNetwork"),
            "{description}"
        );

        launcher.process.unit_unenforced = UnitProtections::ALL;
        let (status, value, description) =
            process_verdict(Daemon::Launcher, &launcher, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(
            value.contains(" unit-enforced=0/2 unit-not-enforced=system,home "),
            "{value}"
        );
        assert!(
            description.contains("ProtectSystem=strict")
                && description.contains("ProtectHome=read-only")
                && !description.contains("PrivateNetwork=yes")
                && !description.contains("InaccessiblePaths="),
            "{description}"
        );
    }

    /// A kernel whose Landlock is whole and that takes no `io_uring`
    /// restriction warns. Linux 6.12 to 6.19 is such a kernel.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_kernel_without_the_io_uring_restriction_warns_whatever_its_landlock() {
        let enforcement = |landlock| {
            Confinement::Sandboxed(sesame_types::v1::SandboxEnforcement {
                architecture: sesame_types::v1::Architecture::X86_64,
                capabilities: sesame_types::v1::DaemonCapabilities::new([
                    sesame_types::v1::DaemonCapability::BusClient,
                ])
                .unwrap(),
                kernel: sesame_types::v1::KernelEnforcement {
                    landlock,
                    unenforced: sesame_types::v1::SandboxProtection::IoUringOperations.into(),
                },
                required: SandboxProtections::EMPTY,
                allowed_calls: 1,
            })
        };
        let (status, value, _) = confinement_verdict(
            Daemon::Secrets,
            Some(&enforcement(LandlockEnforcement::FullyEnforced)),
        );
        assert_eq!(status, Status::Warn);
        assert!(
            value.contains("kernel-not-enforced=io-uring-operations"),
            "{value}"
        );
    }
}
