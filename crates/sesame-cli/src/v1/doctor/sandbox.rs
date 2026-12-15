//! Sandbox checks: every daemon's confinement as it announced it, against
//! the confinement it declares. Its process's posture: the I/O of its bus
//! sessions, its user namespace, custody's home bound, and the unit,
//! process and helper protections that are off, each stated with its
//! measured cause and held to the configured floors. The seccomp filter
//! mode and `no_new_privs` of every running daemon.

use sesame_layout::v1::Layout;
use sesame_types::v1::{
    Confinement, Daemon, DaemonPosture, HubRequest, KernelPosture, Reply, SecurityLevel,
    TransportIo, UnitProtection,
};

use super::probe;
use super::{Check, Status};
use crate::v1::ipc::Bus;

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

/// The verdict on `daemon` reporting `reported`: the severity, the value,
/// and the description. `reported` is `None` for a daemon that is not
/// connected to the bus. `sesame status` marks each daemon's line with the
/// same severity.
pub(crate) fn confinement_verdict(
    daemon: Daemon,
    reported: Option<&Confinement>,
) -> (Status, String, String) {
    let declared = declared_kind(daemon);
    let Some(confinement) = reported else {
        return (
            Status::Fail,
            "not-connected".into(),
            format!(
                "The daemon is disconnected from the bus. Run `systemctl --user start \
                 open-sesame-{}.service`.",
                daemon.short_name()
            ),
        );
    };
    if confinement.kind() != declared {
        return (
            Status::Fail,
            confinement.to_string(),
            format!(
                "The daemon declares {declared} and reports {}. Reinstall the package.",
                confinement.kind()
            ),
        );
    }
    let (status, description) = match confinement {
        Confinement::Sandboxed(posture) => kernel_verdict(&posture.kernel),
        Confinement::UnitOnly => (
            Status::Warn,
            "The launcher runs without an in-process sandbox by declaration. It starts \
             applications on the session bus with StartTransientUnit. Unit protections confine \
             it."
            .to_owned(),
        ),
        Confinement::Unsupported => (
            Status::Warn,
            "In-process sandboxing is implemented on Linux.".to_owned(),
        ),
    };
    (status, confinement.to_string(), description)
}

/// The verdict on a sandboxed daemon's kernel: a pass only when the kernel
/// enforces every protection the daemon asked of it. What each protection
/// that is off requires, does when on, and the change that turns it on are
/// stated once, by `platform.kernel`.
fn kernel_verdict(kernel: &KernelPosture) -> (Status, String) {
    match kernel.unenforced.as_slice() {
        [] => (Status::Pass, String::new()),
        unenforced => (
            Status::Warn,
            format!(
                "Off in the kernel sandbox: {}. Landlock is {}. platform.kernel states what \
                 each requires and the change that turns it on.",
                sesame_types::v1::names(unenforced),
                kernel.landlock
            ),
        ),
    }
}

/// The floors `[global.sandbox]` states in `layout`'s configuration as it
/// is now, which a process's posture is held to.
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

/// The unit protections that cover a kernel protection which is off for a
/// daemon of `posture`, as `Condition::covered_by` names them. Where one
/// of these is off too, neither layer is on.
///
/// - A sandboxed daemon: the covers of each protection its kernel does
///   not enforce. `io-uring-operations` counts only where the daemon runs
///   rings, which its posture states as `io=ring`.
/// - A daemon that declares no in-process sandbox: the covers of every
///   kernel protection but `pathname-sockets`, since the session bus is
///   the launcher's work, which `confinement_verdict` states.
fn covers(posture: &DaemonPosture) -> Vec<UnitProtection> {
    use sesame_types::v1::Condition;
    use sesame_types::v1::SandboxProtection::{self, IoUringOperations, PathnameSockets};
    let off: Vec<SandboxProtection> = match &posture.confinement {
        Confinement::Sandboxed(sandbox) => sandbox
            .kernel
            .unenforced
            .iter()
            .copied()
            .filter(|protection| {
                *protection != IoUringOperations
                    || posture.process.transport_io == TransportIo::Ring
            })
            .collect(),
        Confinement::UnitOnly | Confinement::Unsupported => SandboxProtection::ALL
            .iter()
            .copied()
            .filter(|protection| *protection != PathnameSockets)
            .collect(),
    };
    off.iter()
        .flat_map(|protection| protection.covered_by().iter().copied())
        .collect()
}

/// The verdict on a daemon's process posture: the worst of its findings,
/// the value as one line of fields, and each finding as
/// `sesame_types::v1::describe` states it, after the measured cause.
///
/// - A process protection that is off warns.
/// - A unit protection that is off warns where [`covers`] names it: the
///   kernel protection it covers is off too. It is no finding otherwise.
/// - A protection a floor names fails, with the line `Floor::hold`
///   returns.
/// - A helper protection that is off is no finding: the value states it,
///   and only its floor fails it.
/// - A layer the platform lacks is no finding: custody is Unix's.
pub(crate) fn process_verdict(
    posture: &DaemonPosture,
    floors: &sesame_config::v1::SandboxConfig,
) -> (Status, String, String) {
    use sesame_types::v1::{Floor, describe, names};
    let process = &posture.process;
    let mut status = Status::Pass;
    let mut notes = Vec::new();
    if let TransportIo::Blocking { cause } = &process.transport_io {
        notes.push(format!("Bus sessions run on blocking I/O: {cause}."));
    }
    if let Err(below) = floors
        .require_process
        .hold(&process.process_unenforced, &process.namespace())
    {
        status = Status::Fail;
        notes.push(below);
    } else if !process.process_unenforced.is_empty() {
        status = Status::Warn;
        notes.push(format!(
            "{} {} platform.ptrace_scope reports the host's setting.",
            process.namespace(),
            describe(&process.process_unenforced)
        ));
    }
    if let Err(below) = floors
        .require_unit
        .hold(&process.unit_unenforced, process.manager())
    {
        status = Status::Fail;
        notes.push(below);
    }
    if let Err(below) = floors
        .require_helper
        .hold(&process.helper_unenforced, process.manager())
    {
        status = Status::Fail;
        notes.push(below);
    }
    let both_off = Floor::from(covers(posture).as_slice()).below(&process.unit_unenforced);
    if !both_off.is_empty() {
        status = status.max(Status::Warn);
        notes.push(format!(
            "Off in the kernel sandbox and in the unit: {}. {} {}",
            names(&both_off),
            process.manager(),
            describe(&both_off)
        ));
    }
    if cfg!(unix) && process.custody_home.is_none() {
        status = status.max(Status::Warn);
        notes.push(
            "Custody has no home bound. The account database names no usable home directory."
                .to_owned(),
        );
    }
    (status, process.to_string(), notes.join(" "))
}

/// A `sandbox.<daemon>.confinement` and a `sandbox.<daemon>.process` check
/// per expected daemon, from the posture the hub reports in
/// `Reply::Status`, the process judged under the configured floor.
async fn confinement_checks(bus: &mut Bus, layout: &Layout) -> Vec<Check> {
    let daemons = match probe::expected_daemons() {
        Ok(daemons) => daemons,
        Err(error) => return vec![Check::probe_failed("sandbox.confinement", CATEGORY, &error)],
    };
    let floor = match floors(layout) {
        Ok(floor) => floor,
        Err(error) => return vec![Check::probe_failed("sandbox.floor", CATEGORY, &error)],
    };
    let client = match bus.joined().await {
        Ok(client) => client,
        Err(error) => return vec![Check::probe_failed("sandbox.bus", CATEGORY, &error)],
    };
    let report = match crate::v1::ipc::rpc(client, HubRequest::Status, SecurityLevel::Internal)
        .await
    {
        Ok(Reply::Status { posture, .. }) => posture,
        Ok(other) => {
            return vec![Check::probe_failed(
                "sandbox.confinement",
                CATEGORY,
                &crate::v1::helpers::unexpected(&other),
            )];
        }
        Err(error) => return vec![Check::probe_failed("sandbox.confinement", CATEGORY, &error)],
    };
    daemons
        .into_iter()
        .flat_map(|daemon| {
            let reported: Option<&DaemonPosture> = report
                .iter()
                .find(|(reporter, _)| *reporter == daemon)
                .map(|(_, posture)| posture);
            let (status, value, description) =
                confinement_verdict(daemon, reported.map(|posture| &posture.confinement));
            let confinement = Check::new(
                format!("sandbox.{}.confinement", daemon.short_name()),
                CATEGORY,
                status,
                value,
                description,
            );
            let process = reported.map(|posture| {
                let (status, value, description) = process_verdict(posture, &floor);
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

/// One sandbox property: a `/proc/<pid>/status` field and the value it
/// holds on a confined daemon.
struct Property {
    id: &'static str,
    field: &'static str,
    expected: &'static str,
    /// The severity when a daemon lacks the property.
    missing: Status,
    /// What the property does when on.
    enforces: &'static str,
    /// The change that turns it on, as an imperative sentence.
    action: &'static str,
}

const PROPERTIES: [Property; 2] = [
    Property {
        id: "sandbox.seccomp",
        field: "Seccomp",
        expected: "2",
        missing: Status::Fail,
        enforces: "The seccomp filter limits each daemon to the system calls it declares.",
        action: "Restart the daemon and read its journal for the filter's load.",
    },
    Property {
        id: "sandbox.no_new_privs",
        field: "NoNewPrivs",
        expected: "1",
        missing: Status::Warn,
        enforces: "The kernel blocks each daemon from gaining privileges through setuid \
                   programs and file capabilities.",
        action: "Set NoNewPrivileges=yes in the daemon's unit.",
    },
];

/// The daemons among `pids` whose `property` does not hold. A daemon that
/// exited between listing and reading is skipped.
fn lacking(
    layout: &Layout,
    pids: &[(&'static str, u32)],
    property: &Property,
) -> anyhow::Result<Vec<String>> {
    let mut lacking = Vec::new();
    for &(name, pid) in pids {
        let Some(status) = probe::proc_file(layout, &format!("{pid}/status"))? else {
            continue;
        };
        match probe::status_field(&status, property.field) {
            Some(value) if value == property.expected => {}
            Some(value) => lacking.push(format!("{name}:{value}")),
            None => lacking.push(format!("{name}:absent")),
        }
    }
    Ok(lacking)
}

/// The value is `<field>=<expected> off=<daemon>:<its value>,...`, `off`
/// being `none` where every daemon holds the property. The description
/// states what the property does when on, and the change where one is off.
fn property_check(layout: &Layout, pids: &[(&'static str, u32)], property: &Property) -> Check {
    let value = |off: &str| format!("{}={} off={off}", property.field, property.expected);
    match lacking(layout, pids, property) {
        Err(e) => Check::probe_failed(property.id, CATEGORY, &e),
        Ok(lacking) if lacking.is_empty() => Check::new(
            property.id,
            CATEGORY,
            Status::Pass,
            value("none"),
            format!("When on: {}", property.enforces),
        ),
        Ok(lacking) => Check::new(
            property.id,
            CATEGORY,
            property.missing,
            value(&lacking.join(",")),
            format!("When on: {} {}", property.enforces, property.action),
        ),
    }
}

pub async fn checks(bus: &mut Bus, layout: &Layout) -> Vec<Check> {
    let mut checks = confinement_checks(bus, layout).await;
    checks.extend(PROPERTIES.iter().map(|property| {
        match probe::inspectable_daemons(property.id, CATEGORY) {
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

    #[test]
    fn unconfined_daemons_are_named() {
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
        assert_eq!(seccomp.value, "Seccomp=2 off=secrets:0");
        assert_eq!(
            seccomp.description,
            "When on: The seccomp filter limits each daemon to the system calls it declares. \
             Restart the daemon and read its journal for the filter's load."
        );
        let nnp = property_check(&layout, &pids, &PROPERTIES[1]);
        assert_eq!(nnp.status, Status::Warn);
        assert_eq!(nnp.value, "NoNewPrivs=1 off=secrets:absent");
        let confined = property_check(&layout, &pids[..1], &PROPERTIES[0]);
        assert_eq!(
            (confined.status, confined.value.as_str()),
            (Status::Pass, "Seccomp=2 off=none")
        );
    }

    fn sandboxed(enforcement: LandlockEnforcement) -> Confinement {
        Confinement::Sandboxed(sesame_types::v1::SandboxPosture {
            architecture: std::env::consts::ARCH.into(),
            capabilities: vec!["BusClient".into()],
            kernel: sesame_types::v1::KernelPosture {
                landlock: enforcement,
                unenforced: match enforcement {
                    LandlockEnforcement::FullyEnforced => vec![],
                    _ => vec![sesame_types::v1::SandboxProtection::Udp],
                },
            },
            required: vec![],
            allowed_calls: vec!["read".into()],
        })
    }

    /// A daemon is judged against what it declares: absent or of another
    /// kind fails; a declared sandbox passes only fully enforced; the
    /// unsandboxed launcher, as it declares, warns of what it holds.
    #[cfg(target_os = "linux")]
    #[test]
    fn confinement_is_judged_against_the_declaration() {
        let verdict = |daemon, reported: Option<Confinement>| {
            confinement_verdict(daemon, reported.as_ref()).0
        };
        assert_eq!(verdict(Daemon::Secrets, None), Status::Fail);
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
        assert_eq!(
            verdict(
                Daemon::Secrets,
                Some(sandboxed(LandlockEnforcement::FullyEnforced))
            ),
            Status::Pass
        );
        let (status, value, description) = confinement_verdict(
            Daemon::Wm,
            Some(&sandboxed(LandlockEnforcement::PartiallyEnforced)),
        );
        assert_eq!(status, Status::Warn);
        assert!(
            value.contains("landlock=partially-enforced unenforced=udp"),
            "{value}"
        );
        assert!(description.contains("platform.kernel"), "{description}");
        let (status, _, description) =
            confinement_verdict(Daemon::Launcher, Some(&Confinement::UnitOnly));
        assert_eq!(status, Status::Warn);
        assert!(description.contains("StartTransientUnit"), "{description}");
    }

    use sesame_types::v1::{Condition, Floor, ProcessProtection, UserNamespace};

    /// Floors of `unit` and `process`, no other set.
    fn floors(
        unit: &[UnitProtection],
        process: &[ProcessProtection],
    ) -> sesame_config::v1::SandboxConfig {
        sesame_config::v1::SandboxConfig {
            require_unit: Floor::from(unit),
            require_process: Floor::from(process),
            ..sesame_config::v1::SandboxConfig::default()
        }
    }

    /// A sandboxed daemon whose kernel does not enforce `unenforced`,
    /// running in `user_namespace` without `unit` and `process`.
    fn posture(
        unenforced: &[sesame_types::v1::SandboxProtection],
        user_namespace: UserNamespace,
        unit: &[UnitProtection],
        process: &[ProcessProtection],
    ) -> DaemonPosture {
        DaemonPosture {
            confinement: Confinement::Sandboxed(sesame_types::v1::SandboxPosture {
                architecture: std::env::consts::ARCH.into(),
                capabilities: vec!["BusClient".into()],
                kernel: sesame_types::v1::KernelPosture {
                    landlock: LandlockEnforcement::PartiallyEnforced,
                    unenforced: unenforced.to_vec(),
                },
                required: vec![],
                allowed_calls: vec!["read".into()],
            }),
            process: sesame_types::v1::ProcessPosture {
                transport_io: TransportIo::Blocking {
                    cause: "io_uring_setup returned ENOSYS".into(),
                },
                user_namespace,
                custody_home: Some("/home/alice".into()),
                unit_unenforced: unit.to_vec(),
                process_unenforced: process.to_vec(),
                helper_unenforced: sesame_types::v1::HelperProtection::ALL.to_vec(),
            },
        }
    }

    /// The form a user's service manager gives on a kernel that enforces
    /// the whole sandbox: the initial user namespace, every unit
    /// protection off, untraceable. It passes: each unit protection covers
    /// a kernel protection that is on. A helper protection that is off is
    /// no finding, and fails under a floor that names it with the floor's
    /// own line after the measured cause. Without custody's home bound it
    /// warns.
    #[test]
    fn a_process_the_sandbox_closes_every_risk_of_passes_without_a_namespace() {
        let whole = posture(&[], UserNamespace::Initial, UnitProtection::ALL, &[]);
        let (status, value, description) = process_verdict(&whole, &floors(&[], &[]));
        assert_eq!(status, Status::Pass, "{description}");
        assert_eq!(
            value,
            "io=blocking namespace=initial custody-home=/home/alice \
             unit-unenforced=system,home,session-bus,network process-unenforced=none \
             helper-unenforced=serving,listener-options,descriptor-refusal"
        );
        let blocking = "Bus sessions run on blocking I/O: io_uring_setup returned ENOSYS.";
        assert_eq!(description, blocking);
        let floored = sesame_config::v1::SandboxConfig {
            require_helper: Floor::from([sesame_types::v1::HelperProtection::Serving].as_slice()),
            ..sesame_config::v1::SandboxConfig::default()
        };
        let (status, _, description) = process_verdict(&whole, &floored);
        assert_eq!(status, Status::Fail);
        assert_eq!(
            description,
            format!(
                "{blocking} Policy [global.sandbox] require_helper names serving. Source: \
                 default. The user service manager runs the daemon. serving is off. When on: \
                 The storage helper holds the audit checkpoints and runs the daemons as system \
                 services. Install the storage helper on a kernel with peer-pidfd, pidfs and \
                 pidfd-information."
            )
        );
        let mut unbounded = whole;
        unbounded.process.custody_home = None;
        let (status, _, description) = process_verdict(&unbounded, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(description.contains("no home bound"), "{description}");
    }

    /// A process whose `untraceable` is off warns with the namespace it
    /// runs in, what the protection does when on, and the change that
    /// turns it on. Under a floor that names the protection it fails with
    /// the floor's own line.
    #[test]
    fn a_traceable_process_warns_and_fails_below_the_process_floor() {
        use ProcessProtection::Untraceable;
        let owned = posture(
            &[],
            UserNamespace::Private { mapped: 1 },
            &[],
            &[Untraceable],
        );
        let (status, value, description) = process_verdict(&owned, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(
            value.contains(" process-unenforced=untraceable "),
            "{value}"
        );
        assert!(
            description.ends_with(
                "The daemon runs in a user namespace of its user that maps 1 uid. untraceable \
                 is off. When on: The kernel blocks other processes of the user from attaching \
                 a debugger to the daemon. Run the daemon in the initial user namespace, or set \
                 kernel.yama.ptrace_scope=3. platform.ptrace_scope reports the host's setting."
            ),
            "{description}"
        );
        let unread = posture(&[], UserNamespace::Unread, &[], &[Untraceable]);
        let (status, _, description) = process_verdict(&unread, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(
            description.contains("The daemon's user namespace is unread."),
            "{description}"
        );

        let (status, _, description) = process_verdict(&owned, &floors(&[], &[Untraceable]));
        assert_eq!(status, Status::Fail);
        let floors_line = floors(&[], &[Untraceable])
            .require_process
            .hold(&[Untraceable], &owned.process.namespace())
            .unwrap_err();
        assert!(
            floors_line.starts_with(
                "Policy [global.sandbox] require_process names untraceable. Source: default. \
                 The daemon runs in a user namespace of its user that maps 1 uid. untraceable \
                 is off."
            ),
            "{floors_line}"
        );
        assert!(description.ends_with(&floors_line), "{description}");
    }

    /// A unit protection that is off warns only where the kernel
    /// protection it covers is off too, with its setting. One the floor
    /// names fails whatever the kernel enforces.
    #[test]
    fn a_namespace_protection_warns_where_it_is_the_one_control_and_fails_below_the_floor() {
        use UnitProtection::{Home, Network, SessionBus, System};
        use sesame_types::v1::SandboxProtection::{
            Filesystem, IoUringOperations, PathnameSockets, Udp,
        };
        let on = |kernel: &[_], transport_io| {
            let mut reported = posture(kernel, UserNamespace::Initial, UnitProtection::ALL, &[]);
            reported.process.transport_io = transport_io;
            process_verdict(&reported, &floors(&[], &[]))
        };
        let without = |kernel: &[_]| on(kernel, TransportIo::Ring);
        // A process the kernel refuses rings creates none to restrict.
        let blocking = TransportIo::Blocking {
            cause: "io_uring_setup returned EPERM".into(),
        };
        assert_eq!(on(&[IoUringOperations], blocking).0, Status::Pass);
        // A kernel protection no unit protection covers.
        assert_eq!(without(&[Udp]).0, Status::Pass);
        assert_eq!(
            without(&[PathnameSockets]).2,
            "Off in the kernel sandbox and in the unit: session-bus. The user service manager \
             runs the daemon. session-bus is off. Requires InaccessiblePaths=%t/bus. When on: \
             The session D-Bus socket is hidden from the daemon. Run the daemon as a system \
             service with InaccessiblePaths=%t/bus."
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
        // With the cover on, the same kernel protection off is no finding.
        let hidden = posture(
            &[PathnameSockets],
            UserNamespace::Initial,
            &[System, Home, Network],
            &[],
        );
        assert_eq!(process_verdict(&hidden, &floors(&[], &[])).0, Status::Pass);

        let whole = posture(&[], UserNamespace::Initial, &[System, Home, Network], &[]);
        let (status, _, description) = process_verdict(&whole, &floors(&[SessionBus], &[]));
        assert_eq!(status, Status::Pass, "{description}");
        let (status, _, description) =
            process_verdict(&whole, &floors(&[SessionBus, Network], &[]));
        assert_eq!(status, Status::Fail);
        assert!(
            description.contains(
                "Policy [global.sandbox] require_unit names network. Source: default. The user \
                 service manager runs the daemon. network is off."
            ) && description.contains("PrivateNetwork=yes")
                && !description.contains("InaccessiblePaths="),
            "{description}"
        );
    }

    /// The launcher declares no sandbox: every unit protection but the
    /// session bus, which is its work, covers a kernel protection that is
    /// off.
    #[test]
    fn the_unsandboxed_launcher_is_held_by_its_namespaces_alone() {
        let mut launcher = posture(&[], UserNamespace::Initial, UnitProtection::ALL, &[]);
        launcher.confinement = Confinement::UnitOnly;
        let (status, _, description) = process_verdict(&launcher, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(
            description.contains("ProtectSystem=strict")
                && description.contains("PrivateNetwork=yes")
                && !description.contains("InaccessiblePaths="),
            "{description}"
        );
    }

    /// A kernel whose Landlock is whole and that takes no `io_uring`
    /// restriction warns. Linux 6.12 to 6.19 is such a kernel.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_kernel_without_the_io_uring_restriction_warns_whatever_its_landlock() {
        let posture = |landlock| {
            Confinement::Sandboxed(sesame_types::v1::SandboxPosture {
                architecture: std::env::consts::ARCH.into(),
                capabilities: vec!["BusClient".into()],
                kernel: sesame_types::v1::KernelPosture {
                    landlock,
                    unenforced: vec![sesame_types::v1::SandboxProtection::IoUringOperations],
                },
                required: vec![],
                allowed_calls: vec!["read".into()],
            })
        };
        let (status, value, _) = confinement_verdict(
            Daemon::Secrets,
            Some(&posture(LandlockEnforcement::FullyEnforced)),
        );
        assert_eq!(status, Status::Warn);
        assert!(value.contains("unenforced=io-uring-operations"), "{value}");
    }
}
