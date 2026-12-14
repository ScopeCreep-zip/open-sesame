//! Sandbox checks — every daemon's confinement as it announced it, against
//! the confinement it declares; its process's posture (the I/O of its bus
//! sessions, its user namespace, custody's home bound, the namespace and
//! process protections that are not in effect, each judged by the risk it
//! leaves open and under the configured floors); and the seccomp filter
//! mode and `no_new_privs` of every running daemon.

use sesame_layout::v1::Layout;
use sesame_types::v1::{
    Confinement, Daemon, DaemonPosture, HubRequest, KernelPosture, LandlockEnforcement,
    ProcessProtection, Reply, SecurityLevel, TransportIo, UnitProtection, UserNamespace,
};

use super::probe;
use super::{Check, Status};
use crate::v1::ipc::Bus;

const CATEGORY: &str = "sandbox";

/// The kind of confinement `daemon` declares: `sandboxed` when it declares
/// capabilities (`sesame_daemon::v1::sandbox::declared`), `unit-only` when it
/// declares none, `unsupported` where no in-process sandbox exists.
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

/// The verdict on `daemon` reporting `reported` (`None`: not connected to
/// the bus): the severity, the value, and the description. `sesame status`
/// marks each daemon's line with the same severity.
pub(crate) fn confinement_verdict(
    daemon: Daemon,
    reported: Option<&Confinement>,
) -> (Status, String, String) {
    let declared = declared_kind(daemon);
    let Some(confinement) = reported else {
        return (
            Status::Fail,
            "not connected: no confinement reported".into(),
            "a daemon reports its confinement when it connects to the bus; start it".into(),
        );
    };
    if confinement.kind() != declared {
        return (
            Status::Fail,
            confinement.to_string(),
            format!("the daemon declares {declared}: it runs other than it declares"),
        );
    }
    let (status, description) = match confinement {
        Confinement::Sandboxed(posture) => kernel_verdict(&posture.kernel),
        Confinement::UnitOnly => (
            Status::Warn,
            "unconfined by design: the launcher holds the session bus, where the service \
             manager runs any command it is asked (StartTransientUnit); its unit's hardening \
             alone"
                .to_owned(),
        ),
        Confinement::Unsupported => (
            Status::Warn,
            "this platform has no in-process sandbox".to_owned(),
        ),
    };
    (status, confinement.to_string(), description)
}

/// The verdict on a sandboxed daemon's kernel: a pass only when the kernel
/// enforces every protection the daemon asked of it. What each unenforced
/// protection leaves open is stated once, by `platform.kernel`.
fn kernel_verdict(kernel: &KernelPosture) -> (Status, String) {
    match (kernel.landlock, kernel.unenforced.as_slice()) {
        (LandlockEnforcement::NotEnforced, _) => (
            Status::Warn,
            "kernel has no Landlock: seccomp and the unit only".to_owned(),
        ),
        (_, []) => (
            Status::Pass,
            "Landlock, the io_uring restriction and seccomp as declared".to_owned(),
        ),
        (_, _) => (
            Status::Warn,
            "kernel enforces part of the sandbox: platform.kernel names each gap; \
             [global.sandbox] require makes a protection a floor"
                .to_owned(),
        ),
    }
}

/// The floors a process's posture is held to (`[global.sandbox]
/// require_unit`, `require_process`), each with the layers that set it,
/// as `FloorOrigins::describe` states them.
pub(crate) struct PostureFloors {
    pub(crate) unit: Vec<UnitProtection>,
    pub(crate) unit_origin: String,
    pub(crate) process: Vec<ProcessProtection>,
    pub(crate) process_origin: String,
}

impl PostureFloors {
    /// No floor, stated as `origin`: what a verdict is held to where the
    /// configuration that states the floors is not read.
    pub(crate) fn none(origin: &str) -> Self {
        Self {
            unit: Vec::new(),
            unit_origin: origin.to_owned(),
            process: Vec::new(),
            process_origin: origin.to_owned(),
        }
    }

    /// The floors of `layout`'s configuration as it is now.
    ///
    /// # Errors
    ///
    /// The configuration is not loaded.
    pub(crate) fn of(layout: &Layout) -> anyhow::Result<Self> {
        use anyhow::Context;
        use sesame_config::v1::FloorOrigins;
        let config = sesame_config::v1::load_config(layout)
            .context("the configuration that states the posture's floors is not loaded")?;
        Ok(Self {
            unit_origin: FloorOrigins::describe(&config.floors.sandbox_require_unit),
            unit: config.global.sandbox.require_unit,
            process_origin: FloorOrigins::describe(&config.floors.sandbox_require_process),
            process: config.global.sandbox.require_process,
        })
    }
}

/// The namespace protections whose absence leaves something open in a
/// daemon of `posture`: each is the one control of a risk only where the
/// kernel sandbox does not close it.
///
/// - `session-bus`: where Landlock does not mediate pathname sockets. The
///   launcher's work is on the bus, which `confinement_verdict` states.
/// - `network`: where the kernel gives the process rings and a ring runs
///   every operation. A process whose kernel refuses it rings
///   (`io=blocking`) has none to create a socket through.
/// - `system`, `home`: where Landlock controls no file access.
///
/// A daemon with no in-process sandbox has no seccomp filter and no
/// Landlock: its files and its network are held by namespaces alone.
fn sole_controls(posture: &DaemonPosture) -> Vec<UnitProtection> {
    use sesame_types::v1::SandboxProtection::{Filesystem, IoUringOperations, PathnameSockets};
    let Confinement::Sandboxed(sandbox) = &posture.confinement else {
        return vec![
            UnitProtection::System,
            UnitProtection::Home,
            UnitProtection::Network,
        ];
    };
    let open = |protection| sandbox.kernel.unenforced.contains(&protection);
    let mut sole = Vec::new();
    if open(Filesystem) {
        sole.extend([UnitProtection::System, UnitProtection::Home]);
    }
    if open(PathnameSockets) {
        sole.push(UnitProtection::SessionBus);
    }
    if open(IoUringOperations) && posture.process.transport_io == TransportIo::Ring {
        sole.push(UnitProtection::Network);
    }
    sole
}

/// The verdict on a daemon's process posture: the worst of its findings,
/// the value as one line of fields, and each finding with what it leaves
/// open.
///
/// - A process another process of its user attaches to warns: no other
///   control closes that.
/// - A namespace protection that is not in effect warns where it is the
///   one control of its risk ([`sole_controls`]), and is no finding where
///   the kernel sandbox closes the same risk.
/// - A protection a floor names fails, naming the layers that set it.
/// - A layer the platform lacks is no finding: custody is Unix's.
pub(crate) fn process_verdict(
    posture: &DaemonPosture,
    floors: &PostureFloors,
) -> (Status, String, String) {
    use sesame_types::v1::below_floor;
    let process = &posture.process;
    let mut status = Status::Pass;
    let mut notes = Vec::new();
    if let TransportIo::Blocking { cause } = &process.transport_io {
        notes.push(format!("bus sessions on blocking I/O: {cause}"));
    }
    let below = below_floor(&floors.process, &process.process_unenforced);
    if !below.is_empty() {
        status = Status::Fail;
        notes.push(format!(
            "below the process floor ([global.sandbox] require_process, {}), under which the \
             daemon refuses to start: {}",
            floors.process_origin,
            ProcessProtection::describe(&below)
        ));
    } else if !process.process_unenforced.is_empty() {
        status = Status::Warn;
        let why = match process.user_namespace {
            UserNamespace::Private { .. } => {
                "it runs in a user namespace its user owns, which a user's service manager \
                 makes for a unit that states a mount or network namespace setting"
            }
            UserNamespace::Unread => {
                "its user namespace is not read (the daemon's journal names the refusal)"
            }
            UserNamespace::Initial | UserNamespace::Unsupported => {
                "it is dumpable, or the platform has no read of it"
            }
        };
        notes.push(format!(
            "{}: {why}; platform.ptrace_scope reports the host's control; [global.sandbox] \
             require_process makes it a floor",
            ProcessProtection::describe(&process.process_unenforced)
        ));
    }
    let below = below_floor(&floors.unit, &process.unit_unenforced);
    if !below.is_empty() {
        status = Status::Fail;
        notes.push(format!(
            "below the unit floor ([global.sandbox] require_unit, {}), under which the daemon \
             refuses to start: {}",
            floors.unit_origin,
            UnitProtection::describe(&below)
        ));
    }
    let sole = below_floor(&sole_controls(posture), &process.unit_unenforced);
    if !sole.is_empty() {
        status = status.max(Status::Warn);
        notes.push(format!(
            "neither the kernel sandbox nor a namespace closes: {}; the system's service \
             manager builds the namespace, and platform.kernel names the release that closes \
             each in the sandbox",
            UnitProtection::describe(&sole)
        ));
    }
    if cfg!(unix) && process.custody_home.is_none() {
        status = status.max(Status::Warn);
        notes.push(
            "custody has no home bound: it judges every directory from /, and refuses / where \
             a user namespace hides root; the account database names no usable home directory"
                .to_owned(),
        );
    }
    (status, process.to_string(), notes.join("; "))
}

/// A `sandbox.<daemon>.confinement` and a `sandbox.<daemon>.process` check
/// per expected daemon, from the posture the hub reports
/// (`Reply::Status`), the process judged under the configured floor.
async fn confinement_checks(bus: &mut Bus, layout: &Layout) -> Vec<Check> {
    let daemons = match probe::expected_daemons() {
        Ok(daemons) => daemons,
        Err(error) => return vec![Check::probe_failed("sandbox.confinement", CATEGORY, &error)],
    };
    let floor = match PostureFloors::of(layout) {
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
    pass: &'static str,
    /// The severity when a daemon lacks the property.
    missing: Status,
    description: &'static str,
}

const PROPERTIES: [Property; 2] = [
    Property {
        id: "sandbox.seccomp",
        field: "Seccomp",
        expected: "2",
        pass: "filter mode (all daemons)",
        missing: Status::Fail,
        description: "seccomp BPF restricts the syscalls available to each daemon",
    },
    Property {
        id: "sandbox.no_new_privs",
        field: "NoNewPrivs",
        expected: "1",
        pass: "set (all daemons)",
        missing: Status::Warn,
        description: "NoNewPrivileges prevents privilege escalation through setuid and capabilities",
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
            Some(value) => lacking.push(format!("{name} ({}={value})", property.field)),
            None => lacking.push(format!("{name} (no {})", property.field)),
        }
    }
    Ok(lacking)
}

fn property_check(layout: &Layout, pids: &[(&'static str, u32)], property: &Property) -> Check {
    match lacking(layout, pids, property) {
        Err(e) => Check::probe_failed(property.id, CATEGORY, &e),
        Ok(lacking) if lacking.is_empty() => Check::new(
            property.id,
            CATEGORY,
            Status::Pass,
            property.pass,
            property.description,
        ),
        Ok(lacking) => Check::new(
            property.id,
            CATEGORY,
            property.missing,
            format!("not confined: {}", lacking.join(", ")),
            property.description,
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
        assert_eq!(seccomp.value, "not confined: secrets (Seccomp=0)");
        let nnp = property_check(&layout, &pids, &PROPERTIES[1]);
        assert_eq!(nnp.status, Status::Warn);
        assert_eq!(nnp.value, "not confined: secrets (no NoNewPrivs)");
        let confined = property_check(&layout, &pids[..1], &PROPERTIES[0]);
        assert_eq!(confined.status, Status::Pass);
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

    const POLICY: &str = "set by /etc/pds/policy.toml";

    /// Floors of `unit` and `process`, each set by [`POLICY`].
    fn floors(unit: &[UnitProtection], process: &[ProcessProtection]) -> PostureFloors {
        PostureFloors {
            unit: unit.to_vec(),
            unit_origin: POLICY.to_owned(),
            process: process.to_vec(),
            process_origin: POLICY.to_owned(),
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
            },
        }
    }

    /// The form a user's service manager gives on a kernel that enforces
    /// the whole sandbox: the initial user namespace, no namespace
    /// protection, untraceable. It passes: every risk a namespace would
    /// close, the sandbox closes. Without custody's home bound it warns.
    #[test]
    fn a_process_the_sandbox_closes_every_risk_of_passes_without_a_namespace() {
        let whole = posture(&[], UserNamespace::Initial, &UnitProtection::ALL, &[]);
        let (status, value, description) = process_verdict(&whole, &floors(&[], &[]));
        assert_eq!(status, Status::Pass, "{description}");
        assert_eq!(
            value,
            "io=blocking namespace=initial custody-home=/home/alice \
             unit-unenforced=system,home,session-bus,network process-unenforced=none"
        );
        assert!(description.contains("ENOSYS"), "{description}");
        let mut unbounded = whole;
        unbounded.process.custody_home = None;
        let (status, _, description) = process_verdict(&unbounded, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(description.contains("no home bound"), "{description}");
    }

    /// A process another process of its user attaches to warns, saying
    /// why by its namespace, whatever else is in effect; under a floor
    /// that names the protection it fails, naming the layers.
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
        assert!(value.ends_with("process-unenforced=untraceable"), "{value}");
        for named in [
            "a user namespace its user owns",
            "platform.ptrace_scope",
            "require_process",
        ] {
            assert!(description.contains(named), "{named}: {description}");
        }
        let unread = posture(&[], UserNamespace::Unread, &[], &[Untraceable]);
        let (status, _, description) = process_verdict(&unread, &floors(&[], &[]));
        assert_eq!(status, Status::Warn);
        assert!(description.contains("is not read"), "{description}");

        let (status, _, description) = process_verdict(&owned, &floors(&[], &[Untraceable]));
        assert_eq!(status, Status::Fail);
        assert!(
            description.contains("below the process floor") && description.contains(POLICY),
            "{description}"
        );
    }

    /// A namespace protection that is not in effect warns only where the
    /// kernel sandbox leaves its risk open, naming it and the setting; one
    /// the floor names fails whatever the kernel enforces.
    #[test]
    fn a_namespace_protection_warns_where_it_is_the_one_control_and_fails_below_the_floor() {
        use UnitProtection::{Home, Network, SessionBus, System};
        use sesame_types::v1::SandboxProtection::{
            Filesystem, IoUringOperations, PathnameSockets, Udp,
        };
        let on = |kernel: &[_], transport_io| {
            let mut reported = posture(kernel, UserNamespace::Initial, &UnitProtection::ALL, &[]);
            reported.process.transport_io = transport_io;
            process_verdict(&reported, &floors(&[], &[]))
        };
        let without = |kernel: &[_]| on(kernel, TransportIo::Ring);
        // A process the kernel refuses rings has none to open a socket by.
        let blocking = TransportIo::Blocking {
            cause: "io_uring_setup returned EPERM".into(),
        };
        assert_eq!(on(&[IoUringOperations], blocking).0, Status::Pass);
        // A gap no namespace protection stands in for.
        assert_eq!(without(&[Udp]).0, Status::Pass);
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
        // In effect, the same kernel gap is no finding.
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
            description.contains("below the unit floor")
                && description.contains(POLICY)
                && description.contains("PrivateNetwork=yes")
                && !description.contains("InaccessiblePaths="),
            "{description}"
        );
    }

    /// The launcher declares no sandbox: every namespace protection but
    /// the session bus, which is its work, is the one control of its
    /// risk.
    #[test]
    fn the_unsandboxed_launcher_is_held_by_its_namespaces_alone() {
        let mut launcher = posture(&[], UserNamespace::Initial, &UnitProtection::ALL, &[]);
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
    /// restriction (Linux 6.12 to 6.19 with every ABI it has) is a gap,
    /// not a pass.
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
