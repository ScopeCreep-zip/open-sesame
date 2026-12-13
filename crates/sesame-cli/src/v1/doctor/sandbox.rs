//! Sandbox checks — every daemon's confinement as it announced it, against
//! the confinement it declares; its process's posture (the I/O of its bus
//! sessions, its user namespace, custody's home bound); and the seccomp
//! filter mode and `no_new_privs` of every running daemon.

use sesame_layout::v1::Layout;
use sesame_types::v1::{
    Confinement, Daemon, DaemonPosture, HubRequest, KernelPosture, LandlockEnforcement,
    ProcessPosture, Reply, SecurityLevel, TransportIo, UserNamespace,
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

/// The verdict on a daemon's process posture: the worst of its layers,
/// the value as one line of fields, and each layer that is not a pass,
/// with what it leaves open. A layer the platform lacks is no finding: user
/// namespaces exist on Linux only, custody on Unix only.
pub(crate) fn process_verdict(process: &ProcessPosture) -> (Status, String, String) {
    let mut status = Status::Pass;
    let mut notes = Vec::new();
    if let TransportIo::Blocking { cause } = &process.transport_io {
        notes.push(format!("bus sessions on blocking I/O: {cause}"));
    }
    match process.user_namespace {
        UserNamespace::Initial => {
            status = Status::Warn;
            notes.push(
                "no user namespace: a per-user unit's ProtectSystem=, ProtectHome=, \
                 PrivateNetwork= and InaccessiblePaths= take no effect without one; \
                 platform.user_namespaces reports the host's controls"
                    .to_owned(),
            );
        }
        UserNamespace::Unread => {
            status = Status::Warn;
            notes.push(
                "the user namespace is not read: the kernel or a security module refused the \
                 daemon /proc/self/ns/user and its uid map decides nothing, so whether the \
                 unit's filesystem namespacing took effect is not known; the daemon's journal \
                 names the refusal"
                    .to_owned(),
            );
        }
        UserNamespace::Private { .. } | UserNamespace::Unsupported => {}
    }
    if cfg!(unix) && process.custody_home.is_none() {
        status = Status::Warn;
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
/// (`Reply::Status`).
async fn confinement_checks(bus: &mut Bus) -> Vec<Check> {
    let daemons = match probe::expected_daemons() {
        Ok(daemons) => daemons,
        Err(error) => return vec![Check::probe_failed("sandbox.confinement", CATEGORY, &error)],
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
                let (status, value, description) = process_verdict(&posture.process);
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
    let mut checks = confinement_checks(bus).await;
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

    /// A process posture passes with a user namespace and custody's home
    /// bound, on rings or on blocking I/O; it warns without a namespace or
    /// without the bound, naming each.
    #[test]
    fn a_process_posture_warns_of_each_layer_it_lacks() {
        let process = |user_namespace, custody_home: Option<&str>| ProcessPosture {
            transport_io: TransportIo::Blocking {
                cause: "io_uring_setup returned ENOSYS".into(),
            },
            user_namespace,
            custody_home: custody_home.map(Into::into),
        };
        let (status, value, description) = process_verdict(&process(
            UserNamespace::Private { mapped: 1 },
            Some("/home/alice"),
        ));
        assert_eq!(status, Status::Pass);
        assert_eq!(
            value,
            "io=blocking namespace=private:1 custody-home=/home/alice"
        );
        assert!(description.contains("ENOSYS"), "{description}");
        let (status, _, description) =
            process_verdict(&process(UserNamespace::Initial, Some("/home/alice")));
        assert_eq!(status, Status::Warn);
        assert!(description.contains("no user namespace"), "{description}");
        let (status, _, description) =
            process_verdict(&process(UserNamespace::Private { mapped: 1 }, None));
        assert_eq!(status, Status::Warn);
        assert!(description.contains("no home bound"), "{description}");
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
