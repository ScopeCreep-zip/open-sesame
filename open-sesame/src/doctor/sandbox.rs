//! Sandbox checks — every daemon's confinement as it announced it, against
//! the confinement it declares, and the seccomp filter mode and
//! `no_new_privs` of every running daemon.

use core_layout::Layout;
use core_types::{Confinement, Daemon, EventKind, LandlockEnforcement, SecurityLevel};

use super::probe;
use super::{Check, Status};

const CATEGORY: &str = "sandbox";

/// The kind of confinement `daemon` declares: `sandboxed` when it declares
/// capabilities (`core_daemon::sandbox::declared`), `unit-only` when it
/// declares none, `unsupported` where no in-process sandbox exists.
fn declared_kind(daemon: Daemon) -> &'static str {
    #[cfg(target_os = "linux")]
    {
        if core_daemon::sandbox::declared(daemon).is_some() {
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
        Confinement::Sandboxed(posture) => match posture.landlock.enforcement {
            LandlockEnforcement::FullyEnforced => (
                Status::Pass,
                "Landlock and seccomp as the daemon declares them".to_owned(),
            ),
            LandlockEnforcement::PartiallyEnforced => (
                Status::Warn,
                format!(
                    "this kernel's Landlock does not enforce: {}; [global.sandbox] require \
                     makes a protection a floor",
                    core_types::SandboxProtection::describe(&posture.landlock.unenforced)
                ),
            ),
            LandlockEnforcement::NotEnforced => (
                Status::Warn,
                "the kernel has no Landlock: seccomp and the unit only".to_owned(),
            ),
        },
        Confinement::UnitOnly => (
            Status::Pass,
            "no in-process sandbox, by declaration: its unit's hardening".to_owned(),
        ),
        Confinement::Unsupported => (
            Status::Warn,
            "this platform has no in-process sandbox".to_owned(),
        ),
    };
    (status, confinement.to_string(), description)
}

/// One `sandbox.<daemon>.confinement` check per expected daemon, from the
/// confinement daemon-profile reports (`StatusResponse`).
async fn confinement_checks(layout: &Layout) -> Vec<Check> {
    let daemons = match probe::expected_daemons() {
        Ok(daemons) => daemons,
        Err(error) => return vec![Check::probe_failed("sandbox.confinement", CATEGORY, &error)],
    };
    let client = match crate::ipc::connect(layout).await {
        Ok(client) => client,
        Err(error) => return vec![Check::probe_failed("sandbox.bus", CATEGORY, &error)],
    };
    let report = match crate::ipc::rpc(&client, EventKind::StatusRequest, SecurityLevel::Internal)
        .await
    {
        Ok(EventKind::StatusResponse { confinement, .. }) => confinement,
        Ok(other) => {
            return vec![Check::probe_failed(
                "sandbox.confinement",
                CATEGORY,
                &crate::helpers::unexpected(&other),
            )];
        }
        Err(error) => return vec![Check::probe_failed("sandbox.confinement", CATEGORY, &error)],
    };
    daemons
        .into_iter()
        .map(|daemon| {
            let reported = report
                .iter()
                .find(|(reporter, _)| *reporter == daemon)
                .map(|(_, confinement)| confinement);
            let (status, value, description) = confinement_verdict(daemon, reported);
            Check::new(
                format!("sandbox.{}.confinement", daemon.short_name()),
                CATEGORY,
                status,
                value,
                description,
            )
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

pub async fn checks(layout: &Layout) -> Vec<Check> {
    let mut checks = confinement_checks(layout).await;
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
        Confinement::Sandboxed(core_types::SandboxPosture {
            architecture: std::env::consts::ARCH.into(),
            capabilities: vec!["BusClient".into()],
            landlock: core_types::LandlockPosture {
                enforcement,
                unenforced: match enforcement {
                    LandlockEnforcement::FullyEnforced => vec![],
                    _ => vec![core_types::SandboxProtection::Udp],
                },
            },
            required: vec![],
            allowed_calls: vec!["read".into()],
        })
    }

    /// A daemon is judged against what it declares: absent or of another
    /// kind fails; a declared sandbox passes only fully enforced; the
    /// unsandboxed launcher passes by declaration.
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
        assert!(description.contains("udp ("), "{description}");
        assert_eq!(
            verdict(Daemon::Launcher, Some(Confinement::UnitOnly)),
            Status::Pass
        );
    }
}
