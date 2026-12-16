//! `sesame status`: the vaults' lock state as the hub last heard it, the
//! profiles, and the enforcement of every daemon; and the key rotation.

use std::collections::BTreeMap;

use crate::v1::style::Paint as _;
use sesame_types::v1::{
    Confinement, Connections, Daemon, DaemonEnforcement, HubRequest, Reply, SecurityLevel,
    TrustProfileName, VaultsObserved,
};

use super::cli::StatusFormat;
use super::doctor::Status;
use super::helpers::unexpected;
use super::ipc::{Bus, rpc};

/// What the hub answers `HubRequest::Status` with.
pub(crate) struct HubStatus {
    pub(crate) default_profile: TrustProfileName,
    pub(crate) vaults: VaultsObserved,
    pub(crate) enforcement: Vec<(Daemon, DaemonEnforcement)>,
    pub(crate) connections: Connections,
}

/// The hub's status: the one request `sesame status` and every category of
/// `sesame status --doctor` read it from.
pub(crate) async fn hub_status(bus: &mut Bus) -> anyhow::Result<HubStatus> {
    let client = bus.joined().await?;
    let response = rpc(client, HubRequest::Status, SecurityLevel::Internal).await?;
    match response {
        Reply::Status {
            default_profile,
            vaults,
            enforcement,
            connections,
            ..
        } => Ok(HubStatus {
            default_profile,
            vaults,
            enforcement,
            connections,
        }),
        other => Err(unexpected(&other)),
    }
}

/// `sesame status`: the hub's status and the storage helper's, in
/// `format`. The storage helper is reported whether or not the hub
/// answers: it is what the daemons ask to start.
///
/// # Errors
///
/// The hub's status is not read. What does not depend on it is printed
/// first.
pub(crate) async fn cmd_status(bus: &mut Bus, format: StatusFormat) -> anyhow::Result<()> {
    let hub = hub_status(bus).await;
    match format {
        StatusFormat::Text => {
            match &hub {
                Ok(HubStatus {
                    default_profile,
                    vaults,
                    enforcement,
                    ..
                }) => {
                    // The status is the hub's and is shown whatever the
                    // configuration on disk states.
                    let (floor, unread) = match super::doctor::sandbox::floors(bus.layout()) {
                        Ok(floor) => (floor, None),
                        Err(error) => (
                            sesame_config::v1::SandboxConfig::default(),
                            Some(format!("{error:#}")),
                        ),
                    };
                    print_text(vaults, default_profile, enforcement, &floor);
                    if let Some(why) = unread {
                        println!(
                            "  {}",
                            format!(
                                "Cause: {why}. Impact: each sandbox line is judged under no \
                                 [global.sandbox] floor."
                            )
                            .yellow()
                        );
                    }
                }
                Err(error) => println!("Hub: {}", format!("unreachable: {error:#}").red().bold()),
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let helper = storage_helper(bus.layout());
                println!("Storage helper:");
                println!(
                    "  {} {}",
                    helper.status.mark(),
                    helper.status.paint(&helper.value)
                );
                println!("    {}", helper.description.dimmed());
            }
        }
        StatusFormat::Json => {
            #[cfg_attr(
                not(any(target_os = "linux", target_os = "macos")),
                expect(unused_mut, reason = "no storage helper exists on this platform")
            )]
            let mut document = match &hub {
                Ok(HubStatus {
                    default_profile,
                    vaults,
                    enforcement,
                    ..
                }) => status_json(vaults, default_profile, enforcement),
                Err(error) => serde_json::json!({ "hub": { "error": format!("{error:#}") } }),
            };
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                document["storage_helper"] = serde_json::json!(storage_helper(bus.layout()));
            }
            println!("{}", serde_json::to_string_pretty(&document)?);
        }
    }
    hub.map(drop)
}

/// The storage helper as this host shows it now, judged as the doctor's
/// `platform.storage_helper` judges it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn storage_helper(layout: &sesame_layout::v1::Layout) -> super::doctor::Check {
    use super::doctor::platform::{observed_storage_helper, storage_helper_check};
    storage_helper_check(layout, &observed_storage_helper(layout))
}

/// The enforcement `report` gives `daemon`; `None` when it is not connected.
pub(crate) fn enforcement_of(
    report: &[(Daemon, DaemonEnforcement)],
    daemon: Daemon,
) -> Option<&DaemonEnforcement> {
    report
        .iter()
        .find(|(reporter, _)| *reporter == daemon)
        .map(|(_, enforcement)| enforcement)
}

fn print_text(
    vaults: &VaultsObserved,
    default_profile: &TrustProfileName,
    enforcement: &[(Daemon, DaemonEnforcement)],
    floor: &sesame_config::v1::SandboxConfig,
) {
    let active_profiles: &[TrustProfileName] = match vaults {
        VaultsObserved::Unknown { reason } => {
            println!("Vaults: {}", format!("unknown ({reason})").red().bold());
            &[]
        }
        VaultsObserved::Observed {
            observed_ms_ago,
            lock_state,
            active_profiles,
            unrenewed,
            ..
        } => {
            let age = format!("as of {} s ago", observed_ms_ago / 1000);
            match lock_state {
                Err(error) => println!("Vaults: {}", format!("unknown ({error})").red().bold()),
                Ok(lock_state) if lock_state.is_empty() => {
                    println!("Vaults: {} {}", "none found".dimmed(), age.dimmed());
                }
                Ok(lock_state) => print_vaults(lock_state, &age),
            }
            if let Some(why) = unrenewed {
                println!("  {}", format!("not renewed: {why}").yellow());
            }
            active_profiles
        }
    };

    println!("Default profile: {}", default_profile.as_ref().bold());
    match (vaults, active_profiles.is_empty()) {
        (VaultsObserved::Unknown { .. }, _) => println!("Active profiles: {}", "unknown".yellow()),
        (VaultsObserved::Observed { .. }, true) => println!("Active profiles: {}", "none".dimmed()),
        (VaultsObserved::Observed { .. }, false) => {
            println!("Active profiles:");
            for p in active_profiles {
                let marker = if p == default_profile {
                    " (default)"
                } else {
                    ""
                };
                println!("  - {p}{marker}");
            }
        }
    }

    println!("Sandbox:");
    let width = Daemon::ALL
        .iter()
        .map(|d| d.name().len())
        .max()
        .unwrap_or_default();
    for daemon in Daemon::ALL {
        let reported = enforcement_of(enforcement, daemon);
        let (status, line) = sandbox_line(daemon, reported, floor);
        println!(
            "  {} {:width$}  {}",
            status.mark(),
            daemon.name(),
            status.paint(&line)
        );
        if let Some(reported) = reported {
            println!(
                "    {:width$}  {}",
                "",
                reported.process.fields(daemon).dimmed()
            );
        }
    }
    println!(
        "  {}",
        "Expected states and remediation: `sesame status --doctor sandbox`.".dimmed()
    );
}

/// `daemon`'s sandbox line and its status: the worse of the doctor's
/// verdicts on its confinement and its process under `floor`, so the two
/// never disagree. The line is the confinement's summary. The doctor's
/// sandbox checks state each expected state and each remediation.
fn sandbox_line(
    daemon: Daemon,
    reported: Option<&DaemonEnforcement>,
    floor: &sesame_config::v1::SandboxConfig,
) -> (Status, String) {
    use super::doctor::sandbox::{confinement_verdict, process_verdict};
    let (confinement, unreported, _) =
        confinement_verdict(daemon, reported.map(|enforcement| &enforcement.confinement));
    let status = reported.map_or(confinement, |enforcement| {
        confinement.max(process_verdict(daemon, enforcement, floor).0)
    });
    let line = reported.map_or(unreported, |enforcement| enforcement.confinement.summary());
    (status, line)
}

/// Each vault of `lock_state` with whether it is locked, as of `age`.
fn print_vaults(lock_state: &BTreeMap<TrustProfileName, bool>, age: &str) {
    println!("Vaults ({}):", age.dimmed());
    let width = lock_state.keys().map(|k| k.len()).max().unwrap_or_default();
    for (profile, locked) in lock_state {
        let state = if *locked {
            "locked".red().bold().to_string()
        } else {
            "unlocked".green().bold().to_string()
        };
        println!("  {:width$}  {state}", profile.as_ref());
    }
}

/// The status as one JSON document: the vaults' account (with its age, or
/// why it is unknown), and every daemon of `Daemon::ALL` with whether it
/// is connected, its confinement kind, its sandbox enforcement (`null` unless
/// sandboxed), and its process enforcement (`null` unless connected).
fn status_json(
    vaults: &VaultsObserved,
    default_profile: &TrustProfileName,
    enforcement: &[(Daemon, DaemonEnforcement)],
) -> serde_json::Value {
    let daemons: Vec<serde_json::Value> = Daemon::ALL
        .into_iter()
        .map(|daemon| {
            let reported = enforcement_of(enforcement, daemon);
            serde_json::json!({
                "daemon": daemon.name(),
                "connected": reported.is_some(),
                "confinement": reported.map(|enforcement| enforcement.confinement.kind()),
                "sandbox": match reported.map(|enforcement| &enforcement.confinement) {
                    Some(Confinement::Sandboxed(sandbox)) => serde_json::json!(sandbox),
                    _ => serde_json::Value::Null,
                },
                "process": reported.map(|enforcement| &enforcement.process),
            })
        })
        .collect();
    let vaults = match vaults {
        VaultsObserved::Observed {
            observed_ms_ago,
            lock_state,
            active_profiles,
            unrenewed,
            ..
        } => serde_json::json!({
            "observed_ms_ago": observed_ms_ago,
            "locked": lock_state.as_ref().ok(),
            "error": lock_state.as_ref().err(),
            "active_profiles": active_profiles,
            "unrenewed": unrenewed,
        }),
        VaultsObserved::Unknown { reason } => serde_json::json!({ "unknown": reason }),
    };
    serde_json::json!({
        "vaults": vaults,
        "default_profile": default_profile,
        "daemons": daemons,
    })
}

/// `sesame status --rotate-keys`: start a key rotation of every principal.
pub(crate) async fn cmd_rotate_keys(bus: &mut Bus) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match rpc(client, HubRequest::KeyRotation, SecurityLevel::Internal).await? {
        Reply::KeyRotation { success: true, .. } => {
            println!(
                "{} Key rotation initiated; it is finalized after its grace period.",
                "✓".green().bold()
            );
            Ok(())
        }
        Reply::KeyRotation {
            success: false,
            error,
        } => anyhow::bail!(
            "key rotation failed: {}",
            error
                .as_deref()
                .unwrap_or("the profile daemon gave no reason")
        ),
        other => Err(unexpected(&other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A daemon in the initial user namespace with custody's home bound
    /// and every protection enforced.
    fn reported(confinement: Confinement) -> DaemonEnforcement {
        DaemonEnforcement {
            confinement,
            process: sesame_types::v1::ProcessEnforcement {
                transport_io: sesame_types::v1::TransportIo::Ring,
                user_namespace: sesame_types::v1::UserNamespace::Initial,
                custody_home: Some("/home/alice".into()),
                unit_unenforced: vec![],
                process_unenforced: vec![],
                helper_unenforced: vec![],
            },
        }
    }

    /// Each sandbox line's status is the worse of the doctor's verdicts on
    /// the confinement and the process: the launcher's declared unit-only
    /// confinement is a condition, a daemon not connected fails, a
    /// sandboxed daemon reporting unit-only fails, and a process another
    /// process of its user attaches to warns. A process below a floor
    /// fails. A daemon no helper serves is a condition, and fails below a
    /// floor that names the protection.
    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_lines_carry_the_doctors_verdict() {
        use sesame_types::v1::ProcessProtection::Untraceable;
        use sesame_types::v1::UnitProtection::Home;
        let floors = |unit: &[_], process: &[_]| sesame_config::v1::SandboxConfig {
            require_unit: sesame_types::v1::Floor::from(unit),
            require_process: sesame_types::v1::Floor::from(process),
            ..sesame_config::v1::SandboxConfig::default()
        };
        let none = floors(&[], &[]);
        let sandboxed = || {
            Confinement::Sandboxed(sesame_types::v1::SandboxEnforcement {
                architecture: std::env::consts::ARCH.into(),
                capabilities: vec!["BusClient".into()],
                kernel: sesame_types::v1::KernelEnforcement {
                    landlock: sesame_types::v1::LandlockEnforcement::FullyEnforced,
                    unenforced: vec![],
                },
                required: vec![],
                allowed_calls: vec!["read".into()],
            })
        };
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&reported(sandboxed())), &none),
            (
                Status::Pass,
                "confinement=sandboxed landlock=fully-enforced kernel-enforced=9/9".to_owned()
            )
        );
        let mut traceable = reported(sandboxed());
        traceable.process.process_unenforced = vec![Untraceable];
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&traceable), &none).0,
            Status::Warn
        );
        assert_eq!(
            sandbox_line(
                Daemon::Secrets,
                Some(&traceable),
                &floors(&[], &[Untraceable])
            )
            .0,
            Status::Fail
        );
        assert_eq!(
            sandbox_line(
                Daemon::Launcher,
                Some(&reported(Confinement::UnitOnly)),
                &none
            ),
            (Status::Info, "confinement=unit-only".to_owned())
        );
        assert_eq!(
            sandbox_line(Daemon::Secrets, None, &none),
            (Status::Fail, "confinement=not-connected".to_owned())
        );
        assert_eq!(
            sandbox_line(
                Daemon::Secrets,
                Some(&reported(Confinement::UnitOnly)),
                &none
            )
            .0,
            Status::Fail
        );
        // A writable home is no finding where Landlock controls file
        // access, and fails below a floor that names it.
        let mut writable_home = reported(sandboxed());
        writable_home.process.unit_unenforced = vec![Home];
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&writable_home), &none).0,
            Status::Pass
        );
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&writable_home), &floors(&[Home], &[])).0,
            Status::Fail
        );
        let mut helperless = reported(sandboxed());
        helperless.process.helper_unenforced = vec![sesame_types::v1::HelperProtection::Serving];
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&helperless), &none).0,
            Status::Info
        );
        let serving = sesame_config::v1::SandboxConfig {
            require_helper: sesame_types::v1::Floor::from(
                [sesame_types::v1::HelperProtection::Serving].as_slice(),
            ),
            ..sesame_config::v1::SandboxConfig::default()
        };
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&helperless), &serving).0,
            Status::Fail
        );
    }

    /// Every daemon is in the document once, connected or not, with its
    /// enforcement only when sandboxed; an unknown account is stated as such
    /// with its reason, and an observed one with its age.
    #[test]
    fn the_json_status_lists_every_daemon_and_the_vaults_account() {
        let enforcement = sesame_types::v1::SandboxEnforcement {
            architecture: "x86_64".into(),
            capabilities: vec!["BusServer".into()],
            kernel: sesame_types::v1::KernelEnforcement {
                landlock: sesame_types::v1::LandlockEnforcement::FullyEnforced,
                unenforced: vec![],
            },
            required: vec![],
            allowed_calls: vec!["accept4".into(), "read".into()],
        };
        let report = [
            (
                Daemon::Profile,
                reported(Confinement::Sandboxed(enforcement)),
            ),
            (Daemon::Launcher, reported(Confinement::UnitOnly)),
        ];
        let work = TrustProfileName::try_from("work").unwrap();
        let unknown = VaultsObserved::Unknown {
            reason: "no account yet".into(),
        };
        let document = status_json(&unknown, &work, &report);
        assert_eq!(document["vaults"]["unknown"], "no account yet");
        let daemons = document["daemons"].as_array().unwrap();
        assert_eq!(daemons.len(), Daemon::ALL.len());
        let entry = |daemon: Daemon| {
            daemons
                .iter()
                .find(|d| d["daemon"] == daemon.name())
                .unwrap()
                .clone()
        };
        let profile = entry(Daemon::Profile);
        assert_eq!(profile["confinement"], "sandboxed");
        assert_eq!(profile["sandbox"]["kernel"]["landlock"], "fully-enforced");
        assert_eq!(profile["sandbox"]["allowed_calls"][0], "accept4");
        let launcher = entry(Daemon::Launcher);
        assert_eq!(launcher["confinement"], "unit-only");
        assert!(launcher["sandbox"].is_null());
        assert_eq!(launcher["process"]["custody_home"], "/home/alice");
        let wm = entry(Daemon::Wm);
        assert_eq!(wm["connected"], false);
        assert!(wm["confinement"].is_null());
        assert!(wm["process"].is_null());

        let observed = VaultsObserved::Observed {
            observed_ms_ago: 1500,
            locked: true,
            active_profiles: vec![],
            lock_state: Ok(BTreeMap::from([(work.clone(), true)])),
            unrenewed: Some("sesame-daemon-secrets holds no session with the hub".into()),
        };
        let document = status_json(&observed, &work, &[]);
        assert_eq!(document["vaults"]["observed_ms_ago"], 1500);
        assert_eq!(document["vaults"]["locked"]["work"], true);
        assert_eq!(
            document["vaults"]["unrenewed"],
            "sesame-daemon-secrets holds no session with the hub"
        );
    }
}
