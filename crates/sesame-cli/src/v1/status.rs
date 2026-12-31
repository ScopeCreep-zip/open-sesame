//! `sesame status`: the vaults' lock state as the hub last heard it, the
//! profiles, and the enforcement of every daemon; and the key rotation.

use crate::v1::style::Paint as _;
use sesame_types::v1::exact::Held;
use sesame_types::v1::{
    Daemon, DaemonEnforcement, EnforcementReport, HubRequest, HubStatus, Reply, SecurityLevel,
    TrustProfileName, VaultsObserved,
};

use super::cli::StatusFormat;
use super::doctor::Status;
use super::helpers::unexpected;
use super::ipc::{Bus, rpc};

mod report;

/// The hub's status: the one request `sesame status`, every category of
/// `sesame status --doctor` and `sesame init` read it from.
pub(crate) async fn hub_status(bus: &mut Bus) -> anyhow::Result<Held<Reply, HubStatus>> {
    let client = bus.joined().await?;
    rpc(client, HubRequest::Status, SecurityLevel::Internal)
        .await?
        .narrow(|reply| match reply {
            Reply::Status(status) => Some(status),
            _ => None,
        })
        .map_err(|other| unexpected(&other))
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
            match hub.as_deref() {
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
                            Some(super::diagnostic(&error)),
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
                Err(error) => println!(
                    "Hub: {}",
                    format!("unreachable: {}", super::diagnostic(error))
                        .red()
                        .bold()
                ),
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let helper = storage_helper(bus).await;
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
            let mut document = match hub.as_deref() {
                Ok(HubStatus {
                    default_profile,
                    vaults,
                    enforcement,
                    ..
                }) => status_json(vaults, default_profile, enforcement)?,
                Err(error) => serde_json::json!({ "hub": { "error": super::diagnostic(error) } }),
            };
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                document["storage_helper"] = serde_json::to_value(storage_helper(bus).await)?;
            }
            println!("{}", serde_json::to_string_pretty(&document)?);
        }
    }
    hub.map(drop)
}

/// The storage helper as this host shows it now, judged as the doctor's
/// `platform.storage_helper` judges it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn storage_helper(bus: &Bus) -> super::doctor::Check {
    use super::doctor::platform::{observed_storage_helper, storage_helper_check};
    storage_helper_check(
        bus.layout(),
        &observed_storage_helper(bus.owner(), bus.layout()).await,
    )
}

/// The enforcement `report` gives `daemon`; `None` when it is not connected.
pub(crate) fn enforcement_of(
    report: &[EnforcementReport],
    daemon: Daemon,
) -> Option<&DaemonEnforcement> {
    report
        .iter()
        .find(|entry| entry.daemon == daemon)
        .map(|entry| &entry.enforcement)
}

fn print_text(
    vaults: &VaultsObserved,
    default_profile: &TrustProfileName,
    enforcement: &[EnforcementReport],
    floor: &sesame_config::v1::SandboxConfig,
) {
    let active_profiles: &[TrustProfileName] = match vaults {
        VaultsObserved::Unknown { reason } => {
            println!(
                "Vaults: {}",
                format!("unknown ({})", reason.description()).red().bold()
            );
            &[]
        }
        VaultsObserved::Observed {
            observed_ms_ago,
            lock_state,
            active_profiles,
            unrenewed,
        } => {
            let age = format!("as of {} s ago", observed_ms_ago / 1000);
            match lock_state {
                sesame_types::v1::VaultInventory::Unavailable(error) => println!(
                    "Vaults: {}",
                    format!("unknown ({})", error.class()).red().bold()
                ),
                sesame_types::v1::VaultInventory::Known(lock_state) if lock_state.is_empty() => {
                    println!("Vaults: {} {}", "none found".dimmed(), age.dimmed());
                }
                sesame_types::v1::VaultInventory::Known(lock_state) => {
                    print_vaults(lock_state, &age);
                }
            }
            if let Some(why) = unrenewed {
                println!(
                    "  {}",
                    format!("not renewed: {}", why.description()).yellow()
                );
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

/// Each vault of `lock_state` with whether it is locked, as of `age`, by name.
/// The map's own order is its encoding's, which puts a shorter name first.
fn print_vaults(lock_state: &sesame_types::v1::VaultLocks, age: &str) {
    println!("Vaults ({}):", age.dimmed());
    let mut vaults: Vec<_> = lock_state.iter().collect();
    vaults.sort_unstable_by(|(one, _), (other, _)| one.as_ref().cmp(other.as_ref()));
    let width = vaults
        .iter()
        .map(|(name, _)| name.as_ref().len())
        .max()
        .unwrap_or_default();
    for (profile, locked) in vaults {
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
    enforcement: &[EnforcementReport],
) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(report::Report::new(vaults, default_profile, enforcement))
}

/// `sesame status --rotate-keys`: start a key rotation of every principal.
pub(crate) async fn cmd_rotate_keys(bus: &mut Bus) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match &*rpc(client, HubRequest::KeyRotation, SecurityLevel::Internal).await? {
        Reply::KeyRotation { error: None } => {
            println!(
                "{} Key rotation initiated; it is finalized after its grace period.",
                "✓".green().bold()
            );
            Ok(())
        }
        Reply::KeyRotation { error: Some(error) } => anyhow::bail!("key rotation failed: {error}"),
        other => Err(unexpected(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::{
        Confinement, HelperProtections, ProcessProtections, SandboxProtections, UnitProtections,
    };

    /// A daemon in the initial user namespace with custody's home bound
    /// and every protection enforced.
    fn reported(confinement: Confinement) -> DaemonEnforcement {
        DaemonEnforcement {
            confinement,
            process: sesame_types::v1::ProcessEnforcement {
                transport_io: sesame_types::v1::TransportIo::Ring,
                user_namespace: sesame_types::v1::UserNamespace::Initial,
                custody_home: Some(
                    sesame_types::v1::exact::NativePath::new("/home/alice").unwrap(),
                ),
                unit_unenforced: UnitProtections::EMPTY,
                process_unenforced: ProcessProtections::EMPTY,
                helper_unenforced: HelperProtections::EMPTY,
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
        let floors =
            |unit: UnitProtections, process: ProcessProtections| sesame_config::v1::SandboxConfig {
                require_unit: sesame_types::v1::Floor::stated(unit),
                require_process: sesame_types::v1::Floor::stated(process),
                ..sesame_config::v1::SandboxConfig::default()
            };
        let none = floors(UnitProtections::EMPTY, ProcessProtections::EMPTY);
        let sandboxed = || {
            Confinement::Sandboxed(sesame_types::v1::SandboxEnforcement {
                architecture: sesame_types::v1::Architecture::X86_64,
                capabilities: sesame_types::v1::DaemonCapabilities::new([
                    sesame_types::v1::DaemonCapability::BusClient,
                ])
                .unwrap(),
                kernel: sesame_types::v1::KernelEnforcement {
                    landlock: sesame_types::v1::LandlockEnforcement::FullyEnforced,
                    unenforced: SandboxProtections::EMPTY,
                },
                required: SandboxProtections::EMPTY,
                allowed_calls: 1,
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
        traceable.process.process_unenforced = Untraceable.into();
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&traceable), &none).0,
            Status::Warn
        );
        assert_eq!(
            sandbox_line(
                Daemon::Secrets,
                Some(&traceable),
                &floors(UnitProtections::EMPTY, Untraceable.into())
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
        writable_home.process.unit_unenforced = Home.into();
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&writable_home), &none).0,
            Status::Pass
        );
        assert_eq!(
            sandbox_line(
                Daemon::Secrets,
                Some(&writable_home),
                &floors(Home.into(), ProcessProtections::EMPTY)
            )
            .0,
            Status::Fail
        );
        let served = HelperProtections::from(sesame_types::v1::HelperProtection::Serving);
        let mut helperless = reported(sandboxed());
        helperless.process.helper_unenforced = served;
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&helperless), &none).0,
            Status::Info
        );
        let serving = sesame_config::v1::SandboxConfig {
            require_helper: sesame_types::v1::Floor::stated(served),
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
            architecture: sesame_types::v1::Architecture::X86_64,
            capabilities: sesame_types::v1::DaemonCapabilities::new([
                sesame_types::v1::DaemonCapability::BusServer,
            ])
            .unwrap(),
            kernel: sesame_types::v1::KernelEnforcement {
                landlock: sesame_types::v1::LandlockEnforcement::FullyEnforced,
                unenforced: SandboxProtections::EMPTY,
            },
            required: SandboxProtections::EMPTY,
            allowed_calls: 2,
        };
        let report = [
            EnforcementReport {
                daemon: Daemon::Profile,
                enforcement: reported(Confinement::Sandboxed(enforcement)),
            },
            EnforcementReport {
                daemon: Daemon::Launcher,
                enforcement: reported(Confinement::UnitOnly),
            },
            EnforcementReport {
                daemon: Daemon::Secrets,
                enforcement: reported(Confinement::Unsupported),
            },
        ];
        let work = TrustProfileName::try_from("work").unwrap();
        let unknown = VaultsObserved::Unknown {
            reason: sesame_types::v1::AccountFailure::Awaiting,
        };
        let document = status_json(&unknown, &work, &report).unwrap();
        assert_eq!(document["default_profile"], "work");
        assert_eq!(
            document["vaults"]["unknown"],
            "the secrets daemon has given no account of its vaults since the profile daemon started"
        );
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
        assert_eq!(profile["sandbox"]["allowed_calls"], 2);
        let launcher = entry(Daemon::Launcher);
        assert_eq!(launcher["confinement"], "unit-only");
        assert!(launcher["sandbox"].is_null());
        assert_eq!(
            launcher["process"]["custody_home"],
            serde_json::json!({"utf8": "/home/alice"})
        );
        let unsupported = entry(Daemon::Secrets);
        assert_eq!(unsupported["confinement"], "unsupported");
        assert!(unsupported["sandbox"].is_null());
        assert_eq!(unsupported["process"]["transport_io"], "ring");
        let wm = entry(Daemon::Wm);
        assert_eq!(wm["connected"], false);
        assert!(wm["confinement"].is_null());
        assert!(wm["process"].is_null());

        let mut locks = sesame_types::v1::VaultLocks::default();
        locks.insert(work.clone(), true).unwrap();
        let observed = VaultsObserved::Observed {
            observed_ms_ago: 1500,
            active_profiles: vec![],
            lock_state: sesame_types::v1::VaultInventory::Known(locks),
            unrenewed: Some(sesame_types::v1::AccountFailure::Disconnected),
        };
        let document = status_json(&observed, &work, &[]).unwrap();
        assert_eq!(document["vaults"]["observed_ms_ago"], 1500);
        assert_eq!(document["vaults"]["locked"]["work"], true);
        assert_eq!(
            document["vaults"]["unrenewed"],
            "sesame-daemon-secrets holds no session with the hub"
        );
    }
}
