use std::collections::BTreeMap;

use core_layout::Layout;
use core_types::{Confinement, Daemon, EventKind, SecurityLevel, TrustProfileName};
use open_sesame::cli::StatusFormat;
use owo_colors::OwoColorize;

use crate::doctor::Status;
use crate::helpers::unexpected;
use crate::ipc::{connect, rpc};

/// `sesame status`: the vaults' lock state, the profiles, and the
/// confinement of every daemon, in `format`.
pub(crate) async fn cmd_status(layout: &Layout, format: StatusFormat) -> anyhow::Result<()> {
    let client = connect(layout).await?;
    let response = rpc(&client, EventKind::StatusRequest, SecurityLevel::Internal).await?;
    let EventKind::StatusResponse {
        active_profiles,
        default_profile,
        lock_state,
        confinement,
        ..
    } = response
    else {
        return Err(unexpected(&response));
    };
    match format {
        StatusFormat::Text => {
            print_text(
                &lock_state,
                &default_profile,
                &active_profiles,
                &confinement,
            );
            Ok(())
        }
        StatusFormat::Json => print_json(
            &lock_state,
            &default_profile,
            &active_profiles,
            &confinement,
        ),
    }
}

/// The confinement `report` gives `daemon`; `None` when it is not connected.
fn confinement_of(report: &[(Daemon, Confinement)], daemon: Daemon) -> Option<&Confinement> {
    report
        .iter()
        .find(|(reporter, _)| *reporter == daemon)
        .map(|(_, confinement)| confinement)
}

fn print_text(
    lock_state: &Result<BTreeMap<TrustProfileName, bool>, String>,
    default_profile: &TrustProfileName,
    active_profiles: &[TrustProfileName],
    confinement: &[(Daemon, Confinement)],
) {
    match lock_state {
        Err(error) => println!("Vaults: {}", format!("unknown ({error})").red().bold()),
        Ok(lock_state) if lock_state.is_empty() => {
            println!("Vaults: {}", "none found".dimmed());
        }
        Ok(lock_state) => print_vaults(lock_state),
    }

    println!("Default profile: {}", default_profile.as_ref().bold());
    if active_profiles.is_empty() {
        println!("Active profiles: {}", "none".dimmed());
    } else {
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

    println!("Sandbox:");
    let width = Daemon::ALL
        .iter()
        .map(|d| d.name().len())
        .max()
        .unwrap_or_default();
    for daemon in Daemon::ALL {
        let (status, line) = sandbox_line(daemon, confinement_of(confinement, daemon));
        println!(
            "  {} {:width$}  {}",
            status.mark(),
            daemon.name(),
            status.paint(&line)
        );
    }
}

/// `daemon`'s sandbox line and its severity: the doctor's verdict on the
/// confinement it reported against the one it declares
/// (`sandbox.<daemon>.confinement`), so the two never disagree. The line
/// is the confinement, or `not-connected`.
fn sandbox_line(daemon: Daemon, reported: Option<&Confinement>) -> (Status, String) {
    let (status, ..) = crate::doctor::sandbox::confinement_verdict(daemon, reported);
    let line = reported.map_or_else(|| "not-connected".to_owned(), ToString::to_string);
    (status, line)
}

/// Each vault of `lock_state` with whether it is locked.
fn print_vaults(lock_state: &BTreeMap<TrustProfileName, bool>) {
    println!("Vaults:");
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

/// The status as one JSON document: every daemon of `Daemon::ALL` with
/// whether it is connected, its confinement kind, and its sandbox posture
/// (`null` unless sandboxed).
fn status_json(
    lock_state: &Result<BTreeMap<TrustProfileName, bool>, String>,
    default_profile: &TrustProfileName,
    active_profiles: &[TrustProfileName],
    confinement: &[(Daemon, Confinement)],
) -> serde_json::Value {
    let daemons: Vec<serde_json::Value> = Daemon::ALL
        .into_iter()
        .map(|daemon| {
            let reported = confinement_of(confinement, daemon);
            serde_json::json!({
                "daemon": daemon.name(),
                "connected": reported.is_some(),
                "confinement": reported.map(Confinement::kind),
                "sandbox": match reported {
                    Some(Confinement::Sandboxed(posture)) => serde_json::json!(posture),
                    _ => serde_json::Value::Null,
                },
            })
        })
        .collect();
    serde_json::json!({
        "vaults": match lock_state {
            Ok(vaults) => serde_json::json!({ "locked": vaults }),
            Err(error) => serde_json::json!({ "error": error }),
        },
        "default_profile": default_profile,
        "active_profiles": active_profiles,
        "daemons": daemons,
    })
}

fn print_json(
    lock_state: &Result<BTreeMap<TrustProfileName, bool>, String>,
    default_profile: &TrustProfileName,
    active_profiles: &[TrustProfileName],
    confinement: &[(Daemon, Confinement)],
) -> anyhow::Result<()> {
    let document = status_json(lock_state, default_profile, active_profiles, confinement);
    println!("{}", serde_json::to_string_pretty(&document)?);
    Ok(())
}

/// `sesame status --rotate-keys`: start a Noise IK key rotation.
pub(crate) async fn cmd_rotate_keys(layout: &Layout) -> anyhow::Result<()> {
    let client = connect(layout).await?;
    match rpc(
        &client,
        EventKind::KeyRotationRequest,
        SecurityLevel::Internal,
    )
    .await?
    {
        EventKind::KeyRotationRequestResponse { success: true, .. } => {
            println!(
                "{} Key rotation initiated. Phase 2 completes in 30 seconds.",
                "✓".green().bold()
            );
            Ok(())
        }
        EventKind::KeyRotationRequestResponse {
            success: false,
            error,
        } => anyhow::bail!(
            "key rotation failed: {}",
            error.as_deref().unwrap_or("daemon-profile gave no reason")
        ),
        other => Err(unexpected(&other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each sandbox line's severity is the doctor's verdict, carried by a
    /// mark as well as a color: daemon-launcher's unit-only confinement is
    /// what it declares (pass), a daemon not connected fails, a sandboxed
    /// daemon reporting unit-only fails.
    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_lines_carry_the_doctors_verdict() {
        assert_eq!(
            sandbox_line(Daemon::Launcher, Some(&Confinement::UnitOnly)),
            (Status::Pass, "unit-only".to_owned())
        );
        assert_eq!(
            sandbox_line(Daemon::Secrets, None),
            (Status::Fail, "not-connected".to_owned())
        );
        assert_eq!(
            sandbox_line(Daemon::Secrets, Some(&Confinement::UnitOnly)).0,
            Status::Fail
        );
        for status in [Status::Pass, Status::Warn, Status::Fail] {
            let mark = status.mark();
            assert!(
                ["✓", "⚠", "✗"].iter().any(|glyph| mark.contains(glyph)),
                "{mark:?}"
            );
        }
    }

    /// Every daemon is in the document once, connected or not, with its
    /// posture only when sandboxed.
    #[test]
    fn the_json_status_lists_every_daemon_and_its_posture() {
        let posture = core_types::SandboxPosture {
            architecture: "x86_64".into(),
            capabilities: vec!["BusServer".into()],
            landlock: core_types::LandlockPosture {
                enforcement: core_types::LandlockEnforcement::FullyEnforced,
                unenforced: vec![],
            },
            required: vec![],
            allowed_calls: vec!["accept4".into(), "read".into()],
        };
        let report = [
            (Daemon::Profile, Confinement::Sandboxed(posture)),
            (Daemon::Launcher, Confinement::UnitOnly),
        ];
        let work = TrustProfileName::try_from("work").unwrap();
        let document = status_json(&Ok(BTreeMap::new()), &work, &[], &report);
        let daemons = document["daemons"].as_array().unwrap();
        assert_eq!(daemons.len(), Daemon::ALL.len());
        let entry = |name: &str| {
            daemons
                .iter()
                .find(|d| d["daemon"] == name)
                .unwrap()
                .clone()
        };
        let profile = entry("daemon-profile");
        assert_eq!(profile["confinement"], "sandboxed");
        assert_eq!(
            profile["sandbox"]["landlock"]["enforcement"],
            "fully-enforced"
        );
        assert_eq!(profile["sandbox"]["allowed_calls"][0], "accept4");
        let launcher = entry("daemon-launcher");
        assert_eq!(launcher["confinement"], "unit-only");
        assert!(launcher["sandbox"].is_null());
        let wm = entry("daemon-wm");
        assert_eq!(wm["connected"], false);
        assert!(wm["confinement"].is_null());
    }
}
