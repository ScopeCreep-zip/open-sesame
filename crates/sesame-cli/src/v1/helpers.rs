//! Shared command plumbing: profile checks, the journals a daemon's
//! failure is in, denial messages, response errors, and tables.

use sesame_layout::v1::Layout;
use sesame_types::v1::{Daemon, Reply, SecretDenialReason, TrustProfileName};

/// Fail fast, before any request, when `profile` is not configured.
///
/// # Errors
///
/// The `load_config` errors, and an error naming the profile when the
/// configuration does not define it.
pub(crate) fn validate_profile_in_config(
    layout: &Layout,
    profile: &TrustProfileName,
) -> anyhow::Result<()> {
    let config = sesame_config::v1::load_config(layout)?;
    anyhow::ensure!(
        config.profiles.contains_key(profile.as_ref()),
        "profile '{profile}' not found in config"
    );
    Ok(())
}

/// The journals that state why `daemons` did not start or did not answer,
/// as a remediation statement: each daemon's user unit, and, where the
/// storage helper is installed and so has the system service manager run
/// the daemons, each daemon's system unit and the helper's own. A daemon
/// the system's manager runs logs to that unit's journal alone.
pub(crate) fn journals(layout: &Layout, daemons: &[Daemon]) -> String {
    statement(daemons, &account_units(layout, daemons))
}

fn statement(daemons: &[Daemon], system: &[String]) -> String {
    let units = |named: &[String]| {
        named
            .iter()
            .map(|unit| format!("-u {unit}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let user = units(&daemons.iter().map(|d| d.unit()).collect::<Vec<_>>());
    if system.is_empty() {
        format!("Remediation: `journalctl --user {user}` states the failure.")
    } else {
        format!(
            "Remediation: `journalctl --user {user}` and `journalctl {} -u {}` state the failure.",
            units(system),
            sesame_types::v1::LINUX_HELPER_SERVICE_UNIT
        )
    }
}

/// The system units `daemons` run as for this account where the storage
/// helper is installed; none where it is not. A helper whose installation
/// is not read is taken as installed.
#[cfg(target_os = "linux")]
pub(crate) fn account_units(layout: &Layout, daemons: &[Daemon]) -> Vec<String> {
    use sesame_profile::v1::audit::remote::helper_installed;
    if matches!(helper_installed(layout), Ok(false)) {
        return Vec::new();
    }
    let uid = sesame_platform_unix::v1::process::effective_uid();
    daemons
        .iter()
        .map(|daemon| daemon.account_unit(uid))
        .collect()
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn account_units(_layout: &Layout, _daemons: &[Daemon]) -> Vec<String> {
    Vec::new()
}

#[test]
fn a_daemons_failure_is_in_the_journal_of_whoever_runs_it() {
    let daemons = [Daemon::Profile, Daemon::Secrets];
    assert_eq!(
        statement(&daemons, &[]),
        "Remediation: `journalctl --user -u open-sesame-profile.service -u \
         open-sesame-secrets.service` states the failure."
    );
    let served = statement(&daemons[..1], &["served.service".to_owned()]);
    assert_eq!(
        served,
        format!(
            "Remediation: `journalctl --user -u open-sesame-profile.service` and `journalctl -u \
             served.service -u {}` state the failure.",
            sesame_types::v1::LINUX_HELPER_SERVICE_UNIT
        )
    );
}

/// The error for a reply that does not answer the request.
pub(crate) fn unexpected(reply: &Reply) -> anyhow::Error {
    anyhow::anyhow!("unexpected reply: {reply:?}")
}

/// A table with the CLI's preset and `header`.
pub(crate) fn table(header: &[&str]) -> comfy_table::Table {
    let mut table = comfy_table::Table::new();
    table.load_style(comfy_table::presets::UTF8_FULL);
    table.set_header(header);
    table
}

pub(crate) fn format_denial_reason(
    reason: &SecretDenialReason,
    key: &str,
    profile: &TrustProfileName,
) -> String {
    match reason {
        SecretDenialReason::Locked => "vault locked -- run `sesame unlock`".into(),
        SecretDenialReason::ProfileNotActive => {
            format!("profile '{profile}' is not active -- run `sesame profile activate {profile}`")
        }
        SecretDenialReason::AccessDenied => format!("access denied for secret '{key}'"),
        SecretDenialReason::RateLimited => "rate limited -- try again later".into(),
        SecretDenialReason::NotFound => {
            format!("secret '{key}' not found in profile '{profile}'")
        }
        SecretDenialReason::VaultError(e) => format!("vault error: {e}"),
        SecretDenialReason::PolicyUnavailable(reason) => {
            format!("authorization policy unavailable: {reason}")
        }
    }
}
