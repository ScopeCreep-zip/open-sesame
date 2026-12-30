//! `sesame status --doctor`: the checks of an installation's health and of
//! what its protections enforce.
//!
//! Each check category is a module returning its checks. Every check
//! reads the same way in every category:
//!
//! - Its id is `<category>.<subject>`, the category as `--doctor` names it.
//! - Its value is the measured state, as space-separated `key=value`
//!   fields. A field that lists members not enforced or lacking is present
//!   only where there is one.
//! - Its description is labelled statements, each label with one meaning
//!   in every check, as a compliance report states a finding:
//!
//!   | Label | States |
//!   |---|---|
//!   | `Measures:` | what a measurement with no expected state reads |
//!   | `Expected:` | the state that passes |
//!   | `Warn:`, `Fail:` | the states that warn and fail |
//!   | `Cause:` | the measured fact behind a state that does not pass |
//!   | `Impact:` | what that state exposes |
//!   | `Control:` | what the mechanism enforces |
//!   | `Rationale:` | why a state that is by design is no finding |
//!   | `Remediation:` | the action that clears the finding |
//!   | `Mitigation:` | the action that reduces exposure while it stands |
//!   | `See:` | the check that states the detail |
//!   | `Policy:` | the configuration key of a floor that is not met, with what it states |
//!   | `Source:` | the configuration files that set that floor, or `default` |
//!
//!   Every check has a description, and every status prints it.
//! - Its status is a verdict, `pass`, `warn` or `fail`, only where the
//!   description states `Expected:`. A measurement with no expected state,
//!   and a state that is by design or a deployment's own, are `info`.
//!
//! A probe that cannot be completed is a failed check whose description
//! carries the error, never a guessed value.

mod audit;
mod config;
mod connection;
mod daemon;
mod memory;
mod network;
pub(crate) mod platform;
mod probe;
pub(crate) mod sandbox;

use std::process::ExitCode;

use crate::v1::style::Paint as _;

use crate::v1::cli::{DoctorCategory, StatusFormat};
use crate::v1::ipc::Bus;
use sesame_types::v1::exact::Held;
use sesame_types::v1::{HubStatus, Reply};

/// Result of a single diagnostic check.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Check {
    /// Unique identifier, such as `daemon.wm.running`.
    pub id: String,
    /// Category for grouping.
    pub category: &'static str,
    /// The verdict, or [`Status::Info`] for a condition that is no verdict.
    pub status: Status,
    /// What was measured, as `key=value` fields.
    pub value: String,
    /// The labelled statements the module states: the expected state, the
    /// cause, the control, the remediation. Printed for every status.
    pub description: String,
}

impl Check {
    pub fn new(
        id: impl Into<String>,
        category: &'static str,
        status: Status,
        value: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            category,
            status,
            value: value.into(),
            description: description.into(),
        }
    }

    /// The failed check of a probe that could not be completed.
    pub fn probe_failed(
        id: impl Into<String>,
        category: &'static str,
        error: &anyhow::Error,
    ) -> Self {
        Self::new(
            id,
            category,
            Status::Fail,
            "probe=failed",
            format!("Cause: {}.", super::diagnostic(error)),
        )
    }
}

/// A check's result, ordered from least to most severe: the worse of two
/// is their `max`.
///
/// Three are verdicts. [`Status::Info`] is none: it reports a measurement
/// with no expected state, such as a daemon's uptime, or a state that is
/// valid either way: the host's or the deployment's, such as a session
/// without Wayland on a server or a host without the storage helper, and
/// one that is by design, such as the launcher's confinement. It counts as
/// neither a warning nor a failure, and it does not change the exit
/// status. Policy turns such a state into a verdict: a floor that names it
/// fails the check. Each is named the same in the text summary and in
/// JSON: `pass`, `info`, `warn`, `fail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Info,
    Warn,
    Fail,
}

impl Status {
    /// The status's mark, `✓`, `•`, `⚠`, or `✗`, in its color: the mark
    /// alone tells the status, without the color.
    #[must_use]
    pub fn mark(self) -> String {
        match self {
            Self::Pass => "✓".green().to_string(),
            Self::Info => "•".cyan().to_string(),
            Self::Warn => "⚠".yellow().to_string(),
            Self::Fail => "✗".red().to_string(),
        }
    }

    /// `text` in the status's color. A condition is printed uncolored.
    #[must_use]
    pub fn paint(self, text: &str) -> String {
        match self {
            Self::Pass => text.green().to_string(),
            Self::Info => text.to_owned(),
            Self::Warn => text.yellow().to_string(),
            Self::Fail => text.red().to_string(),
        }
    }
}

/// The categories `selection` names, in their canonical order, each once.
fn expand(selection: &[DoctorCategory]) -> Vec<DoctorCategory> {
    const ORDER: [DoctorCategory; 8] = [
        DoctorCategory::Daemon,
        DoctorCategory::Config,
        DoctorCategory::Audit,
        DoctorCategory::Memory,
        DoctorCategory::Network,
        DoctorCategory::Connection,
        DoctorCategory::Sandbox,
        DoctorCategory::Platform,
    ];
    if selection.contains(&DoctorCategory::All) {
        return ORDER.to_vec();
    }
    ORDER
        .into_iter()
        .filter(|category| selection.contains(category))
        .collect()
}

/// Run the checks of `categories` and print them in `format`. With
/// `exit_code`, the exit status is 1 when any check fails and 2 when any
/// warns. A condition reported as [`Status::Info`] changes neither.
///
/// # Errors
///
/// When the clock is before the Unix epoch or JSON cannot be written.
pub async fn cmd_doctor(
    bus: &mut Bus,
    categories: &[DoctorCategory],
    format: StatusFormat,
    exit_code: bool,
    quiet: bool,
) -> anyhow::Result<ExitCode> {
    let layout = &bus.layout().clone();
    let mut checks = Vec::new();
    // Each is asked once, by the first category that reads it.
    let mut hub = None;
    let helper = tokio::sync::OnceCell::new();
    let owner = std::sync::Arc::clone(bus.owner());
    let units = probe::Units::new(&owner);
    let observe = || platform::observed_storage_helper(&owner, layout);
    for category in expand(categories) {
        checks.extend(match category {
            DoctorCategory::Daemon => daemon::checks(layout, units.expected().await),
            DoctorCategory::Config => config::checks(bus, layout, units.expected().await).await,
            DoctorCategory::Audit => vec![audit::check(&owner, layout).await],
            DoctorCategory::Memory => memory::checks(layout, units.expected().await),
            DoctorCategory::Network => network::checks(),
            DoctorCategory::Connection => {
                connection::checks(
                    hub_once(&mut hub, bus).await,
                    layout,
                    &units,
                    helper.get_or_init(observe).await,
                )
                .await
            }
            DoctorCategory::Sandbox => sandbox::checks(
                hub_once(&mut hub, bus).await,
                layout,
                units.expected().await,
            ),
            DoctorCategory::Platform => {
                platform::checks(layout, helper.get_or_init(observe).await).await
            }
            DoctorCategory::All => unreachable!("expand resolves All"),
        });
    }

    let counts = Counts::of(&checks);

    if !quiet {
        match format {
            StatusFormat::Text => print_text(&checks, counts),
            StatusFormat::Json => print_json(&checks, counts)?,
        }
    }

    Ok(if exit_code {
        counts.exit_code()
    } else {
        ExitCode::SUCCESS
    })
}

/// The hub's status, asked on the first call and kept in `held` for the
/// categories after it: one report states one reading of the hub.
async fn hub_once<'held>(
    held: &'held mut Option<anyhow::Result<Held<Reply, HubStatus>>>,
    bus: &mut Bus,
) -> Result<&'held HubStatus, &'held anyhow::Error> {
    let status = match held.take() {
        Some(status) => status,
        None => crate::v1::status::hub_status(bus).await,
    };
    held.insert(status).as_deref()
}

/// How many checks ended in each status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
struct Counts {
    pass: usize,
    info: usize,
    warn: usize,
    fail: usize,
}

impl Counts {
    fn of(checks: &[Check]) -> Self {
        let count = |status| checks.iter().filter(|c| c.status == status).count();
        Self {
            pass: count(Status::Pass),
            info: count(Status::Info),
            warn: count(Status::Warn),
            fail: count(Status::Fail),
        }
    }

    /// The exit status `--exit-code` asks for: 1 when any check fails, 2
    /// when none fails and any warns, 0 otherwise.
    fn exit_code(self) -> ExitCode {
        match (self.fail, self.warn) {
            (0, 0) => ExitCode::SUCCESS,
            (0, _) => ExitCode::from(2),
            _ => ExitCode::from(1),
        }
    }
}

fn print_text(checks: &[Check], counts: Counts) {
    let Counts {
        pass,
        info,
        warn,
        fail,
    } = counts;
    let mut current_category = "";
    for check in checks {
        if check.category != current_category {
            if !current_category.is_empty() {
                println!();
            }
            println!("{}", check.category.to_uppercase().bold());
            current_category = check.category;
        }
        println!(
            "  {} {:<32} {}",
            check.status.mark(),
            check.id,
            check.status.paint(&check.value)
        );
        println!("    {}", check.description.dimmed());
    }

    println!();
    let summary = format!("{pass} pass, {info} info, {warn} warn, {fail} fail");
    if fail > 0 {
        println!("{}", summary.red());
    } else if warn > 0 {
        println!("{}", summary.yellow());
    } else {
        println!("{}", summary.green());
    }
}

fn print_json(checks: &[Check], counts: Counts) -> anyhow::Result<()> {
    let output = serde_json::json!({
        "timestamp": rfc3339_utc(std::time::SystemTime::now())?,
        "version": env!("CARGO_PKG_VERSION"),
        "summary": counts,
        "checks": checks,
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

/// `time` as an RFC 3339 UTC timestamp with second precision, such as
/// `2026-11-25T08:15:00Z`.
///
/// # Errors
///
/// When `time` is before the Unix epoch.
fn rfc3339_utc(time: std::time::SystemTime) -> anyhow::Result<String> {
    let secs = time
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("system clock is before the Unix epoch: {e}"))?
        .as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

/// The proleptic Gregorian date `days` after 1970-01-01: Howard Hinnant's
/// `civil_from_days`, restricted to non-negative day counts.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_probe_omits_the_private_custody_chain() {
        let failure = sesame_types::v1::Error::audit_custody("custody unavailable")(
            std::io::Error::other("private-marker"),
        );
        let error = anyhow::Error::new(failure).context("audit");
        let check = Check::probe_failed("audit.custody", "audit", &error);
        assert_eq!(check.description, "Cause: audit: custody unavailable.");
        assert!(
            !serde_json::to_string(&check)
                .unwrap()
                .contains("private-marker")
        );
        assert!(error.root_cause().is::<sesame_types::v1::PrivateCause>());
        assert!(!format!("{error:#} {error:?}").contains("private-marker"));
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        let at = |secs| std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        assert_eq!(rfc3339_utc(at(0)).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339_utc(at(951_782_400)).unwrap(),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            rfc3339_utc(at(1_798_761_599)).unwrap(),
            "2026-12-31T23:59:59Z"
        );
        assert!(rfc3339_utc(at(0) - std::time::Duration::from_secs(1)).is_err());
    }

    #[test]
    fn categories_expand_in_canonical_order_once() {
        assert_eq!(
            expand(&[
                DoctorCategory::Platform,
                DoctorCategory::Daemon,
                DoctorCategory::Platform
            ]),
            [DoctorCategory::Daemon, DoctorCategory::Platform]
        );
        assert_eq!(expand(&[DoctorCategory::All]).len(), 8);
    }

    /// A reported condition is counted apart, serialized as `info`, and
    /// changes no exit status: only a warning or a failure does.
    #[test]
    fn a_reported_condition_is_no_verdict_and_changes_no_exit_status() {
        let check = |status| Check::new("x", "platform", status, "k=v", "");
        let counts = Counts::of(&[check(Status::Pass), check(Status::Info)]);
        assert_eq!(
            counts,
            Counts {
                pass: 1,
                info: 1,
                warn: 0,
                fail: 0
            }
        );
        assert_eq!(counts.exit_code(), ExitCode::SUCCESS);
        assert_eq!(
            Counts::of(&[check(Status::Info), check(Status::Warn)]).exit_code(),
            ExitCode::from(2)
        );
        assert_eq!(
            Counts::of(&[check(Status::Warn), check(Status::Fail)]).exit_code(),
            ExitCode::from(1)
        );
        assert_eq!(
            serde_json::json!(counts),
            serde_json::json!({ "pass": 1, "info": 1, "warn": 0, "fail": 0 })
        );
        assert_eq!(serde_json::json!(Status::Info), "info");
        assert!(Status::Pass < Status::Info && Status::Info < Status::Warn);
        for (status, glyph) in [
            (Status::Pass, "✓"),
            (Status::Info, "•"),
            (Status::Warn, "⚠"),
            (Status::Fail, "✗"),
        ] {
            assert!(status.mark().contains(glyph), "{status:?}");
        }
    }
}
