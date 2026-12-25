//! Daemon health checks: running state, resident memory, restarts, uptime.
//!
//! The running state, the restarts, and the memory of a unit with a limit
//! are verdicts, each against the expected state its description names.
//! Uptime, and the memory of a unit with no limit, are measurements.

use anyhow::Context;
use sesame_layout::v1::Layout;

use super::probe;
use super::{Check, Status};

const CATEGORY: &str = "daemon";

pub(super) fn checks(layout: &Layout, expected: probe::Expected<'_>) -> Vec<Check> {
    let mut results = Vec::new();
    let daemons = match expected {
        Ok(daemons) => daemons,
        Err(error) => {
            return vec![Check::probe_failed("daemon.applicability", CATEGORY, error)];
        }
    };
    for daemon in daemons {
        let unit = daemon.unit();
        let id = |check: &str| format!("daemon.{}.{check}", daemon.short_name());

        let active = match probe::unit_property(&unit, "ActiveState") {
            Ok(active) => active,
            Err(e) => {
                results.push(Check::probe_failed(id("running"), CATEGORY, &e));
                continue;
            }
        };
        let running = active.as_deref() == Some("active");
        results.push(Check::new(
            id("running"),
            CATEGORY,
            if running { Status::Pass } else { Status::Fail },
            format!(
                "state={}",
                active.unwrap_or_else(|| "not-loaded".to_owned())
            ),
            if running {
                "Expected: state=active.".to_owned()
            } else {
                format!("Expected: state=active. Remediation: `systemctl --user status {unit}`.")
            },
        ));
        if !running {
            continue;
        }

        let pid = match probe::main_pid(&unit) {
            Ok(Some(pid)) => pid,
            Ok(None) => {
                results.push(Check::new(
                    id("pid"),
                    CATEGORY,
                    Status::Fail,
                    "main-pid=none",
                    format!(
                        "Cause: the unit is active with no main process. Remediation: \
                         `systemctl --user restart {unit}`."
                    ),
                ));
                continue;
            }
            Err(e) => {
                results.push(Check::probe_failed(id("pid"), CATEGORY, &e));
                continue;
            }
        };

        results.push(
            memory_check(layout, &unit, pid)
                .unwrap_or_else(|e| Check::probe_failed(id("memory"), CATEGORY, &e))
                .with_id(id("memory")),
        );
        results.push(
            restart_check(&unit)
                .unwrap_or_else(|e| Check::probe_failed(id("restarts"), CATEGORY, &e))
                .with_id(id("restarts")),
        );
        #[cfg(target_os = "linux")]
        results.push(
            uptime_check(layout, pid)
                .unwrap_or_else(|e| Check::probe_failed(id("uptime"), CATEGORY, &e))
                .with_id(id("uptime")),
        );
    }
    results
}

impl Check {
    fn with_id(mut self, id: String) -> Self {
        self.id = id;
        self
    }
}

/// The verdict on `resident` bytes of memory under a unit's `MemoryMax`
/// of `limit` bytes, `None` for a unit that sets none: the status, the
/// value, and the description for `unit`.
///
/// With a limit, resident memory below half of it passes, from half of it
/// warns, and at it fails. With none there is no expected state: the
/// value is a measurement.
fn memory_verdict(resident: u64, limit: Option<u64>, unit: &str) -> (Status, String, String) {
    const EXPECTED: &str =
        "Expected: resident below half of limit. Warn: from half of limit. Fail: at limit.";
    let mib = |bytes: u64| bytes / (1024 * 1024);
    let Some(limit) = limit else {
        return (
            Status::Info,
            format!("resident={}M limit=none", mib(resident)),
            "Measures: resident memory of the main process. Rationale: the unit sets no \
             MemoryMax."
                .to_owned(),
        );
    };
    let value = format!("resident={}M limit={}M", mib(resident), mib(limit));
    if resident >= limit / 2 {
        let status = if resident >= limit {
            Status::Fail
        } else {
            Status::Warn
        };
        (
            status,
            value,
            format!("{EXPECTED} Remediation: `systemctl --user restart {unit}`."),
        )
    } else {
        (Status::Pass, value, EXPECTED.to_owned())
    }
}

/// Resident memory against the unit's `MemoryMax`.
fn memory_check(layout: &Layout, unit: &str, pid: u32) -> anyhow::Result<Check> {
    let rss = probe::process_status_field(layout, pid, "VmRSS")?
        .ok_or_else(|| anyhow::anyhow!("process {pid} has no VmRSS: the process exited"))?;
    let resident = probe::kib(&rss)? * 1024;
    let limit = match probe::unit_property(unit, "MemoryMax")?.as_deref() {
        None | Some("infinity") => None,
        Some(raw) => Some(
            raw.parse::<u64>()
                .with_context(|| format!("{unit} MemoryMax '{raw}' is not a byte count"))?,
        ),
    };
    let (status, value, description) = memory_verdict(resident, limit, unit);
    Ok(Check::new(
        String::new(),
        CATEGORY,
        status,
        value,
        description,
    ))
}

/// The verdict on `restarts` of `unit` since it was loaded: none passes,
/// one to three warn, more fail.
fn restart_verdict(restarts: u32, unit: &str) -> (Status, String, String) {
    const EXPECTED: &str =
        "Expected: restarts=0 since the unit was loaded. Warn: 1 to 3. Fail: above 3.";
    let status = match restarts {
        0 => Status::Pass,
        1..=3 => Status::Warn,
        _ => Status::Fail,
    };
    let description = if status == Status::Pass {
        EXPECTED.to_owned()
    } else {
        format!("{EXPECTED} Remediation: `journalctl --user -u {unit}` states each exit.")
    };
    (status, format!("restarts={restarts}"), description)
}

/// Restarts since the unit was last loaded.
fn restart_check(unit: &str) -> anyhow::Result<Check> {
    let restarts: u32 = match probe::unit_property(unit, "NRestarts")? {
        None => 0,
        Some(raw) => raw
            .parse()
            .with_context(|| format!("{unit} NRestarts '{raw}' is not a count"))?,
    };
    let (status, value, description) = restart_verdict(restarts, unit);
    Ok(Check::new(
        String::new(),
        CATEGORY,
        status,
        value,
        description,
    ))
}

/// Clock ticks after boot at which process `pid` started
/// (`/proc/<pid>/stat` field 22, proc(5)).
#[cfg(target_os = "linux")]
fn start_ticks(layout: &Layout, pid: u32) -> anyhow::Result<u64> {
    let stat = probe::proc_file(layout, &format!("{pid}/stat"))?
        .ok_or_else(|| anyhow::anyhow!("process {pid} exited"))?;
    // The command name (field 2) may contain spaces and parentheses; the
    // fields after its last ')' are space-separated, starttime the 20th.
    stat.rfind(')')
        .map(|i| &stat[i + 1..])
        .ok_or_else(|| anyhow::anyhow!("process {pid} stat has no command field"))?
        .split_whitespace()
        .nth(19)
        .ok_or_else(|| anyhow::anyhow!("process {pid} stat has no starttime"))?
        .parse()
        .with_context(|| format!("process {pid} starttime"))
}

/// Seconds process `pid` has run: system uptime (`sysinfo(2)`) minus its
/// start time in seconds after boot.
#[cfg(target_os = "linux")]
fn process_uptime_secs(layout: &Layout, pid: u32) -> anyhow::Result<u64> {
    let started = start_ticks(layout, pid)? / rustix::param::clock_ticks_per_second();
    let system = u64::try_from(rustix::system::sysinfo().uptime)
        .context("sysinfo reported a negative uptime")?;
    Ok(system.saturating_sub(started))
}

/// `secs` as an uptime field: `uptime=3h12m`, `uptime=12m`, `uptime=40s`.
#[cfg(any(target_os = "linux", test))]
fn uptime_value(secs: u64) -> String {
    let (hours, minutes) = (secs / 3600, secs % 3600 / 60);
    if hours > 0 {
        format!("uptime={hours}h{minutes}m")
    } else if minutes > 0 {
        format!("uptime={minutes}m")
    } else {
        format!("uptime={secs}s")
    }
}

/// The time since the main process started: a measurement, with no
/// expected state.
#[cfg(target_os = "linux")]
fn uptime_check(layout: &Layout, pid: u32) -> anyhow::Result<Check> {
    Ok(Check::new(
        String::new(),
        CATEGORY,
        Status::Info,
        uptime_value(process_uptime_secs(layout, pid)?),
        "Measures: time since the main process started.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const UNIT: &str = "open-sesame-secrets.service";

    /// Memory under a limit is a verdict against the limit, and the
    /// description states what passes, warns and fails. Without a limit
    /// the value is a measurement and no verdict.
    #[test]
    fn memory_is_a_verdict_only_under_a_limit() {
        let (status, value, description) = memory_verdict(10 * MIB, None, UNIT);
        assert_eq!(
            (status, value.as_str()),
            (Status::Info, "resident=10M limit=none")
        );
        assert!(description.starts_with("Measures: "), "{description}");
        assert!(!description.contains("Expected:"), "{description}");

        for (resident, expected) in [
            (10, Status::Pass),
            (63, Status::Pass),
            (64, Status::Warn),
            (127, Status::Warn),
            (128, Status::Fail),
        ] {
            let (status, value, description) =
                memory_verdict(resident * MIB, Some(128 * MIB), UNIT);
            assert_eq!(status, expected, "{value}");
            assert_eq!(value, format!("resident={resident}M limit=128M"));
            assert!(
                description.starts_with("Expected: resident below half of limit."),
                "{description}"
            );
            assert_eq!(
                description.contains("Remediation: "),
                status != Status::Pass,
                "{description}"
            );
        }
    }

    #[test]
    fn restarts_pass_at_none_warn_to_three_and_fail_above() {
        for (restarts, expected) in [
            (0, Status::Pass),
            (1, Status::Warn),
            (3, Status::Warn),
            (4, Status::Fail),
        ] {
            let (status, value, description) = restart_verdict(restarts, UNIT);
            assert_eq!(status, expected);
            assert_eq!(value, format!("restarts={restarts}"));
            assert!(
                description.starts_with("Expected: restarts=0"),
                "{description}"
            );
            assert_eq!(
                description.contains(&format!("`journalctl --user -u {UNIT}`")),
                restarts > 0
            );
        }
    }

    #[test]
    fn uptime_is_one_field_in_its_largest_units() {
        assert_eq!(uptime_value(0), "uptime=0s");
        assert_eq!(uptime_value(59), "uptime=59s");
        assert_eq!(uptime_value(60), "uptime=1m");
        assert_eq!(uptime_value(3 * 3600 + 12 * 60 + 5), "uptime=3h12m");
    }
}
