//! The system probes every check category shares: the daemon table,
//! systemd unit properties, and `/proc` reads.

use crate::v1::child::Probe;
use anyhow::Context;
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::driver::{Contract, Governance, Scope, Stopped};
use sesame_types::v1::{BoundedOutput, Daemon};
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt;
use tokio::time::{Instant, sleep_until};

/// Property `prop` of user unit `unit` (`systemctl --user show`); `None`
/// when systemd reports it empty or `[not set]`.
///
/// # Errors
///
/// When systemctl cannot be run or exits non-zero.
pub(super) fn unit_property(unit: &str, prop: &str) -> anyhow::Result<Option<String>> {
    let output = std::process::Command::new("systemctl")
        .args(["--user", "show", unit, &format!("-p{prop}"), "--value"])
        .output()
        .context("failed to run systemctl")?;
    anyhow::ensure!(
        output.status.success(),
        "systemctl show {unit} -p{prop} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok((!value.is_empty() && value != "[not set]").then_some(value))
}

/// The main PID of `unit`; `None` when it is not running (systemd reports
/// `0`).
///
/// # Errors
///
/// The [`unit_property`] errors, and a PID that does not parse.
pub(super) fn main_pid(unit: &str) -> anyhow::Result<Option<u32>> {
    match unit_property(unit, "MainPID")? {
        None => Ok(None),
        Some(raw) => {
            let pid: u32 = raw
                .parse()
                .with_context(|| format!("{unit} MainPID '{raw}' is not a PID"))?;
            Ok((pid != 0).then_some(pid))
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct UnitListing(Vec<UnitState>);

const UNIT_LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl Contract for UnitListing {
    const BYTES: usize = 1024 * 1024;
}

pub(super) type Expected<'a> = Result<&'a [Daemon], &'a anyhow::Error>;

/// Categories share one applicability decision, including a failed probe.
pub(super) struct Units<'a> {
    owner: &'a Governance,
    observed: tokio::sync::OnceCell<anyhow::Result<Vec<Daemon>>>,
}

impl<'a> Units<'a> {
    pub(super) fn new(owner: &'a Governance) -> Self {
        Self {
            owner,
            observed: tokio::sync::OnceCell::new(),
        }
    }

    pub(super) async fn expected(&self) -> Expected<'_> {
        self.observe(|| {
            let mut command = tokio::process::Command::new("systemctl");
            command.args([
                "--user",
                "list-units",
                "--all",
                "--output=json",
                "open-sesame-*",
            ]);
            command
        })
        .await
    }

    async fn observe(&self, command: impl FnOnce() -> tokio::process::Command) -> Expected<'_> {
        self.observed
            .get_or_init(|| expected_daemons(self.owner, command()))
            .await
            .as_deref()
    }
}

/// Core daemons are always expected. Desktop daemons are expected while
/// their target is active, or individually when started or failed.
/// An unavailable service manager is a probe error, never evidence of headless mode.
async fn expected_daemons(
    owner: &Governance,
    mut command: tokio::process::Command,
) -> anyhow::Result<Vec<Daemon>> {
    let scope = owner.scope::<UnitListing>();
    let deadline = Instant::now() + UNIT_LIST_TIMEOUT;
    let mut child = Probe::start(&mut command, "systemctl list-units")
        .context("failed to list daemon units")?;
    let bytes = list_units(&scope, &mut child, deadline).await?;
    decode_units(&scope, bytes, sleep_until(deadline)).await
}

async fn list_units(
    scope: &Scope<'_, UnitListing>,
    child: &mut Probe,
    deadline: Instant,
) -> anyhow::Result<Vec<u8>> {
    child
        .collect(deadline, async |stdout| read_units(scope, stdout).await)
        .await
}

async fn read_units(
    scope: &Scope<'_, UnitListing>,
    mut stdout: impl tokio::io::AsyncRead + Unpin,
) -> anyhow::Result<Vec<u8>> {
    let mut bytes = BoundedOutput::stream(scope);
    let mut chunk = [0_u8; 8192];
    loop {
        let count = stdout.read(&mut chunk).await?;
        if count == 0 || bytes.write_all(&chunk[..count]).is_err() {
            break;
        }
    }
    bytes.into_bytes().context("systemctl listing unavailable")
}

/// The listing may be long and its reader cannot pause, so it is read on a
/// blocking thread.
async fn decode_units(
    scope: &Scope<'_, UnitListing>,
    bytes: Vec<u8>,
    deadline: impl Future<Output = ()>,
) -> anyhow::Result<Vec<Daemon>> {
    anyhow::ensure!(
        scope.admit(&bytes).is_some(),
        "systemctl listing exceeds its byte limit"
    );
    let reading = tokio::task::spawn_blocking(move || {
        let units: UnitListing = sesame_types::v1::archive::decode(&bytes)
            .context("systemctl list-units returned invalid JSON")?;
        expected_from_units(&units.0)
    });
    tokio::select! {
        biased;
        () = deadline => Err(anyhow::Error::new(Stopped::Deadline)
            .context("systemctl listing decoder stopped")),
        read = reading => read.context("systemctl listing decoder interrupted")?,
    }
}

#[derive(serde::Deserialize)]
struct UnitState {
    unit: String,
    active: String,
}

fn expected_from_units(units: &[UnitState]) -> anyhow::Result<Vec<Daemon>> {
    let required = |name: &str| {
        units
            .iter()
            .any(|unit| unit.unit == name && unit.active != "inactive")
    };
    let desktop = required("open-sesame-desktop.target");
    let mut expected = Vec::new();
    expected.try_reserve_exact(Daemon::ALL.len())?;
    expected.extend(
        Daemon::ALL
            .into_iter()
            .filter(|daemon| !daemon.desktop() || desktop || required(&daemon.unit())),
    );
    Ok(expected)
}

/// The main PIDs of every running daemon.
///
/// # Errors
///
/// The [`main_pid`] errors of any daemon.
fn running_daemon_pids(daemons: &[Daemon]) -> anyhow::Result<Vec<(&'static str, u32)>> {
    let mut pids = Vec::new();
    for daemon in daemons {
        if let Some(pid) = main_pid(&daemon.unit())? {
            pids.push((daemon.short_name(), pid));
        }
    }
    Ok(pids)
}

/// `relative` beneath the process filesystem.
///
/// # Errors
///
/// When the platform has no process filesystem.
fn proc_path(layout: &Layout, relative: &str) -> anyhow::Result<PathBuf> {
    Ok(layout
        .proc_root()
        .ok_or_else(|| anyhow::anyhow!("this platform has no process filesystem"))?
        .join(relative))
}

/// The bytes of `path`; `None` when it does not exist.
///
/// # Errors
///
/// When it exists but cannot be read.
pub(super) fn read_optional(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("failed to read {}", path.display())),
    }
}

/// The bytes of `relative` beneath the process filesystem; `None` when it
/// does not exist (a process that exited, an absent kernel feature).
///
/// # Errors
///
/// When the platform has no process filesystem, or the file exists but
/// cannot be read.
pub(super) fn proc_bytes(layout: &Layout, relative: &str) -> anyhow::Result<Option<Vec<u8>>> {
    read_optional(&proc_path(layout, relative)?)
}

/// The text of `relative` beneath the process filesystem; `None` when it
/// does not exist.
///
/// # Errors
///
/// The [`proc_bytes`] errors, and contents that are not UTF-8.
pub(super) fn proc_file(layout: &Layout, relative: &str) -> anyhow::Result<Option<String>> {
    proc_bytes(layout, relative)?
        .map(|bytes| {
            String::from_utf8(bytes)
                .with_context(|| format!("{relative} in the process filesystem is not UTF-8"))
        })
        .transpose()
}

/// The running daemons, or the failed check `id` of `category` when none
/// can be inspected: an error listing them, or no daemon running.
pub(super) fn inspectable_daemons(
    expected: Expected<'_>,
    id: &str,
    category: &'static str,
) -> Result<Vec<(&'static str, u32)>, super::Check> {
    let daemons = expected.map_err(|error| super::Check::probe_failed(id, category, error))?;
    match running_daemon_pids(daemons) {
        Err(e) => Err(super::Check::probe_failed(id, category, &e)),
        Ok(pids) if pids.is_empty() => Err(super::Check::new(
            id,
            category,
            super::Status::Warn,
            "daemons=0",
            "Expected: a running daemon to read. Remediation: `systemctl --user start \
             open-sesame-headless.target`.",
        )),
        Ok(pids) => Ok(pids),
    }
}

/// The value of field `key` in a `/proc/<pid>/status`-format document.
pub(super) fn status_field<'s>(status: &'s str, key: &str) -> Option<&'s str> {
    status.lines().find_map(|line| {
        line.split_once(':')
            .filter(|(name, _)| *name == key)
            .map(|(_, value)| value.trim())
    })
}

/// Field `key` of process `pid`'s status; `None` when the process is gone
/// or has no such field.
///
/// # Errors
///
/// The [`proc_file`] errors.
pub(super) fn process_status_field(
    layout: &Layout,
    pid: u32,
    key: &str,
) -> anyhow::Result<Option<String>> {
    Ok(proc_file(layout, &format!("{pid}/status"))?
        .and_then(|status| status_field(&status, key).map(str::to_owned)))
}

/// A `kB` quantity of a status field (`VmRSS:  1234 kB`).
///
/// # Errors
///
/// When the value is not a number of kB.
pub(super) fn kib(value: &str) -> anyhow::Result<u64> {
    let number = value
        .strip_suffix("kB")
        .map(str::trim)
        .ok_or_else(|| anyhow::anyhow!("'{value}' is not a kB quantity"))?;
    number
        .parse()
        .with_context(|| format!("'{value}' is not a kB quantity"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn listing(script: &str) -> tokio::process::Command {
        let mut command = tokio::process::Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn categories_share_one_success_or_failure() {
        let owner = Governance::start();
        for success in [true, false] {
            let units = Units::new(&owner);
            let count = std::cell::Cell::new(0);
            let command = || {
                count.set(count.get() + 1);
                if success {
                    listing("printf '[]'")
                } else {
                    listing("printf '[]'; printf private-marker >&2; exit 7")
                }
            };
            let (first, second) = tokio::join!(units.observe(command), units.observe(command));
            let third = units.expected().await;
            for result in [first, second, third] {
                if success {
                    assert_eq!(result.unwrap(), expected_from_units(&[]).unwrap());
                } else {
                    let message = format!("{:#}", result.unwrap_err());
                    assert!(message.contains("exit status: 7"));
                    assert!(!message.contains("private-marker"));
                }
            }
            assert_eq!(count.get(), 1);
            assert_eq!(owner.active(), 0);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refused_and_timed_out_producers_are_reaped() {
        let owner = Governance::start();
        for overflow in [true, false] {
            let mut command = if overflow {
                listing("exec yes x")
            } else {
                listing("exec sleep 60")
            };
            let mut child = Probe::start(&mut command, "systemctl list-units").unwrap();
            let mut deadline = Instant::now();
            if overflow {
                deadline += std::time::Duration::from_secs(10);
            }
            let error = list_units(&owner.scope(), &mut child, deadline)
                .await
                .unwrap_err();
            if overflow {
                assert!(matches!(
                    error.downcast_ref::<sesame_types::v1::OutputError>(),
                    Some(sesame_types::v1::OutputError::TooLarge)
                ));
            } else {
                assert_eq!(error.to_string(), "systemctl list-units timed out");
            }
            assert!(!child.reaped().success());
        }
    }

    #[tokio::test]
    async fn unit_listing_never_treats_refusal_as_headless() {
        let owner = Governance::start();
        let scope = owner.scope::<UnitListing>();
        let mut input = br#"[{"unit":"open-sesame-desktop.target","active":"active"}]"#.to_vec();
        input.resize(scope.bytes(), b' ');
        assert_eq!(read_units(&scope, input.as_slice()).await.unwrap(), input);
        assert_eq!(
            decode_units(&scope, input.clone(), std::future::pending())
                .await
                .unwrap(),
            sesame_types::v1::Daemon::ALL
        );
        input.push(b' ');
        let excess = read_units(&scope, input.as_slice()).await.unwrap_err();
        assert!(matches!(
            excess.downcast_ref::<sesame_types::v1::OutputError>(),
            Some(sesame_types::v1::OutputError::TooLarge)
        ));
        for invalid in [
            input.as_slice(),
            b"[]{}",
            br#"[{"unit":"private","unit":"x","active":"active"}]"#,
        ] {
            let error = decode_units(&scope, invalid.to_vec(), std::future::pending())
                .await
                .unwrap_err();
            assert!(!format!("{error:#}").contains("private"));
        }
        let stopped = decode_units(&scope, b"[]".to_vec(), std::future::ready(()))
            .await
            .unwrap_err();
        assert_eq!(stopped.downcast_ref::<Stopped>(), Some(&Stopped::Deadline));
        assert_eq!(owner.active(), 0);
    }

    #[test]
    fn inactive_desktop_units_are_optional_but_failures_are_not() {
        let headless: Vec<_> = Daemon::ALL
            .into_iter()
            .filter(|daemon| !daemon.desktop())
            .collect();
        assert_eq!(expected_from_units(&[]).unwrap(), headless);
        assert_eq!(
            expected_from_units(&[UnitState {
                unit: Daemon::Wm.unit(),
                active: "inactive".into(),
            }])
            .unwrap(),
            headless
        );
        for state in [
            "active",
            "activating",
            "deactivating",
            "reloading",
            "failed",
        ] {
            assert!(
                expected_from_units(&[UnitState {
                    unit: Daemon::Wm.unit(),
                    active: state.into(),
                }])
                .unwrap()
                .contains(&Daemon::Wm),
                "{state}"
            );
            assert_eq!(
                expected_from_units(&[UnitState {
                    unit: "open-sesame-desktop.target".into(),
                    active: state.into(),
                }])
                .unwrap(),
                Daemon::ALL,
                "{state}"
            );
        }
    }

    #[test]
    fn status_fields_match_whole_names() {
        let status = "Name:\tdaemon-wm\nVmSwap:\t       0 kB\nVmRSS:\t   12345 kB\nSeccomp:\t2\n";
        assert_eq!(status_field(status, "VmRSS"), Some("12345 kB"));
        assert_eq!(status_field(status, "Seccomp"), Some("2"));
        assert_eq!(status_field(status, "Vm"), None);
        assert_eq!(kib("12345 kB").unwrap(), 12345);
        assert!(kib("12345").is_err());
    }

    #[test]
    fn absent_process_files_are_none() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        assert_eq!(proc_file(&layout, "42/status").unwrap(), None);
        let dir = layout.proc_root().unwrap().join("42");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("status"), "NoNewPrivs:\t1\n").unwrap();
        assert_eq!(
            process_status_field(&layout, 42, "NoNewPrivs")
                .unwrap()
                .as_deref(),
            Some("1")
        );
    }
}
