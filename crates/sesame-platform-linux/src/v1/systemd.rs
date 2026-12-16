//! systemd integration: service notification (`sd_notify`), transient
//! application units on the user's service manager, and on the system's
//! transient scopes around an existing process and transient services it
//! forks as an account.
//!
//! `sd_notify::notify` leaves `NOTIFY_SOCKET` set, so watchdog keepalives
//! and status updates keep working after `READY=1`. Outside systemd (no
//! `NOTIFY_SOCKET`) every notification is a no-op.
//!
//! Application units follow systemd's desktop-environment conventions
//! (`docs/DESKTOP_ENVIRONMENTS.md`): `app-<launcher>-<ApplicationID>@<RANDOM>.service`
//! in `app.slice`, started by the manager on the launcher's behalf, so the
//! application inherits nothing of the launcher's own unit (its sandbox,
//! limits and environment). They need `ExitType=cgroup`
//! ([`CGROUP_EXIT_VERSION`]).

use sd_notify::NotifyState;
use sesame_types::v1::UnitProtection;
use zbus::{OwnedObjectPath, Variant};

/// Notify systemd that the daemon is ready (Type=notify).
pub fn notify_ready() {
    match sd_notify::notify(&[NotifyState::Ready]) {
        Ok(()) => tracing::info!("sd_notify: READY=1 sent successfully"),
        Err(e) => tracing::error!(error = %e, "sd_notify: failed to send READY=1"),
    }
}

/// Notify systemd that the daemon is entering a reload cycle (Type=notify-reload).
///
/// Sends `RELOADING=1` + `MONOTONIC_USEC=<now>` in one datagram so systemd
/// transitions the service to reload-notify state; systemd v253+ fails the
/// reload without the timestamp. Must be followed by `notify_ready()` after
/// the reload/transition work completes.
pub fn notify_reloading() {
    let now = match NotifyState::monotonic_usec_now() {
        Ok(now) => now,
        Err(e) => {
            tracing::error!(error = %e, "sd_notify: CLOCK_MONOTONIC unreadable, RELOADING=1 not sent");
            return;
        }
    };
    tracing::info!(?now, "sd_notify: sending RELOADING=1");
    match sd_notify::notify(&[NotifyState::Reloading, now]) {
        Ok(()) => tracing::info!("sd_notify: RELOADING=1 sent successfully"),
        Err(e) => tracing::error!(error = %e, "sd_notify: failed to send RELOADING=1"),
    }
}

/// Send a watchdog keepalive to systemd.
pub fn notify_watchdog() {
    if let Err(e) = sd_notify::notify(&[NotifyState::Watchdog]) {
        tracing::warn!(error = %e, "sd_notify: watchdog ping failed");
    }
}

/// The time within which the service manager expects each keepalive of
/// this process: its unit's `WatchdogSec=`, handed over as `WATCHDOG_USEC`
/// (`sd_watchdog_enabled(3)`). `None` when the manager expects none.
#[must_use]
pub fn watchdog_limit() -> Option<std::time::Duration> {
    sd_notify::watchdog_enabled()
}

/// Update the daemon's status string visible in `systemctl status`.
pub fn notify_status(status: &str) {
    if let Err(e) = sd_notify::notify(&[NotifyState::Status(status)]) {
        tracing::warn!(error = %e, "sd_notify: status update failed");
    }
}

/// The first systemd version with `ExitType=cgroup`: a service then lives
/// as long as any process of its cgroup, not only its main process.
pub const CGROUP_EXIT_VERSION: u32 = 250;

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait Manager {
    /// Ask for the manager's job and unit signals.
    fn subscribe(&self) -> zbus::Result<()>;

    fn start_transient_unit(
        &self,
        name: &str,
        mode: &str,
        properties: &[(&str, Variant<'_>)],
        aux: &[(&str, Vec<(&str, Variant<'_>)>)],
    ) -> zbus::Result<OwnedObjectPath>;

    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn reload_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn get_unit(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
    fn unref_unit(&self, name: &str) -> zbus::Result<()>;

    /// A job finished: `result` is `done`, `canceled`, `timeout`,
    /// `failed`, `dependency` or `skipped`.
    #[zbus(signal)]
    fn job_removed(
        &self,
        id: u32,
        job: OwnedObjectPath,
        unit: String,
        result: String,
    ) -> zbus::Result<()>;

    /// The manager's version, `<major>[.<minor>][-<suffix>]` or
    /// `<major>.<minor>-<distro>`.
    #[zbus(property, name = "Version")]
    fn manager_version(&self) -> zbus::Result<String>;

    /// The environment the manager starts units with, `NAME=value` each.
    /// The manager announces no change of it: every read asks.
    #[zbus(property(emits_changed_signal = "false"))]
    fn environment(&self) -> zbus::Result<Vec<String>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Service",
    default_service = "org.freedesktop.systemd1"
)]
trait Service {
    /// `success` until the service fails, then how. The manager announces
    /// each change with the new value (`PropertiesChanged`), to a
    /// connection that subscribed to it or references the unit.
    #[zbus(property)]
    fn result(&self) -> zbus::Result<String>;

    /// The exit status of the main process once it has exited
    /// (`si_status`); 0 before.
    #[zbus(property)]
    fn exec_main_status(&self) -> zbus::Result<i32>;
}

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Unit",
    default_service = "org.freedesktop.systemd1"
)]
trait Unit {
    /// `active`, `reloading`, `inactive`, `failed`, `activating` or
    /// `deactivating`. The manager announces each change
    /// (`PropertiesChanged`, `src/core/dbus-unit.c`) to a connection that
    /// subscribed to it or references the unit.
    #[zbus(property)]
    fn active_state(&self) -> zbus::Result<String>;
}

/// What a service manager's bus failure states: for a method the manager
/// refused, its own sentence and then the D-Bus error it answered with,
/// `Unit a.service was already loaded or has a fragment file. D-Bus error
/// org.freedesktop.systemd1.UnitExists`; for any other failure, the bus's
/// own account.
fn refusal(error: &zbus::Error) -> String {
    match error {
        zbus::Error::MethodError(name, Some(stated), _) => {
            let stated = stated.trim_end_matches('.');
            format!("{stated}. D-Bus error {}", name.as_str())
        }
        zbus::Error::MethodError(name, None, _) => format!("D-Bus error {}", name.as_str()),
        other => other.to_string(),
    }
}

/// A failure of a systemd service manager, the user's or the system's.
#[derive(Debug, thiserror::Error)]
pub enum UnitError {
    #[error("{}", refusal(.0))]
    Bus(#[from] zbus::Error),
    #[error("the job of unit {unit} ended with result '{result}'")]
    JobFailed { unit: String, result: String },
    #[error("systemd {version} predates ExitType=cgroup (systemd {CGROUP_EXIT_VERSION})")]
    Unsupported { version: u32 },
}

/// The user's service manager on a session bus connection.
#[derive(Clone)]
pub struct UserManager {
    manager: ManagerProxy<'static>,
    version: u32,
}

/// A transient service whose main process the manager starts.
pub struct ServiceUnit<'a> {
    pub name: &'a str,
    /// What `systemctl status` shows: the application's name.
    pub description: &'a str,
    /// The desktop entry the unit runs (a D-Bus string: UTF-8).
    pub source_path: &'a str,
    /// The absolute program path, then its arguments (`ExecStart`).
    pub argv: &'a [String],
    /// The journal's name of the unit's output.
    pub syslog_identifier: &'a str,
}

impl UserManager {
    /// The manager reached through `session`, subscribed to its signals.
    ///
    /// # Errors
    ///
    /// [`UnitError::Bus`]: no service manager answers on `session`;
    /// [`UnitError::Unsupported`]: it predates [`CGROUP_EXIT_VERSION`].
    pub async fn connect(session: &zbus::Connection) -> Result<Self, UnitError> {
        let manager = ManagerProxy::new(session).await?;
        let version = parse_version(&manager.manager_version().await?);
        if version < CGROUP_EXIT_VERSION {
            return Err(UnitError::Unsupported { version });
        }
        manager.subscribe().await?;
        Ok(Self { manager, version })
    }

    /// The manager's major version; 0 when it reports none.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The value of variable `name` in the environment the manager starts
    /// units with now; `None` when it sets none.
    ///
    /// # Errors
    ///
    /// The D-Bus error of the property read.
    pub async fn environment_variable(&self, name: &str) -> Result<Option<String>, UnitError> {
        let environment = self.manager.environment().await?;
        Ok(environment.iter().find_map(|assignment| {
            assignment
                .split_once('=')
                .filter(|(variable, _)| *variable == name)
                .map(|(_, value)| value.to_owned())
        }))
    }

    /// Start `unit` as a transient service (`Type=exec`, `ExitType=cgroup`,
    /// retained with `AddRef`, output to the journal) and
    /// return once the manager executed its `ExecStart` program: that
    /// program's own work, and whether it is still running, are not this
    /// call's to say. The call has no deadline of its own; a caller that
    /// abandons it stops the unit ([`stop_unit`](Self::stop_unit)), since
    /// an abandoned start job may still complete. The caller releases the
    /// reference with [`release_service`](Self::release_service), including
    /// after a cancelled or failed start; then inactive/failed units can be collected.
    ///
    /// # Errors
    ///
    /// The [`UnitError`]s: the manager refused the unit, or its start job
    /// did not complete with `done`.
    pub async fn start_service(&self, unit: &ServiceUnit<'_>) -> Result<(), UnitError> {
        let exec_start = vec![(unit.argv[0].as_str(), unit.argv.to_vec(), false)];
        let properties = [
            ("Description", Variant::from(unit.description)),
            ("SourcePath", Variant::from(unit.source_path)),
            ("Slice", Variant::from("app.slice")),
            ("Type", Variant::from("exec")),
            ("ExitType", Variant::from("cgroup")),
            ("CollectMode", Variant::from("inactive-or-failed")),
            ("AddRef", Variant::from(true)),
            ("ExecStart", Variant::from(exec_start)),
            ("StandardOutput", Variant::from("journal")),
            ("StandardError", Variant::from("journal")),
            ("SyslogIdentifier", Variant::from(unit.syslog_identifier)),
        ];
        self.start(unit.name, &properties).await
    }

    /// Completes once the retained service `name` has a result other than
    /// `success`, with that result: at once when it has one now, else when
    /// the manager announces it. A service that ends successfully never
    /// completes it. The call has no deadline of its own.
    ///
    /// The manager's announcements are subscribed to before the result is
    /// first read, so a failure between the two is not missed.
    ///
    /// # Errors
    ///
    /// The unit is unavailable, the manager cannot answer, or its
    /// announcements ended (the session bus connection closed).
    pub async fn service_failure(&self, name: &str) -> Result<String, UnitError> {
        use futures_util::StreamExt;
        let path = self.manager.get_unit(name).await?;
        let service = ServiceProxy::builder(self.manager.inner().connection())
            .path(path)
            .cache_properties(zbus::proxy::CacheProperties::Yes)
            .build()
            .await?;
        // The current result first, then each one announced.
        let mut results = service.receive_result_changed().await;
        while let Some(changed) = results.next().await {
            let result = changed.get().await?;
            if result != "success" {
                return Ok(result);
            }
        }
        Err(UnitError::Bus(zbus::Error::Failure(format!(
            "the announcements of unit {name}'s result ended"
        ))))
    }

    /// Release the reference acquired atomically by `start_service`'s `AddRef`.
    ///
    /// # Errors
    ///
    /// The manager cannot release the reference. A missing unit has no reference.
    pub async fn release_service(&self, name: &str) -> Result<(), UnitError> {
        released(&self.manager, name).await
    }

    /// Stop unit `name` and every process of it, cancelling a start job
    /// still queued for it (`StopUnit`, mode `replace`), and return once
    /// the stop job finished: the method's reply only says the job is
    /// queued. A unit that does not exist (never created, or already
    /// collected) is stopped. The call has no deadline of its own.
    ///
    /// # Errors
    ///
    /// The [`UnitError`]s: the manager refused, or the stop job did not
    /// complete with `done`.
    pub async fn stop_unit(&self, name: &str) -> Result<(), UnitError> {
        stopped(&self.manager, name).await
    }

    /// Start transient unit `name` and wait for its start job to finish.
    async fn start(&self, name: &str, properties: &[(&str, Variant<'_>)]) -> Result<(), UnitError> {
        finished(
            &self.manager,
            name,
            self.manager
                .start_transient_unit(name, "fail", properties, &[]),
        )
        .await
    }
}

/// The first systemd version whose socket units state the peer identity
/// options of a listener (`PassPIDFD=`, `AcceptFileDescriptors=`,
/// systemd.socket(5)). An earlier manager ignores both keys and hands the
/// listener over with the kernel's defaults.
pub const SOCKET_PEER_OPTIONS_VERSION: u32 = 258;

/// The system's service manager on a system bus connection.
#[derive(Clone)]
pub struct SystemManager {
    manager: ManagerProxy<'static>,
    version: u32,
}

/// A transient scope around one existing process.
pub struct ScopeUnit<'a> {
    pub name: &'a str,
    /// What `systemctl status` shows.
    pub description: &'a str,
    /// The slice the scope is placed in (`user-<uid>.slice` for a user's
    /// workload, as logind places its sessions).
    pub slice: &'a str,
}

impl SystemManager {
    /// The manager reached through `system`, subscribed to its signals.
    ///
    /// # Errors
    /// [`UnitError::Bus`]: no service manager answers on `system`.
    pub async fn connect(system: &zbus::Connection) -> Result<Self, UnitError> {
        let manager = ManagerProxy::new(system).await?;
        let version = parse_version(&manager.manager_version().await?);
        manager.subscribe().await?;
        Ok(Self { manager, version })
    }

    /// The manager's major version; 0 when it reports none.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Start `unit` as a transient scope holding the process `process`
    /// names, by its pidfd (`PIDFDs`, as logind's `manager_start_scope`,
    /// `logind-dbus.c:4437-4578`, `bus-unit-util.c:3079-3093`), and return
    /// once its start job finished. A manager that does not take `PIDFDs`
    /// refuses the unit; no PID is ever sent in its place.
    ///
    /// # Errors
    /// The [`UnitError`]s: the manager refused the unit, or its start job
    /// did not complete with `done`.
    pub async fn start_scope(
        &self,
        unit: &ScopeUnit<'_>,
        process: std::os::fd::BorrowedFd<'_>,
    ) -> Result<(), UnitError> {
        let properties = [
            ("Description", Variant::from(unit.description)),
            ("Slice", Variant::from(unit.slice)),
            ("PIDFDs", Variant::from(vec![zbus::Fd::from(process)])),
            ("CollectMode", Variant::from("inactive-or-failed")),
        ];
        finished(
            &self.manager,
            unit.name,
            self.manager
                .start_transient_unit(unit.name, "fail", &properties, &[]),
        )
        .await
    }

    /// Start `unit` as a transient service the manager forks itself as the
    /// account (`User=`, `Group=`, as `systemd-run --uid`,
    /// `src/run/run.c` `transient_service_set_properties`), retained with
    /// `AddRef`, and return once its start job finished: the service
    /// reported ready (`Type=notify`). The manager is the system's, so the
    /// mount and network namespaces the protections ask for are built
    /// without a user namespace (`src/core/exec-invoke.c`,
    /// `exec_needs_cap_sys_admin`), and a namespace that cannot be built
    /// fails the start. The unit is bound to the account's runtime
    /// directory (`user-runtime-dir@<uid>.service`), which logind stops
    /// when the account's last session ends. The call has no deadline of
    /// its own; the caller releases the reference with
    /// [`release`](Self::release).
    ///
    /// # Errors
    /// The [`UnitError`]s: the manager refused the unit, or its start job
    /// did not complete with `done`.
    pub async fn start_account_service(&self, unit: &AccountService<'_>) -> Result<(), UnitError> {
        let runtime_directory = format!("user-runtime-dir@{}.service", unit.uid);
        let exec_start = vec![(unit.executable, vec![unit.executable.to_owned()], false)];
        let mut properties = vec![
            ("Description", Variant::from(unit.description)),
            ("Slice", Variant::from(format!("user-{}.slice", unit.uid))),
            ("BindsTo", Variant::from(vec![runtime_directory.clone()])),
            ("After", Variant::from(vec![runtime_directory])),
            ("CollectMode", Variant::from("inactive-or-failed")),
            ("AddRef", Variant::from(true)),
            ("User", Variant::from(unit.uid.to_string())),
            ("Group", Variant::from(unit.gid.to_string())),
            ("Type", Variant::from(unit.unit_type)),
            ("NotifyAccess", Variant::from("main")),
            ("ExecStart", Variant::from(exec_start)),
            ("SyslogIdentifier", Variant::from(unit.syslog_identifier)),
            ("Environment", Variant::from(unit.environment.to_vec())),
            (
                "TimeoutStopUSec",
                Variant::from(microseconds(unit.stop_within)),
            ),
            ("WatchdogUSec", Variant::from(microseconds(unit.watchdog))),
            ("NoNewPrivileges", Variant::from(true)),
            (
                "RestrictAddressFamilies",
                Variant::from((true, vec!["AF_UNIX"])),
            ),
            ("SystemCallArchitectures", Variant::from(vec!["native"])),
            ("LimitNOFILE", Variant::from(unit.open_files)),
            ("LimitCORE", Variant::from(0_u64)),
            ("LimitMEMLOCK", Variant::from(unit.locked_memory)),
        ];
        if let Some(memory_max) = unit.memory_max {
            properties.push(("MemoryMax", Variant::from(memory_max)));
        }
        if unit.locks_personality {
            properties.push(("LockPersonality", Variant::from(true)));
            properties.push(("RestrictSUIDSGID", Variant::from(true)));
        }
        for protection in unit.protections {
            properties.push(match protection {
                UnitProtection::System => ("ProtectSystem", Variant::from("strict")),
                UnitProtection::Home => ("ProtectHome", Variant::from("read-only")),
                // `-`: a session without a bus has no socket to hide.
                UnitProtection::SessionBus => (
                    "InaccessiblePaths",
                    Variant::from(vec![format!("-{}", unit.session_bus)]),
                ),
                UnitProtection::Network => ("PrivateNetwork", Variant::from(true)),
            });
        }
        if !unit.writable.is_empty() {
            properties.push(("ReadWritePaths", Variant::from(unit.writable.to_vec())));
        }
        finished(
            &self.manager,
            unit.name,
            self.manager
                .start_transient_unit(unit.name, "fail", &properties, &[]),
        )
        .await
    }

    /// Have unit `name` reload (`ReloadUnit`, mode `fail`) and return once
    /// the reload job finished: a `Type=notify-reload` service announced
    /// `READY=1` again.
    ///
    /// # Errors
    /// The [`UnitError`]s: no such unit, the manager refused, or the job
    /// did not complete with `done`.
    pub async fn reload_unit(&self, name: &str) -> Result<(), UnitError> {
        finished(&self.manager, name, self.manager.reload_unit(name, "fail")).await
    }

    /// As [`UserManager::stop_unit`].
    ///
    /// # Errors
    /// The [`UnitError`]s: the manager refused, or the stop job did not
    /// complete with `done`.
    pub async fn stop_unit(&self, name: &str) -> Result<(), UnitError> {
        stopped(&self.manager, name).await
    }

    /// Release the reference `start_account_service`'s `AddRef` acquired.
    ///
    /// # Errors
    /// The manager cannot release the reference. A missing unit has none.
    pub async fn release(&self, name: &str) -> Result<(), UnitError> {
        released(&self.manager, name).await
    }

    /// Completes once the retained service `name` is `inactive` or
    /// `failed`, with how it ended: at once when it is so now, else when
    /// the manager announces it (`PropertiesChanged`, never a poll, as
    /// `src/run/run.c` `run_context_update`). The announcements are
    /// subscribed to before the state is first read. The call has no
    /// deadline of its own.
    ///
    /// # Errors
    /// The unit is unavailable, the manager cannot answer, or its
    /// announcements ended (the system bus connection closed).
    pub async fn service_end(&self, name: &str) -> Result<ServiceEnded, UnitError> {
        use futures_util::StreamExt;
        let path = self.manager.get_unit(name).await?;
        let connection = self.manager.inner().connection();
        let unit = UnitProxy::builder(connection)
            .path(path.clone())
            .cache_properties(zbus::proxy::CacheProperties::Yes)
            .build()
            .await?;
        // The current state first, then each one announced.
        let mut states = unit.receive_active_state_changed().await;
        while let Some(changed) = states.next().await {
            let state = changed.get().await?;
            if matches!(state.as_str(), "inactive" | "failed") {
                let service = ServiceProxy::builder(connection).path(path).build().await?;
                return Ok(ServiceEnded {
                    result: service.result().await?,
                    exit_status: service.exec_main_status().await?,
                });
            }
        }
        Err(UnitError::Bus(zbus::Error::Failure(format!(
            "the announcements of unit {name}'s state ended"
        ))))
    }
}

/// A transient service the system's manager forks as an account, with the
/// namespace protections only that manager builds outside a user
/// namespace.
pub struct AccountService<'a> {
    pub name: &'a str,
    /// What `systemctl status` shows.
    pub description: &'a str,
    /// The account's uid and gid (`User=`, `Group=`, by number).
    pub uid: u32,
    pub gid: u32,
    /// The absolute path of the program, which takes no argument.
    pub executable: &'a str,
    /// `notify` or `notify-reload`.
    pub unit_type: &'a str,
    /// The journal's name of the unit's output.
    pub syslog_identifier: &'a str,
    /// `NAME=value` each.
    pub environment: &'a [String],
    pub stop_within: std::time::Duration,
    pub watchdog: std::time::Duration,
    pub open_files: u64,
    /// Bytes (`LimitMEMLOCK=`).
    pub locked_memory: u64,
    /// Bytes (`MemoryMax=`).
    pub memory_max: Option<u64>,
    /// `LockPersonality=yes` and `RestrictSUIDSGID=yes`.
    pub locks_personality: bool,
    /// The namespace protections the unit states.
    pub protections: &'a [UnitProtection],
    /// The session bus socket [`UnitProtection::SessionBus`] hides.
    pub session_bus: &'a str,
    /// The paths kept writable (`ReadWritePaths=`); a leading `-` for one
    /// that need not exist.
    pub writable: &'a [String],
}

/// How a service ended: its unit's `Result` and its main process's exit
/// status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEnded {
    /// `success`, `exit-code`, `signal`, `watchdog`, `timeout`, ...
    pub result: String,
    pub exit_status: i32,
}

/// `span` in microseconds, the unit of the manager's `*USec` properties;
/// the greatest value for a span beyond it.
fn microseconds(span: std::time::Duration) -> u64 {
    u64::try_from(span.as_micros()).unwrap_or(u64::MAX)
}

/// Stop unit `name` through `manager` and wait for the stop job; a unit
/// that does not exist is stopped.
async fn stopped(manager: &ManagerProxy<'_>, name: &str) -> Result<(), UnitError> {
    match finished(manager, name, manager.stop_unit(name, "replace")).await {
        Err(UnitError::Bus(zbus::Error::MethodError(error, ..)))
            if error.as_str() == NO_SUCH_UNIT =>
        {
            Ok(())
        }
        stopped => stopped,
    }
}

/// Release this connection's reference on unit `name`. A unit that does
/// not exist has none, and neither has one the manager refused before it
/// took the reference: both are released.
async fn released(manager: &ManagerProxy<'_>, name: &str) -> Result<(), UnitError> {
    match manager.unref_unit(name).await {
        Err(zbus::Error::MethodError(error, ..))
            if matches!(error.as_str(), NO_SUCH_UNIT | NOT_REFERENCED) =>
        {
            Ok(())
        }
        result => result.map_err(Into::into),
    }
}

/// The manager's error for a unit it does not hold.
const NO_SUCH_UNIT: &str = "org.freedesktop.systemd1.NoSuchUnit";

/// The manager's error for a unit this connection holds no reference on
/// (`BUS_ERROR_NOT_REFERENCED`, systemd `src/core/dbus-unit.c`).
const NOT_REFERENCED: &str = "org.freedesktop.systemd1.NotReferenced";

impl UnitError {
    /// Whether the manager holds no unit of the name asked.
    #[must_use]
    pub fn is_no_such_unit(&self) -> bool {
        matches!(
            self,
            Self::Bus(zbus::Error::MethodError(error, ..)) if error.as_str() == NO_SUCH_UNIT
        )
    }
}

/// Make `request`, which queues a job for unit `name`, and wait for that
/// job to finish with `done`: the job signal stream is opened before the
/// request is made, so the job's removal is never missed.
async fn finished(
    manager: &ManagerProxy<'_>,
    name: &str,
    request: impl Future<Output = zbus::Result<OwnedObjectPath>>,
) -> Result<(), UnitError> {
    use futures_util::StreamExt;
    let mut removed = manager.receive_job_removed().await?;
    let job = request.await?;
    let finished = async {
        while let Some(signal) = removed.next().await {
            let args = signal.args()?;
            if args.job == job {
                return Ok(args.result);
            }
        }
        Err(UnitError::Bus(zbus::Error::Failure(
            "systemd job signal stream ended".into(),
        )))
    };
    let result = finished.await?;
    if result == "done" {
        Ok(())
    } else {
        Err(UnitError::JobFailed {
            unit: name.to_owned(),
            result,
        })
    }
}

/// The major version of a manager `Version` string (`255.4-1ubuntu8` →
/// 255); 0 when it starts with no number.
fn parse_version(version: &str) -> u32 {
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(0)
}

/// The service name of an application unit of `launcher` running
/// application `app_id`, unique by `random`:
/// `app-<launcher>-<id>@<random>.service` (`docs/DESKTOP_ENVIRONMENTS.md`).
/// The ID is escaped as `systemd-escape` escapes a string, `-` included, so
/// the name's own `-` separators stay unambiguous; `launcher` must hold no
/// `-`. An escaped ID that would take the name past [`UNIT_NAME_MAX`] is
/// cut short, at a whole escape: `random` is what keeps the name unique.
#[must_use]
pub fn app_service_name(launcher: &str, app_id: &str, random: &str) -> String {
    let fixed = "app--@.service".len() + launcher.len() + random.len();
    let mut id = escape_unit_component(app_id);
    if id.len() > UNIT_NAME_MAX.saturating_sub(fixed) {
        id.truncate(UNIT_NAME_MAX.saturating_sub(fixed));
        // Not the first characters of an `\xXX` escape alone.
        if let Some(at) = id.rfind('\\').filter(|at| id.len() - at < 4) {
            id.truncate(at);
        }
    }
    format!("app-{launcher}-{id}@{random}.service")
}

/// The most bytes a unit name holds (`UNIT_NAME_MAX` of systemd's
/// `src/basic/unit-name.h`, less its terminator).
pub const UNIT_NAME_MAX: usize = 255;

/// `value` escaped as one unit-name component (`systemd-escape`): ASCII
/// alphanumerics, `:`, `_` and a `.` that does not lead are kept, every
/// other byte is `\xXX`.
fn escape_unit_component(value: &str) -> String {
    use std::fmt::Write;
    let mut escaped = String::with_capacity(value.len());
    for (at, byte) in value.bytes().enumerate() {
        if byte.is_ascii_alphanumeric() || byte == b':' || byte == b'_' || (byte == b'.' && at > 0)
        {
            escaped.push(char::from(byte));
        } else {
            write!(escaped, "\\x{byte:02x}").expect("writing to a String does not fail");
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    const RELOADING_TEST: &str =
        "v1::systemd::tests::reloading_sends_the_state_and_a_monotonic_timestamp";

    /// The reload datagram systemd receives: `RELOADING=1` then a
    /// `MONOTONIC_USEC` timestamp, one state per line.
    ///
    /// Setting `NOTIFY_SOCKET` in-process is `unsafe` (`std::env::set_var`),
    /// so the test re-runs itself as a child with the variable set; the
    /// child only sends.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "NOTIFY_SOCKET is sd_notify(3)'s; set only marks the re-run child"
    )]
    fn reloading_sends_the_state_and_a_monotonic_timestamp() {
        if std::env::var_os("NOTIFY_SOCKET").is_some() {
            notify_reloading();
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("notify.sock");
        let server = UnixDatagram::bind(&path).expect("bind notify socket");
        let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", RELOADING_TEST, "--test-threads=1"])
            .env("NOTIFY_SOCKET", &path)
            .status()
            .expect("run child test");
        assert!(status.success(), "child test failed: {status}");
        server
            .set_nonblocking(true)
            .expect("nonblocking notify socket");
        let mut buf = [0u8; 256];
        let n = server.recv(&mut buf).expect("datagram");
        let msg = std::str::from_utf8(&buf[..n]).expect("utf-8");
        let mut lines = msg.lines();
        assert_eq!(lines.next(), Some("RELOADING=1"));
        let usec = lines
            .next()
            .and_then(|l| l.strip_prefix("MONOTONIC_USEC="))
            .and_then(|v| v.parse::<u64>().ok())
            .expect("MONOTONIC_USEC=<integer>");
        assert!(usec > 0);
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn app_service_names_escape_the_id_as_one_component() {
        assert_eq!(
            app_service_name("sesame", "org.mozilla.firefox", "1a2b"),
            "app-sesame-org.mozilla.firefox@1a2b.service"
        );
        assert_eq!(
            app_service_name("sesame", "microsoft-edge", "9f"),
            "app-sesame-microsoft\\x2dedge@9f.service"
        );
        let long = app_service_name("sesame", &"a-".repeat(200), "9f");
        assert!(long.len() <= UNIT_NAME_MAX, "{}", long.len());
        assert!(
            long.ends_with("a@9f.service") && long.starts_with("app-sesame-a\\x2da"),
            "cut at a whole escape, the rest kept: {long}"
        );
        assert_eq!(escape_unit_component(".hidden"), "\\x2ehidden");
        assert_eq!(
            escape_unit_component("chromium_chromium"),
            "chromium_chromium"
        );
    }

    #[test]
    fn manager_versions_parse_their_major_number() {
        assert_eq!(parse_version("255.4-1ubuntu8"), 255);
        assert_eq!(parse_version("249"), 249);
        assert_eq!(parse_version("v250"), 0);
        assert_eq!(parse_version(""), 0);
    }
}
