//! An account's daemon as a service of the system's service manager.
//!
//! A user's service manager builds a unit's mount and network namespaces
//! in a user namespace that user owns, where any process of the user
//! attaches to the daemon (systemd `src/core/exec-invoke.c`,
//! `exec_needs_cap_sys_admin`; `sesame_types::v1::ProcessProtection`). The
//! system's builds them in the initial one. The daemon's own process, as
//! the user's manager started it, asks here for that
//! (`systemd-run`'s form, `src/run/run.c`), over the connection it was
//! admitted on:
//!
//! ```text
//! the service right asked of polkit about the asker's process
//! → re-verify the asker's live credentials on its pidfd
//! → the unit, from helper-owned state alone:
//!     executable  <the helper's own directory>/<Daemon::name>
//!     account     uid and gid of the admission, home of the account database
//!     locations   Layout::of_account
//!     settings    Daemon::service, Daemon::unit_protections, Daemon::writable
//! → reserve both hold descriptors and register the watcher socket
//! → StopUnit(Daemon::account_unit)                   (one per daemon and uid)
//! → StartTransientUnit(..), its start job awaited    (the daemon is ready)
//! → the hold: one end in the reply, the other watched with the unit
//! ```
//!
//! The service lasts as long as the asker holds its end: the end closing
//! stops the unit. The unit ending first is written to the hold as one
//! `ServiceEnd` record. A helper that ends leaves the unit running without
//! a watcher; the asker reads its hold closed with no record, ends, and
//! its next run stops that unit before starting its own.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sesame_layout::v1::Layout;
use sesame_platform_linux::v1::peer::credentials::PeerIdentity;
use sesame_platform_linux_bus::v1::systemd::{
    AccountService, ServiceEnded, SystemManager, UnitError,
};
use sesame_platform_unix::v1::account;
use sesame_storage_protocol::v1::HelperError;
use sesame_storage_protocol::v1::service::{
    FailureStatus, ReloadServiceRequest, ReloadServiceResponse, RunServiceRequest,
    RunServiceResponse, ServiceEnd,
};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_types::v1::exact::driver::{Governance, Scope};
use sesame_types::v1::exact::identifier::{ServiceUnit, Text};
use sesame_types::v1::{Daemon, HelperProtections, ServiceManagerMeasured, WritableDirectory};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::attachment::Units;
use crate::v1::authentication::context::AuthenticatedClient;
use crate::v1::authentication::engine::classified;
use crate::v1::authentication::{AuthorizationAsk, OperationAuthorization, OperationAuthorizer};
use crate::v1::services::ServiceError;
use crate::v1::session::{ServiceRunner, service_error};

/// One connection's runner of its account's daemons.
pub struct LinuxServices {
    owner: Arc<Governance>,
    identity: PeerIdentity,
    units: Arc<Units>,
    authorizer: Arc<dyn OperationAuthorizer>,
    /// The helper protections that are not in effect, as the helper reads
    /// them of itself: stated to each service it starts, which holds them
    /// to its floor.
    unenforced: HelperProtections,
}

impl LinuxServices {
    #[must_use]
    pub fn new(
        identity: PeerIdentity,
        units: Arc<Units>,
        authorizer: Arc<dyn OperationAuthorizer>,
        unenforced: HelperProtections,
        owner: Arc<Governance>,
    ) -> Self {
        Self {
            owner,
            identity,
            units,
            authorizer,
            unenforced,
        }
    }

    /// The service right, asked of the helper's authority about `client`
    /// and naming `daemon`; then the admission's evidence held again: the
    /// same live process, the same credentials.
    fn authorize(
        &self,
        client: &AuthenticatedClient,
        daemon: Daemon,
        evidence: &AuthorizationEvidence,
    ) -> Result<(), ServiceError> {
        self.authorizer
            .authorize(OperationAuthorization {
                principal: client,
                asked: AuthorizationAsk::ServiceRun { daemon },
                evidence,
            })
            .map_err(|error| ServiceError::Authorization(classified(error)))?;
        self.identity.verify_live()?;
        Ok(())
    }

    fn started(&self, daemon: Daemon) -> Result<(RunServiceResponse, OwnedFd), ServiceError> {
        let uid = self.identity.effective_uid();
        let plan = Plan::of(daemon, uid, &installation_directory()?, self.unenforced)?;
        let name = daemon.account_unit(uid);
        // Held to the reply's rule before the manager is asked anything.
        let stated = stated(&name)?;
        let unit = Arc::<str>::from(name.as_str());
        let (kept, given) =
            start_with_hold(|| hold(&self.units.runtime), || self.replace(&plan, &name))?;
        let manager = self.units.manager.clone();
        let owner = Arc::clone(&self.owner);
        let observer = self
            .units
            .runtime
            .spawn(watch(manager.clone(), Arc::clone(&unit), kept));
        self.units.runtime.spawn(async move {
            if let Some((mut hold, end)) =
                release_after(&unit, observer, manager.release(&unit)).await
            {
                report_end(&unit, &mut hold, owner.scope(), end).await;
            }
        });
        Ok((RunServiceResponse { unit: stated }, given))
    }

    fn replace(&self, plan: &Plan, name: &str) -> Result<(), ServiceError> {
        let manager = &self.units.manager;
        self.units
            .runtime
            .block_on(async {
                manager.stop_unit(name).await?;
                let started = manager
                    .start_account_service(&plan.unit(name, self.identity.effective_gid()))
                    .await;
                if started.is_err() {
                    // The start took its reference when the manager accepted
                    // the unit, whether or not its job then completed. Held, it
                    // keeps a failed unit loaded for as long as the helper
                    // runs, and the manager refuses every later start of that
                    // name with `UnitExists`: the daemon could not be started
                    // again until the helper itself was restarted.
                    if let Err(error) = manager.release(name).await {
                        error.report("release failed start", Some(name));
                    }
                }
                started
            })
            .map_err(|source| ServiceError::Unit {
                unit: name.to_owned(),
                source,
            })
    }
}

impl ServiceRunner for LinuxServices {
    fn run(
        &self,
        client: &AuthenticatedClient,
        request: &RunServiceRequest,
    ) -> Result<(RunServiceResponse, OwnedFd), HelperError> {
        let daemon = request.daemon;
        self.authorize(client, daemon, &request.authorization)
            .and_then(|()| self.started(daemon))
            .inspect(|(running, _)| {
                *STARTED
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(client.effective_uid().as_raw())
                    .or_default() += 1;
                if let Ok(mut refusals) = REFUSALS.lock() {
                    refusals.served((client.effective_uid().as_raw(), daemon));
                }
                let unit: &str = running.unit.as_ref();
                tracing::info!(identity = %client.audit(), unit, "service running");
            })
            .map_err(|error| refused(client, daemon, &error))
    }

    fn reload(
        &self,
        client: &AuthenticatedClient,
        request: &ReloadServiceRequest,
    ) -> Result<ReloadServiceResponse, HelperError> {
        let daemon = request.daemon;
        let name = daemon.account_unit(self.identity.effective_uid());
        // A reload is asked of the authority as a run is, with no
        // interaction: the running service was authorized with it.
        self.authorize(client, daemon, &AuthorizationEvidence::default())
            .and_then(|()| stated(&name))
            .and_then(|unit| {
                self.units
                    .runtime
                    .block_on(self.units.manager.reload_unit(&name))
                    .map_err(|error| {
                        if error.is_no_such_unit() {
                            ServiceError::NotRunning { daemon }
                        } else {
                            ServiceError::Unit {
                                unit: name.clone(),
                                source: error,
                            }
                        }
                    })
                    .map(|()| ReloadServiceResponse { unit })
            })
            .map_err(|error| refused(client, daemon, &error))
    }
}

/// `name` as a reply states it: a concrete service of the manager, which
/// every unit this module names is.
fn stated(name: &str) -> Result<ServiceUnit, ServiceError> {
    ServiceUnit::new(name).map_err(|_| ServiceError::Location {
        what: "service unit",
        detail: format!("{name} is not a concrete service's name"),
    })
}

/// How long one account's daemon is refused with one error before that
/// refusal is logged again. A daemon's unit asks again every few seconds
/// for as long as its start fails: the journal holds the refusal once, then
/// once an interval with how many it stands for.
const REPEAT_INTERVAL: std::time::Duration = std::time::Duration::from_mins(10);

/// A refusal as it was last logged.
struct Logged {
    said: String,
    at: std::time::Instant,
    /// The same refusals since, which were not logged.
    repeats: u64,
}

/// The refusal last logged for each account's daemon.
struct Refusals(std::collections::BTreeMap<(u32, Daemon), Logged>);

impl Refusals {
    /// Whether the refusal `said` of `asker` is logged at `now`: `Some`,
    /// with how many refusals it stands for beside itself, for one that
    /// differs from the last logged or follows it by [`REPEAT_INTERVAL`];
    /// `None` for one counted in its place.
    fn logged(&mut self, asker: (u32, Daemon), said: &str, now: std::time::Instant) -> Option<u64> {
        match self.0.get_mut(&asker) {
            Some(last) if last.said == said && now.duration_since(last.at) < REPEAT_INTERVAL => {
                last.repeats += 1;
                None
            }
            last => {
                let repeats = last
                    .filter(|last| last.said == said)
                    .map_or(0, |last| last.repeats);
                self.0.insert(
                    asker,
                    Logged {
                        said: said.to_owned(),
                        at: now,
                        repeats: 0,
                    },
                );
                Some(repeats)
            }
        }
    }

    /// `asker`'s service runs: its next refusal is a new one.
    fn served(&mut self, asker: (u32, Daemon)) {
        self.0.remove(&asker);
    }
}

/// The one table of every connection's runner.
static REFUSALS: std::sync::Mutex<Refusals> =
    std::sync::Mutex::new(Refusals(std::collections::BTreeMap::new()));

/// The services every connection's runner has started, by account.
static STARTED: std::sync::Mutex<std::collections::BTreeMap<u32, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The helper's use of the system's service manager, of major version
/// `version`, for the account of `uid`, as a hello states it to that
/// account: its services started, and its daemons whose last request
/// stands refused in the [`Refusals`] table. No account is stated
/// another's.
pub(super) fn measured(version: u32, uid: u32) -> ServiceManagerMeasured {
    // A table another thread left poisoned is read as it stands.
    let refused = REFUSALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .0
        .keys()
        .filter(|(account, _)| *account == uid)
        .count();
    let started = STARTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&uid)
        .copied()
        .unwrap_or(0);
    ServiceManagerMeasured {
        version,
        started,
        refused: u64::try_from(refused).unwrap_or(u64::MAX),
    }
}

/// `error` logged with who asked, and as its wire answer. An account or a
/// daemon the helper does not serve is its ordinary answer on an
/// installation without them; every other outcome is read by an operator,
/// once for as long as it repeats, as [`Refusals`] counts it.
fn refused(client: &AuthenticatedClient, daemon: Daemon, error: &ServiceError) -> HelperError {
    match error {
        ServiceError::Root
        | ServiceError::NotInstalled { .. }
        | ServiceError::NotRunning { .. } => {
            tracing::info!(identity = %client.audit(), %daemon, %error, "service not served");
        }
        _ => {
            let asker = (client.effective_uid().as_raw(), daemon);
            // A table another thread left poisoned bounds nothing: the
            // refusal is logged.
            let manager = UnitError::in_chain(error);
            let class = manager.map(UnitError::class);
            let method_error = manager.and_then(UnitError::refusal);
            let errno = sesame_types::v1::PrivateCause::errno(error);
            let key = format!("{error} {class:?} {method_error:?} {errno:?}");
            let repeats = REFUSALS.lock().map_or(Some(0), |mut refusals| {
                refusals.logged(asker, &key, std::time::Instant::now())
            });
            if let Some(repeats) = repeats {
                tracing::warn!(
                    identity = %client.audit(),
                    %daemon,
                    %error,
                    class,
                    method_error,
                    errno,
                    repeats,
                    "service request refused"
                );
            }
        }
    }
    service_error(error)
}

/// The directory of the helper's own executable, where its installation's
/// daemons are: `/usr/bin` of a distribution's package, the package's own
/// `bin` in the Nix store.
fn installation_directory() -> Result<PathBuf, ServiceError> {
    let helper = std::env::current_exe().map_err(ServiceError::Executable)?;
    helper.parent().map(Path::to_path_buf).ok_or_else(|| {
        ServiceError::Executable(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} has no directory", helper.display()),
        ))
    })
}

/// What a daemon's unit is built from, every path as the unit names it.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    daemon: Daemon,
    uid: u32,
    executable: String,
    environment: Vec<String>,
    session_bus: String,
    writable: Vec<String>,
}

impl Plan {
    /// The unit of `daemon` for the account of `uid`, its executable in
    /// `installation`, told the helper protections `unenforced`.
    fn of(
        daemon: Daemon,
        uid: u32,
        installation: &Path,
        unenforced: HelperProtections,
    ) -> Result<Self, ServiceError> {
        if uid == 0 {
            return Err(ServiceError::Root);
        }
        let home = account::home_for_uid(uid)?.ok_or(ServiceError::NoAccount { uid })?;
        let executable = installation.join(daemon.name());
        if !executable.is_file() {
            return Err(ServiceError::NotInstalled {
                daemon,
                directory: installation.display().to_string(),
            });
        }
        Self::at(
            daemon,
            uid,
            &executable,
            &Layout::of_account(&home, uid),
            unenforced,
        )
    }

    /// The unit of `daemon` for `uid`, running `executable`, with the
    /// account's locations those of `layout`. Its environment states the
    /// helper protections that are not in effect, `unenforced`, by name in
    /// `Daemon::HELPER_UNENFORCED_VARIABLE`, as `none` where there are
    /// none. The service holds them to its floor, and only the helper
    /// writes a unit's environment.
    fn at(
        daemon: Daemon,
        uid: u32,
        executable: &Path,
        layout: &Layout,
        unenforced: HelperProtections,
    ) -> Result<Self, ServiceError> {
        let located = |what: &'static str, path: sesame_layout::v1::Result<PathBuf>| {
            let path = path.map_err(|error| ServiceError::Location {
                what,
                detail: error.to_string(),
            })?;
            utf8(what, &path)
        };
        let runtime = located(
            "session runtime directory",
            layout.session_runtime_dir().map(Path::to_path_buf),
        )?;
        let session_bus = located("session bus socket", layout.session_bus_socket())?;
        let writable = daemon
            .writable()
            .iter()
            .map(|directory| match directory {
                WritableDirectory::Runtime => located("runtime directory", layout.runtime_dir()),
                WritableDirectory::Configuration => {
                    located("configuration directory", layout.config_dir())
                }
                WritableDirectory::Cache => located("cache directory", layout.cache_dir()),
                // `-`: fontconfig makes its cache when it first writes one.
                WritableDirectory::FontCache => {
                    located("font cache directory", layout.font_cache_dir())
                        .map(|path| format!("-{path}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            daemon,
            uid,
            executable: utf8("executable", executable)?,
            environment: vec![
                format!("XDG_RUNTIME_DIR={runtime}"),
                format!("DBUS_SESSION_BUS_ADDRESS=unix:path={session_bus}"),
                format!("RUST_LOG={}", Daemon::LOG_FILTER),
                format!(
                    "{}={}",
                    Daemon::ACCOUNT_UNIT_VARIABLE,
                    daemon.account_unit(uid)
                ),
                format!(
                    "{}={}",
                    Daemon::HELPER_UNENFORCED_VARIABLE,
                    sesame_types::v1::names(unenforced)
                ),
            ],
            session_bus,
            writable,
        })
    }

    /// The unit `name` of this plan, for the account's `gid`.
    fn unit<'a>(&'a self, name: &'a str, gid: u32) -> AccountService<'a> {
        let service = self.daemon.service();
        AccountService {
            name,
            description: "Open Sesame daemon of an account",
            uid: self.uid,
            gid,
            executable: &self.executable,
            unit_type: service.unit_type(),
            syslog_identifier: self.daemon.name(),
            environment: &self.environment,
            stop_within: service.stop_within,
            watchdog: Daemon::WATCHDOG_LIMIT,
            open_files: service.open_files,
            locked_memory: Daemon::LOCKED_MEMORY,
            memory_max: service.memory_max,
            locks_personality: service.locks_personality,
            protections: self.daemon.unit_protections(),
            session_bus: &self.session_bus,
            writable: &self.writable,
        }
    }
}

/// `path` as a unit's setting holds it. The account database and the
/// installation name it; a unit's settings are UTF-8.
fn utf8(what: &'static str, path: &Path) -> Result<String, ServiceError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| ServiceError::Location {
            what,
            detail: format!("{} is not UTF-8", path.display()),
        })
}

/// A local descriptor refusal must leave the previous unit running.
/// Keep both ends private until the replacement has reported ready.
fn start_with_hold(
    reserve: impl FnOnce() -> io::Result<(tokio::net::UnixStream, OwnedFd)>,
    replace: impl FnOnce() -> Result<(), ServiceError>,
) -> Result<(tokio::net::UnixStream, OwnedFd), ServiceError> {
    let pair = reserve().map_err(ServiceError::Hold)?;
    replace()?;
    Ok(pair)
}

/// The hold: a connected pair, the end kept registered with `runtime`, the
/// other given to the asker.
fn hold(runtime: &tokio::runtime::Handle) -> io::Result<(tokio::net::UnixStream, OwnedFd)> {
    let (kept, given) = StdUnixStream::pair()?;
    kept.set_nonblocking(true)?;
    let _registered = runtime.enter();
    Ok((tokio::net::UnixStream::from_std(kept)?, given.into()))
}

/// The manager reference belongs to the supervising task. Cancellation
/// of the observer closes its hold and still reaches the single release.
async fn release_after<T>(
    name: &str,
    observer: tokio::task::JoinHandle<Option<T>>,
    release: impl Future<Output = Result<(), UnitError>>,
) -> Option<T> {
    let outcome = observer.await;
    if let Err(error) = release.await {
        error.report("release service", Some(name));
    }
    match outcome {
        Ok(end) => end,
        Err(error) => {
            tracing::error!(
                unit = name,
                cancelled = error.is_cancelled(),
                "service observation stopped"
            );
            None
        }
    }
}

/// Transfer the hold with the observed result so reporting never delays
/// release of the manager reference.
async fn watch(
    manager: SystemManager,
    name: Arc<str>,
    mut hold: tokio::net::UnixStream,
) -> Option<(tokio::net::UnixStream, ServiceEnd)> {
    let mut from_asker = [0_u8; 1];
    tokio::select! {
        ended = manager.service_end(&name) => match ended {
            Ok(ended) => {
                tracing::info!(unit = %name, result = %ended.result, status = ended.exit_status, "service ended");
                Some((hold, service_end(&ended)))
            }
            // Its state is not known: the asker reads the hold closed with
            // no record, and its next run stops the unit.
            Err(error) => {
                error.report("observe service", Some(&name));
                None
            }
        },
        // Closed, or written to: the asker holds it no longer as the
        // protocol states.
        read = hold.read(&mut from_asker) => {
            tracing::info!(unit = %name, closed = matches!(read, Ok(0)), "the service's hold ended; stopping it");
            if let Err(error) = manager.stop_unit(&name).await {
                error.report("stop service at hold end", Some(&name));
            }
            None
        }
    }
}

async fn report_end(
    name: &str,
    hold: &mut tokio::net::UnixStream,
    scope: Scope<'_, ServiceEnd>,
    end: ServiceEnd,
) {
    let deadline = tokio::time::Instant::now() + super::SEND_TIMEOUT;
    let expiry = tokio::time::sleep_until(deadline);
    match end.encode_async(&scope, expiry).await {
        Ok(Ok(record)) => match tokio::time::timeout_at(deadline, hold.write_all(&record)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::info!(unit = %name, errno = error.raw_os_error(), "service result write failed");
            }
            Err(_) => tracing::warn!(unit = %name, "service result write timed out"),
        },
        Ok(Err(error)) => tracing::error!(unit = %name, %error, "service result encoding failed"),
        Err(reason) => tracing::error!(unit = %name, ?reason, "service result encoding stopped"),
    }
}

/// How a unit ended, as the protocol states it.
fn service_end(ended: &ServiceEnded) -> ServiceEnd {
    // A status of zero or past a byte is no exit status of a failure.
    let status = u8::try_from(ended.exit_status)
        .ok()
        .and_then(FailureStatus::new);
    match (ended.result.as_str(), status) {
        ("success", _) => ServiceEnd::Success,
        ("exit-code", Some(status)) => ServiceEnd::Exited { status },
        (result, _) => ServiceEnd::Failed {
            result: Text::from(result),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::HelperProtection;

    #[test]
    fn repeated_manager_failures_log_each_native_identity_once_without_the_message() {
        use zbus::message::Message;
        let client = AuthenticatedClient::unix_peer(51317, 51317, &[], 43);
        let daemon = Daemon::Secrets;
        let unit = daemon.account_unit(51317);
        let call = Message::method_call("/org/freedesktop/systemd1", "StartTransientUnit")
            .destination("org.freedesktop.systemd1")
            .build(&())
            .unwrap();
        let name = "org.freedesktop.systemd1.UnitExists";
        let reply = Message::error(&call.header(), name)
            .build(&"private-marker")
            .unwrap();
        let ((), log) = sesame_logging::v1::capture_log(tracing::Level::TRACE, || {
            for native in [
                zbus::Error::from(reply),
                zbus::Error::from(io::Error::from_raw_os_error(13)),
            ] {
                let error = ServiceError::Unit {
                    unit: unit.clone(),
                    source: UnitError::from(native),
                };
                for _ in 0..2 {
                    let answer = refused(&client, daemon, &error);
                    // A refusal is its code, and the record has no field
                    // for more.
                    let HelperError { code } = answer;
                    assert_eq!(code, sesame_storage_protocol::v1::HelperErrorCode::IoError);
                }
            }
        });
        assert_eq!(log.matches("service request refused").count(), 2);
        assert_eq!(log.matches("systemd bus").count(), 2);
        assert_eq!(log.matches(name).count(), 1);
        assert_eq!(log.matches("errno=13").count(), 1);
        assert!(!log.contains("private-marker"));
        REFUSALS.lock().unwrap().served((51317, daemon));
    }

    fn layout() -> Layout {
        Layout::of_account(Path::new("/home/alice"), 1000)
    }

    fn told(daemon: Daemon, unenforced: HelperProtections) -> Plan {
        let executable = PathBuf::from("/usr/bin").join(daemon.name());
        Plan::at(daemon, 1000, &executable, &layout(), unenforced).unwrap()
    }

    fn plan(daemon: Daemon) -> Plan {
        told(daemon, HelperProtections::EMPTY)
    }

    /// A unit names the account's default locations, the daemon's own
    /// executable, the helper protections that are not in effect, and no
    /// variable of the asker's.
    #[test]
    fn a_unit_is_built_from_the_account_and_the_daemon_alone() {
        let secrets = plan(Daemon::Secrets);
        let name = Daemon::Secrets.account_unit(1000);
        assert_eq!(secrets.executable, "/usr/bin/sesame-daemon-secrets");
        assert_eq!(
            secrets.environment,
            [
                "XDG_RUNTIME_DIR=/run/user/1000".to_owned(),
                "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus".to_owned(),
                "RUST_LOG=info".to_owned(),
                format!("SESAME_ACCOUNT_UNIT={name}"),
                "SESAME_HELPER_UNENFORCED=none".to_owned(),
            ]
        );
        // Stated in any order, written in the kind's.
        let stated = HelperProtections::of(&[
            HelperProtection::DescriptorRefusal,
            HelperProtection::ListenerOptions,
        ]);
        let lacking = told(Daemon::Secrets, stated);
        assert_eq!(
            lacking.environment.last().map(String::as_str),
            Some("SESAME_HELPER_UNENFORCED=listener-options,descriptor-refusal")
        );
        // What the unit states is what its service reads back.
        assert_eq!(
            sesame_types::v1::named::<HelperProtection>("listener-options,descriptor-refusal"),
            Ok(stated)
        );
        assert_eq!(secrets.session_bus, "/run/user/1000/bus");
        assert_eq!(
            secrets.writable,
            ["/run/user/1000/pds", "/home/alice/.config/pds"]
        );
        assert_eq!(
            plan(Daemon::Wm).writable,
            [
                "/run/user/1000/pds",
                "/home/alice/.cache/open-sesame",
                "-/home/alice/.cache/fontconfig",
            ]
        );
        let unit = secrets.unit(&name, 100);
        assert_eq!((unit.uid, unit.gid), (1000, 100));
        assert_eq!(unit.unit_type, "notify");
        assert_eq!(unit.protections, Daemon::Secrets.unit_protections());
        assert_eq!(
            plan(Daemon::Profile).unit(&name, 100).unit_type,
            "notify-reload"
        );
    }

    /// Root is not an account whose daemons the helper runs, an account
    /// the database does not name has no home to run one in, and a daemon
    /// that is not beside the helper is another installation's.
    #[test]
    fn root_an_unknown_account_and_another_installations_daemon_are_not_served() {
        let installation = tempfile::tempdir().unwrap();
        let none = HelperProtections::EMPTY;
        assert!(matches!(
            Plan::of(Daemon::Secrets, 0, installation.path(), none),
            Err(ServiceError::Root)
        ));
        let uid = sesame_platform_unix::v1::process::effective_uid();
        if uid != 0 && account::home_for_uid(uid).unwrap().is_some() {
            assert!(matches!(
                Plan::of(Daemon::Secrets, uid, installation.path(), none),
                Err(ServiceError::NotInstalled {
                    daemon: Daemon::Secrets,
                    ..
                })
            ));
            std::fs::write(installation.path().join(Daemon::Secrets.name()), b"").unwrap();
            let served = Plan::of(Daemon::Secrets, uid, installation.path(), none).unwrap();
            assert_eq!(
                Path::new(&served.executable),
                installation.path().join(Daemon::Secrets.name())
            );
        }
    }

    /// A unit's end is told as the manager states it: a success, an exit
    /// status that is not zero, or the manager's own name for any other.
    #[test]
    fn a_units_end_is_told_as_the_manager_states_it() {
        let told = |result: &str, exit_status| {
            service_end(&ServiceEnded {
                result: result.to_owned(),
                exit_status,
            })
        };
        assert_eq!(told("success", 0), ServiceEnd::Success);
        assert_eq!(told("exit-code", 3), exited(3));
        assert_eq!(told("exit-code", 255), exited(255));
        for (result, status) in [
            ("signal", 15),
            ("watchdog", 6),
            ("exit-code", 0),
            ("exit-code", 256),
        ] {
            assert_eq!(
                told(result, status),
                ServiceEnd::Failed {
                    result: Text::from(result)
                }
            );
        }
        // A unit of this module is a concrete service; a template is not.
        assert!(stated(&Daemon::Secrets.account_unit(1000)).is_ok());
        assert!(matches!(
            stated("sesame@.service"),
            Err(ServiceError::Location { .. })
        ));
    }

    fn exited(status: u8) -> ServiceEnd {
        ServiceEnd::Exited {
            status: FailureStatus::new(status).unwrap(),
        }
    }

    /// A refusal that repeats is logged once, then once an interval with
    /// how many it stands for. Another error, another daemon, another
    /// account, and the first refusal after the service ran are each
    /// logged at once.
    #[test]
    fn a_refusal_that_repeats_is_logged_once_an_interval_with_its_count() {
        let mut refusals = Refusals(std::collections::BTreeMap::new());
        let start = std::time::Instant::now();
        let after = |seconds| start + std::time::Duration::from_secs(seconds);
        let profile = (1000, Daemon::Profile);
        assert_eq!(refusals.logged(profile, "unit exists", start), Some(0));
        for attempt in 1..=3 {
            assert_eq!(
                refusals.logged(profile, "unit exists", after(5 * attempt)),
                None
            );
        }
        assert_eq!(
            refusals.logged((1000, Daemon::Secrets), "unit exists", after(16)),
            Some(0)
        );
        assert_eq!(
            refusals.logged((1001, Daemon::Profile), "unit exists", after(16)),
            Some(0)
        );
        assert_eq!(
            refusals.logged(profile, "unit exists", start + REPEAT_INTERVAL),
            Some(3)
        );
        assert_eq!(
            refusals.logged(profile, "job failed", start + REPEAT_INTERVAL),
            Some(0)
        );
        assert_eq!(
            refusals.logged(profile, "job failed", start + REPEAT_INTERVAL),
            None
        );
        refusals.served(profile);
        assert_eq!(
            refusals.logged(profile, "job failed", start + REPEAT_INTERVAL),
            Some(0)
        );
    }

    #[tokio::test]
    async fn hold_refusal_precedes_manager_changes_and_a_failed_start_closes_both_ends() {
        use std::io::Read;
        let refused = start_with_hold(
            || Err(io::Error::from_raw_os_error(24)),
            || panic!("manager contacted without a hold"),
        );
        assert!(
            matches!(refused, Err(ServiceError::Hold(error)) if error.raw_os_error() == Some(24))
        );

        let (kept, given) = hold(&tokio::runtime::Handle::current()).unwrap();
        let mut peer = StdUnixStream::from(given);
        let (mut observer, other) = StdUnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        observer.set_nonblocking(true).unwrap();
        let failed = start_with_hold(
            || Ok((kept, other.into())),
            || {
                for socket in [&mut peer, &mut observer] {
                    assert_eq!(
                        socket.read(&mut [0]).unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                }
                Err(ServiceError::Root)
            },
        );
        assert!(matches!(failed, Err(ServiceError::Root)));
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        assert_eq!(observer.read(&mut [0]).unwrap(), 0);
    }

    #[tokio::test]
    async fn cancelled_observation_releases_the_manager_reference_once() {
        let observer = tokio::spawn(std::future::pending::<Option<ServiceEnd>>());
        observer.abort();
        let releases = std::cell::Cell::new(0);
        let end = release_after("test.service", observer, async {
            releases.set(releases.get() + 1);
            Ok(())
        })
        .await;
        assert_eq!(end, None);
        assert_eq!(releases.get(), 1);

        let observer = tokio::spawn(async { Some(ServiceEnd::Success) });
        let end = release_after("test.service", observer, async {
            releases.set(releases.get() + 1);
            Err(UnitError::from(zbus::Error::Failure("private".into())))
        })
        .await;
        assert_eq!(end, Some(ServiceEnd::Success));
        assert_eq!(releases.get(), 2);
    }

    #[tokio::test]
    async fn only_a_complete_service_end_is_published() {
        use std::io::Read;
        let owner = Governance::start();
        // `[1, {0: 7}]` is written whole; an end past the hold's bound is
        // not written at all. A failure of status zero cannot be stated.
        let over = Text::from("x".repeat(1024).as_str());
        for (end, expected) in [
            (exited(7), &[0x82, 0x01, 0xa1, 0x00, 0x07][..]),
            (ServiceEnd::Failed { result: over }, b""),
        ] {
            let (mut kept, given) = hold(&tokio::runtime::Handle::current()).unwrap();
            report_end("test.service", &mut kept, owner.scope(), end).await;
            drop(kept);
            let mut bytes = Vec::new();
            StdUnixStream::from(given).read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, expected);
            assert_eq!(owner.active(), 0);
        }
    }

    /// The end the helper keeps reads its asker's end closed, and what it
    /// writes before it closes its own is read by the asker.
    #[test]
    fn a_hold_tells_each_end_of_the_others_closing() {
        use std::io::Read;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let (mut kept, given) = hold(runtime.handle()).unwrap();
        let mut asker = StdUnixStream::from(given);
        runtime.block_on(async {
            kept.write_all(b"end").await.unwrap();
        });
        drop(kept);
        let mut told = Vec::new();
        asker.read_to_end(&mut told).unwrap();
        assert_eq!(told, b"end");

        let (mut kept, given) = hold(runtime.handle()).unwrap();
        drop(given);
        let read = runtime.block_on(async { kept.read(&mut [0_u8; 1]).await });
        assert_eq!(read.unwrap(), 0);
    }
}
