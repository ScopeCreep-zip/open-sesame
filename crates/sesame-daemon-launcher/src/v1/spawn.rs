//! Starting an application's process.
//!
//! Every launch starts a transient service of the user's service manager
//! (`sesame_platform_linux_bus::v1::systemd::UserManager::start_service`): the manager
//! forks it in its own cgroup in `app.slice`, from the session's
//! environment and limits and none of the launcher's unit. A session
//! without such a manager starts no applications
//! (`LaunchDenial::ServiceManagerUnavailable`).
//!
//! # The helper
//!
//! The service runs `sesame-daemon-launcher exec <report>`, the helper
//! ([`run_helper`]). The helper connects to the launch's report socket,
//! receives a `Spec` (a command line, variables to set, a working
//! directory), prepares the guarded kernel tables and wipes the input
//! before calling `execvpe`. A step that fails is written to
//! the socket ([`HelperReport`]); a successful execution closes the socket
//! (close-on-exec) with nothing written.
//!
//! A launch through a wrapper (a devshell's `nix develop -c`, a terminal's
//! command line) runs the helper twice: the service's helper becomes the
//! wrapper, whose command line ends in the helper again, and that one,
//! wherever the wrapper runs it, becomes the application. So the launch's
//! environment is applied by the process that becomes the application,
//! whatever environment the wrapper gave it, and the report that counts
//! comes from that process: a terminal that hands the command to an
//! instance already running still runs the helper there.
//!
//! # What a report establishes
//!
//! The process a report is from is the one the kernel names as the
//! connection's peer (`SO_PEERCRED`): nothing the helper says of itself.
//!
//! - A [`HelperReport`] on the connection: the program did not execute.
//!   One from the application's helper inside a wrapper is the start's
//!   failure as reported; the wrapper's unit is stopped first.
//! - The end of the connection with nothing written: the helper executed
//!   the program, or was killed before it could; the socket closes either
//!   way. A process that still runs then is the program
//!   ([`sesame_types::v1::ProcessState::Running`]). One that does not had already
//!   ended: executed and exited, or killed first. An inaccessible process
//!   has an unobserved state.
//! - No application report by the deadline: unknown
//!   ([`LaunchFailure::Unconfirmed`]). The unit is stopped and the stop job
//!   awaited; what ran before the stop ran.
//!
//! The report travels on a connection the helper makes, not a descriptor
//! the unit is given: the manager keeps those open until the unit is dead
//! (`service_release_stdio_fd` of systemd 262's `src/core/service.c`), so
//! their end says nothing of an execution. The socket is in the abstract
//! namespace under a random name. The name is no secret: the kernel lists
//! it to every user (`/proc/net/unix`) and it is in the helper's command
//! line. What guards the socket is the connecting process's user, read
//! from the kernel: a connection of another user is refused and receives
//! no spec. The service's own helper is also required to be a process of
//! the unit's cgroup. The application's helper inside a wrapper is not: a
//! terminal may run it in an instance of another unit. A process of the
//! same user can connect there; it can also read the application's
//! environment. A wrapper that runs its command in another network
//! namespace does not reach the socket: the start is then unconfirmed.
//!
//! A wrapper's unit that fails before the application's helper connects
//! ends the wait at once, as unconfirmed: a wrapper may have handed its
//! command to another process before failing. One that ends successfully
//! does not end the wait: a terminal handing its command to a running
//! instance exits so.
//!
//! A unit whose start is not yet confirmed is the starter's
//! ([`Starter::stop_unconfirmed`]): stopping the daemon stops it, whether
//! or not the launch that began it is still being polled.

use crate::v1::environment;
use crate::v1::exec;
mod borrowed;
use crate::v1::environment::Variables;
use borrowed::{Received, Sent, Spec};
use dcbor::TryClone;
use dcbor::bounded::decode::construction::in_place::{CanonicalMap, MapEntry};
use dcbor::bounded::encoding::ByteSlice;
use sesame_platform_linux::v1::process::Replacement;
use sesame_platform_linux_bus::v1::systemd::{ServiceUnit, UserManager, settle_units};
use sesame_types::v1::exact::driver::{Contract, Governance, Scope};
use sesame_types::v1::exact::identifier::ServiceUnit as UnitName;
use sesame_types::v1::{
    GuardedRecord, HelperReport, LaunchFailure, LaunchFault, LaunchUnconfirmed, ReportFailure,
    StopFailure, exact,
};
use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

/// The subcommand that runs the helper.
pub const HELPER_COMMAND: &str = "exec";

/// The launcher's name in application unit names
/// (`app-sesame-<id>@<random>.service`).
const UNIT_LAUNCHER: &str = "sesame";

/// The format of [`Spec`]: its first byte. The helper is the binary at the
/// launcher's path, which a package upgrade replaces before it restarts
/// the launcher; a helper refuses a spec of another format.
const SPEC_VERSION: u8 = 3;

/// The most a spec may hold, its version included.
const SPEC_LIMIT: usize = <Spec as Contract>::BYTES + 1;

/// How long the manager may take to release a unit's reference.
const RELEASE_DEADLINE: Duration = Duration::from_secs(1);

/// How long a connection the wrapper's processes made before its unit
/// failed, already queued on the report socket, has to be accepted.
const QUEUED_GRACE: Duration = Duration::from_millis(100);

/// How long the manager may take to confirm a unit stopped: the time a
/// requester's wait allows for it (`sesame_types::v1::LAUNCH_REPLY_TIMEOUT`).
const STOP_DEADLINE: Duration = sesame_types::v1::LAUNCH_STOP_DEADLINE;

/// `spec` framed for the helper: its length, [`SPEC_VERSION`], its encoding.
/// The frame is allocated once at its size, so no copy of a secret is
/// left in memory a reallocation freed. A spec may be megabytes, so its
/// encoding yields the worker between slices.
async fn encode(
    scope: &Scope<'_, Sent<'_>>,
    spec: &Sent<'_>,
    deadline: impl Future<Output = ()>,
) -> Result<GuardedRecord, LaunchFault> {
    let header = |size| {
        let length = u32::try_from(size)
            .ok()
            .and_then(|size| size.checked_add(1))
            .ok_or(exact::EncodeError::TooLarge)?;
        let [a, b, c, d] = length.to_le_bytes();
        Ok([a, b, c, d, SPEC_VERSION])
    };
    let encoded = exact::encode_framed_async(scope, spec, header, deadline)
        .await
        .map_err(|_| LaunchFault::Deadline)?;
    encoded.map_err(|error| match error {
        exact::EncodeError::Allocation(_) | exact::EncodeError::Unavailable => LaunchFault::Storage,
        exact::EncodeError::TooLarge => LaunchFault::SpecTooLarge,
        exact::EncodeError::Codec(_) => LaunchFault::SpecInvalid,
    })
}

enum FrameError {
    Allocation(std::collections::TryReserveError),
    Read(std::io::Error),
}

impl From<std::collections::TryReserveError> for FrameError {
    fn from(error: std::collections::TryReserveError) -> Self {
        Self::Allocation(error)
    }
}

impl FrameError {
    fn report(self) -> HelperReport {
        match self {
            Self::Allocation(_cause) => {
                say(&"launch frame allocation failed");
                HelperReport::Storage
            }
            Self::Read(error) => {
                say(&format_args!(
                    "launch spec read failed: errno={:?}",
                    error.raw_os_error()
                ));
                HelperReport::SpecRead
            }
        }
    }
}

fn read_frame(stream: &mut impl Read) -> Result<GuardedRecord, HelperReport> {
    let mut length = [0_u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|error| FrameError::Read(error).report())?;
    let length = u32::from_le_bytes(length);
    let size = usize::try_from(length).map_err(|_| HelperReport::SpecTooLarge)?;
    if size > SPEC_LIMIT {
        return Err(HelperReport::SpecTooLarge);
    }
    GuardedRecord::fill_exact(size, |frame| {
        stream.read_exact(frame).map_err(FrameError::Read)
    })
    .map_err(FrameError::report)
}

/// Only a complete spec reaches `use_spec`. Its fields cannot escape the frame.
#[expect(
    clippy::needless_pass_by_value,
    reason = "consume the frame so it is wiped before the conversion result reaches the caller"
)]
fn inspect_frame<T>(
    owner: &Governance,
    bytes: GuardedRecord,
    use_spec: impl FnOnce(&Received<'_, '_>) -> T,
) -> Result<T, HelperReport> {
    match bytes.as_ref().split_first() {
        Some((&SPEC_VERSION, spec)) => borrowed::inspect(owner, spec, use_spec).map_err(|error| {
            if error == exact::DecodeError::LocalResource {
                HelperReport::Storage
            } else {
                HelperReport::SpecInvalid
            }
        }),
        Some(_) => Err(HelperReport::SpecVersion),
        None => Err(HelperReport::SpecInvalid),
    }
}

fn read_spec(owner: &Governance, stream: &mut impl Read) -> Result<Replacement, HelperReport> {
    let frame = read_frame(stream)?;
    inspect_frame(owner, frame, |spec| replacement(spec))?
}

/// Run the helper on report socket `report` (see the module
/// documentation). Returns only when the program was not executed, with
/// the exit status to end with: `EXIT_NOT_FOUND` for a program that is not
/// installed, `EXIT_CANNOT_INVOKE` for any other failure
/// (`sesame_types::v1`'s runner statuses).
#[must_use]
pub fn run_helper(owner: &Governance, report: &str) -> u8 {
    use std::os::fd::AsRawFd;
    let mut stream = match SocketAddr::from_abstract_name(report)
        .and_then(|address| std::os::unix::net::UnixStream::connect_addr(&address))
        .and_then(|socket| {
            // If connect took a vacant standard descriptor, replacing stdin
            // or writing a diagnostic must not overwrite the report channel.
            if socket.as_raw_fd() < 3 {
                Ok(rustix::io::fcntl_dupfd_cloexec(&socket, 3)?.into())
            } else {
                Ok(socket)
            }
        }) {
        Ok(stream) => stream,
        Err(e) => {
            say(&format_args!(
                "report socket unreachable: errno={:?}",
                e.raw_os_error()
            ));
            return sesame_types::v1::EXIT_CANNOT_INVOKE;
        }
    };
    let failure = match read_spec(owner, &mut stream) {
        Err(failure) => failure,
        Ok(program) => match program.execute() {
            Ok(never) => match never {},
            Err((path, error)) => {
                say(&format_args!(
                    "execution failed: errno={:?}",
                    sesame_types::v1::PrivateCause::errno(&error)
                ));
                path.into_os_string()
                    .into_string()
                    .map_or(HelperReport::ExecutionTable, |path| {
                        HelperReport::Execution { path: path.into() }
                    })
            }
        },
    };
    if let Err(e) = write_report(&owner.scope(), &mut stream, &failure) {
        say(&format_args!(
            "failure not reported: errno={:?}",
            e.raw_os_error()
        ));
    }
    if matches!(failure, HelperReport::ProgramNotFound { .. }) {
        sesame_types::v1::EXIT_NOT_FOUND
    } else {
        sesame_types::v1::EXIT_CANNOT_INVOKE
    }
}

/// Write `message` to the helper's standard error (the unit's journal),
/// under the command line the helper runs as: the launcher's executable
/// (`Daemon::name`) and [`HELPER_COMMAND`].
fn say(message: &dyn std::fmt::Display) {
    eprintln!(
        "{} {HELPER_COMMAND}: {message}",
        sesame_types::v1::Daemon::Launcher.name()
    );
}

/// The kernel's tables for `spec`, guarded copies of what the frame holds.
fn replacement(spec: &Received<'_, '_>) -> Result<Replacement, HelperReport> {
    use std::ffi::OsStr;
    let mut argv: Vec<&str> =
        crate::v1::rows(spec.argv.len()).map_err(|_| HelperReport::Storage)?;
    argv.extend(spec.argv.iter());
    let Some(program) = argv.first() else {
        return Err(HelperReport::MissingProgram);
    };
    let pid = spec.application.then(|| std::process::id().to_string());
    let env = match sesame_platform_unix::v1::execution::Environment::prepare(
        |name| name.to_str().is_some_and(environment::removes),
        spec.set
            .iter()
            .map(|(name, value)| (OsStr::new(name), Some(OsStr::new(value)))),
        pid.iter()
            .map(|id| (OsStr::new("GIO_LAUNCHED_DESKTOP_FILE_PID"), OsStr::new(id))),
    ) {
        Ok(env) => env,
        Err(error) => {
            say(&format_args!(
                "environment preparation failed: {}",
                error.kind()
            ));
            return Err(if error.kind() == std::io::ErrorKind::InvalidInput {
                HelperReport::Environment
            } else {
                HelperReport::Storage
            });
        }
    };
    let working_dir = spec.working_dir.map(Path::new);
    let resolved = exec::find_program(program, env.path(), working_dir)?;
    Replacement::prepare(resolved, &argv, env, working_dir).map_err(|error| {
        say(&format_args!(
            "execution preparation failed: {}",
            error.kind()
        ));
        HelperReport::ExecutionTable
    })
}

/// A wrapper the application runs inside: a command line the helper's
/// own command line is appended to (see the module documentation).
pub struct Wrapper<'a> {
    /// The wrapper's program and arguments, up to where the command to
    /// run follows.
    pub prefix: &'a [String],
    /// The variables the wrapper itself runs with.
    pub set: &'a Variables<'a>,
}

/// One application process to start.
pub struct Start<'a> {
    pub entry_id: &'a str,
    /// The application's name, what `systemctl status` shows.
    pub description: &'a str,
    /// The entry's file.
    pub desktop_file: &'a str,
    /// The application's program as written, then its arguments.
    pub argv: &'a [String],
    /// The variables the application runs with (`environment::project`).
    pub set: &'a Variables<'a>,
    pub working_dir: Option<&'a str>,
    pub wrapper: Option<Wrapper<'a>>,
}

/// The application's process, as its report establishes it (see the
/// module documentation).
#[derive(Debug, PartialEq, Eq)]
pub struct Started {
    /// The process's id as this daemon sees it; `None` for a process in a
    /// PID namespace it does not see (a sandboxed wrapper ran it).
    pub pid: Option<u32>,
    /// The unit the launch started. A wrapper may have run the
    /// application elsewhere (a terminal instance already running).
    pub unit: UnitName,
    /// The process observation when its report closed.
    pub state: sesame_types::v1::ProcessState,
}

/// The user's service manager, and the helper its services run.
pub struct Starter {
    governance: std::sync::Arc<Governance>,
    manager: UserManager,
    /// The helper's executable: this binary.
    helper: String,
    /// The process information filesystem (`Layout::proc_root`).
    proc_root: PathBuf,
    units: Tracker,
}

/// Launches share access through their final manager acknowledgement.
/// A queued writer excludes new admissions. Only short row edits take
/// the inner lock; cleanup has exclusive access to the table in place.
#[derive(Default)]
struct Tracker(tokio::sync::RwLock<Mutex<Units>>);

struct Launch<'a> {
    table: tokio::sync::RwLockReadGuard<'a, Mutex<Units>>,
    unit: &'a str,
}

impl Tracker {
    fn admit<'a>(&'a self, unit: &'a str, deadline: Instant) -> Result<Launch<'a>, LaunchFault> {
        let table = self.0.try_read().map_err(|_| LaunchFault::Deadline)?;
        {
            let mut units = table.lock().map_err(|_| LaunchFault::Storage)?;
            if Instant::now() >= deadline {
                return Err(LaunchFault::Deadline);
            }
            units.track(unit)?;
        }
        Ok(Launch { table, unit })
    }

    async fn settle(
        &self,
        stop: impl AsyncFn(&str) -> Result<(), StopFailure>,
        release: impl AsyncFn(&str) -> bool,
    ) {
        let mut table = self.0.write().await;
        // Poison closes admission. Outstanding obligations still need
        // cleanup; each flag only clears after a manager acknowledgement.
        let units = table
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        units.settle(stop, release).await;
    }
}

impl Launch<'_> {
    fn update(&self, change: impl FnOnce(&mut Tracked)) {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .update(self.unit, change);
    }

    fn confirm(&self) {
        self.update(|row| row.unconfirmed = false);
    }

    fn released(&self) {
        self.update(|row| row.retained = false);
    }
}

/// Stopping an uncertain start and releasing its `AddRef` are independent.
/// Keep the name until both obligations have been discharged.
struct Tracked {
    name: String,
    unconfirmed: bool,
    retained: bool,
}

impl Tracked {
    fn outstanding(&self) -> bool {
        self.unconfirmed || self.retained
    }
}

#[derive(Default)]
struct Units(Vec<Tracked>);

impl Units {
    fn track(&mut self, unit: &str) -> Result<(), LaunchFault> {
        if self.0.iter().any(|row| row.name == unit) {
            return Err(LaunchFault::Configuration);
        }
        let name = sesame_types::v1::own_text(unit).map_err(|_| LaunchFault::Storage)?;
        self.0
            .try_reserve(crate::v1::reservation(1))
            .map_err(|_| LaunchFault::Storage)?;
        self.0.push(Tracked {
            name,
            unconfirmed: true,
            retained: true,
        });
        Ok(())
    }

    fn update(&mut self, unit: &str, change: impl FnOnce(&mut Tracked)) {
        if let Some(index) = self.0.iter().position(|row| row.name == unit) {
            let row = &mut self.0[index];
            change(row);
            if !row.outstanding() {
                self.0.swap_remove(index);
            }
        }
    }

    async fn settle(
        &mut self,
        stop: impl AsyncFn(&str) -> Result<(), StopFailure>,
        release: impl AsyncFn(&str) -> bool,
    ) {
        let stop = &stop;
        let release = &release;
        settle_units(
            self.0
                .iter_mut()
                .filter(|row| row.unconfirmed)
                .map(|row| async move {
                    let unit = &row.name;
                    match stop(unit).await {
                        Ok(()) => {
                            row.unconfirmed = false;
                            tracing::warn!(%unit, "unconfirmed start abandoned: unit stopped");
                        }
                        Err(unstopped) => {
                            tracing::error!(%unit, %unstopped, "unconfirmed start abandoned");
                        }
                    }
                    if row.retained {
                        row.retained = !release(unit).await;
                    }
                }),
        )
        .await;
        settle_units(
            self.0
                .iter_mut()
                .filter(|row| row.retained)
                .map(|row| async move {
                    row.retained = !release(&row.name).await;
                }),
        )
        .await;
        self.0.retain(Tracked::outstanding);
    }
}

impl std::fmt::Debug for Starter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Starter")
            .field("manager", &self.manager.version())
            .field("helper", &self.helper)
            .finish_non_exhaustive()
    }
}

impl Starter {
    /// The starter of the session on `session`, its services running the
    /// helper at `helper` ([`helper_path`]); processes are looked up in
    /// `proc_root`.
    ///
    /// # Errors
    ///
    /// Why this session starts no applications: no usable user service
    /// manager.
    pub async fn connect(
        session: &sesame_platform_linux_bus::v1::dbus::Session,
        helper: String,
        proc_root: PathBuf,
        governance: std::sync::Arc<Governance>,
    ) -> Result<Self, sesame_types::v1::ManagerFailure> {
        let manager = UserManager::connect(session)
            .await
            .inspect_err(|error| error.report("connect user manager", None))
            .map_err(|_| sesame_types::v1::ManagerFailure::Connection)?;
        tracing::info!(
            version = manager.version(),
            %helper,
            "applications start as transient services"
        );
        Ok(Self {
            governance,
            manager,
            helper,
            proc_root,
            units: Tracker::default(),
        })
    }

    /// Start `start`'s process and wait, until `deadline`, for the
    /// application's report (see the module documentation).
    ///
    /// # Errors
    ///
    /// The [`LaunchFailure`]: what a helper reported, or
    /// [`LaunchFailure::Unconfirmed`] when the start reached no application
    /// report by `deadline`; its unit is then stopped, within
    /// [`sesame_types::v1::LAUNCH_STOP_DEADLINE`] past it. A failure the
    /// application's helper reported inside a wrapper whose unit's stop is
    /// not confirmed is [`LaunchFailure::Failed`], naming both.
    pub async fn start(
        &self,
        start: &Start<'_>,
        deadline: Instant,
    ) -> Result<Started, LaunchFailure> {
        if Instant::now() >= deadline {
            return Err(LaunchFailure::Failed(LaunchFault::Deadline));
        }
        let unit = UnitName::new(sesame_platform_linux_bus::v1::systemd::app_service_name(
            UNIT_LAUNCHER,
            start.entry_id,
            &uuid::Uuid::new_v4().simple().to_string(),
        ))
        .map_err(|_| {
            tracing::error!("the application's ID makes no service unit's name");
            LaunchFault::Configuration
        })?;
        let report = format!("sesame-launch-{}", uuid::Uuid::new_v4().simple());
        let listener = SocketAddr::from_abstract_name(&report)
            .and_then(|address| std::os::unix::net::UnixListener::bind_addr(&address))
            .and_then(|listener| {
                listener.set_nonblocking(true)?;
                tokio::net::UnixListener::from_std(listener)
            })
            .map_err(|error| {
                tracing::error!(errno = error.raw_os_error(), "report socket unavailable");
                LaunchFailure::Failed(LaunchFault::ReportSocket)
            })?;
        let helper = [
            sesame_types::v1::own_text(&self.helper).map_err(|_| LaunchFault::Storage)?,
            sesame_types::v1::own_text(HELPER_COMMAND).map_err(|_| LaunchFault::Storage)?,
            report,
        ];
        let frames = frames(&self.governance, start, &helper, || {
            tokio::time::sleep_until(deadline)
        })
        .await?;

        let launch = self.units.admit(unit.as_str(), deadline)?;
        let reported = tokio::time::timeout_at(
            deadline,
            self.reported(start, unit.as_str(), &helper, &listener, frames, deadline),
        )
        .await;
        let unknown = match reported {
            Ok(Ok(pid)) => {
                let state = process_state(&self.proc_root, pid);
                launch.confirm();
                self.release(launch).await;
                return Ok(Started { pid, unit, state });
            }
            // The service's own helper reported: it has ended, and no
            // wrapper or application began.
            Ok(Err(Incomplete::Reported(failure))) => {
                launch.confirm();
                self.release(launch).await;
                return Err(failure.into());
            }
            // The application's helper reported inside a wrapper that
            // runs: the failure is the start's once the wrapper is stopped.
            Ok(Err(Incomplete::WrapperRan(failure))) => {
                let stopped = self.stop(launch).await;
                return Err(wrapper_result(failure, unit, stopped));
            }
            Ok(Err(Incomplete::Unknown(reason))) => reason,
            Err(_) => ReportFailure::Deadline,
        };
        Err(LaunchFailure::Unconfirmed(match self.stop(launch).await {
            Ok(()) => LaunchUnconfirmed::Stopped {
                unit,
                reason: unknown,
            },
            Err(stop) => LaunchUnconfirmed::StopUnknown {
                unit,
                reason: unknown,
                stop,
            },
        }))
    }

    /// Stop `unit`, await the stop job and release the unit's reference.
    /// `Err`: why the stop is not confirmed; the unit stays among the
    /// unconfirmed.
    async fn stop(&self, launch: Launch<'_>) -> Result<(), StopFailure> {
        let stopped = self.stop_unit(launch.unit).await;
        if stopped.is_ok() {
            launch.confirm();
        }
        self.release(launch).await;
        stopped
    }

    async fn stop_unit(&self, unit: &str) -> Result<(), StopFailure> {
        match tokio::time::timeout(STOP_DEADLINE, self.manager.stop_unit(unit)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                error.report("stop application", Some(unit));
                Err(StopFailure::Manager)
            }
            Err(_) => Err(StopFailure::Deadline),
        }
    }

    /// Release the reference the unit was started with. One the manager
    /// does not confirm released stays retained, for
    /// [`stop_unconfirmed`](Self::stop_unconfirmed) to release.
    async fn release(&self, launch: Launch<'_>) {
        if self.release_unit(launch.unit).await {
            launch.released();
        }
    }

    async fn release_unit(&self, unit: &str) -> bool {
        match tokio::time::timeout(RELEASE_DEADLINE, self.manager.release_service(unit)).await {
            Ok(Ok(())) => return true,
            Ok(Err(error)) => error.report("release application", Some(unit)),
            Err(_) => tracing::warn!(%unit, "service reference release timed out"),
        }
        false
    }

    /// The executable search path the manager starts units with now: what
    /// a launched program resolves in unless the launch sets `PATH`.
    /// `None` when the manager sets none or does not answer.
    pub async fn search_path(&self) -> Option<std::ffi::OsString> {
        match self.manager.environment_variable("PATH").await {
            Ok(path) => path.map(Into::into),
            Err(e) => {
                e.report("read manager PATH", None);
                None
            }
        }
    }

    /// Wait for admitted launches to finish or be cancelled, then stop
    /// abandoned units. Cancellation preserves outstanding work for retry.
    pub async fn stop_unconfirmed(&self) {
        self.units
            .settle(
                async |unit| self.stop_unit(unit).await,
                async |unit| self.release_unit(unit).await,
            )
            .await;
    }

    /// Start `unit` running the helper and serve the report socket until
    /// the application's helper reports: the process the kernel names as
    /// that connection's peer.
    async fn reported(
        &self,
        start: &Start<'_>,
        unit: &str,
        helper: &[String],
        listener: &tokio::net::UnixListener,
        frames: Vec<GuardedRecord>,
        deadline: Instant,
    ) -> Result<Option<u32>, Incomplete> {
        use tokio::io::AsyncWriteExt;
        self.manager
            .start_service(&ServiceUnit {
                name: unit,
                description: start.description,
                source_path: start.desktop_file,
                argv: helper,
                syslog_identifier: start.entry_id,
            })
            .await
            .inspect_err(|error| error.report("start application", Some(unit)))
            .map_err(|_| Incomplete::Unknown(ReportFailure::Manager))?;
        // A peer's credentials are its effective ids (`SO_PEERCRED`), so a
        // report from this user's own helper is told by this process's
        // effective uid.
        let own_uid = rustix::process::geteuid().as_raw();
        let mut application = None;
        for (stage, frame) in frames.into_iter().enumerate() {
            let (mut stream, peer) = loop {
                let accepted = if stage == 0 {
                    listener.accept().await
                } else {
                    tokio::select! {
                        biased;
                        accepted = listener.accept() => accepted,
                        reason = self.wrapper_failure(unit) => {
                            match tokio::time::timeout(QUEUED_GRACE, listener.accept()).await {
                                Ok(accepted) => accepted,
                                Err(_) => return Err(Incomplete::Unknown(reason)),
                            }
                        }
                    }
                };
                let (stream, _) =
                    accepted.map_err(|e| Incomplete::io(ReportFailure::Socket, &e))?;
                match stream.peer_cred() {
                    Ok(peer) if peer.uid() == own_uid => {
                        if stage == 0
                            && !seen_pid(&peer)
                                .is_some_and(|pid| in_unit(&self.proc_root, pid, unit))
                        {
                            tracing::warn!(pid = ?seen_pid(&peer), %unit, "report connection outside the launch unit refused");
                            continue;
                        }
                        break (stream, peer);
                    }
                    Ok(peer) => tracing::warn!(
                        uid = peer.uid(),
                        "report connection of another user refused"
                    ),
                    Err(e) => {
                        tracing::warn!(
                            errno = e.raw_os_error(),
                            "report connection without credentials refused"
                        );
                    }
                }
            };
            stream
                .write_all(frame.as_ref())
                .await
                .map_err(|e| Incomplete::io(ReportFailure::Send, &e))?;
            drop(frame);
            match read_report(&self.governance.scope(), deadline, stream).await {
                Ok(()) => {}
                // Past the first stage the wrapper runs: only its unit's
                // stop ends it.
                Err(Incomplete::Reported(failure)) if stage > 0 => {
                    return Err(Incomplete::WrapperRan(failure));
                }
                Err(incomplete) => return Err(incomplete),
            }
            application = seen_pid(&peer);
        }
        Ok(application)
    }

    /// Resolves once the wrapper's `unit` has a result other than
    /// `success`, or its result cannot be read, with what to report. A
    /// wrapper that ends successfully never resolves it (see the module
    /// documentation).
    async fn wrapper_failure(&self, unit: &str) -> ReportFailure {
        match self.manager.service_failure(unit).await {
            Ok(_) => ReportFailure::Wrapper,
            Err(error) => {
                error.report("observe wrapper", Some(unit));
                ReportFailure::Observation
            }
        }
    }
}

/// The id of the process `peer` names, as this process sees it: `None`
/// for one in a PID namespace it does not see, which the kernel reports
/// as 0.
fn seen_pid(peer: &tokio::net::unix::UCred) -> Option<u32> {
    peer.pid()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid != 0)
}

/// Whether process `pid` is in the cgroup of `unit`: the last component
/// of its unified-hierarchy path (`0::<path>` of
/// `<proc_root>/<pid>/cgroup`, cgroups(7)) is the unit's name.
fn in_unit(proc_root: &Path, pid: u32, unit: &str) -> bool {
    std::fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup")).is_ok_and(|groups| {
        groups.lines().any(|line| {
            line.strip_prefix("0::")
                .is_some_and(|path| Path::new(path).file_name().is_some_and(|name| name == unit))
        })
    })
}

/// The frames the helpers of `start` receive: [`specs`], encoded.
async fn frames<D: Future<Output = ()>>(
    owner: &Governance,
    start: &Start<'_>,
    helper: &[String],
    mut deadline: impl FnMut() -> D,
) -> Result<Vec<GuardedRecord>, LaunchFault> {
    let specs = specs(start, helper)?;
    let mut frames = crate::v1::rows(specs.len()).map_err(|_| LaunchFault::Storage)?;
    for spec in &specs {
        frames.push(encode(&owner.scope(), spec, deadline()).await?);
    }
    Ok(frames)
}

/// The specs the helpers of `start` receive, in the order they connect:
/// the wrapper's (its command line ending in `helper`), then the
/// application's. Each borrows its arguments and variables from the launch.
fn specs<'a>(start: &Start<'a>, helper: &'a [String]) -> Result<Vec<Sent<'a>>, LaunchFault> {
    let spec =
        |prefix: &'a [String], command: &'a [String], variables: &'a Variables<'a>, application| {
            let count = prefix
                .len()
                .checked_add(command.len())
                .ok_or(LaunchFault::Storage)?;
            let mut argv = crate::v1::rows(count).map_err(|_| LaunchFault::Storage)?;
            argv.extend(
                prefix
                    .iter()
                    .chain(command)
                    .map(|arg| ByteSlice(arg.as_bytes())),
            );
            let mut set = crate::v1::rows(variables.len()).map_err(|_| LaunchFault::Storage)?;
            set.extend(variables.iter().map(|(name, &value)| MapEntry {
                key: ByteSlice(name.as_bytes()),
                value,
            }));
            Ok(Spec {
                argv,
                // The variables' order is their bytes' own.
                set: CanonicalMap::from_entries(set).map_err(|_| LaunchFault::SpecInvalid)?,
                application,
                working_dir: start.working_dir.map(|dir| ByteSlice(dir.as_bytes())),
            })
        };
    let mut specs = crate::v1::rows(1 + usize::from(start.wrapper.is_some()))
        .map_err(|_| LaunchFault::Storage)?;
    if let Some(wrapper) = &start.wrapper {
        specs.push(spec(wrapper.prefix, helper, wrapper.set, false)?);
    }
    specs.push(spec(&[], start.argv, start.set, true)?);
    Ok(specs)
}

/// What `<proc_root>/<pid>/stat` says of process `pid` (proc(5)): ended
/// when the file is absent or its state is zombie or dead, running for
/// every other state the kernel names, unobserved without a `pid`, for a
/// file that is unreadable, and for a state that is not one of them.
fn process_state(proc_root: &Path, pid: Option<u32>) -> sesame_types::v1::ProcessState {
    use sesame_types::v1::ProcessState;
    let Some(pid) = pid else {
        return ProcessState::Unobserved;
    };
    match std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")) {
        Ok(stat) => match state_of(&stat) {
            Some('Z' | 'X' | 'x') => ProcessState::Ended,
            Some('R' | 'S' | 'D' | 'T' | 't' | 'I' | 'W' | 'P' | 'K') => ProcessState::Running,
            _ => ProcessState::Unobserved,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ProcessState::Ended,
        Err(_) => ProcessState::Unobserved,
    }
}

/// The process state of a `stat` line: the field after the command name,
/// which is in parentheses and may itself hold any character.
fn state_of(stat: &str) -> Option<char> {
    stat.rsplit_once(')')?.1.trim_start().chars().next()
}

/// Why a start produced no application report.
#[derive(Debug, PartialEq, Eq)]
enum Incomplete {
    /// The service's own helper reported the failure and ended: nothing
    /// of the unit runs.
    Reported(HelperReport),
    /// The application's helper reported the failure inside a wrapper,
    /// which runs until its unit is stopped.
    WrapperRan(HelperReport),
    /// The start did not reach a report.
    Unknown(ReportFailure),
}

fn wrapper_result(
    application: HelperReport,
    unit: UnitName,
    stopped: Result<(), StopFailure>,
) -> LaunchFailure {
    match stopped {
        Ok(()) => application.into(),
        Err(reason) => LaunchFault::WrapperStop {
            unit,
            reason,
            application,
        }
        .into(),
    }
}

impl Incomplete {
    fn io(reason: ReportFailure, error: &std::io::Error) -> Self {
        tracing::warn!(%reason, errno = error.raw_os_error(), "launch report I/O failed");
        Self::Unknown(reason)
    }
}

/// Publish only complete reports. Empty EOF has execution semantics, so
/// even an oversized diagnostic must produce a nonempty failure.
/// Only specs carry private arguments and environment values. Reports carry
/// diagnostics, so a short failure can stay inline and readers grow on demand.
fn write_report(
    scope: &Scope<'_, HelperReport>,
    stream: &mut impl Write,
    failure: &HelperReport,
) -> std::io::Result<()> {
    write_report_with(scope, stream, failure, Vec::try_reserve_exact)
}

fn write_report_with(
    scope: &Scope<'_, HelperReport>,
    stream: &mut impl Write,
    failure: &HelperReport,
    reserve: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), std::collections::TryReserveError>,
) -> std::io::Result<()> {
    let mut inline = [0; 512];
    let mut storage = Vec::new();
    let (message, buffer) = match exact::encoded_len(scope, failure) {
        Ok(len) if len <= inline.len() => (failure, &mut inline[..]),
        Ok(len) => {
            if reserve(&mut storage, len).is_err() {
                (&HelperReport::Storage, &mut inline[..])
            } else {
                storage.resize(len, 0);
                (failure, storage.as_mut_slice())
            }
        }
        Err(exact::EncodeError::TooLarge) => (&HelperReport::ReportTooLarge, &mut inline[..]),
        Err(_) => (&HelperReport::Storage, &mut inline[..]),
    };
    let report =
        exact::encode_into(scope, message, buffer).map_err(|_| std::io::ErrorKind::InvalidData)?;
    stream.write_all(report)
}

/// What a helper's report says: nothing, when it executed its program (or
/// was killed first), else the failure it wrote.
async fn parse_report(
    scope: &Scope<'_, HelperReport>,
    reported: &[u8],
    deadline: impl Future<Output = ()>,
) -> Result<(), Incomplete> {
    if reported.is_empty() {
        return Ok(());
    }
    let held = scope
        .hold_async::<HelperReport>(reported, deadline)
        .await
        .map_err(|_| Incomplete::Unknown(ReportFailure::Deadline))?;
    Err(match held.map(|report| report.try_clone()) {
        Ok(Ok(report)) => Incomplete::Reported(report),
        Ok(Err(_)) | Err(exact::DecodeError::LocalResource) => {
            Incomplete::Unknown(ReportFailure::Storage)
        }
        Err(_) => Incomplete::Unknown(ReportFailure::Malformed),
    })
}

/// The report on `stream`, read to its end or to one byte past
/// the report ceiling: a longer one is refused without waiting for its end.
async fn read_report(
    scope: &Scope<'_, HelperReport>,
    deadline: Instant,
    mut stream: impl tokio::io::AsyncRead + Unpin,
) -> Result<(), Incomplete> {
    use tokio::io::AsyncReadExt;
    let mut reported = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let available = chunk.len().min(scope.bytes() + 1 - reported.len());
        let count = stream
            .read(&mut chunk[..available])
            .await
            .map_err(|error| Incomplete::io(ReportFailure::Read, &error))?;
        if count == 0 {
            let expiry = tokio::time::sleep_until(deadline);
            return parse_report(scope, &reported, expiry).await;
        }
        if count > scope.bytes() - reported.len() {
            return Err(Incomplete::Unknown(ReportFailure::TooLarge));
        }
        reported
            .try_reserve(count)
            .map_err(|_| Incomplete::Unknown(ReportFailure::Storage))?;
        reported.extend_from_slice(&chunk[..count]);
    }
}

/// The helper's executable: this process's, its path without the
/// ` (deleted)` the kernel appends once a package upgrade replaced it (the
/// replacement at the same path is the helper the next launch runs). It is
/// a unit's `ExecStart`, a D-Bus string: a path that is not UTF-8 is
/// refused.
///
/// # Errors
///
/// The executable's path is unreadable or not UTF-8.
pub fn helper_path() -> sesame_types::v1::Result<String> {
    let exe = std::env::current_exe().inspect_err(|error| {
        tracing::error!(
            errno = error.raw_os_error(),
            "launcher executable unavailable"
        );
    })?;
    let mut path = exe.into_os_string().into_string().map_err(|_| {
        sesame_types::v1::Error::Validation("launcher executable path is not UTF-8".into())
    })?;
    if let Some(original) = path.strip_suffix(" (deleted)") {
        path.truncate(original.len());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::REFUSE_AFTER;
    use sesame_types::v1::exact::test_seams::finished;
    use std::future::pending;

    fn encode(scope: &Scope<'_, Sent<'_>>, spec: &Sent<'_>) -> Result<GuardedRecord, LaunchFault> {
        finished(super::encode(scope, spec, pending()))
    }

    fn parse_report(scope: &Scope<'_, HelperReport>, reported: &[u8]) -> Result<(), Incomplete> {
        finished(super::parse_report(scope, reported, pending()))
    }

    fn report_deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[tokio::test]
    async fn poisoned_tracker_refuses_admission_but_keeps_cleanup_authority() {
        let tracker = Tracker::default();
        assert_eq!(
            tracker.admit("expired", Instant::now()).err(),
            Some(LaunchFault::Deadline)
        );
        let launch = tracker.admit("confirmed", report_deadline()).unwrap();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = launch.table.lock().unwrap();
            panic!("interrupted row edit");
        }));
        assert!(poisoned.is_err());
        launch.confirm();
        drop(launch);
        assert_eq!(
            tracker.admit("later", report_deadline()).err(),
            Some(LaunchFault::Storage)
        );
        let released = std::cell::Cell::new(false);
        tracker
            .settle(
                async |_| panic!("confirmed unit"),
                async |unit| {
                    assert_eq!(unit, "confirmed");
                    released.set(true);
                    true
                },
            )
            .await;
        assert!(released.get());
    }

    #[tokio::test]
    async fn cleanup_waits_for_confirmation_and_cancellation_before_settling() {
        let tracker = Tracker::default();
        let finishing = tracker.admit("finishing", report_deadline()).unwrap();
        let abandoned = tracker.admit("abandoned", report_deadline()).unwrap();
        let mut cleanup = std::pin::pin!(tracker.settle(
            async |unit| {
                assert_eq!(unit, "abandoned");
                Ok(())
            },
            async |unit| {
                assert_eq!(unit, "abandoned");
                true
            },
        ));
        tokio::select! {
            biased;
            () = &mut cleanup => panic!("cleanup overtook active launches"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(
            tracker.admit("late", report_deadline()).err(),
            Some(LaunchFault::Deadline)
        );
        finishing.confirm();
        finishing.released();
        drop(finishing);
        drop(abandoned);
        cleanup.await;
        assert!(tracker.0.write().await.get_mut().unwrap().0.is_empty());
    }

    #[tokio::test]
    async fn tracking_refusal_and_cancelled_cleanup_preserve_outstanding_work() {
        let mut units = Units::default();
        REFUSE_AFTER.set(Some(0));
        assert_eq!(units.track("pending"), Err(LaunchFault::Storage));
        assert_eq!(units.0.capacity(), 0);
        assert!(units.0.is_empty());
        units.track("pending").unwrap();
        assert_eq!(units.track("pending"), Err(LaunchFault::Configuration));
        assert_eq!(units.0.len(), 1);
        let address = units.0[0].name.as_ptr();
        let owner = Tracker(tokio::sync::RwLock::new(Mutex::new(units)));
        {
            let cleanup = std::pin::pin!(
                owner.settle(async |_| Ok(()), async |_| std::future::pending().await)
            );
            tokio::select! {
                biased;
                () = cleanup => panic!("release is still pending"),
                () = std::future::ready(()) => {}
            }
        }
        let mut units = owner.0.into_inner().into_inner().unwrap();
        assert!(!units.0[0].unconfirmed);
        assert!(units.0[0].retained);
        assert_eq!(units.0[0].name.as_ptr(), address);
        units.track("unknown").unwrap();
        let attempts = std::cell::Cell::new(0);
        units
            .settle(
                async |name| {
                    assert_eq!(name, "unknown");
                    Err(StopFailure::Deadline)
                },
                async |name| {
                    if name == "unknown" {
                        attempts.set(attempts.get() + 1);
                        return attempts.get() == 2;
                    }
                    assert_eq!(name, "pending");
                    true
                },
            )
            .await;
        assert_eq!(attempts.get(), 2);
        assert_eq!(units.0.len(), 1);
        assert_eq!(units.0[0].name, "unknown");
        assert!(units.0[0].unconfirmed);
        assert!(!units.0[0].retained);
        units
            .settle(async |_| Ok(()), async |_| panic!("already released"))
            .await;
        assert!(units.0.is_empty());
        units.track("confirmed").unwrap();
        units.update("confirmed", |row| row.unconfirmed = false);
        units.update("confirmed", |row| row.retained = false);
        assert!(units.0.is_empty());
    }

    #[tokio::test]
    async fn empty_eof_and_complete_failures_remain_distinct_under_memory_pressure() {
        let owner = Governance::start();
        let scope = owner.scope();
        assert_eq!(
            read_report(&scope, report_deadline(), &[][..]).await,
            Ok(())
        );
        let mut bytes = Vec::new();
        write_report_with(&scope, &mut bytes, &HelperReport::SpecRead, |_, _| {
            panic!("short report allocated")
        })
        .unwrap();
        assert_eq!(
            read_report(&scope, report_deadline(), bytes.as_slice()).await,
            Err(Incomplete::Reported(HelperReport::SpecRead))
        );
        bytes.clear();
        write_report_with(
            &scope,
            &mut bytes,
            &HelperReport::Execution {
                path: "x".repeat(1024).into(),
            },
            |storage, _| storage.try_reserve_exact(usize::MAX),
        )
        .unwrap();
        assert_eq!(
            read_report(&scope, report_deadline(), bytes.as_slice()).await,
            Err(Incomplete::Reported(HelperReport::Storage))
        );
    }

    #[tokio::test]
    async fn oversized_report_is_rejected_before_the_peer_closes() {
        use tokio::io::AsyncWriteExt;
        let length = HelperReport::BYTES + 1;
        let (reader, mut writer) = tokio::io::duplex(length);
        writer.write_all(&vec![0; length]).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            read_report(&Governance::start().scope(), report_deadline(), reader),
        )
        .await
        .expect("oversize is rejected without EOF");
        assert_eq!(result, Err(Incomplete::Unknown(ReportFailure::TooLarge)));
        drop(writer);
    }

    #[test]
    fn stage_zero_requires_the_exact_service_cgroup() {
        let root = tempfile::tempdir().unwrap();
        let process = root.path().join("7");
        std::fs::create_dir(&process).unwrap();
        for (group, accepted) in [
            ("0::/user.slice/app.slice/app-example.service\n", true),
            ("0::/user.slice/app.slice/other.service\n", false),
            ("0::/user.slice/app-example.service-impostor\n", false),
            ("1:name=systemd:/app-example.service\n", false),
        ] {
            std::fs::write(process.join("cgroup"), group).unwrap();
            assert_eq!(
                in_unit(root.path(), 7, "app-example.service"),
                accepted,
                "{group}"
            );
        }
        assert!(!in_unit(root.path(), 8, "app-example.service"));
    }

    #[test]
    fn absent_and_unobservable_processes_are_distinct() {
        use sesame_types::v1::ProcessState;
        let root = tempfile::tempdir().unwrap();
        assert_eq!(process_state(root.path(), None), ProcessState::Unobserved);
        assert_eq!(process_state(root.path(), Some(7)), ProcessState::Ended);
        let process = root.path().join("7");
        std::fs::create_dir(&process).unwrap();
        std::fs::write(process.join("stat"), "malformed").unwrap();
        assert_eq!(
            process_state(root.path(), Some(7)),
            ProcessState::Unobserved
        );
        std::fs::remove_file(process.join("stat")).unwrap();
        std::fs::create_dir(process.join("stat")).unwrap();
        assert_eq!(
            process_state(root.path(), Some(7)),
            ProcessState::Unobserved
        );
    }

    #[test]
    fn invalid_environment_is_refused_before_program_lookup_without_reflection() {
        let owner = Governance::start();
        for variable in [("", "secret"), ("K=secret", "v"), ("K", "secret\0v")] {
            let spec = spec(&["missing-program"], &[variable], Path::new("/"));
            let frame = encode(&owner.scope(), &spec).unwrap();
            assert_eq!(
                read_spec(&owner, &mut frame.as_ref()).err(),
                Some(HelperReport::Environment)
            );
        }
    }

    #[test]
    fn conversion_releases_the_frame_before_execution_or_refusal() {
        for argument in ["private", "private\0argument"] {
            let frame = encode(
                &Governance::start().scope(),
                &spec(&["/bin/sh", argument], &[("K", "private")], Path::new("/")),
            )
            .unwrap();
            let mut input = read_frame(&mut frame.as_ref()).unwrap();
            let length = input.as_ref().len();
            let released = input.observe_release();
            let result =
                inspect_frame(&Governance::start(), input, |wire| replacement(wire)).unwrap();
            assert_eq!(released.try_recv().unwrap(), (length, true));
            assert_eq!(result.is_ok(), argument == "private");
            drop(result);
        }
    }

    #[test]
    fn spec_limit_includes_the_version_and_excludes_the_length() {
        // The version, the map's head, `0: [` and the argument's five-byte
        // head, `1: {}`, `2: true`.
        const AROUND: usize = 1 + 1 + 2 + 5 + 2 + 2;
        let limit = SPEC_LIMIT;
        let argument = "x".repeat(limit - AROUND + 1);
        let mut spec = Spec {
            argv: vec![ByteSlice(&argument.as_bytes()[1..])],
            set: CanonicalMap::default(),
            application: true,
            working_dir: None,
        };
        let owner = Governance::start();
        let scope = owner.scope();
        let frame = encode(&scope, &spec).unwrap();
        assert_eq!(frame.as_ref().len(), limit + 4);
        inspect_frame(&owner, read_frame(&mut frame.as_ref()).unwrap(), |read| {
            let read = read.argv.iter().next().unwrap();
            assert_eq!(read.len(), limit - AROUND);
        })
        .unwrap();
        spec.argv[0] = ByteSlice(argument.as_bytes());
        assert_eq!(
            encode(&scope, &spec).unwrap_err(),
            LaunchFault::SpecTooLarge
        );
    }

    #[test]
    fn launch_spec_rejects_a_suffix_inside_the_declared_length() {
        // Version 3, {0: ['a'], 1: {}, 2: true}, then a byte of no spec.
        let mut frame = *b"\x0a\0\0\0\x03\xa3\x00\x81\x41a\x01\xa0\x02\xf5\0";
        let owner = Governance::start();
        inspect_frame(&owner, read_frame(&mut &frame[..14]).unwrap(), |spec| {
            assert!(spec.argv.iter().eq(["a"]));
        })
        .unwrap();
        frame[0] += 1;
        assert!(
            inspect_frame(&owner, read_frame(&mut &frame[..]).unwrap(), |_| panic!(
                "invalid spec dispatched"
            ))
            .is_err()
        );
    }

    #[test]
    fn a_second_failure_report_makes_the_start_unconfirmed() {
        let failure = HelperReport::MissingProgram;
        let mut report = Vec::new();
        write_report(&Governance::start().scope(), &mut report, &failure).unwrap();
        assert_eq!(
            parse_report(&Governance::start().scope(), &report),
            Err(Incomplete::Reported(HelperReport::MissingProgram))
        );
        report.extend_from_within(..);
        assert!(matches!(
            parse_report(&Governance::start().scope(), &report),
            Err(Incomplete::Unknown(_))
        ));
    }

    #[tokio::test]
    async fn a_failure_at_the_limit_fits_and_a_larger_failure_still_reports() {
        // `[8, {0:` and the path's three-byte head.
        const AROUND: usize = 4 + 3;
        let execution = |size: usize| HelperReport::Execution {
            path: "x".repeat(size).into(),
        };
        let owner = Governance::start();
        let scope = owner.scope();
        let failure = execution(HelperReport::BYTES - AROUND);
        let mut report = Vec::new();
        write_report(&scope, &mut report, &failure).unwrap();
        assert_eq!(report.len(), HelperReport::BYTES);
        assert_eq!(
            read_report(&scope, report_deadline(), report.as_slice()).await,
            Err(Incomplete::Reported(failure))
        );
        report.clear();
        let larger = execution(HelperReport::BYTES - AROUND + 1);
        write_report(&scope, &mut report, &larger).unwrap();
        assert_eq!(
            parse_report(&scope, &report),
            Err(Incomplete::Reported(HelperReport::ReportTooLarge))
        );
    }

    #[test]
    fn a_helper_can_only_report_its_own_execution() {
        for (bytes, expected) in [
            (&[0][..], HelperReport::Storage),
            (&[1], HelperReport::SpecTooLarge),
            (&[2], HelperReport::SpecInvalid),
            (&[3], HelperReport::SpecVersion),
            (&[4], HelperReport::SpecRead),
            (&[5], HelperReport::MissingProgram),
            (&[6], HelperReport::Environment),
            (&[7], HelperReport::ExecutionTable),
            (
                b"\x82\x08\xa1\x00\x42/a",
                HelperReport::Execution { path: "/a".into() },
            ),
            (&[9], HelperReport::ReportTooLarge),
            (
                b"\x82\x0a\xa1\x00\x41a",
                HelperReport::ProgramNotFound {
                    program: "a".into(),
                },
            ),
            (
                b"\x82\x0b\xa1\x00\x42/a",
                HelperReport::ProgramNotExecutable { path: "/a".into() },
            ),
        ] {
            let mut owned = bytes.to_vec();
            let result = parse_report(&Governance::start().scope(), &owned);
            owned.fill(0);
            drop(owned);
            let Err(Incomplete::Reported(actual)) = result else {
                panic!("no report for {bytes:?}");
            };
            assert_eq!(actual, expected);
            let mut encoded = Vec::new();
            write_report(&Governance::start().scope(), &mut encoded, &actual).unwrap();
            assert_eq!(encoded, bytes);
        }
        for bytes in [
            // No such report, a payload missing or not declared, a path that
            // is no text, and what only the launcher may state: a locked
            // vault, and a start of unknown completion.
            &[12][..],
            &[8],
            b"\x82\x00\xa0",
            b"\x82\x08\xa1\x00\x41\xff",
            b"\x67private",
            b"\x82\x00\x82\x00\xa1\x00\x81\x64work",
            b"\x82\x02\x00",
        ] {
            assert_eq!(
                parse_report(&Governance::start().scope(), bytes),
                Err(Incomplete::Unknown(ReportFailure::Malformed))
            );
        }
    }

    #[test]
    fn a_failed_stop_keeps_the_report_and_the_cleanup_failure() {
        let failed = || HelperReport::Execution {
            path: "/bin/app".into(),
        };
        let unit = || UnitName::new("app.service").unwrap();
        assert_eq!(
            wrapper_result(failed(), unit(), Ok(())),
            LaunchFailure::Failed(LaunchFault::Execution {
                path: "/bin/app".into()
            })
        );
        for reason in [StopFailure::Manager, StopFailure::Deadline] {
            assert_eq!(
                wrapper_result(failed(), unit(), Err(reason)),
                LaunchFailure::Failed(LaunchFault::WrapperStop {
                    application: failed(),
                    unit: unit(),
                    reason
                })
            );
        }
    }

    #[test]
    fn reports_are_read_strictly() {
        let owner = Governance::start();
        let scope = owner.scope();
        assert_eq!(parse_report(&scope, &[]), Ok(()));
        let garbled = parse_report(&scope, &[0xff]);
        assert!(
            matches!(garbled, Err(Incomplete::Unknown(_))),
            "{garbled:?}"
        );
        let failure = HelperReport::ProgramNotFound {
            program: "absent".into(),
        };
        let mut reported = Vec::new();
        write_report(&scope, &mut reported, &failure).unwrap();
        assert_eq!(
            parse_report(&scope, &reported),
            Err(Incomplete::Reported(failure))
        );
    }

    #[test]
    fn specs_are_framed_versioned_and_bounded() {
        let spec = spec(&["a", "e\u{301}"], &[("K", "v\u{301}")], Path::new("/"));
        let frame = encode(&Governance::start().scope(), &spec).unwrap();
        let frame = frame.as_ref();
        let owner = Governance::start();
        inspect_frame(&owner, read_frame(&mut &frame[..]).unwrap(), |read| {
            assert!(read.argv.iter().eq(["a", "e\u{301}"]));
            assert!(read.set.iter().eq([("K", "v\u{301}")]));
            assert!(read.application);
            assert_eq!(read.working_dir, Some("/"));
        })
        .unwrap();
        assert!(
            read_spec(&owner, &mut &frame[..frame.len() - 1]).is_err(),
            "cut short"
        );
        let other = [1, 0, 0, 0, SPEC_VERSION + 1];
        assert!(
            read_spec(&owner, &mut &other[..]).is_err(),
            "another format"
        );
        let oversized = u32::try_from(SPEC_LIMIT + 1).unwrap().to_le_bytes();
        assert!(read_spec(&owner, &mut &oversized[..]).is_err());
    }

    /// Even a malformed variable name may include a secret assignment.
    #[test]
    fn a_spec_shows_no_variable_value() {
        let spec = spec(
            &["app", "secret argument"],
            &[("API_TOKEN", "secret value")],
            Path::new("/"),
        );
        let shown = format!("{spec:?}");
        assert!(!shown.contains("API_TOKEN"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
    }

    /// A running process runs; one that ended and is not yet reaped, and
    /// one that never existed, do not. The state is read past a command
    /// name holding parentheses and spaces.
    #[test]
    fn a_process_runs_until_it_has_ended() {
        let process_runs = |root: &Path, pid| {
            process_state(root, Some(pid)) == sesame_types::v1::ProcessState::Running
        };
        let proc_root = Path::new("/proc");
        assert!(process_runs(proc_root, std::process::id()));
        let mut child = std::process::Command::new("true").spawn().unwrap();
        // Ended, and a zombie until it is waited for.
        for _ in 0..200 {
            if !process_runs(proc_root, child.id()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!process_runs(proc_root, child.id()), "a zombie has ended");
        child.wait().unwrap();
        assert!(!process_runs(proc_root, child.id()), "and a reaped one");
        assert_eq!(state_of("7 (a) b) c) S 1 7 7"), Some('S'));
        assert_eq!(state_of("7 (true) Z 1 7 7"), Some('Z'));
        assert_eq!(state_of("no command name"), None);
    }

    /// Not a test of its own: the helper, when the test binary is run as
    /// the child of [`helped`].
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "SESAME_TEST_HELPER_REPORT only marks the re-run child"
    )]
    fn the_helper_child() {
        if let Some(report) = std::env::var_os("SESAME_TEST_HELPER_REPORT") {
            std::process::exit(i32::from(run_helper(
                &Governance::start(),
                report.to_str().unwrap(),
            )));
        }
    }

    fn helper_command() -> [String; 4] {
        [
            helper_path().unwrap(),
            "--exact".into(),
            "v1::spawn::tests::the_helper_child".into(),
            "--test-threads=1".into(),
        ]
    }

    /// Run the real helper (the test binary's own child) on `spec`: its
    /// process id, its exit status, the process the kernel names as the
    /// report connection's peer, and what it reported.
    async fn helped(
        spec: &Sent<'_>,
    ) -> (
        u32,
        std::process::ExitStatus,
        Option<u32>,
        Result<(), Incomplete>,
    ) {
        run_frames(&[encode(&Governance::start().scope(), spec).unwrap()]).await
    }

    async fn run_frames(
        frames: &[GuardedRecord],
    ) -> (
        u32,
        std::process::ExitStatus,
        Option<u32>,
        Result<(), Incomplete>,
    ) {
        use tokio::io::AsyncWriteExt;
        let report = format!("sesame-launch-test-{}", uuid::Uuid::new_v4().simple());
        let listener = std::os::unix::net::UnixListener::bind_addr(
            &SocketAddr::from_abstract_name(&report).unwrap(),
        )
        .unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let helper = helper_command();
        let mut child = std::process::Command::new(&helper[0])
            .args(&helper[1..])
            .env("SESAME_TEST_HELPER_REPORT", &report)
            .env("XDG_ACTIVATION_TOKEN", "stale")
            .env("DESKTOP_STARTUP_ID", "stale")
            .env("GIO_LAUNCHED_DESKTOP_FILE_PID", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let exchange = async {
            let mut peer = None;
            for frame in frames {
                let (mut stream, _) = listener.accept().await.unwrap();
                peer = seen_pid(&stream.peer_cred().unwrap());
                assert_eq!(peer, Some(child.id()));
                stream.write_all(frame.as_ref()).await.unwrap();
                if let Err(error) =
                    read_report(&Governance::start().scope(), report_deadline(), stream).await
                {
                    return (peer, Err(error));
                }
            }
            (peer, Ok(()))
        };
        let Ok((peer, reported)) = tokio::time::timeout(Duration::from_secs(10), exchange).await
        else {
            let _ = child.kill();
            panic!("helper exchange timed out: {:?}", child.wait());
        };
        (child.id(), child.wait().unwrap(), peer, reported)
    }

    /// The shell execs the second helper with both of its own activation
    /// variables still present. Check absence separately from empty values.
    #[tokio::test]
    async fn only_the_window_creator_inherits_activation_after_exec() {
        let mut profile = environment::ProfileEnv::default();
        profile
            .insert("XDG_ACTIVATION_TOKEN".into(), "profile".try_into().unwrap())
            .unwrap();
        let gpu = [("DESKTOP_STARTUP_ID".into(), "gpu".into())];
        let observe =
            r#"printf '%s|%s' "${XDG_ACTIVATION_TOKEN-absent}" "${DESKTOP_STARTUP_ID-absent}""#;
        let prefix = [
            "/bin/sh".into(),
            "-c".into(),
            format!(r#"{observe} > wrapper && exec "$@""#),
            "wrapper".into(),
        ];
        let argv = ["/bin/sh".into(), "-c".into(), format!("{observe} > app")];
        for (token, terminal, outer, inner) in [
            (None, false, None, "absent|absent"),
            (Some("direct"), false, None, "direct|direct"),
            (None, true, Some("absent|absent"), "absent|absent"),
            (Some("term"), true, Some("term|term"), "absent|absent"),
            (Some("dev"), false, Some("absent|absent"), "dev|dev"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let variables = environment::project(
                environment::Launch {
                    activation_token: token,
                    desktop_file: "/app.desktop",
                    gpu: &gpu,
                    profile_env: &profile,
                    sesame_profile: "work",
                    sesame_app_id: "app",
                    sesame_socket: "/run/bus.sock",
                },
                terminal,
            )
            .unwrap();
            let start = Start {
                entry_id: "app",
                description: "App",
                desktop_file: "/app.desktop",
                argv: &argv,
                set: &variables.application,
                working_dir: Some(dir.path().to_str().unwrap()),
                wrapper: outer.map(|_| Wrapper {
                    prefix: &prefix,
                    set: &variables.wrapper,
                }),
            };
            let owner = Governance::start();
            let frames = frames(&owner, &start, &helper_command(), pending)
                .await
                .unwrap();
            let (_, status, _, reported) = run_frames(&frames).await;
            assert_eq!(reported, Ok(()));
            assert!(status.success(), "{status}");
            if let Some(expected) = outer {
                assert_eq!(
                    std::fs::read(dir.path().join("wrapper")).unwrap(),
                    expected.as_bytes()
                );
            }
            assert_eq!(
                std::fs::read(dir.path().join("app")).unwrap(),
                inner.as_bytes()
            );
        }
    }

    fn spec<'a>(argv: &[&'a str], set: &[(&'a str, &'a str)], dir: &'a Path) -> Sent<'a> {
        let bytes = |text: &'a str| ByteSlice(text.as_bytes());
        let mut variables = CanonicalMap::default();
        for &(name, value) in set {
            variables.insert(bytes(name), bytes(value)).unwrap();
        }
        Spec {
            argv: argv.iter().copied().map(bytes).collect(),
            set: variables,
            application: true,
            working_dir: Some(bytes(dir.to_str().unwrap())),
        }
    }

    /// The helper becomes the program: it writes nothing; the program
    /// runs as the process the kernel named as the connection's peer, with
    /// the launch's variables, the stale activation removed, in the
    /// working directory, found in the `PATH` the launch sets.
    #[tokio::test]
    async fn the_helper_becomes_the_program_in_the_launchs_environment() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("only-in-launch-path");
        std::fs::write(
            &tool,
            "#!/bin/sh\nprintf '%s|%s|%s|%s|%s' \"$GIO_LAUNCHED_DESKTOP_FILE_PID\" \"$$\" \
             \"$API_TOKEN\" \"${XDG_ACTIVATION_TOKEN-unset}\" \"$PWD\" > out\n",
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:/usr/bin:/bin", dir.path().display());
        let (pid, status, peer, reported) = helped(&spec(
            &["only-in-launch-path"],
            &[
                ("API_TOKEN", "secret value"),
                ("PATH", &path),
                ("GIO_LAUNCHED_DESKTOP_FILE_PID", "spoofed"),
            ],
            dir.path(),
        ))
        .await;
        assert!(status.success());
        assert_eq!(reported, Ok(()), "the end of the stream, nothing written");
        assert_eq!(peer, Some(pid), "the kernel names the helper's process");
        let text = std::fs::read_to_string(dir.path().join("out")).unwrap();
        let fields: Vec<&str> = text.split('|').collect();
        assert_eq!(fields[0], pid.to_string(), "the GIO id is its own");
        assert_eq!(fields[1], pid.to_string(), "exec kept the helper's id");
        assert!(fields[2] == "secret value", "application variable mismatch");
        assert_eq!(fields[3], "unset", "another launch's token is removed");
        assert_eq!(
            Path::new(fields[4]).canonicalize().unwrap(),
            dir.path().canonicalize().unwrap()
        );
    }

    #[tokio::test]
    async fn invalid_argument_never_reaches_the_program_or_diagnostic() {
        let dir = tempfile::tempdir().unwrap();
        let (_, status, _, result) = helped(&spec(
            &["/bin/sh", "-c", "touch started", "secret\0argument"],
            &[("API_TOKEN", "secret value")],
            dir.path(),
        ))
        .await;
        assert_eq!(
            status.code(),
            Some(i32::from(sesame_types::v1::EXIT_CANNOT_INVOKE))
        );
        assert!(!dir.path().join("started").exists());
        assert_eq!(
            result,
            Err(Incomplete::Reported(HelperReport::ExecutionTable))
        );
    }

    #[cfg(target_env = "gnu")]
    #[tokio::test]
    async fn executable_text_preserves_arguments_environment_and_null_stdin() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("script");
        std::fs::write(
            &file,
            "if read -r line; then exit 1; fi\nprintf '%s:%s' \"$1\" \"$TEST\" > result\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (_, status, _, result) = helped(&spec(
            &["./script", "two words"],
            &[("TEST", "a=b")],
            dir.path(),
        ))
        .await;
        assert_eq!(result, Ok(()));
        assert!(status.success());
        assert_eq!(
            std::fs::read(dir.path().join("result")).unwrap(),
            b"two words:a=b"
        );
    }

    /// Missing programs, interpreters and working directories fail before execution.
    #[tokio::test]
    async fn a_program_that_does_not_execute_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (_, status, _, reported) = helped(&spec(
            &["absent-program"],
            &[("PATH", "/nonexistent")],
            dir.path(),
        ))
        .await;
        assert_eq!(
            status.code(),
            Some(i32::from(sesame_types::v1::EXIT_NOT_FOUND))
        );
        assert_eq!(
            reported,
            Err(Incomplete::Reported(HelperReport::ProgramNotFound {
                program: "absent-program".into()
            }))
        );
        let script = dir.path().join("broken");
        std::fs::write(&script, "#!/nonexistent/interpreter\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (_, status, _, reported) = helped(&spec(
            &["broken", "private-argument"],
            &[("PATH", dir.path().to_str().unwrap())],
            dir.path(),
        ))
        .await;
        assert_eq!(
            status.code(),
            Some(i32::from(sesame_types::v1::EXIT_CANNOT_INVOKE))
        );
        assert_eq!(
            reported,
            Err(Incomplete::Reported(HelperReport::Execution {
                path: script.to_str().unwrap().into(),
            }))
        );
        let (_, status, _, reported) =
            helped(&spec(&["true"], &[], &dir.path().join("gone"))).await;
        assert_eq!(
            status.code(),
            Some(i32::from(sesame_types::v1::EXIT_CANNOT_INVOKE))
        );
        assert!(
            matches!(
                reported,
                Err(Incomplete::Reported(HelperReport::Execution { .. }))
            ),
            "{reported:?}"
        );
    }

    /// A wrapped launch's first spec is the wrapper's command line ending
    /// in the helper, without the application's GIO process id; the second
    /// is the application's.
    #[test]
    fn a_wrapper_runs_the_helper_again_as_its_command() {
        let prefix = ["term".to_owned(), "-e".to_owned()];
        let helper = ["/h".to_owned(), "exec".to_owned(), "name".to_owned()];
        let argv = ["app".to_owned()];
        let mut outer = Variables::default();
        outer.insert("TOKEN", ByteSlice(b"t")).unwrap();
        let mut inner = Variables::default();
        inner.insert("SECRET", ByteSlice(b"s")).unwrap();
        let start = Start {
            entry_id: "a",
            description: "A",
            desktop_file: "/a.desktop",
            argv: &argv,
            set: &inner,
            working_dir: Some("/tmp"),
            wrapper: Some(Wrapper {
                prefix: &prefix,
                set: &outer,
            }),
        };
        let owner = Governance::start();
        // Refuse the spec list, argv and variables for each stage, then the
        // frame list: nothing is encoded until every spec is made.
        for failure in 0..6 {
            REFUSE_AFTER.set(Some(failure));
            let result = finished(frames(&owner, &start, &helper, pending));
            assert_eq!(result.unwrap_err(), LaunchFault::Storage);
            assert_eq!(REFUSE_AFTER.get(), None);
        }
        // Past the deadline no frame is made.
        let expired = finished(frames(&owner, &start, &helper, || std::future::ready(())));
        assert_eq!(expired.unwrap_err(), LaunchFault::Deadline);
        let frames = finished(frames(&owner, &start, &helper, pending)).unwrap();
        assert_eq!(frames.len(), 2);
        inspect_frame(
            &owner,
            read_frame(&mut frames[0].as_ref()).unwrap(),
            |read| {
                let argv = ["term", "-e", "/h", "exec", "name"];
                assert!(read.argv.iter().eq(argv));
                assert!(!read.application);
                assert!(read.set.iter().eq([("TOKEN", "t")]));
            },
        )
        .unwrap();
        inspect_frame(
            &owner,
            read_frame(&mut frames[1].as_ref()).unwrap(),
            |read| {
                assert!(read.argv.iter().eq(["app"]));
                assert!(read.application);
                assert!(read.set.iter().eq([("SECRET", "s")]));
            },
        )
        .unwrap();
    }
}
