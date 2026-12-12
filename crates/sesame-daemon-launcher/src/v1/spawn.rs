//! Starting an application's process.
//!
//! Every launch starts a transient service of the user's service manager
//! (`sesame_platform_linux::v1::systemd::UserManager::start_service`): the manager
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
//! directory), applies the spec to its own environment, and executes the
//! command line: it becomes that program. A step that fails is written to
//! the socket ([`LaunchFailure`]); a successful execution closes the socket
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
//! - A [`LaunchFailure`] on the connection: the program did not execute.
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
use serde::{Deserialize, Serialize};
use sesame_platform_linux::v1::systemd::{ServiceUnit, UserManager};
use sesame_types::v1::{LaunchDenial, LaunchFailure};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

/// The subcommand that runs the helper.
pub const HELPER_COMMAND: &str = "exec";

/// The launcher's name in application unit names
/// (`app-sesame-<id>@<random>.service`).
const UNIT_LAUNCHER: &str = "sesame";

/// The format of [`Spec`]: its first byte. The helper is the binary at the
/// launcher's path, which a package upgrade replaces before it restarts
/// the launcher; a helper refuses a spec of another format.
const SPEC_VERSION: u8 = 1;

/// The most a spec may hold.
const SPEC_LIMIT: u32 = 16 * 1024 * 1024;

/// The most a helper's failure report may hold.
const REPORT_LIMIT: u64 = 64 * 1024;

/// How long the manager may take to release a unit's reference.
const RELEASE_DEADLINE: Duration = Duration::from_secs(1);

/// How long a connection the wrapper's processes made before its unit
/// failed, already queued on the report socket, has to be accepted.
const QUEUED_GRACE: Duration = Duration::from_millis(100);

/// How long the manager may take to confirm a unit stopped: the time a
/// requester's wait allows for it (`sesame_types::v1::LAUNCH_REPLY_TIMEOUT`).
const STOP_DEADLINE: Duration = sesame_types::v1::LAUNCH_STOP_DEADLINE;

/// What a helper becomes.
#[derive(Serialize, Deserialize)]
struct Spec {
    /// The program as written (a name or a path), then its arguments.
    argv: Vec<String>,
    /// The variables to set.
    set: Vec<(String, String)>,
    /// Whether `GIO_LAUNCHED_DESKTOP_FILE_PID` is this process's id: for
    /// the application, not for a wrapper.
    application: bool,
    working_dir: Option<String>,
}

impl Drop for Spec {
    fn drop(&mut self) {
        for (_, value) in &mut self.set {
            value.zeroize();
        }
    }
}

impl std::fmt::Debug for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.set.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("Spec")
            .field("argv", &self.argv)
            .field("set", &names)
            .field("application", &self.application)
            .field("working_dir", &self.working_dir)
            .finish()
    }
}

/// `spec` framed for the helper: its length, [`SPEC_VERSION`], postcard.
/// The frame is allocated once at its size, so no copy of a secret is
/// left in memory a reallocation freed.
fn encode(spec: &Spec) -> Result<Zeroizing<Vec<u8>>, String> {
    let unencodable = |e: postcard::Error| format!("launch spec does not encode: {e}");
    let size = postcard::experimental::serialized_size(spec).map_err(unencodable)?;
    let length = u32::try_from(size + 1)
        .ok()
        .filter(|length| *length <= SPEC_LIMIT)
        .ok_or("launch spec too large")?;
    let mut frame = Zeroizing::new(vec![0_u8; 5 + size]);
    frame[..4].copy_from_slice(&length.to_le_bytes());
    frame[4] = SPEC_VERSION;
    postcard::to_slice(spec, &mut frame[5..]).map_err(unencodable)?;
    Ok(frame)
}

/// The spec framed on `stream`.
fn read_spec(stream: &mut impl Read) -> Result<Spec, String> {
    let unreadable = |e: std::io::Error| format!("launch spec unreadable: {e}");
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length).map_err(unreadable)?;
    let length = u32::from_le_bytes(length);
    if length > SPEC_LIMIT {
        return Err(format!("launch spec of {length} bytes refused"));
    }
    let mut bytes = Zeroizing::new(vec![0_u8; length as usize]);
    stream.read_exact(&mut bytes).map_err(unreadable)?;
    match bytes.split_first() {
        Some((&SPEC_VERSION, spec)) => {
            postcard::from_bytes(spec).map_err(|e| format!("launch spec does not decode: {e}"))
        }
        Some((version, _)) => Err(format!(
            "launch spec version {version}, expected {SPEC_VERSION}"
        )),
        None => Err("empty launch spec".to_owned()),
    }
}

/// Run the helper on report socket `report` (see the module
/// documentation). Returns only when the program was not executed, with
/// the exit status to end with: `EXIT_NOT_FOUND` for a program that is not
/// installed, `EXIT_CANNOT_INVOKE` for any other failure
/// (`sesame_types::v1`'s runner statuses).
#[must_use]
pub fn run_helper(report: &str) -> u8 {
    let mut stream = match SocketAddr::from_abstract_name(report)
        .and_then(|address| std::os::unix::net::UnixStream::connect_addr(&address))
    {
        Ok(stream) => stream,
        Err(e) => {
            say(&format_args!("report socket unreachable: {e}"));
            return sesame_types::v1::EXIT_CANNOT_INVOKE;
        }
    };
    let failure = match read_spec(&mut stream) {
        Ok(spec) => become_program(&spec),
        Err(e) => LaunchFailure::Failed(e),
    };
    say(&failure);
    match postcard::to_allocvec(&failure) {
        // A failure that does not reach the launcher reads there as a
        // process that ended at once: it then finds no such process.
        Ok(bytes) => {
            if let Err(e) = stream.write_all(&bytes) {
                say(&format_args!("failure not reported: {e}"));
            }
        }
        Err(e) => say(&format_args!("failure not reported: {e}")),
    }
    let not_installed = matches!(
        failure,
        LaunchFailure::Denied(LaunchDenial::ProgramNotFound { .. })
    );
    if not_installed {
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

/// Apply `spec` to this process and execute its program. It returns only
/// when the program did not execute, with the reason.
fn become_program(spec: &Spec) -> LaunchFailure {
    use std::os::unix::process::CommandExt;
    let Some((program, args)) = spec.argv.split_first() else {
        return LaunchFailure::Failed("the launch spec has no program".to_owned());
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "the helper is the process the program becomes: the program's environment is this process's own, with the launch applied"
    )]
    let mut env: BTreeMap<std::ffi::OsString, std::ffi::OsString> = std::env::vars_os()
        .filter(|(name, _)| !name.to_str().is_some_and(environment::removes))
        .collect();
    for (name, value) in &spec.set {
        env.insert(name.into(), value.into());
    }
    if spec.application {
        env.insert(
            "GIO_LAUNCHED_DESKTOP_FILE_PID".into(),
            std::process::id().to_string().into(),
        );
    }
    let working_dir = spec.working_dir.as_deref().map(Path::new);
    let resolved = match exec::find_program(
        program,
        env.get(std::ffi::OsStr::new("PATH")).map(|path| &**path),
        working_dir,
    ) {
        Ok(resolved) => resolved,
        Err(denial) => return LaunchFailure::Denied(denial),
    };
    let mut command = std::process::Command::new(&resolved);
    command
        .arg0(program)
        .args(args)
        .env_clear()
        .envs(&env)
        .stdin(std::process::Stdio::null());
    if let Some(dir) = working_dir {
        command.current_dir(dir);
    }
    let error = command.exec();
    LaunchFailure::Failed(format!("{} did not execute: {error}", resolved.display()))
}

/// A wrapper the application runs inside: a command line the helper's
/// own command line is appended to (see the module documentation).
pub struct Wrapper<'a> {
    /// The wrapper's program and arguments, up to where the command to
    /// run follows.
    pub prefix: &'a [String],
    /// The variables the wrapper itself runs with.
    pub set: &'a BTreeMap<String, Zeroizing<String>>,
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
    /// The variables the application runs with (`environment::set`).
    pub set: &'a BTreeMap<String, Zeroizing<String>>,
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
    pub unit: String,
    /// The process observation when its report closed.
    pub state: sesame_types::v1::ProcessState,
}

/// The user's service manager, and the helper its services run.
pub struct Starter {
    manager: UserManager,
    /// The helper's executable: this binary.
    helper: String,
    /// The process information filesystem (`Layout::proc_root`).
    proc_root: PathBuf,
    /// The units started and not yet confirmed or stopped.
    unconfirmed: Arc<Mutex<BTreeSet<String>>>,
    /// The units whose reference (`AddRef`) is not yet released: the
    /// manager keeps an ended unit's result readable while it is held.
    retained: Mutex<BTreeSet<String>>,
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
        session: &zbus::Connection,
        helper: String,
        proc_root: PathBuf,
    ) -> Result<Self, String> {
        let manager = UserManager::connect(session)
            .await
            .map_err(|e| e.to_string())?;
        tracing::info!(
            version = manager.version(),
            %helper,
            "applications start as transient services"
        );
        Ok(Self {
            manager,
            helper,
            proc_root,
            unconfirmed: Arc::default(),
            retained: Mutex::default(),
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
    ///
    /// # Panics
    ///
    /// Panics if a unit-tracking mutex was poisoned by an earlier panic.
    pub async fn start(
        &self,
        start: &Start<'_>,
        deadline: Instant,
    ) -> Result<Started, LaunchFailure> {
        let failed =
            |what: &str, e: &dyn std::fmt::Display| LaunchFailure::Failed(format!("{what}: {e}"));
        if Instant::now() >= deadline {
            return Err(LaunchFailure::Failed(
                "the launch's deadline passed before this start began".to_owned(),
            ));
        }
        let unit = sesame_platform_linux::v1::systemd::app_service_name(
            UNIT_LAUNCHER,
            start.entry_id,
            &uuid::Uuid::new_v4().simple().to_string(),
        );
        let report = format!("sesame-launch-{}", uuid::Uuid::new_v4().simple());
        let listener = SocketAddr::from_abstract_name(&report)
            .and_then(|address| std::os::unix::net::UnixListener::bind_addr(&address))
            .and_then(|listener| {
                listener.set_nonblocking(true)?;
                tokio::net::UnixListener::from_std(listener)
            })
            .map_err(|e| failed("no report socket", &e))?;
        let helper = [self.helper.clone(), HELPER_COMMAND.to_owned(), report];
        let specs = specs(start, &helper).map_err(LaunchFailure::Failed)?;

        self.unconfirmed
            .lock()
            .expect("lock poisoned")
            .insert(unit.clone());
        self.retained
            .lock()
            .expect("lock poisoned")
            .insert(unit.clone());
        let reported = tokio::time::timeout_at(
            deadline,
            self.reported(start, &unit, &helper, &listener, specs),
        )
        .await;
        let unknown = match reported {
            Ok(Ok(pid)) => {
                let state = process_state(&self.proc_root, pid);
                self.forget(&unit);
                self.release(&unit).await;
                return Ok(Started { pid, unit, state });
            }
            // The service's own helper reported: it has ended, and no
            // wrapper or application began.
            Ok(Err(Incomplete::Reported(failure))) => {
                self.forget(&unit);
                self.release(&unit).await;
                return Err(failure);
            }
            // The application's helper reported inside a wrapper that
            // runs: the failure is the start's once the wrapper is stopped.
            Ok(Err(Incomplete::WrapperRan(failure))) => {
                return Err(match self.stop(&unit).await {
                    Ok(()) => failure,
                    Err(unstopped) => LaunchFailure::Failed(format!(
                        "the application did not execute ({failure}); {unstopped}"
                    )),
                });
            }
            Ok(Err(Incomplete::Unknown(reason))) => reason,
            Err(_) => "no application report by the launch's deadline".to_owned(),
        };
        let stop = match self.stop(&unit).await {
            Ok(()) => format!("its unit {unit} is stopped"),
            Err(unstopped) => unstopped,
        };
        Err(LaunchFailure::Unconfirmed(format!(
            "start not confirmed ({unknown}); {stop}"
        )))
    }

    /// Stop `unit`, await the stop job and release the unit's reference.
    /// `Err`: why the stop is not confirmed; the unit stays among the
    /// unconfirmed.
    async fn stop(&self, unit: &str) -> Result<(), String> {
        let stopped = match tokio::time::timeout(STOP_DEADLINE, self.manager.stop_unit(unit)).await
        {
            Ok(Ok(())) => {
                self.forget(unit);
                Ok(())
            }
            Ok(Err(e)) => Err(format!(
                "its unit {unit} could not be stopped and may run: {e}"
            )),
            Err(_) => Err(format!(
                "its unit {unit} was asked to stop and did not confirm within {STOP_DEADLINE:?}"
            )),
        };
        self.release(unit).await;
        stopped
    }

    /// Release the reference the unit was started with. One the manager
    /// does not confirm released stays retained, for
    /// [`stop_unconfirmed`](Self::stop_unconfirmed) to release.
    async fn release(&self, unit: &str) {
        match tokio::time::timeout(RELEASE_DEADLINE, self.manager.release_service(unit)).await {
            Ok(Ok(())) => {
                self.retained.lock().expect("lock poisoned").remove(unit);
            }
            result => tracing::warn!(%unit, ?result, "service reference release unconfirmed"),
        }
    }

    /// The executable search path the manager starts units with now: what
    /// a launched program resolves in unless the launch sets `PATH`.
    /// `None` when the manager sets none or does not answer.
    pub async fn search_path(&self) -> Option<std::ffi::OsString> {
        match self.manager.environment_variable("PATH").await {
            Ok(path) => path.map(Into::into),
            Err(e) => {
                tracing::warn!(error = %e, "the service manager's PATH is unreadable");
                None
            }
        }
    }

    fn forget(&self, unit: &str) {
        self.unconfirmed.lock().expect("lock poisoned").remove(unit);
    }

    /// Stop every unit whose start is neither confirmed nor stopped: the
    /// starts abandoned when the daemon stops.
    ///
    /// # Panics
    ///
    /// Panics if a unit-tracking mutex was poisoned by an earlier panic.
    pub async fn stop_unconfirmed(&self) {
        let units: Vec<String> = self
            .unconfirmed
            .lock()
            .expect("lock poisoned")
            .iter()
            .cloned()
            .collect();
        futures_util::future::join_all(units.into_iter().map(|unit| async move {
            match self.stop(&unit).await {
                Ok(()) => tracing::warn!(%unit, "unconfirmed start abandoned: unit stopped"),
                Err(unstopped) => tracing::error!(%unit, %unstopped, "unconfirmed start abandoned"),
            }
        }))
        .await;
        let retained: Vec<_> = self
            .retained
            .lock()
            .expect("lock poisoned")
            .iter()
            .cloned()
            .collect();
        futures_util::future::join_all(retained.iter().map(|unit| self.release(unit))).await;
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
        specs: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Option<u32>, Incomplete> {
        use tokio::io::AsyncWriteExt;
        let unknown =
            |what: &str, e: &dyn std::fmt::Display| Incomplete::Unknown(format!("{what}: {e}"));
        self.manager
            .start_service(&ServiceUnit {
                name: unit,
                description: start.description,
                source_path: start.desktop_file,
                argv: helper,
                syslog_identifier: start.entry_id,
            })
            .await
            .map_err(|e| unknown("service manager", &e))?;
        // A peer's credentials are its effective ids (`SO_PEERCRED`), so a
        // report from this user's own helper is told by this process's
        // effective uid.
        let own_uid = rustix::process::geteuid().as_raw();
        let mut application = None;
        for (stage, spec) in specs.iter().enumerate() {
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
                let (stream, _) = accepted.map_err(|e| unknown("report socket", &e))?;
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
                        tracing::warn!(error = %e, "report connection without credentials refused");
                    }
                }
            };
            stream
                .write_all(spec)
                .await
                .map_err(|e| unknown("launch spec not sent", &e))?;
            match read_report(stream).await {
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
    async fn wrapper_failure(&self, unit: &str) -> String {
        match self.manager.service_failure(unit).await {
            Ok(result) => {
                format!("wrapper service failed ({result}) before an application report")
            }
            Err(error) => format!("wrapper service result unavailable: {error}"),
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

/// The specs the helpers of `start` receive, in the order they connect:
/// the wrapper's (its command line ending in `helper`), then the
/// application's.
fn specs(start: &Start<'_>, helper: &[String]) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
    let variables = |set: &BTreeMap<String, Zeroizing<String>>| {
        set.iter()
            .map(|(name, value)| (name.clone(), value.to_string()))
            .collect()
    };
    let working_dir = start.working_dir.map(str::to_owned);
    let mut specs = Vec::new();
    if let Some(wrapper) = &start.wrapper {
        specs.push(encode(&Spec {
            argv: wrapper.prefix.iter().chain(helper).cloned().collect(),
            set: variables(wrapper.set),
            application: false,
            working_dir: working_dir.clone(),
        })?);
    }
    specs.push(encode(&Spec {
        argv: start.argv.to_vec(),
        set: variables(start.set),
        application: true,
        working_dir,
    })?);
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
    Reported(LaunchFailure),
    /// The application's helper reported the failure inside a wrapper,
    /// which runs until its unit is stopped.
    WrapperRan(LaunchFailure),
    /// The start did not reach a report.
    Unknown(String),
}

/// What a helper's report says: nothing, when it executed its program (or
/// was killed first), else the failure it wrote.
fn parse_report(reported: &[u8]) -> Result<(), Incomplete> {
    if reported.is_empty() {
        return Ok(());
    }
    Err(match postcard::from_bytes(reported) {
        Ok(failure) => Incomplete::Reported(failure),
        Err(e) => Incomplete::Unknown(format!("a helper's failure report is truncated: {e}")),
    })
}

/// The report on `stream`, read to its end or to one byte past
/// [`REPORT_LIMIT`]: a longer one is refused without waiting for its end.
async fn read_report(stream: impl tokio::io::AsyncRead + Unpin) -> Result<(), Incomplete> {
    use tokio::io::AsyncReadExt;
    let mut reported = Vec::new();
    stream
        .take(REPORT_LIMIT + 1)
        .read_to_end(&mut reported)
        .await
        .map_err(|error| Incomplete::Unknown(format!("report unreadable: {error}")))?;
    if reported.len() as u64 > REPORT_LIMIT {
        return Err(Incomplete::Unknown(
            "helper report exceeds its size limit".into(),
        ));
    }
    parse_report(&reported)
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
pub fn helper_path() -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("the launcher's executable is unreadable: {e}"))?;
    let path = exe.to_str().ok_or_else(|| {
        format!(
            "the launcher's executable path {} is not UTF-8",
            exe.display()
        )
    })?;
    Ok(path.strip_suffix(" (deleted)").unwrap_or(path).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_report_is_rejected_before_the_peer_closes() {
        use tokio::io::AsyncWriteExt;
        let length = usize::try_from(REPORT_LIMIT + 1).expect("64 KiB plus one fits usize");
        let (reader, mut writer) = tokio::io::duplex(length);
        writer.write_all(&vec![0; length]).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), read_report(reader))
            .await
            .expect("oversize is rejected without EOF");
        assert!(
            matches!(result, Err(Incomplete::Unknown(reason)) if reason.contains("size limit"))
        );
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
    fn reports_are_read_strictly() {
        assert_eq!(parse_report(&[]), Ok(()));
        let garbled = parse_report(&[0xff]);
        assert!(
            matches!(garbled, Err(Incomplete::Unknown(_))),
            "{garbled:?}"
        );
        let failure = LaunchFailure::Denied(LaunchDenial::ProgramNotFound {
            program: "absent".into(),
        });
        let reported = postcard::to_allocvec(&failure).unwrap();
        assert_eq!(parse_report(&reported), Err(Incomplete::Reported(failure)));
    }

    #[test]
    fn specs_are_framed_versioned_and_bounded() {
        let spec = Spec {
            argv: vec!["a".into()],
            set: vec![("K".into(), "v".into())],
            application: true,
            working_dir: None,
        };
        let frame = encode(&spec).unwrap();
        let read = read_spec(&mut &frame[..]).unwrap();
        assert_eq!(
            (read.argv.as_slice(), read.application),
            (&["a".to_owned()][..], true)
        );
        let mut other = frame.to_vec();
        other[4] = SPEC_VERSION + 1;
        assert!(read_spec(&mut &other[..]).is_err(), "another format");
        assert!(
            read_spec(&mut &frame[..frame.len() - 1]).is_err(),
            "cut short"
        );
        let oversized = (SPEC_LIMIT + 1).to_le_bytes();
        assert!(read_spec(&mut &oversized[..]).is_err());
    }

    /// A spec's debug form names its variables and holds no value.
    #[test]
    fn a_spec_shows_no_variable_value() {
        let spec = Spec {
            argv: vec!["app".into()],
            set: vec![("API_TOKEN".into(), "secret value".into())],
            application: true,
            working_dir: None,
        };
        let shown = format!("{spec:?}");
        assert!(shown.contains("API_TOKEN"), "{shown}");
        assert!(!shown.contains("secret value"), "{shown}");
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
            std::process::exit(i32::from(run_helper(report.to_str().unwrap())));
        }
    }

    /// Run the real helper (the test binary's own child) on `spec`: its
    /// process id, its exit status, the process the kernel names as the
    /// report connection's peer, and what it reported.
    async fn helped(
        spec: &Spec,
    ) -> (
        u32,
        std::process::ExitStatus,
        Option<u32>,
        Result<(), Incomplete>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let report = format!("sesame-launch-test-{}", uuid::Uuid::new_v4().simple());
        let listener = std::os::unix::net::UnixListener::bind_addr(
            &SocketAddr::from_abstract_name(&report).unwrap(),
        )
        .unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "v1::spawn::tests::the_helper_child",
                "--test-threads=1",
            ])
            .env("SESAME_TEST_HELPER_REPORT", &report)
            .env("XDG_ACTIVATION_TOKEN", "stale")
            .env("GIO_LAUNCHED_DESKTOP_FILE_PID", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let peer = seen_pid(&stream.peer_cred().unwrap());
        stream.write_all(&encode(spec).unwrap()).await.unwrap();
        let mut reported = Vec::new();
        stream.read_to_end(&mut reported).await.unwrap();
        (
            child.id(),
            child.wait().unwrap(),
            peer,
            parse_report(&reported),
        )
    }

    fn spec(argv: &[&str], set: &[(&str, &str)], dir: &Path) -> Spec {
        Spec {
            argv: argv.iter().map(|&arg| arg.to_owned()).collect(),
            set: set
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            application: true,
            working_dir: Some(dir.to_str().unwrap().to_owned()),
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
            &[("API_TOKEN", "secret value"), ("PATH", &path)],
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
        assert_eq!(fields[2], "secret value");
        assert_eq!(fields[3], "unset", "another launch's token is removed");
        assert_eq!(
            Path::new(fields[4]).canonicalize().unwrap(),
            dir.path().canonicalize().unwrap()
        );
    }

    /// A program that is not installed, one whose interpreter is missing,
    /// and a working directory that is gone are each reported: nothing
    /// executed.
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
            Err(Incomplete::Reported(LaunchFailure::Denied(
                LaunchDenial::ProgramNotFound {
                    program: "absent-program".into()
                }
            )))
        );
        let script = dir.path().join("broken");
        std::fs::write(&script, "#!/nonexistent/interpreter\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (_, status, _, reported) = helped(&spec(&["./broken"], &[], dir.path())).await;
        assert_eq!(
            status.code(),
            Some(i32::from(sesame_types::v1::EXIT_CANNOT_INVOKE))
        );
        assert!(
            matches!(&reported, Err(Incomplete::Reported(LaunchFailure::Failed(reason))) if reason.contains("did not execute")),
            "{reported:?}"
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
                Err(Incomplete::Reported(LaunchFailure::Failed(_)))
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
        let (outer, inner) = (
            BTreeMap::from([("TOKEN".to_owned(), Zeroizing::new("t".to_owned()))]),
            BTreeMap::from([("SECRET".to_owned(), Zeroizing::new("s".to_owned()))]),
        );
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
        let specs = specs(&start, &helper).unwrap();
        let read: Vec<Spec> = specs
            .iter()
            .map(|s| read_spec(&mut &s[..]).unwrap())
            .collect();
        assert_eq!(read[0].argv, ["term", "-e", "/h", "exec", "name"]);
        assert!(!read[0].application);
        assert_eq!(read[0].set, [("TOKEN".to_owned(), "t".to_owned())]);
        assert_eq!(read[1].argv, ["app"]);
        assert!(read[1].application);
        assert_eq!(read[1].set, [("SECRET".to_owned(), "s".to_owned())]);
    }
}
