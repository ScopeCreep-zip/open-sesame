//! Capability probes: a capability's real work, run on the main thread of a
//! child process under the runtime's calls and that capability's alone,
//! then once without each call the capability's table says a probe proves.
//!
//! A probe target is a test with `harness = false` whose `main` is
//! [`main`]: libtest runs every test on a thread it spawns (`run_test`,
//! library/test/src/lib.rs), and a thread's allocations are a glibc arena
//! of its own (`arena_get2`, malloc/arena.c), never the main arena a
//! daemon's `block_on` future allocates from, which grows with `brk`. The
//! child is the target binary re-run with the probe's name in its
//! environment; it confines itself as a daemon does
//! (`apply_capabilities`, the path of [`super::apply`]: one thread, then
//! Landlock, then the `io_uring` restriction, then seccomp), runs the work,
//! and exits [`COMPLETED`].
//!
//! The child's filter is the daemon's allowlist with one difference: a
//! refused call is told to the parent (`Violation::Notify`) instead of
//! killing the child. The parent takes the filter's listener from the
//! child's descriptors (`sesame_platform_linux::v1::sandbox::Supervisor`), names
//! every refused call with the thread that made it, and kills the child.
//! The child starts its work only once the parent holds the listener: the
//! filter's first call is the start gate
//! (`sesame_platform_linux::v1::sandbox::START_GATE`), in no table, which the parent
//! lets continue. A run proves a call only by a refusal during the work; a
//! refusal before the gate is the harness's own and fails the probe. Every
//! run is watched and bounded by [`RUN_DEADLINE`]; every failure is
//! reported by the call that caused it, on every kernel, without the audit
//! log.

use std::any::Any;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Child, Command, ExitCode, ExitStatus};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use sesame_platform_linux::v1::sandbox::{Refused, Supervisor, Violation};

use super::{Grants, Need, allowed_calls, apply_capabilities, runtime_calls};
use sesame_types::v1::DaemonCapability;

/// The child's exit status when its work completed inside the sandbox.
pub const COMPLETED: i32 = 42;

/// How long one child run may take, from its start to its reaping; a run
/// past it is killed and fails its probe.
pub const RUN_DEADLINE: Duration = Duration::from_mins(1);

/// The enforcement this process's probe child applied.
static ENFORCEMENT: OnceLock<sesame_types::v1::SandboxEnforcement> = OnceLock::new();

/// In a probe child's work: the sandbox it runs under, as applied; `None`
/// outside one.
#[must_use]
pub fn enforcement() -> Option<&'static sesame_types::v1::SandboxEnforcement> {
    ENFORCEMENT.get()
}

/// Names the probe a child runs.
const PROBE: &str = "PDS_SANDBOX_PROBE";
/// Names the child's directory.
const DIR: &str = "PDS_SANDBOX_PROBE_DIR";
/// Names the call a removal run leaves out.
const WITHOUT: &str = "PDS_SANDBOX_PROBE_WITHOUT";
/// Names the process that started the child.
const PARENT: &str = "PDS_SANDBOX_PROBE_PARENT";

/// The daemon a probe child is confined as: the bus client's grants are
/// this daemon's own key directory, so a probe that joins the bus joins as
/// it, under a key its parent's hub issued it.
pub const DAEMON: sesame_types::v1::Daemon = sesame_types::v1::Daemon::Snippets;

/// The Wayland display name a probe's compositor stand-in listens at,
/// beneath the probe's runtime directory.
pub const WAYLAND_DISPLAY: &str = "probe-wayland";

/// What a probe's removal runs prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proves {
    /// The runtime's calls ([`runtime_calls`]).
    Runtime,
    /// One capability's calls ([`Grants::calls`]).
    Capability(DaemonCapability),
}

impl Proves {
    /// The calls a probe proves: the `Need::Probe` entries.
    fn calls(self) -> Vec<&'static str> {
        let table = match self {
            Self::Runtime => runtime_calls(),
            Self::Capability(capability) => capability.calls(),
        };
        table
            .iter()
            .filter(|call| call.need == Need::Probe)
            .map(|call| call.name)
            .collect()
    }
}

/// One capability probe.
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    /// Its name: what the child is asked to run, and the filter argument
    /// that selects it.
    pub name: &'static str,
    /// The capabilities the child is granted.
    pub capabilities: &'static [DaemonCapability],
    /// The table entries its removal runs prove.
    pub proves: Proves,
    /// In the parent, before each run: set up the run's fresh directory
    /// (the sockets, files, and listeners the work reaches) and return
    /// what must stay alive while the child runs.
    pub prepare: fn(&Path) -> Box<dyn Any>,
    /// In the child, inside the sandbox, on the main thread.
    pub work: fn(&sesame_layout::v1::Layout),
}

#[expect(
    clippy::disallowed_methods,
    reason = "the probe child's markers are this module's own environment"
)]
fn marker(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// Whether this process is a probe child: a probe target's `main` runs in
/// the parent and in every child it starts, so what only the parent
/// reports is skipped here.
#[must_use]
pub fn in_child() -> bool {
    marker(PROBE).is_some()
}

/// The layout of a probe rooted at `dir`: every per-user location beneath
/// it, a Wayland display beneath its runtime directory, and the platform's
/// system locations as they are.
#[must_use]
pub fn layout(dir: &Path) -> sesame_layout::v1::Layout {
    sesame_layout::v1::Layout::new(sesame_layout::v1::Environment {
        config_home: Some(dir.join("config")),
        cache_home: Some(dir.join("cache")),
        data_home: Some(dir.join("data")),
        home: Some(dir.join("home")),
        runtime_dir: Some(dir.join("runtime")),
        wayland_display: Some(WAYLAND_DISPLAY.into()),
        notify_socket: Some(dir.join("notify").into_os_string()),
        ..sesame_layout::v1::Environment::default()
    })
}

/// The `main` of a probe target. In a child, run the probe it names and
/// exit. Otherwise prove each probe whose name contains one of the
/// arguments that are not flags (every probe when there is none): its
/// child completes with every call, and without each call it proves is
/// refused that call during its work. Failure when any probe does not
/// hold. With `--trace`, every run is printed: its status and each refused
/// call with its trace.
///
/// # Panics
///
/// In a child, when the probe it names is not in `probes`, its parent is
/// gone, or the sandbox cannot be applied; in the parent, when a run's
/// directory cannot be created or its child cannot be started, killed, or
/// reaped.
#[must_use]
pub fn main(probes: &[Probe]) -> ExitCode {
    if let Some(name) = marker(PROBE) {
        let name = name.to_string_lossy();
        let probe = probes
            .iter()
            .find(|probe| probe.name == name)
            .unwrap_or_else(|| panic!("no probe named {name}"));
        probe.child();
    }
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| !arg.starts_with('-'))
        .collect();
    let selected: Vec<&Probe> = probes
        .iter()
        .filter(|probe| filters.is_empty() || filters.iter().any(|f| probe.name.contains(f)))
        .collect();
    let traced = std::env::args().any(|arg| arg == "--trace");
    let mut failed = 0usize;
    for probe in &selected {
        match probe.prove(traced) {
            Ok(()) => println!("probe {} ... ok", probe.name),
            Err(failure) => {
                failed += 1;
                println!("probe {} ... FAILED\n  {failure}", probe.name);
            }
        }
    }
    println!(
        "probes: {} passed; {failed} failed",
        selected.len() - failed
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// One child run: how it ended, and every call its filter refused.
#[derive(Debug)]
struct Run {
    status: ExitStatus,
    refused: Vec<Refused>,
    /// Why the run's evidence is incomplete: its filter was not watched,
    /// the watcher failed, or the run passed its deadline.
    incomplete: Option<String>,
}

impl Run {
    /// Whether the watched child completed its work with nothing refused.
    fn completed(&self) -> bool {
        self.incomplete.is_none()
            && self.refused.is_empty()
            && self.status.code() == Some(COMPLETED)
    }

    /// Whether the watched child was stopped by its filter refusing `call`
    /// during its work, and nothing else.
    fn refused_only(&self, call: &str) -> bool {
        self.incomplete.is_none()
            && !self.refused.is_empty()
            && self
                .refused
                .iter()
                .all(|refused| refused.during_work && refused.call == call)
    }
}

impl std::fmt::Display for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.status)?;
        if !self.refused.is_empty() {
            let refused: Vec<String> = self.refused.iter().map(ToString::to_string).collect();
            write!(f, "; refused {}", refused.join(", "))?;
        }
        if let Some(why) = &self.incomplete {
            write!(f, "; incomplete: {why}")?;
        }
        Ok(())
    }
}

/// Why a run is incomplete: `earlier` with `why` added.
fn note(earlier: Option<String>, why: String) -> String {
    match earlier {
        Some(earlier) => format!("{earlier}; {why}"),
        None => why,
    }
}

/// The message of a panic's payload.
fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("a payload that is not a string")
}

/// The child's status once it is reaped, or `None` when `deadline` passes
/// first.
///
/// # Panics
///
/// When the child cannot be waited for.
fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait().expect("wait for the probe child") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl Probe {
    /// The child: end with its parent (`SIGKILL`: once the parent's
    /// [`Supervisor`] is gone a refused call is answered `ENOSYS`,
    /// kernel/seccomp.c `seccomp_do_user_notification`, and a child refused
    /// `exit` would outlive its parent, parked), fix its process enforcement
    /// and confine this process as a daemon does, with the runtime's and [`Probe::capabilities`]' calls
    /// less the one a removal run leaves out (the filter's start gate
    /// returns once the parent holds its listener), run [`Probe::work`],
    /// and exit [`COMPLETED`].
    fn child(&self) -> ! {
        let dir = marker(DIR).expect("a probe child names its directory");
        let parent = marker(PARENT)
            .and_then(|pid| pid.to_string_lossy().parse::<i32>().ok())
            .filter(|pid| *pid > 0)
            .and_then(rustix::process::Pid::from_raw)
            .expect("a probe child names its parent");
        sesame_platform_linux::v1::process::end_with_parent(parent, rustix::process::Signal::KILL)
            .expect("the probe child ends with its parent");
        let layout = layout(Path::new(&dir));
        sesame_types::v1::init_secure_memory();
        // No storage helper started this child: every helper protection is
        // off for it, as `service::enter` states of a process the user's
        // service manager runs.
        crate::v1::enforcement::state_helper(
            <sesame_types::v1::HelperProtection as sesame_types::v1::Condition>::ALL.to_vec(),
        );
        crate::v1::enforcement::fix(&layout)
            .expect("the probe child reads its process enforcement");
        let mut allowed = allowed_calls(self.capabilities);
        if let Some(without) = marker(WITHOUT) {
            allowed.remove(without.to_string_lossy().as_ref());
        }
        let enforcement = apply_capabilities(
            &layout,
            &sesame_types::v1::Floor::default(),
            DAEMON,
            self.capabilities,
            allowed,
            Violation::Notify,
        )
        .expect("the probe's sandbox applies");
        ENFORCEMENT
            .set(enforcement)
            .expect("a probe child confines itself once");
        (self.work)(&layout);
        std::process::exit(COMPLETED);
    }

    /// One run with every call, which must complete with nothing refused,
    /// then one without each call [`Probe::proves`] proves, which must be
    /// refused that call during the work and nothing else. `traced`: each
    /// run is printed. Only a run that is shown (a failure, or every run
    /// when `traced`) has its traces symbolized, which takes seconds on a
    /// debug binary.
    fn prove(&self, traced: bool) -> Result<(), String> {
        let shown = |without: Option<&str>, mut run: Run, failed: bool| -> Option<String> {
            if !(traced || failed) {
                return None;
            }
            for refused in &mut run.refused {
                refused.symbolize();
            }
            if traced {
                println!(
                    "probe {} without {}: {run}",
                    self.name,
                    without.unwrap_or("nothing")
                );
            }
            failed.then(|| run.to_string())
        };
        let full = self.run(None);
        let completed = full.completed();
        if let Some(full) = shown(None, full, !completed) {
            return Err(format!(
                "the probe does not complete under the runtime's and {:?}'s calls: {full}",
                self.capabilities
            ));
        }
        let failures: Vec<String> = self
            .proves
            .calls()
            .into_iter()
            .filter_map(|call| {
                let run = self.run(Some(call));
                let refused = run.refused_only(call);
                shown(Some(call), run, !refused).map(|run| format!("without {call}: {run}"))
            })
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "calls listed for {:?} as proven by this probe, but their removal runs are not \
                 refused them alone during the work:\n  {}",
                self.proves,
                failures.join("\n  ")
            ))
        }
    }

    /// One child run in a fresh directory, without `without`, its filter
    /// watched by this process, within [`RUN_DEADLINE`].
    fn run(&self, without: Option<&str>) -> Run {
        let deadline = Instant::now() + RUN_DEADLINE;
        let dir = tempfile::tempdir().expect("probe directory");
        let guard = (self.prepare)(dir.path());
        let probe_layout = layout(dir.path());
        let exe = std::env::current_exe().expect("probe binary");
        let mut command = Command::new(&exe);
        command
            .env(PROBE, self.name)
            .env(DIR, dir.path())
            .env(PARENT, std::process::id().to_string())
            .env("NOTIFY_SOCKET", dir.path().join("notify"))
            .env("XDG_RUNTIME_DIR", dir.path().join("runtime"));
        if let Ok(socket) = probe_layout.wayland_socket() {
            command.env("WAYLAND_DISPLAY", socket);
        }
        if let Some(without) = without {
            command.env(WITHOUT, without);
        }
        // exec(2) reports a missing ELF interpreter as a missing file: the
        // path and whether it exists tell the two apart.
        let mut child = command.spawn().unwrap_or_else(|e| {
            panic!(
                "start the probe child {} (exists: {}): {e}",
                exe.display(),
                exe.exists()
            )
        });
        let proc_root = probe_layout
            .proc_root()
            .expect("the probe platform has a process filesystem")
            .to_path_buf();
        let (watcher, mut incomplete) = match Supervisor::attach(child.id(), &proc_root, deadline) {
            Ok(Some(supervisor)) => (
                Some(std::thread::spawn(move || supervisor.watch(&proc_root))),
                None,
            ),
            Ok(None) => (
                None,
                Some("the child exited before loading its filter".to_owned()),
            ),
            Err(e) => {
                // A child waiting in its start gate waits for a response
                // no one sends.
                child.kill().expect("end the unwatched probe child");
                (None, Some(e.to_string()))
            }
        };
        let status = wait_until(&mut child, deadline).unwrap_or_else(|| {
            child.kill().expect("end the probe child past its deadline");
            incomplete = Some(note(
                incomplete.take(),
                format!(
                    "the run passed its {} s deadline and was killed",
                    RUN_DEADLINE.as_secs()
                ),
            ));
            child.wait().expect("reap the probe child")
        });
        let refused = match watcher.map(std::thread::JoinHandle::join) {
            Some(Ok(Ok(refused))) => refused,
            Some(Ok(Err(e))) => {
                incomplete = Some(note(incomplete, format!("the watcher failed: {e}")));
                Vec::new()
            }
            Some(Err(payload)) => {
                incomplete = Some(note(
                    incomplete,
                    format!("the watcher panicked: {}", panic_message(&*payload)),
                ));
                Vec::new()
            }
            None => Vec::new(),
        };
        drop(guard);
        Run {
            status,
            refused,
            incomplete,
        }
    }
}
