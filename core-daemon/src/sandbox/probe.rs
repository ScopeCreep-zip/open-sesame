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
//! Landlock, then seccomp), runs the work, and exits [`COMPLETED`].
//!
//! The child's filter is the daemon's allowlist with one difference: a
//! refused call is told to the parent (`Violation::Notify`) instead of
//! killing the child. The parent takes the filter's listener from the
//! child's descriptors (`platform_linux::sandbox::Supervisor`), names
//! every refused call with the thread that made it, and kills the child.
//! The child starts its work only once the parent holds the listener: it
//! reads one byte from its standard input, which the parent writes after
//! attaching. Every run is watched; every failure is reported by the call
//! that caused it, on every kernel, without the audit log.

use std::any::Any;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::sync::OnceLock;

use platform_linux::sandbox::{Refused, Supervisor, Violation};

use super::{Capability, Need, allowed_calls, apply_capabilities, runtime_calls};

/// The child's exit status when its work completed inside the sandbox.
pub const COMPLETED: i32 = 42;

/// The posture this process's probe child applied.
static POSTURE: OnceLock<core_types::SandboxPosture> = OnceLock::new();

/// In a probe child's work: the sandbox it runs under, as applied; `None`
/// outside one.
#[must_use]
pub fn posture() -> Option<&'static core_types::SandboxPosture> {
    POSTURE.get()
}

/// Names the probe a child runs.
const PROBE: &str = "PDS_SANDBOX_PROBE";
/// Names the child's directory.
const DIR: &str = "PDS_SANDBOX_PROBE_DIR";
/// Names the call a removal run leaves out.
const WITHOUT: &str = "PDS_SANDBOX_PROBE_WITHOUT";

/// The Wayland display name a probe's compositor stand-in listens at,
/// beneath the probe's runtime directory.
pub const WAYLAND_DISPLAY: &str = "probe-wayland";

/// What a probe's removal runs prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proves {
    /// The runtime's calls ([`runtime_calls`]).
    Runtime,
    /// One capability's calls ([`Capability::calls`]).
    Capability(Capability),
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
    pub capabilities: &'static [Capability],
    /// The table entries its removal runs prove.
    pub proves: Proves,
    /// In the parent, before each run: set up the run's fresh directory
    /// (the sockets, files, and listeners the work reaches) and return
    /// what must stay alive while the child runs.
    pub prepare: fn(&Path) -> Box<dyn Any>,
    /// In the child, inside the sandbox, on the main thread.
    pub work: fn(&core_layout::Layout),
}

#[expect(
    clippy::disallowed_methods,
    reason = "the probe child's markers are this module's own environment"
)]
fn marker(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// The layout of a probe rooted at `dir`: every per-user location beneath
/// it, a Wayland display beneath its runtime directory, and the platform's
/// system locations as they are.
#[must_use]
pub fn layout(dir: &Path) -> core_layout::Layout {
    core_layout::Layout::new(core_layout::Environment {
        config_home: Some(dir.join("config")),
        cache_home: Some(dir.join("cache")),
        data_home: Some(dir.join("data")),
        home: Some(dir.join("home")),
        runtime_dir: Some(dir.join("runtime")),
        wayland_display: Some(WAYLAND_DISPLAY.into()),
        notify_socket: Some(dir.join("notify").into_os_string()),
        ..core_layout::Environment::default()
    })
}

/// The `main` of a probe target. In a child, run the probe it names and
/// exit. Otherwise prove each probe whose name contains one of the
/// arguments that are not flags (every probe when there is none): its
/// child completes with every call, and without each call it proves is
/// refused that call. Failure when any probe does not hold. With `--trace`,
/// every run is printed: its status and each refused call with its trace.
///
/// # Panics
///
/// In a child, when the probe it names is not in `probes` or the sandbox
/// cannot be applied; in the parent, when a run's directory cannot be
/// created or its child cannot be started or reaped.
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
    /// Why the parent could not watch the child's filter.
    unwatched: Option<String>,
}

impl Run {
    /// Whether the watched child completed its work with nothing refused.
    fn completed(&self) -> bool {
        self.unwatched.is_none() && self.refused.is_empty() && self.status.code() == Some(COMPLETED)
    }

    /// Whether the watched child was stopped by its filter refusing `call`,
    /// and nothing else.
    fn refused_only(&self, call: &str) -> bool {
        self.unwatched.is_none()
            && !self.refused.is_empty()
            && self.refused.iter().all(|refused| refused.call == call)
    }
}

impl std::fmt::Display for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.status)?;
        if !self.refused.is_empty() {
            let refused: Vec<String> = self.refused.iter().map(ToString::to_string).collect();
            write!(f, "; refused {}", refused.join(", "))?;
        }
        if let Some(why) = &self.unwatched {
            write!(f, "; filter unwatched: {why}")?;
        }
        Ok(())
    }
}

impl Probe {
    /// The child: confine this process as a daemon does, with the
    /// runtime's and [`Probe::capabilities`]' calls less the one a removal
    /// run leaves out, run [`Probe::work`], and exit [`COMPLETED`].
    fn child(&self) -> ! {
        let dir = marker(DIR).expect("a probe child names its directory");
        let layout = layout(Path::new(&dir));
        // A parent gone before this is told by its closed start pipe.
        platform_linux::sandbox::end_with_parent().expect("the probe child ends with its parent");
        core_types::init_secure_memory();
        let mut allowed = allowed_calls(self.capabilities);
        if let Some(without) = marker(WITHOUT) {
            allowed.remove(without.to_string_lossy().as_ref());
        }
        let posture = apply_capabilities(
            &layout,
            &[],
            "sandbox-probe",
            self.capabilities,
            allowed,
            Violation::Notify,
        )
        .expect("the probe's sandbox applies");
        // The parent writes one byte once it holds the filter's listener.
        std::io::stdin()
            .read_exact(&mut [0u8])
            .expect("the parent starts the work");
        POSTURE
            .set(posture)
            .expect("a probe child confines itself once");
        (self.work)(&layout);
        std::process::exit(COMPLETED);
    }

    /// One run with every call, which must complete with nothing refused,
    /// then one without each call [`Probe::proves`] proves, which must be
    /// refused that call and nothing else. `traced`: each run is printed.
    /// Only a run that is shown (a failure, or every run when `traced`) has
    /// its traces symbolized, which takes seconds on a debug binary.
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
                 refused them alone:\n  {}",
                self.proves,
                failures.join("\n  ")
            ))
        }
    }

    /// One child run in a fresh directory, without `without`, its filter
    /// watched by this process.
    fn run(&self, without: Option<&str>) -> Run {
        let dir = tempfile::tempdir().expect("probe directory");
        let guard = (self.prepare)(dir.path());
        let probe_layout = layout(dir.path());
        let exe = std::env::current_exe().expect("probe binary");
        let mut command = Command::new(&exe);
        command
            .env(PROBE, self.name)
            .env(DIR, dir.path())
            .env("NOTIFY_SOCKET", dir.path().join("notify"))
            .env("XDG_RUNTIME_DIR", dir.path().join("runtime"))
            .stdin(Stdio::piped());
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
        let mut start = child.stdin.take().expect("the child's piped input");
        let proc_root = probe_layout
            .proc_root()
            .expect("the probe platform has a process filesystem")
            .to_path_buf();
        let (watcher, unwatched) = match Supervisor::attach(child.id(), &proc_root) {
            Ok(Some(supervisor)) => {
                let watcher = std::thread::spawn(move || supervisor.watch(&proc_root));
                // A failed write is a child already gone: the watcher killed
                // it at a refused call (its read of this byte among them),
                // and the run is told by that refusal and its status.
                start.write_all(&[1]).ok();
                (Some(watcher), None)
            }
            Ok(None) => (
                None,
                Some("the child exited before loading its filter".to_owned()),
            ),
            Err(e) => {
                // A refused call would wait for a response no one sends.
                child.kill().expect("end the unwatched probe child");
                (None, Some(e.to_string()))
            }
        };
        drop(start);
        let status = child.wait().expect("reap the probe child");
        let (refused, unwatched) = match watcher.map(|w| w.join().expect("the watcher ends")) {
            Some(Ok(refused)) => (refused, unwatched),
            Some(Err(e)) => (Vec::new(), Some(e.to_string())),
            None => (Vec::new(), unwatched),
        };
        drop(guard);
        Run {
            status,
            refused,
            unwatched,
        }
    }
}
