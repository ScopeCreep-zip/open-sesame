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
//! Landlock, then seccomp), runs the work, and exits
//! [`COMPLETED`]. A call the filter refuses kills it (`SIGSYS`).

use std::any::Any;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus};
use std::sync::OnceLock;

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
/// system locations (library directories, deployment root) as they are.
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
/// child completes with every call, and is killed without each call it
/// proves. Failure when any probe does not hold.
///
/// # Panics
///
/// In a child, when the probe it names is not in `probes` or the sandbox
/// cannot be applied; in the parent, when a run's directory cannot be
/// created or its child cannot be started.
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
    let mut failed = 0usize;
    for probe in &selected {
        match probe.prove() {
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

impl Probe {
    /// The child: confine this process as a daemon does, with the
    /// runtime's and [`Probe::capabilities`]' calls less the one a removal
    /// run leaves out, run [`Probe::work`], and exit [`COMPLETED`].
    fn child(&self) -> ! {
        let dir = marker(DIR).expect("a probe child names its directory");
        let layout = layout(Path::new(&dir));
        core_types::init_secure_memory();
        let mut allowed = allowed_calls(self.capabilities);
        if let Some(without) = marker(WITHOUT) {
            allowed.remove(without.to_string_lossy().as_ref());
        }
        let posture = apply_capabilities(&layout, &[], "sandbox-probe", self.capabilities, allowed)
            .expect("the probe's sandbox applies");
        POSTURE
            .set(posture)
            .expect("a probe child confines itself once");
        (self.work)(&layout);
        std::process::exit(COMPLETED);
    }

    /// One run with every call, which must complete, then one without each
    /// call [`Probe::proves`] proves, which must not.
    fn prove(&self) -> Result<(), String> {
        let full = self.run(None);
        if full.code() != Some(COMPLETED) {
            return Err(format!(
                "the probe does not complete under the runtime's and {:?}'s calls: {full}",
                self.capabilities
            ));
        }
        let complete_without: Vec<&str> = self
            .proves
            .calls()
            .into_iter()
            .filter(|call| self.run(Some(call)).code() == Some(COMPLETED))
            .collect();
        if complete_without.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{complete_without:?} listed for {:?} as proven by this probe, but it \
                 completes without each",
                self.proves
            ))
        }
    }

    /// One child run in a fresh directory, without `without`.
    fn run(&self, without: Option<&str>) -> ExitStatus {
        let dir = tempfile::tempdir().expect("probe directory");
        let guard = (self.prepare)(dir.path());
        let probe_layout = layout(dir.path());
        let mut child = Command::new(std::env::current_exe().expect("probe binary"));
        child
            .env(PROBE, self.name)
            .env(DIR, dir.path())
            .env("NOTIFY_SOCKET", dir.path().join("notify"))
            .env("XDG_RUNTIME_DIR", dir.path().join("runtime"));
        if let Ok(socket) = probe_layout.wayland_socket() {
            child.env("WAYLAND_DISPLAY", socket);
        }
        if let Some(without) = without {
            child.env(WITHOUT, without);
        }
        let status = child.status().expect("run the probe child");
        drop(guard);
        status
    }
}
