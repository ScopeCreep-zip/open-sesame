//! The MRU stack's capability probe (`harness = false`): its work runs on
//! the main thread of a child confined as a daemon is
//! (`core_daemon::sandbox::probe`).

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use core_daemon::sandbox::Capability;
    use core_daemon::sandbox::probe::{self, Probe, Proves};

    probe::main(&[Probe {
        name: "mru_stack",
        capabilities: &[Capability::Cache, Capability::MruStack],
        proves: Proves::Capability(Capability::MruStack),
        prepare: |dir| {
            std::fs::create_dir_all(probe::layout(dir).cache_dir().expect("cache dir"))
                .expect("cache directory");
            Box::new(())
        },
        work: mru_stack,
    }])
}

#[cfg(not(target_os = "linux"))]
fn main() {}

/// The stack promoted twice, read back, and pruned, through daemon-wm's
/// store; the store logs and degrades on an I/O failure, so the read-back
/// is what fails the probe when the sandbox refuses a path.
#[cfg(target_os = "linux")]
fn mru_stack(layout: &core_layout::Layout) {
    let store = daemon_wm::mru::MruStore::from_layout(layout).expect("mru path");
    store.save("win-a");
    store.save("win-b");
    let state = store.load();
    assert_eq!(state.current(), Some("win-b"));
    assert_eq!(state.previous(), Some("win-a"));
    let live: std::collections::HashSet<String> = ["win-b".to_owned()].into();
    store.prune(&live);
    assert_eq!(store.load().stack, ["win-b"]);
}
