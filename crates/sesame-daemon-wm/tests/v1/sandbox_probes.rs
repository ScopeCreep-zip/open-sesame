//! The MRU stack's capability probe (`harness = false`): its work runs on
//! the main thread of a child confined as a daemon is
//! (`sesame_daemon::v1::sandbox::probe`).

/// Run the probes.
pub fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        linux::main()
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::ExitCode::SUCCESS
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use sesame_daemon::v1::sandbox::probe::{self, Probe, Proves};
    use sesame_types::v1::DaemonCapability;

    pub(super) fn main() -> std::process::ExitCode {
        probe::main(&[Probe {
            name: "mru_stack",
            capabilities: &[DaemonCapability::Cache, DaemonCapability::MruStack],
            proves: Proves::Capability(DaemonCapability::MruStack),
            prepare: |dir| {
                std::fs::create_dir_all(probe::layout(dir).cache_dir().expect("cache dir"))
                    .expect("cache directory");
                Box::new(())
            },
            work: mru_stack,
        }])
    }

    /// The stack promoted twice, read back, and pruned, through the window
    /// manager's store; the store logs and degrades on an I/O failure, so
    /// the read-back is what fails the probe when the sandbox refuses a
    /// path.
    fn mru_stack(layout: &sesame_layout::v1::Layout) {
        let store = sesame_daemon_wm::v1::mru::MruStore::from_layout(layout).expect("mru path");
        store.save("win-a");
        store.save("win-b");
        let state = store.load();
        assert_eq!(state.current(), Some("win-b"));
        assert_eq!(state.previous(), Some("win-a"));
        let live: std::collections::HashSet<String> = ["win-b".to_owned()].into();
        store.prune(&live);
        assert_eq!(store.load().stack, ["win-b"]);
    }
}
