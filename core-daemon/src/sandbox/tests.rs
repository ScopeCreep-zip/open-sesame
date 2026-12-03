use std::collections::BTreeSet;
use std::path::PathBuf;

use super::*;
use crate::Build;
use platform_linux::sandbox::native_syscall;

fn paths(rules: &[LandlockRule]) -> Vec<PathBuf> {
    rules.iter().map(|r| r.path.clone()).collect()
}

fn every_table() -> Vec<(String, &'static [Call])> {
    std::iter::once(("runtime".to_owned(), runtime_calls()))
        .chain(
            Capability::ALL
                .iter()
                .map(|capability| (format!("{capability:?}"), capability.calls())),
        )
        .collect()
}

// -- The tables ---------------------------------------------------------------

/// `Capability::ALL` names every capability once.
#[test]
fn every_capability_is_listed() {
    let listed: BTreeSet<Capability> = Capability::ALL.iter().copied().collect();
    assert_eq!(listed.len(), Capability::ALL.len(), "ALL repeats one");
    for capability in Capability::ALL {
        // An exhaustive match: a new capability fails to build until it is
        // in ALL as well.
        match capability {
            Capability::BusClient
            | Capability::BusServer
            | Capability::ConfigRead
            | Capability::ConfigWrite
            | Capability::Notify
            | Capability::SshAgent
            | Capability::SystemBus
            | Capability::Wayland
            | Capability::SelectionReceive
            | Capability::Overlay
            | Capability::Cache
            | Capability::MruStack
            | Capability::Sqlite
            | Capability::PrivateDirs
            | Capability::AtomicFiles
            | Capability::Evdev => {}
        }
    }
}

/// Every entry of this architecture's table is a system call of it: a name
/// the architecture lacks would add no rule.
#[test]
fn every_entry_is_a_system_call_of_this_architecture() {
    for (table, calls) in every_table() {
        for call in calls {
            if let Err(e) = native_syscall(call.name) {
                panic!("{table}: {e}");
            }
        }
    }
}

/// Each table lists a call once, and no capability repeats a runtime call.
#[test]
fn each_call_is_listed_once() {
    let runtime: BTreeSet<&str> = runtime_calls().iter().map(|c| c.name).collect();
    for (table, calls) in every_table() {
        let names: BTreeSet<&str> = calls.iter().map(|c| c.name).collect();
        assert_eq!(names.len(), calls.len(), "{table} repeats a call");
        if table != "runtime" {
            let repeated: Vec<&&str> = names.intersection(&runtime).collect();
            assert!(
                repeated.is_empty(),
                "{table} repeats runtime calls {repeated:?}"
            );
        }
    }
}

/// Every entry no probe proves names the code path that makes it.
#[test]
fn every_unprobed_entry_names_its_code_path() {
    for (table, calls) in every_table() {
        for call in calls {
            if let Need::Path(why) = call.need {
                assert!(
                    !why.trim().is_empty(),
                    "{table}: {} names no path",
                    call.name
                );
            }
        }
    }
}

/// The probes' start gate is refused by every allowlist on every
/// architecture, so a probe child's first call after its filter always
/// reaches the parent.
#[test]
fn the_start_gate_is_in_no_table() {
    use platform_linux::sandbox::START_GATE;
    /// An architecture's name, runtime table, and capability tables.
    type Table = (
        &'static str,
        &'static [Call],
        fn(Capability) -> &'static [Call],
    );
    let tables: [Table; 2] = [
        ("x86_64", x86_64::RUNTIME, x86_64::calls),
        ("aarch64", aarch64::RUNTIME, aarch64::calls),
    ];
    for (arch, runtime, calls) in tables {
        for call in runtime.iter().chain(
            Capability::ALL
                .iter()
                .flat_map(|capability| calls(*capability)),
        ) {
            assert_ne!(call.name, START_GATE, "{arch} lists the start gate");
        }
    }
}

#[test]
fn allowlists_are_the_runtime_and_the_capabilities_once_each() {
    let allowed = allowed_calls(&[Capability::Sqlite, Capability::Sqlite, Capability::Cache]);
    let mut expected: Vec<&str> = runtime_calls()
        .iter()
        .chain(Capability::Sqlite.calls())
        .map(|c| c.name)
        .collect();
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(allowed.into_iter().collect::<Vec<_>>(), expected);
}

// -- The grants ---------------------------------------------------------------

#[test]
fn threads_are_counted_from_the_layouts_process_filesystem() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let tasks = layout.proc_root().unwrap().join("self/task");
    std::fs::create_dir_all(tasks.join("100")).unwrap();
    assert_eq!(thread_count(&layout).unwrap(), 1);
    std::fs::create_dir(tasks.join("101")).unwrap();
    assert_eq!(thread_count(&layout).unwrap(), 2);
}

#[test]
fn a_second_thread_refuses_the_sandbox_before_applying_it() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let tasks = layout.proc_root().unwrap().join("self/task");
    std::fs::create_dir_all(tasks.join("100")).unwrap();
    std::fs::create_dir(tasks.join("101")).unwrap();
    let err = apply(
        &layout,
        &core_config::Config::default(),
        core_types::Daemon::Snippets,
        Build::Headless,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("daemon-snippets has 2 threads"), "{err}");
}

/// Every daemon but daemon-launcher declares its sandbox; only
/// daemon-profile's grows with the desktop build and a Wayland session.
#[test]
fn every_sandboxed_daemon_declares_its_capabilities() {
    for daemon in core_types::Daemon::ALL {
        match (daemon, declared(daemon)) {
            (core_types::Daemon::Launcher, None) => {}
            (core_types::Daemon::Launcher, Some(_)) => panic!("daemon-launcher is unsandboxed"),
            (_, None) => panic!("{daemon} declares no sandbox"),
            (core_types::Daemon::Profile, Some(declared)) => {
                let headless = declared.capabilities(Build::Headless, true);
                let desktop = declared.capabilities(Build::Desktop, false);
                let session = declared.capabilities(Build::Desktop, true);
                assert!(!headless.contains(&Capability::SystemBus));
                assert!(desktop.contains(&Capability::SystemBus));
                assert!(!desktop.contains(&Capability::Wayland));
                assert!(session.contains(&Capability::Wayland));
            }
            (_, Some(declared)) => {
                assert!(declared.desktop.is_empty() && declared.wayland_session.is_empty());
                assert!(!declared.always.is_empty());
            }
        }
    }
}

#[test]
fn bus_client_rules_come_from_the_layout() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    assert_eq!(
        paths(&Capability::BusClient.rules(&layout).unwrap()),
        [
            layout.keys_dir().unwrap(),
            layout.bus_endpoint_file().unwrap(),
            layout.bus_socket().unwrap(),
        ]
    );
}

/// The compositor socket alone: libwayland-client is loaded before the
/// sandbox (`platform_linux::sandbox::apply_sandbox`), so no library
/// directory is granted.
#[test]
fn wayland_rules_grant_the_socket_alone() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let rules = Capability::Wayland.rules(&layout).unwrap();
    assert_eq!(paths(&rules), [layout.wayland_socket().unwrap()]);
    assert!(matches!(rules[0].access, FsAccess::ReadWriteFile));
}

#[test]
fn overlay_and_evdev_rules_come_from_the_layout() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    assert_eq!(
        paths(&Capability::Overlay.rules(&layout).unwrap()),
        [
            layout.cosmic_config_dir().unwrap(),
            layout.user_data_base().unwrap().to_path_buf(),
            layout.fontconfig_dir().unwrap().to_path_buf(),
            layout.proc_root().unwrap().to_path_buf(),
            layout.system_share_dir().unwrap().to_path_buf(),
        ]
    );
    let evdev = Capability::Evdev.rules(&layout).unwrap();
    let mut expected = vec![layout.input_device_dir().unwrap().to_path_buf()];
    expected.extend(layout.input_sysfs_dirs().iter().cloned());
    assert_eq!(paths(&evdev), expected);
    assert!(matches!(evdev[0].access, FsAccess::ReadDevice));
}

#[test]
fn config_rules_grant_the_config_dir() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    layout.bootstrap().unwrap();
    let rules = Capability::ConfigRead.rules(&layout).unwrap();
    let mut expected = vec![layout.config_dir().unwrap()];
    expected.extend(layout.config_read_roots().unwrap());
    assert_eq!(paths(&rules), expected);
    assert!(matches!(rules[0].access, FsAccess::ReadOnly));
    let write = Capability::ConfigWrite.rules(&layout).unwrap();
    assert_eq!(paths(&write), expected);
    assert!(matches!(write[0].access, FsAccess::ReadWrite));
}

#[test]
fn replacing_config_symlink_targets_never_changes_declared_authority() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    layout.bootstrap().unwrap();
    let before = paths(&Capability::ConfigRead.rules(&layout).unwrap());
    let link = layout.config_file().unwrap();
    for generation in ["generation-one", "generation-two"] {
        let target_dir = root.path().join(generation);
        std::fs::create_dir(&target_dir).unwrap();
        let target = target_dir.join("config.toml");
        std::fs::write(&target, "[profiles.work]\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let granted = paths(&Capability::ConfigRead.rules(&layout).unwrap());
        assert_eq!(granted, before);
        assert!(!granted.contains(&target_dir));
        assert!(!granted.contains(&target));
        std::fs::remove_file(&link).unwrap();
    }
    assert_eq!(
        paths(&Capability::ConfigRead.rules(&layout).unwrap()),
        before
    );
}

#[test]
fn notify_rule_only_for_existing_filesystem_sockets() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("notify");
    let with = |value: &std::ffi::OsStr| {
        Capability::Notify
            .rules(&Layout::new(core_layout::Environment {
                notify_socket: Some(value.to_owned()),
                ..core_layout::Environment::default()
            }))
            .unwrap()
    };
    assert!(with(std::ffi::OsStr::new("@/abstract")).is_empty());
    assert!(with(socket.as_os_str()).is_empty());
    std::fs::write(&socket, b"").unwrap();
    assert_eq!(paths(&with(socket.as_os_str())), vec![socket]);
}

#[test]
fn ssh_agent_rules_grant_both_ends_of_a_link() {
    let root = tempfile::tempdir().unwrap();
    let target_dir = root.path().join("ssh-session");
    std::fs::create_dir(&target_dir).unwrap();
    let target = target_dir.join("agent.1");
    std::fs::write(&target, b"").unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    let link = home.join(".ssh/agent.sock");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let layout = Layout::new(core_layout::Environment {
        home: Some(home.clone()),
        ..core_layout::Environment::default()
    });
    let granted = paths(&Capability::SshAgent.rules(&layout).unwrap());
    let target = std::fs::canonicalize(&target).unwrap();
    for expected in [
        home.join(".ssh"),
        link,
        target.clone(),
        target.parent().unwrap().to_path_buf(),
    ] {
        assert!(
            granted.contains(&expected),
            "{expected:?} not in {granted:?}"
        );
    }
}
