use std::collections::BTreeSet;
use std::path::PathBuf;

use super::*;
use crate::v1::Build;
use sesame_platform_linux::v1::sandbox::native_syscall;

fn paths(rules: &[LandlockRule]) -> Vec<PathBuf> {
    rules.iter().map(|r| r.path.clone()).collect()
}

fn every_table() -> Vec<(String, &'static [Call])> {
    std::iter::once(("runtime".to_owned(), runtime_calls()))
        .chain(
            DaemonCapability::ALL
                .iter()
                .map(|capability| (format!("{capability:?}"), capability.calls())),
        )
        .collect()
}

// -- The tables ---------------------------------------------------------------

/// `DaemonCapability::ALL` names every capability once.
#[test]
fn every_capability_is_listed() {
    let listed: BTreeSet<DaemonCapability> = DaemonCapability::ALL.iter().copied().collect();
    assert_eq!(listed.len(), DaemonCapability::ALL.len(), "ALL repeats one");
    for capability in DaemonCapability::ALL {
        // An exhaustive match: a new capability fails to build until it is
        // in ALL as well.
        match capability {
            DaemonCapability::BusClient
            | DaemonCapability::BusServer
            | DaemonCapability::ConfigRead
            | DaemonCapability::ConfigWrite
            | DaemonCapability::Notify
            | DaemonCapability::SshAgent
            | DaemonCapability::SystemBus
            | DaemonCapability::Wayland
            | DaemonCapability::SelectionReceive
            | DaemonCapability::Overlay
            | DaemonCapability::Cache
            | DaemonCapability::MruStack
            | DaemonCapability::Sqlite
            | DaemonCapability::PrivateDirs
            | DaemonCapability::AtomicFiles
            | DaemonCapability::AuditLog
            | DaemonCapability::Custody => {}
        }
    }
}

/// Every call custody states it makes is allowed where a directory is in
/// custody: a filter that kills on violation ends the daemon at the first
/// one it lacks.
#[test]
fn the_custody_capability_allows_what_custody_states_it_calls() {
    let allowed = allowed_calls(&[DaemonCapability::Custody]);
    for call in sesame_platform_unix::v1::custody::SYSCALLS {
        if native_syscall(call).is_ok() {
            assert!(allowed.contains(call), "Custody lacks {call}");
        }
    }
}

/// Custody is declared by the daemons that keep a directory in it: the
/// profile daemon (the audit log) and the secrets daemon (a vault's
/// enrollment, the record of profile transitions).
#[test]
fn custody_is_declared_by_the_daemons_that_keep_a_directory_in_it() {
    for daemon in Daemon::ALL {
        let keeps = declared(daemon)
            .is_some_and(|declared| declared.always.contains(&DaemonCapability::Custody));
        assert_eq!(
            keeps,
            matches!(daemon, Daemon::Profile | Daemon::Secrets),
            "{daemon}"
        );
    }
}

/// The helper's socket and the journal's, each only where it exists: the
/// audit log's files are the configuration directory's, which this
/// capability does not grant.
#[test]
fn the_audit_log_capability_grants_the_helpers_and_the_journals_sockets_where_they_exist() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    assert!(
        DaemonCapability::AuditLog
            .rules(&layout, Daemon::Profile)
            .unwrap()
            .is_empty()
    );
    let socket = layout.storage_helper_socket().unwrap().to_path_buf();
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    std::fs::write(&socket, b"").unwrap();
    let rules = DaemonCapability::AuditLog
        .rules(&layout, Daemon::Profile)
        .unwrap();
    assert_eq!(paths(&rules), [socket.as_path()]);
    assert!(matches!(rules[0].access, FsAccess::ReadWriteFile));
    let journal = layout.journal_socket().unwrap().to_path_buf();
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, b"").unwrap();
    let rules = DaemonCapability::AuditLog
        .rules(&layout, Daemon::Profile)
        .unwrap();
    assert_eq!(paths(&rules), [socket, journal]);
    assert!(matches!(rules[1].access, FsAccess::ReadWriteFile));
}

/// The profile daemon alone keeps the audit log.
#[test]
fn only_the_profile_daemon_declares_the_audit_log() {
    for daemon in sesame_types::v1::Daemon::ALL {
        let keeps = declared(daemon)
            .is_some_and(|declared| declared.always.contains(&DaemonCapability::AuditLog));
        assert_eq!(
            keeps,
            daemon == sesame_types::v1::Daemon::Profile,
            "{daemon}"
        );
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
    use sesame_platform_linux::v1::sandbox::START_GATE;
    /// An architecture's name, runtime table, and capability tables.
    type Table = (
        &'static str,
        &'static [Call],
        fn(DaemonCapability) -> &'static [Call],
    );
    let tables: [Table; 2] = [
        ("x86_64", x86_64::RUNTIME, x86_64::calls),
        ("aarch64", aarch64::RUNTIME, aarch64::calls),
    ];
    for (arch, runtime, calls) in tables {
        for call in runtime.iter().chain(
            DaemonCapability::ALL
                .iter()
                .flat_map(|capability| calls(*capability)),
        ) {
            assert_ne!(call.name, START_GATE, "{arch} lists the start gate");
        }
    }
}

#[test]
fn allowlists_are_the_runtime_and_the_capabilities_once_each() {
    let allowed = allowed_calls(&[
        DaemonCapability::Sqlite,
        DaemonCapability::Sqlite,
        DaemonCapability::Cache,
    ]);
    let mut expected: Vec<&str> = runtime_calls()
        .iter()
        .chain(DaemonCapability::Sqlite.calls())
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
        &sesame_config::v1::Config::default(),
        sesame_types::v1::Daemon::Snippets,
        Build::Headless,
    )
    .unwrap_err()
    .to_string();
    let name = sesame_types::v1::Daemon::Snippets.name();
    assert!(err.contains(&format!("{name} has 2 threads")), "{err}");
}

/// Every daemon but the launcher declares its sandbox; only the profile
/// daemon's grows with the desktop build and a Wayland session.
#[test]
fn every_sandboxed_daemon_declares_its_capabilities() {
    for daemon in sesame_types::v1::Daemon::ALL {
        match (daemon, declared(daemon)) {
            (sesame_types::v1::Daemon::Launcher, None) => {}
            (sesame_types::v1::Daemon::Launcher, Some(_)) => {
                panic!("the launcher declares a sandbox; it runs under its unit only")
            }
            (_, None) => panic!("{daemon} declares no sandbox"),
            (sesame_types::v1::Daemon::Profile, Some(declared)) => {
                let headless = declared.capabilities(Build::Headless, true);
                let desktop = declared.capabilities(Build::Desktop, false);
                let session = declared.capabilities(Build::Desktop, true);
                assert!(!headless.contains(&DaemonCapability::SystemBus));
                assert!(desktop.contains(&DaemonCapability::SystemBus));
                assert!(!desktop.contains(&DaemonCapability::Wayland));
                assert!(session.contains(&DaemonCapability::Wayland));
            }
            (_, Some(declared)) => {
                assert_eq!(declared.desktop, [], "{daemon}");
                assert_eq!(declared.wayland_session, [], "{daemon}");
                assert_ne!(declared.always, [], "{daemon}");
            }
        }
    }
}

/// The directories a session of the bus's transport reads under that exist
/// on this host, as the transport states them.
fn session_read_paths() -> Vec<PathBuf> {
    sesame_bus::v1::confinement::reads()
        .iter()
        .map(PathBuf::from)
        .filter(|directory| directory.exists())
        .collect()
}

#[test]
fn bus_client_rules_come_from_the_layout_and_the_transports_statement() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let mut expected = vec![
        layout.principal_keys_dir(Daemon::Snippets.name()).unwrap(),
        layout.bus_endpoint_file().unwrap(),
        layout.bus_socket().unwrap(),
    ];
    expected.extend(session_read_paths());
    let rules = DaemonCapability::BusClient
        .rules(&layout, Daemon::Snippets)
        .unwrap();
    assert_eq!(paths(&rules), expected);
    assert!(matches!(rules[0].access, FsAccess::ReadOnly));
    assert!(matches!(rules[2].access, FsAccess::ReadWriteFile));
}

// SECURITY INVARIANT: a confined daemon is granted its own key directory
// and nothing that holds another principal's key: not the directory of
// every principal's, not the user's, not another daemon's. It cannot read
// a key to dial as anyone else.
#[test]
fn a_bus_client_is_granted_its_own_key_directory_and_no_other_principals() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    for daemon in Daemon::ALL {
        let granted = paths(&DaemonCapability::BusClient.rules(&layout, daemon).unwrap());
        let own = layout.principal_keys_dir(daemon.name()).unwrap();
        assert!(granted.contains(&own), "{daemon}");
        let others = Daemon::ALL
            .into_iter()
            .filter(|other| *other != daemon)
            .map(Daemon::name)
            .chain(["user"]);
        for other in others {
            let theirs = layout.principal_keys_dir(other).unwrap();
            assert!(
                !granted.iter().any(|grant| theirs.starts_with(grant)),
                "{daemon} is granted {other}'s key directory"
            );
        }
        assert!(
            !granted.contains(&layout.keys_dir().unwrap())
                && !granted.contains(&layout.runtime_dir().unwrap()),
            "{daemon} is granted a directory above its own"
        );
    }
}

#[test]
fn bus_server_rules_are_the_runtime_directory_and_the_transports_statement() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let mut expected = vec![layout.runtime_dir().unwrap()];
    expected.extend(session_read_paths());
    let rules = DaemonCapability::BusServer
        .rules(&layout, Daemon::Profile)
        .unwrap();
    assert_eq!(paths(&rules), expected);
    assert!(matches!(rules[0].access, FsAccess::ReadWrite));
}

/// Every call the bus's transport states a session makes that is a system
/// call of this architecture is allowed by the capability of the end that
/// makes it; the form this architecture has of a call it lacks is the
/// table's own to list.
#[test]
fn the_bus_capabilities_allow_what_the_transport_states_a_session_calls() {
    use sesame_bus::v1::confinement::{dialler_calls, hub_calls};
    for (capability, stated) in [
        (DaemonCapability::BusClient, dialler_calls()),
        (DaemonCapability::BusServer, hub_calls()),
    ] {
        let allowed = allowed_calls(&[capability]);
        for call in stated {
            if native_syscall(call).is_ok() {
                assert!(allowed.contains(call), "{capability:?} lacks {call}");
            }
        }
    }
}

/// A process in session with the bus may run, on its `io_uring` rings, what
/// the bus's transport states and nothing else; a process of no session,
/// nothing. Every declared daemon holds a session.
#[test]
fn io_uring_is_the_transports_for_a_session_and_nothing_otherwise() {
    use sesame_bus::v1::confinement::{
        io_uring_flags, io_uring_operations, io_uring_registrations,
    };
    let transports = IoUringAllowance {
        operations: io_uring_operations(),
        registrations: io_uring_registrations(),
        flags: io_uring_flags(),
    };
    for session in [DaemonCapability::BusClient, DaemonCapability::BusServer] {
        assert_eq!(
            io_uring_allowance(&[DaemonCapability::ConfigRead, session]),
            transports
        );
    }
    assert_eq!(
        io_uring_allowance(&[DaemonCapability::ConfigRead, DaemonCapability::Sqlite]),
        IoUringAllowance::NONE
    );
    for daemon in Daemon::ALL {
        let Some(declared) = declared(daemon) else {
            continue;
        };
        for build in [Build::Headless, Build::Desktop] {
            assert_eq!(
                io_uring_allowance(&declared.capabilities(build, true)),
                transports,
                "{daemon}"
            );
        }
    }
}

/// The compositor socket alone: libwayland-client is loaded before the
/// sandbox (`sesame_platform_linux::v1::sandbox::apply_sandbox`), so no library
/// directory is granted.
#[test]
fn wayland_rules_grant_the_socket_alone() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let rules = DaemonCapability::Wayland
        .rules(&layout, Daemon::Snippets)
        .unwrap();
    assert_eq!(paths(&rules), [layout.wayland_socket().unwrap()]);
    assert!(matches!(rules[0].access, FsAccess::ReadWriteFile));
}

#[test]
fn overlay_rules_come_from_the_layout() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    assert_eq!(
        paths(
            &DaemonCapability::Overlay
                .rules(&layout, Daemon::Snippets)
                .unwrap()
        ),
        [
            layout.cosmic_config_dir().unwrap(),
            layout.user_data_base().unwrap().to_path_buf(),
            layout.fontconfig_dir().unwrap().to_path_buf(),
            layout.proc_root().unwrap().to_path_buf(),
            layout.system_share_dir().unwrap().to_path_buf(),
        ]
    );
}

/// No daemon is granted the input device nodes or their metadata, in any
/// build or session: no configuration claims an input device, so the
/// keystrokes typed anywhere, the vault password into the overlay's unlock
/// prompt among them, reach no daemon but the one the compositor focuses.
#[test]
fn no_daemon_is_granted_an_input_device() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    layout.bootstrap().unwrap();
    let devices = layout.input_device_dir().unwrap().to_path_buf();
    for daemon in Daemon::ALL {
        let Some(declared) = declared(daemon) else {
            continue;
        };
        for build in [Build::Headless, Build::Desktop] {
            for wayland_session in [false, true] {
                for capability in declared.capabilities(build, wayland_session) {
                    for granted in paths(&capability.rules(&layout, daemon).unwrap()) {
                        assert!(
                            !granted.starts_with(&devices)
                                && !layout.input_sysfs_dirs().contains(&granted),
                            "{daemon} is granted {} by {capability:?}",
                            granted.display()
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn config_rules_grant_the_config_dir() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    layout.bootstrap().unwrap();
    let rules = DaemonCapability::ConfigRead
        .rules(&layout, Daemon::Snippets)
        .unwrap();
    let mut expected = vec![layout.config_dir().unwrap()];
    expected.extend(layout.config_read_roots().unwrap());
    assert_eq!(paths(&rules), expected);
    assert!(matches!(rules[0].access, FsAccess::ReadOnly));
    let write = DaemonCapability::ConfigWrite
        .rules(&layout, Daemon::Snippets)
        .unwrap();
    assert_eq!(paths(&write), expected);
    assert!(matches!(write[0].access, FsAccess::ReadWrite));
}

#[test]
fn replacing_config_symlink_targets_never_changes_declared_authority() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    layout.bootstrap().unwrap();
    let before = paths(
        &DaemonCapability::ConfigRead
            .rules(&layout, Daemon::Snippets)
            .unwrap(),
    );
    let link = layout.config_file().unwrap();
    for generation in ["generation-one", "generation-two"] {
        let target_dir = root.path().join(generation);
        std::fs::create_dir(&target_dir).unwrap();
        let target = target_dir.join("config.toml");
        std::fs::write(&target, "[profiles.work]\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let granted = paths(
            &DaemonCapability::ConfigRead
                .rules(&layout, Daemon::Snippets)
                .unwrap(),
        );
        assert_eq!(granted, before);
        assert!(!granted.contains(&target_dir));
        assert!(!granted.contains(&target));
        std::fs::remove_file(&link).unwrap();
    }
    assert_eq!(
        paths(
            &DaemonCapability::ConfigRead
                .rules(&layout, Daemon::Snippets)
                .unwrap()
        ),
        before
    );
}

#[test]
fn notify_rule_only_for_existing_filesystem_sockets() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("notify");
    let with = |value: &std::ffi::OsStr| {
        DaemonCapability::Notify
            .rules(
                &Layout::new(sesame_layout::v1::Environment {
                    notify_socket: Some(value.to_owned()),
                    ..sesame_layout::v1::Environment::default()
                }),
                Daemon::Snippets,
            )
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
    let layout = Layout::new(sesame_layout::v1::Environment {
        home: Some(home.clone()),
        ..sesame_layout::v1::Environment::default()
    });
    let granted = paths(
        &DaemonCapability::SshAgent
            .rules(&layout, Daemon::Snippets)
            .unwrap(),
    );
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
