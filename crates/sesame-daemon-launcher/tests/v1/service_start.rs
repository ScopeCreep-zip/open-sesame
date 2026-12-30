//! Starting applications through the session's own service manager, with
//! the built `sesame-daemon-launcher` binary as the helper: what a launch
//! does on a real desktop, observed from outside.
//!
//! Each test starts transient `app-sesame-sesame\x2dtest…` services on the
//! user's systemd manager. They need a session bus and a user manager
//! (systemd 250 or later), which a build sandbox does not have, so they are
//! ignored by default:
//!
//! ```text
//! cargo test -p sesame-daemon-launcher --test v1_service_start -- --ignored
//! ```

use dcbor::bounded::encoding::ByteSlice;
use sesame_daemon_launcher::v1::environment::{self, Variables};
use sesame_daemon_launcher::v1::spawn::{Start, Starter, Wrapper};
use sesame_types::v1::{
    LaunchDenial, LaunchFailure, LaunchFault, LaunchUnconfirmed, ReportFailure,
};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::Instant;

const ENTRY_ID: &str = "sesame-test";

/// How long a start that is expected to report may take.
const REPORTS_WITHIN: Duration = Duration::from_secs(15);

/// The session's starter, its services running `helper`.
async fn starter_running(helper: &Path) -> Starter {
    let session = sesame_platform_linux_bus::v1::dbus::Session::connect()
        .await
        .expect("a session bus is required");
    Starter::connect(
        &session,
        helper.to_str().unwrap().to_owned(),
        PathBuf::from("/proc"),
        std::sync::Arc::new(sesame_types::v1::exact::driver::Governance::start()),
    )
    .await
    .expect("a user service manager is required")
}

/// The session's starter, running the built binary as its helper.
async fn starter() -> Starter {
    starter_running(Path::new(env!("CARGO_BIN_EXE_sesame-daemon-launcher"))).await
}

/// A starter whose helper, in `dir`, writes its process id to the returned
/// file and then never connects to the report socket.
async fn silent_starter(dir: &Path) -> (Starter, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let pid_file = dir.join("silent-pid");
    let helper = dir.join("silent-helper");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\necho $$ > {}\nexec sleep 300\n",
            pid_file.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    (starter_running(&helper).await, pid_file)
}

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|&arg| arg.to_owned()).collect()
}

fn variables<'a>(set: &[(&'a str, &'a str)]) -> Variables<'a> {
    let mut variables = Variables::default();
    for &(name, value) in set {
        variables.insert(name, ByteSlice(value.as_bytes())).unwrap();
    }
    variables
}

fn start<'a>(argv: &'a [String], set: &'a Variables<'a>, working_dir: &'a Path) -> Start<'a> {
    Start {
        entry_id: ENTRY_ID,
        description: "open-sesame service start test",
        desktop_file: "/dev/null",
        argv,
        set,
        working_dir: working_dir.to_str(),
        wrapper: None,
    }
}

fn soon() -> Instant {
    Instant::now() + REPORTS_WITHIN
}

/// The contents of `path` once the started program has written it.
async fn written(path: &Path) -> String {
    for _ in 0..100 {
        if let Ok(text) = std::fs::read_to_string(path)
            && text.ends_with('\n')
        {
            return text;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} was not written", path.display());
}

/// What the script below writes, one field per `|`: its process id, its
/// GIO process id, `API_TOKEN`, `XDG_ACTIVATION_TOKEN`, its working
/// directory, a variable only the test process has, its cgroup and the
/// presence of the X11 startup identifier.
const REPORT_SCRIPT: &str = "printf '%s|%s|%s|%s|%s|%s|%s|%s\\n' \"$$\" \
     \"$GIO_LAUNCHED_DESKTOP_FILE_PID\" \"$API_TOKEN\" \"xdg:${XDG_ACTIVATION_TOKEN+present}\" \
     \"$PWD\" \"${SESAME_TEST_ONLY_IN_TEST-absent}\" \"$(cat /proc/self/cgroup)\" \
     \"x11:${DESKTOP_STARTUP_ID+present}\" > out; sleep 2";

/// The fields [`REPORT_SCRIPT`] wrote in `dir`.
async fn report(dir: &Path) -> Vec<String> {
    written(&dir.join("out"))
        .await
        .trim_end()
        .split('|')
        .map(str::to_owned)
        .collect()
}

/// A program that executes is reported as the process the kernel named;
/// it runs as that process, in the working directory, with the launch's
/// variables, in its own unit of `app.slice`, without the launcher's
/// environment.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn an_executed_program_runs_as_the_reported_process() {
    let dir = tempfile::tempdir().unwrap();
    let argv = argv(&["sh", "-c", REPORT_SCRIPT]);
    let set = variables(&[("API_TOKEN", "secret value")]);
    let started = starter()
        .await
        .start(&start(&argv, &set, dir.path()), soon())
        .await
        .expect("the program executes");
    let unit = started.unit.as_str();
    assert!(
        unit.starts_with("app-sesame-sesame\\x2dtest@") && unit.ends_with(".service"),
        "{unit}"
    );
    assert_eq!(
        started.state,
        sesame_types::v1::ProcessState::Running,
        "{started:?}"
    );
    let fields = report(dir.path()).await;
    let pid = started
        .pid
        .expect("a process this session sees")
        .to_string();
    assert_eq!(fields[0], pid, "the reported process runs it");
    assert_eq!(fields[1], pid, "its GIO id is its own");
    assert!(fields[2] == "secret value", "application variable mismatch");
    assert_eq!(
        Path::new(&fields[4]).canonicalize().unwrap(),
        dir.path().canonicalize().unwrap()
    );
    assert_eq!(
        fields[5], "absent",
        "the test's environment is not the unit's"
    );
    assert!(
        fields[6].contains("/app.slice/") && fields[6].contains(unit),
        "{}",
        fields[6]
    );
}

/// A program that exits at once still executed: its start is a success,
/// not a failure, whether or not the process was still seen running.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_program_that_exits_at_once_is_started() {
    let dir = tempfile::tempdir().unwrap();
    let argv = argv(&["true"]);
    let set = variables(&[]);
    let starter = starter().await;
    for _ in 0..5 {
        let outcome = starter.start(&start(&argv, &set, dir.path()), soon()).await;
        assert!(outcome.is_ok(), "{outcome:?}");
    }
}

/// A wrapper runs the application as its command: the application, not
/// the wrapper, is the reported process, with the launch's variables; the
/// wrapper has its own and not the application's.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_wrapped_program_is_the_reported_process() {
    let dir = tempfile::tempdir().unwrap();
    let argv = argv(&["sh", "-c", REPORT_SCRIPT]);
    let mut profile = environment::ProfileEnv::default();
    for (name, value) in [
        ("API_TOKEN", "secret value"),
        ("XDG_ACTIVATION_TOKEN", "stale"),
    ] {
        profile
            .insert(name.into(), value.try_into().unwrap())
            .unwrap();
    }
    let gpu = [("DESKTOP_STARTUP_ID".into(), "stale".into())];
    let projected = environment::project(
        environment::Launch {
            activation_token: Some("token"),
            desktop_file: "/dev/null",
            gpu: &gpu,
            profile_env: &profile,
            sesame_profile: "work",
            sesame_app_id: ENTRY_ID,
            sesame_socket: "/run/bus.sock",
        },
        true,
    )
    .unwrap();
    let prefix = self::argv(&[
        "sh",
        "-c",
        "printf '%s|%s|%s\\n' \"${API_TOKEN-unset}\" \"$XDG_ACTIVATION_TOKEN\" \
         \"$DESKTOP_STARTUP_ID\" > wrapper; exec \"$@\"",
        "wrapper",
    ]);
    let mut wrapped = start(&argv, &projected.application, dir.path());
    wrapped.wrapper = Some(Wrapper {
        prefix: &prefix,
        set: &projected.wrapper,
    });
    let started = starter()
        .await
        .start(&wrapped, soon())
        .await
        .expect("the application executes inside the wrapper");
    assert!(
        written(&dir.path().join("wrapper")).await == "unset|token|token\n",
        "the wrapper has the activation token and none of the application's variables"
    );
    let fields = report(dir.path()).await;
    let pid = started
        .pid
        .expect("a process this session sees")
        .to_string();
    assert_eq!(fields[0], pid, "the application's process");
    assert_eq!(fields[1], pid);
    assert!(fields[2] == "secret value", "application variable mismatch");
    assert_eq!(fields[3], "xdg:", "the activation token was removed");
    assert_eq!(fields[7], "x11:", "the X11 startup identifier was removed");
}

/// A wrapper that hands the command to another service, as a
/// single-instance terminal hands it to its running instance: the
/// application is confirmed where it runs, outside the launch's unit, with
/// the launch's variables though the other service has none of them.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_program_run_elsewhere_by_its_wrapper_is_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let argv = argv(&["sh", "-c", REPORT_SCRIPT]);
    let set = variables(&[("API_TOKEN", "secret value")]);
    let prefix = self::argv(&["systemd-run", "--user", "--quiet", "--collect", "--"]);
    let wrapper_set = variables(&[]);
    let mut wrapped = start(&argv, &set, dir.path());
    wrapped.wrapper = Some(Wrapper {
        prefix: &prefix,
        set: &wrapper_set,
    });
    let started = starter()
        .await
        .start(&wrapped, soon())
        .await
        .expect("the application executes in the other service");
    let fields = report(dir.path()).await;
    let pid = started
        .pid
        .expect("a process this session sees")
        .to_string();
    assert_eq!(fields[0], pid);
    assert!(fields[2] == "secret value", "applied where it runs");
    assert_eq!(
        Path::new(&fields[4]).canonicalize().unwrap(),
        dir.path().canonicalize().unwrap(),
        "in the launch's working directory, not the other service's"
    );
    assert!(
        !fields[6].contains(started.unit.as_str()),
        "it runs outside the launch's unit: {}",
        fields[6]
    );
}

/// The program is found in the `PATH` the launch sets, not the one the
/// requester has.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn the_program_resolves_in_the_launchs_path() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("only-in-launch-path");
    std::fs::write(&tool, "#!/bin/sh\necho ran > out\n").unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let argv = argv(&["only-in-launch-path"]);
    let path = format!("{}:/usr/bin:/bin", dir.path().display());
    let set = variables(&[("PATH", &path)]);
    starter()
        .await
        .start(&start(&argv, &set, dir.path()), soon())
        .await
        .expect("the program is found in the launch's PATH");
    assert_eq!(written(&dir.path().join("out")).await, "ran\n");
}

/// The manager's own search path is what the starter reports: a launch
/// decides `TryExec` in it.
#[tokio::test]
#[ignore = "reads the session's service manager"]
async fn the_managers_search_path_is_read() {
    let path = starter().await.search_path().await;
    assert!(
        path.as_ref().is_some_and(|path| !path.is_empty()),
        "{path:?}"
    );
}

/// A program that is not installed is that denial: nothing ran.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_program_that_is_not_installed_is_denied() {
    let dir = tempfile::tempdir().unwrap();
    let argv = argv(&["sesame-test-absent-program"]);
    let set = variables(&[]);
    let failure = starter()
        .await
        .start(&start(&argv, &set, dir.path()), soon())
        .await
        .expect_err("nothing to execute");
    assert_eq!(
        failure,
        LaunchFailure::Denied(LaunchDenial::ProgramNotFound {
            program: "sesame-test-absent-program".into()
        })
    );
}

/// A file this user may execute that still does not execute (its
/// interpreter is missing) is a failure naming it.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_program_that_does_not_execute_is_a_failure() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("broken");
    std::fs::write(&script, "#!/nonexistent/interpreter\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let executable = script.to_str().unwrap();
    let argv = argv(&[executable, "private-argument"]);
    let set = variables(&[("API_TOKEN", "private-environment")]);
    let failure = starter()
        .await
        .start(&start(&argv, &set, dir.path()), soon())
        .await
        .expect_err("the interpreter is missing");
    assert_eq!(
        failure,
        LaunchFailure::Failed(LaunchFault::Execution {
            path: executable.into()
        })
    );
    assert_eq!(failure.to_string(), format!("{executable} did not execute"));
}

/// A working directory that does not exist is a failure, not a program
/// started somewhere else.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_missing_working_directory_is_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    let gone = dir.path().join("gone");
    let argv = argv(&["true"]);
    let set = variables(&[]);
    let failure = starter()
        .await
        .start(&start(&argv, &set, &gone), soon())
        .await
        .expect_err("the working directory is missing");
    assert!(matches!(failure, LaunchFailure::Failed(_)), "{failure:?}");
}

/// Whether the process `pid_file` names no longer exists, within a few
/// seconds of the file being written.
async fn gone(pid_file: &Path) -> bool {
    let pid = written(pid_file).await;
    let process = Path::new("/proc").join(pid.trim());
    for _ in 0..100 {
        if !process.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// A helper that runs and never reports ends the start at its deadline as
/// unconfirmed, and its unit is stopped and confirmed stopped: the process
/// it left is gone, and the program it was given never ran.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_start_without_a_report_is_stopped_at_its_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("program-ran");
    let (silent, pid_file) = silent_starter(dir.path()).await;
    let argv = argv(&["touch", marker.to_str().unwrap()]);
    let set = variables(&[]);
    let wait = Duration::from_secs(2);
    let before = Instant::now();
    let failure = silent
        .start(&start(&argv, &set, dir.path()), before + wait)
        .await
        .expect_err("nothing reports");
    assert!(before.elapsed() >= wait);
    assert!(
        matches!(
            &failure,
            LaunchFailure::Unconfirmed(LaunchUnconfirmed::Stopped {
                reason: ReportFailure::Deadline,
                ..
            })
        ),
        "{failure:?}"
    );
    assert!(gone(&pid_file).await, "the silent helper still runs");
    assert!(!marker.exists(), "the program never ran");
}

/// A start abandoned before its deadline (the daemon stopping) leaves its
/// unit to the starter, which stops it.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn an_abandoned_start_is_stopped_by_the_starter() {
    let dir = tempfile::tempdir().unwrap();
    let (silent, pid_file) = silent_starter(dir.path()).await;
    let argv = argv(&["true"]);
    let set = variables(&[]);
    let abandoned = tokio::time::timeout(
        Duration::from_secs(2),
        silent.start(&start(&argv, &set, dir.path()), soon()),
    )
    .await;
    assert!(abandoned.is_err(), "the start was still waiting");
    written(&pid_file).await;
    silent.stop_unconfirmed().await;
    assert!(
        gone(&pid_file).await,
        "the abandoned start's helper still runs"
    );
}

/// A wrapper that fails without running its command ends the start well
/// before its deadline, as unconfirmed, its unit confirmed stopped.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_failed_wrapper_does_not_wait_for_the_report_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let args = argv(&["true"]);
    let prefix = argv(&["sh", "-c", "exit 23", "wrapper"]);
    let set = variables(&[]);
    let mut request = start(&args, &set, dir.path());
    request.wrapper = Some(Wrapper {
        prefix: &prefix,
        set: &set,
    });
    let before = Instant::now();
    let failure = starter().await.start(&request, soon()).await.unwrap_err();
    assert!(before.elapsed() < Duration::from_secs(10), "{failure:?}");
    assert!(
        matches!(
            &failure,
            LaunchFailure::Unconfirmed(LaunchUnconfirmed::Stopped {
                reason: ReportFailure::Wrapper,
                ..
            })
        ),
        "{failure:?}"
    );
}

/// A program that is not installed, run inside a wrapper that keeps
/// running, is the same denial as without one, and the wrapper is stopped.
#[tokio::test]
#[ignore = "starts transient units on the session's service manager"]
async fn a_known_application_failure_stops_its_waiting_wrapper() {
    let dir = tempfile::tempdir().unwrap();
    let args = argv(&["sesame-test-absent-program"]);
    let prefix = argv(&[
        "sh",
        "-c",
        "echo $$ > wrapper-pid; \"$@\"; sleep 300",
        "wrapper",
    ]);
    let set = variables(&[]);
    let mut request = start(&args, &set, dir.path());
    request.wrapper = Some(Wrapper {
        prefix: &prefix,
        set: &set,
    });
    let failure = starter().await.start(&request, soon()).await.unwrap_err();
    assert_eq!(
        failure,
        LaunchFailure::Denied(LaunchDenial::ProgramNotFound {
            program: "sesame-test-absent-program".into()
        })
    );
    assert!(
        gone(&dir.path().join("wrapper-pid")).await,
        "the wrapper still runs"
    );
}
