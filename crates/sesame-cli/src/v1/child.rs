//! Running a program with secrets in its environment: what `sesame env`
//! and `sesame workspace shell` share.
//!
//! The command line is the program's runner and ends with it, by the
//! runner's convention (`sesame_types::v1::{EXIT_NOT_FOUND,
//! EXIT_CANNOT_INVOKE, exit_status_of}`): a program that is not found is
//! 127, one that cannot be invoked 126, one a signal ended 128 + N, else
//! the program's own status. While the program runs, an interrupt from
//! the terminal is the program's: the terminal sends it to the whole
//! foreground process group, the program receives it, and the runner
//! keeps waiting and ends with the program's status (systemd
//! `src/login/inhibit.c`, the runner of a command under a hold, ignores
//! `SIGINT` while it waits).

use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::Path;
use std::process::{Child, ExitCode, ExitStatus};

use anyhow::Context;
use sesame_platform_unix::v1::execution::ChildExit;
use sesame_types::v1::{exit_status_of, exit_status_of_spawn_failure};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::signal::unix::{Signal, SignalKind, signal};

use super::ipc::SecretEnv;

fn spawn<'a>(
    program: &OsStr,
    args: &[impl AsRef<OsStr>],
    directory: Option<&Path>,
    changes: impl Iterator<Item = (&'a OsStr, &'a OsStr)>,
    secrets: &SecretEnv,
) -> std::io::Result<Child> {
    sesame_platform_unix::v1::execution::prepare(
        program,
        args,
        directory,
        changes.map(|(name, value)| (name, Some(value))),
        secrets.entries(),
    )
    .map_err(|error| {
        tracing::error!(class = ?error.kind(), "child preparation failed");
        std::io::Error::from(error.kind())
    })?
    .spawn()
}

/// Run `program` with `secrets` added to its environment, wait for it
/// through interrupts, and end with its status by the runner's
/// convention. Drop the guarded inputs immediately after the spawn attempt.
/// Unix passes the guarded environment directly to execve. The executed
/// program owns its environment from that point onward.
///
/// # Errors
///
/// A value that cannot be an environment value on this platform, and a
/// started program that cannot be waited for. A program that does not
/// start is not an error: it is reported on stderr and is the status the
/// convention gives it.
pub(crate) async fn run_with_secrets<'a>(
    program: &OsStr,
    args: &[impl AsRef<OsStr>],
    directory: Option<&Path>,
    changes: impl Iterator<Item = (&'a OsStr, &'a OsStr)>,
    secrets: SecretEnv,
) -> anyhow::Result<ExitCode> {
    // Install the handler before the child can receive its first interrupt.
    let interrupts = signal(SignalKind::interrupt()).context("failed to register interrupts")?;
    let spawned = spawn(program, args, directory, changes, &secrets);
    drop(secrets);
    let program = program.to_string_lossy();
    let child = match spawned {
        Ok(child) => child,
        Err(error) => {
            eprintln!("sesame: {program}: {error}");
            return Ok(ExitCode::from(exit_status_of_spawn_failure(&error)));
        }
    };
    let status = wait_through_interrupts(child, interrupts)
        .await
        .with_context(|| format!("failed to wait for {program}"))?;
    Ok(ExitCode::from(exit_status_of(status)))
}

/// The program's status once it ends. An interrupt meanwhile is
/// listened for, so it does not end this process; the program receives
/// its own.
async fn wait_through_interrupts(
    child: Child,
    mut interrupts: Signal,
) -> std::io::Result<ExitStatus> {
    let exit = match ChildExit::watch(child)? {
        ControlFlow::Break(status) => return Ok(status),
        ControlFlow::Continue(exit) => exit,
    };
    // SAFETY: ChildExit owns its private pidfd or kqueue for the whole
    // registration. try_reap never replaces or closes that descriptor.
    #[expect(
        unsafe_code,
        reason = "register the owned child exit descriptor with Tokio"
    )]
    let mut readiness = unsafe { AsyncFd::register_with_interest(exit, Interest::READABLE)? };
    loop {
        tokio::select! {
            ready = readiness.readable_mut() => {
                let mut guard = ready?;
                if let Some(status) = guard.get_inner_mut().try_reap()? {
                    return Ok(status);
                }
                guard.clear_ready();
            }
            interrupt = interrupts.recv() => {
                if interrupt.is_none() {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
            }
        }
    }
}

/// A probe owns its producer and can discard all output on failure.
/// Interactive commands above retain their independent signal policy.
pub(super) struct Probe {
    child: tokio::process::Child,
    name: &'static str,
}

impl Probe {
    pub(super) fn start(
        command: &mut tokio::process::Command,
        name: &'static str,
    ) -> std::io::Result<Self> {
        use std::process::Stdio;
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self { child, name })
    }

    /// Require both complete input and successful exit by the same deadline.
    pub(super) async fn collect<T>(
        &mut self,
        deadline: tokio::time::Instant,
        read: impl AsyncFnOnce(tokio::process::ChildStdout) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        struct Pending<'a>(&'a mut tokio::process::Child);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                if self.0.id().is_some() {
                    let _ = self.0.start_kill();
                }
            }
        }
        let pending = Pending(&mut self.child);
        let name = self.name;
        let result = tokio::time::timeout_at(deadline, async {
            let pipe = pending.0.stdout.take().context("missing probe output")?;
            let output = read(pipe).await?;
            let status = pending.0.wait().await.context("cannot reap probe")?;
            anyhow::ensure!(status.success(), "{name} failed ({status})");
            Ok(output)
        })
        .await
        .with_context(|| format!("{name} timed out"))
        .and_then(std::convert::identity);
        if result.is_err()
            && pending.0.id().is_some()
            && let Err(error) = pending.0.kill().await
        {
            tracing::warn!(name, errno = error.raw_os_error(), "probe cleanup failed");
        }
        result
    }

    #[cfg(test)]
    pub(super) fn reaped(&mut self) -> ExitStatus {
        assert_eq!(self.child.id(), None);
        self.child.try_wait().unwrap().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_a_probe_stops_the_producer_even_if_the_handle_survives() {
        let mut probe =
            Probe::start(tokio::process::Command::new("sleep").arg("60"), "sleep").unwrap();
        let budget = std::time::Duration::from_secs(5);
        let (started, ready) = tokio::sync::oneshot::channel();
        tokio::select! {
            result = probe.collect(tokio::time::Instant::now() + budget, async move |_pipe| {
                started.send(()).unwrap();
                std::future::pending::<anyhow::Result<()>>().await
            }) => panic!("probe returned before cancellation: {result:?}"),
            signal = ready => signal.unwrap(),
        }
        let status = tokio::time::timeout(budget, probe.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(!status.success());
        assert_eq!(probe.reaped(), status);
    }

    async fn run(program: &str, args: &[&str]) -> anyhow::Result<ExitCode> {
        run_with_secrets(
            OsStr::new(program),
            args,
            None,
            std::iter::empty(),
            SecretEnv::default(),
        )
        .await
    }

    #[tokio::test]
    async fn an_interrupt_is_the_programs_and_the_runner_keeps_waiting() {
        use rustix::process::{Signal, getpid, kill_process};
        let mut result = std::pin::pin!(run("sh", &["-c", "sleep 0.2; exit 5"]));
        tokio::select! {
            biased;
            early = &mut result => panic!("child ended before interrupt: {early:?}"),
            () = tokio::task::yield_now() => {}
        }
        kill_process(getpid(), Signal::INT).unwrap();
        assert_eq!(result.await.unwrap(), ExitCode::from(5));
    }

    #[test]
    fn waiting_uses_no_blocking_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (release, occupied) = std::sync::mpsc::channel();
            let (started, ready) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                occupied.recv()
            });
            ready.await.unwrap();
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                run("sh", &["-c", "sleep 0.1; exit 7"]),
            )
            .await;
            release.send(()).unwrap();
            worker.await.unwrap().unwrap();
            assert_eq!(result.unwrap().unwrap(), ExitCode::from(7));
        });
    }

    #[test]
    fn an_invalid_later_value_prevents_execution() {
        let directory = tempfile::tempdir().unwrap();
        let mut secrets = SecretEnv::default();
        secrets.retain_first("A".into(), b"private").unwrap();
        secrets
            .retain_first("B".into(), b"private\0suffix")
            .unwrap();
        let failure = spawn(
            OsStr::new("sh"),
            &["-c", "touch started"],
            Some(directory.path()),
            std::iter::empty(),
            &secrets,
        )
        .unwrap_err();
        assert_eq!(failure.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!format!("{failure:?}").contains("private"));
        assert!(!directory.path().join("started").exists());
    }

    #[tokio::test]
    async fn non_utf8_secrets_reach_the_child_unchanged() {
        let mut secrets = SecretEnv::default();
        secrets
            .retain_first("TEST_VALUE".into(), b"a\xffb")
            .unwrap();
        secrets.retain_first("TEST_VALUE".into(), b"later").unwrap();
        let args = [
            "-c",
            "test \"$(printf '%s' \"$TEST_VALUE\" | od -An -tx1 | tr -d ' ')\" = 61ff62",
        ];
        assert_eq!(
            run_with_secrets(OsStr::new("sh"), &args, None, std::iter::empty(), secrets)
                .await
                .unwrap(),
            ExitCode::SUCCESS
        );
    }

    /// A program that is not found and one that cannot be invoked end the
    /// runner with their convention's statuses, not with an error; a
    /// program's own status and a signal pass through.
    #[tokio::test]
    async fn the_runner_ends_with_the_programs_status_by_its_convention() {
        assert_eq!(
            run("sh", &["-c", "exit 0", "bad\0arg"]).await.unwrap(),
            ExitCode::from(sesame_types::v1::EXIT_CANNOT_INVOKE)
        );
        assert_eq!(
            run("/nonexistent/sesame-test-program", &[]).await.unwrap(),
            ExitCode::from(sesame_types::v1::EXIT_NOT_FOUND)
        );
        assert_eq!(
            run("/", &[]).await.unwrap(),
            ExitCode::from(sesame_types::v1::EXIT_CANNOT_INVOKE)
        );
        assert_eq!(
            run("sh", &["-c", "exit 3"]).await.unwrap(),
            ExitCode::from(3)
        );
        assert_eq!(
            run("sh", &["-c", "kill -TERM $$"]).await.unwrap(),
            ExitCode::from(128 + 15)
        );
    }
}
