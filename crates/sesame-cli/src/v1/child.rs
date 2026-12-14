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
use std::process::{Command, ExitCode, ExitStatus};

use anyhow::Context;
use sesame_types::v1::{exit_status_of, exit_status_of_spawn_failure};

use super::ipc::SecretEnv;

/// A secret's bytes as an environment value, byte-exact. Unix environment
/// values are arbitrary bytes; elsewhere they must be Unicode, and a
/// non-UTF-8 secret is an error rather than a lossy replacement.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature for every platform; conversion fails off Unix"
)]
fn secret_env_value<'v>(_name: &str, value: &'v [u8]) -> anyhow::Result<&'v OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Ok(OsStr::from_bytes(value))
}

#[cfg(not(unix))]
fn secret_env_value<'v>(name: &str, value: &'v [u8]) -> anyhow::Result<&'v OsStr> {
    std::str::from_utf8(value).map(OsStr::new).map_err(|_| {
        anyhow::anyhow!(
            "secret {name} is not valid UTF-8 and cannot be an environment value on this platform"
        )
    })
}

/// Run `command` with `secrets` added to its environment, wait for it
/// through interrupts, and end with its status by the runner's
/// convention. The secret values are zeroized once the program has
/// started.
///
/// # Errors
///
/// A value that cannot be an environment value on this platform, and a
/// started program that cannot be waited for. A program that does not
/// start is not an error: it is reported on stderr and is the status the
/// convention gives it.
pub(crate) async fn run_with_secrets(
    mut command: Command,
    secrets: SecretEnv,
) -> anyhow::Result<ExitCode> {
    for (name, value) in &secrets {
        command.env(name, secret_env_value(name, value)?);
    }
    let program = command.get_program().to_string_lossy().into_owned();
    let spawned = tokio::process::Command::from(command).spawn();
    drop(secrets);
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            eprintln!("sesame: {program}: {error}");
            return Ok(ExitCode::from(exit_status_of_spawn_failure(&error)));
        }
    };
    let status = wait_through_interrupts(&mut child)
        .await
        .with_context(|| format!("failed to wait for {program}"))?;
    Ok(ExitCode::from(exit_status_of(status)))
}

/// The program's status once it ends. An interrupt meanwhile is
/// listened for, so it does not end this process; the program receives
/// its own.
async fn wait_through_interrupts(child: &mut tokio::process::Child) -> std::io::Result<ExitStatus> {
    loop {
        tokio::select! {
            status = child.wait() => return status,
            interrupted = tokio::signal::ctrl_c() => interrupted?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn secret_env_value_is_byte_exact() {
        use std::os::unix::ffi::OsStrExt;
        let bytes = [0x66, 0xFF, 0x00, 0xC3, 0x28];
        assert_eq!(secret_env_value("K", &bytes).unwrap().as_bytes(), &bytes);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_utf8_secrets_reach_the_child_unchanged() {
        let secrets: SecretEnv = vec![(
            "SESAME_TEST_VALUE".into(),
            zeroize::Zeroizing::new(vec![b'a', 0xFF, b'b']),
        )];
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "test \"$(printf '%s' \"$SESAME_TEST_VALUE\" | od -An -tx1 | tr -d ' ')\" = 61ff62",
        ]);
        assert_eq!(
            run_with_secrets(command, secrets).await.unwrap(),
            ExitCode::SUCCESS
        );
    }

    /// A program that is not found and one that cannot be invoked end the
    /// runner with their convention's statuses, not with an error; a
    /// program's own status and a signal pass through.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_runner_ends_with_the_programs_status_by_its_convention() {
        let run = |program: &str, args: &[&str]| {
            let mut command = Command::new(program);
            command.args(args);
            run_with_secrets(command, SecretEnv::new())
        };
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
