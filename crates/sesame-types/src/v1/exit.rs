//! The exit status of a process that runs another program and ends with
//! it: the convention of the shell (POSIX `sh`, "Exit Status for
//! Commands") and of coreutils' `timeout` and `env`
//! (`uutils/coreutils/src/uu/timeout/src/status.rs:40-49`). A caller tells
//! the runner's own outcome from the program's by the value alone.

/// The runner's own deadline passed and the program was stopped.
pub const EXIT_TIMED_OUT: u8 = 124;

/// The runner failed before the program ran.
pub const EXIT_RUNNER_FAILED: u8 = 125;

/// The program was found and could not be invoked.
pub const EXIT_CANNOT_INVOKE: u8 = 126;

/// The program was not found.
pub const EXIT_NOT_FOUND: u8 = 127;

/// The status a runner ends with for its program's `status`: 128 + N when
/// signal N ended it, else its exit code.
#[must_use]
pub fn exit_status_of(status: std::process::ExitStatus) -> u8 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            // Signal numbers are 1..=64 on Linux and 1..=31 on the BSDs,
            // so 128 + N fits a byte.
            return u8::try_from(128 + signal).unwrap_or(u8::MAX);
        }
    }
    // A status without a code comes only from a signal, handled above;
    // Unix exit codes are 0..=255 (`WEXITSTATUS`).
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(EXIT_RUNNER_FAILED)
}

/// The status a runner ends with when its program did not start:
/// [`EXIT_NOT_FOUND`] for a program that does not exist, else
/// [`EXIT_CANNOT_INVOKE`].
#[must_use]
pub fn exit_status_of_spawn_failure(error: &std::io::Error) -> u8 {
    if error.kind() == std::io::ErrorKind::NotFound {
        EXIT_NOT_FOUND
    } else {
        EXIT_CANNOT_INVOKE
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    use super::*;

    #[test]
    fn a_signal_is_128_plus_its_number_and_an_exit_its_code() {
        assert_eq!(exit_status_of(ExitStatus::from_raw(9)), 128 + 9);
        assert_eq!(exit_status_of(ExitStatus::from_raw(3 << 8)), 3);
        assert_eq!(exit_status_of(ExitStatus::from_raw(0)), 0);
    }

    #[test]
    fn a_program_not_found_is_127_and_one_that_cannot_run_126() {
        let missing = std::process::Command::new("/nonexistent/sesame-test-program")
            .status()
            .unwrap_err();
        assert_eq!(exit_status_of_spawn_failure(&missing), EXIT_NOT_FOUND);
        let not_executable = std::process::Command::new("/").status().unwrap_err();
        assert_eq!(
            exit_status_of_spawn_failure(&not_executable),
            EXIT_CANNOT_INVOKE
        );
    }
}
