//! Process replacement and the lifetime of a child relative to its parent.

use sesame_platform_unix::v1::execution::{Environment, ExecutionError, Strings};
use std::fmt;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use rustix::io::Errno;
use rustix::process::{Pid, Signal, getppid, set_parent_process_death_signal};

/// Why a process is not tied to end with its parent.
#[derive(Debug, Clone, Copy)]
pub enum ParentDeathError {
    /// `PR_SET_PDEATHSIG` failed.
    Signal(Errno),
    /// The parent ended before the signal was set: the process has
    /// another parent now (a subreaper, or init), or none visible.
    ParentGone { expected: Pid, now: Option<Pid> },
}

impl fmt::Display for ParentDeathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signal(errno) => write!(f, "PR_SET_PDEATHSIG: {errno}"),
            Self::ParentGone {
                expected,
                now: Some(now),
            } => {
                write!(f, "the parent {expected} is gone (the parent is now {now})")
            }
            Self::ParentGone {
                expected,
                now: None,
            } => {
                write!(f, "the parent {expected} is gone (no parent is visible)")
            }
        }
    }
}

impl std::error::Error for ParentDeathError {}

impl From<ParentDeathError> for std::io::Error {
    /// The error as the OS reports it, built without allocating: a parent
    /// that is gone is `ESRCH`.
    fn from(error: ParentDeathError) -> Self {
        match error {
            ParentDeathError::Signal(errno) => errno.into(),
            ParentDeathError::ParentGone { .. } => Errno::SRCH.into(),
        }
    }
}

/// Have this process receive `signal` when the thread that started it
/// ends (`PR_SET_PDEATHSIG`), and confirm that its parent is still
/// `parent`: a parent that ended before the signal was set is seen as
/// another parent.
///
/// Two system calls and no allocation, so it may run in a child between
/// `fork` and `exec` (`std::os::unix::process::CommandExt::pre_exec`).
///
/// # Errors
///
/// [`ParentDeathError`]: the signal cannot be set, or the parent is no
/// longer `parent`.
pub fn end_with_parent(parent: Pid, signal: Signal) -> Result<(), ParentDeathError> {
    set_parent_process_death_signal(Some(signal)).map_err(ParentDeathError::Signal)?;
    let now = getppid();
    if now == Some(parent) {
        Ok(())
    } else {
        Err(ParentDeathError::ParentGone {
            expected: parent,
            now,
        })
    }
}

/// Fully owned kernel arguments. The input document can be wiped before
/// any process state changes.
pub struct Replacement {
    executable: PathBuf,
    argv: Strings,
    envp: Environment,
    directory: Option<Strings>,
}

impl Replacement {
    /// # Errors
    /// Refuses unresolved paths, empty argument lists, embedded NUL and allocation failure.
    pub fn prepare(
        executable: PathBuf,
        arguments: &[impl AsRef<std::ffi::OsStr>],
        envp: Environment,
        directory: Option<&Path>,
    ) -> Result<Self, ExecutionError> {
        // A bare name would make libc search the helper's own PATH.
        if !executable.is_absolute() {
            return Err(ExecutionError::Invalid);
        }
        Ok(Self {
            executable,
            argv: Strings::arguments(arguments)?,
            envp,
            directory: directory
                .map(|path| Strings::arguments(&[path]))
                .transpose()?,
        })
    }

    /// Replace a dedicated helper, retaining its PID. On failure the caller
    /// must exit: the working directory, standard input and SIGPIPE may change.
    ///
    /// # Errors
    /// Process setup or execution failed. Only the resolved executable
    /// survives for the caller's diagnostic.
    pub fn execute(self) -> Result<std::convert::Infallible, (PathBuf, ExecutionError)> {
        let Self {
            executable,
            argv,
            envp,
            directory,
        } = self;
        Self::replace(&executable, &argv, &envp, directory).map_err(|error| (executable, error))
    }

    #[expect(
        unsafe_code,
        reason = "restore SIGPIPE and pass guarded, null-terminated tables to libc"
    )]
    fn replace(
        executable: &Path,
        argv: &Strings,
        envp: &Environment,
        directory: Option<Strings>,
    ) -> Result<std::convert::Infallible, ExecutionError> {
        let path = Strings::arguments(&[executable])?;
        if let Some(directory) = directory {
            // SAFETY: prepare constructs a single NUL-terminated entry and
            // the owning table lives until chdir returns.
            if unsafe { libc::chdir(*directory.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        let null = std::fs::File::open("/dev/null")?;
        if null.as_raw_fd() == libc::STDIN_FILENO {
            // dup2(0, 0) would leave the open-time close-on-exec flag set.
            rustix::io::fcntl_setfd(&null, rustix::io::FdFlags::empty())
                .map_err(io::Error::from)?;
        } else {
            rustix::stdio::dup2_stdin(&null).map_err(io::Error::from)?;
        }
        // SAFETY: SIG_DFL is a valid disposition and installs no Rust callback.
        if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error().into());
        }
        // As with CommandExt::exec, inherit the calling thread's signal mask.
        // libc owns executable-text handling, including GNU's ENOEXEC case.
        // SAFETY: both tables end in null. Every string borrows unchanged,
        // NUL-terminated storage owned by argv, envp or the single-entry
        // path table until libc returns or replaces the address space.
        unsafe { libc::execvpe(*path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        Err(io::Error::last_os_error().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_requires_a_resolved_path() {
        let error = Replacement::prepare(
            PathBuf::from("sh"),
            &["sh"],
            Environment::prepare(|_| true, std::iter::empty(), std::iter::empty()).unwrap(),
            None,
        )
        .err()
        .expect("unresolved executable");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "identify the isolated exec test child"
    )]
    #[expect(
        unsafe_code,
        reason = "exercise closed stdin and a blocked signal in the child only"
    )]
    fn replacement_keeps_null_stdin_and_the_inherited_mask() {
        const CHILD: &str = "SESAME_TEST_REPLACE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "v1::process::tests::replacement_keeps_null_stdin_and_the_inherited_mask",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            let mask = text
                .lines()
                .find_map(|line| line.strip_prefix("SigBlk:"))
                .unwrap();
            let blocked = u64::from_str_radix(mask.trim(), 16).unwrap();
            assert_ne!(blocked & (1 << (libc::SIGUSR1 - 1)), 0);
            return;
        }
        // SAFETY: only this child replaces its image. The initialized signal
        // set remains live through pthread_sigmask. No stdin borrow is held.
        unsafe {
            let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
            assert_eq!(libc::sigemptyset(mask.as_mut_ptr()), 0);
            assert_eq!(libc::sigaddset(mask.as_mut_ptr(), libc::SIGUSR1), 0);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, mask.as_ptr(), std::ptr::null_mut()),
                0
            );
            assert_eq!(libc::close(libc::STDIN_FILENO), 0);
        }
        let (_, error) = Replacement::prepare(
            PathBuf::from("/bin/sh"),
            &[
                "sh",
                "-c",
                "test /proc/self/fd/0 -ef /dev/null || exit 1\n\
                 while read -r key value; do\n\
                     if test \"$key\" = SigBlk:; then echo; echo \"$key $value\"; exit 0; fi\n\
                 done < /proc/$$/status\nexit 2",
            ],
            Environment::prepare(|_| true, std::iter::empty(), std::iter::empty()).unwrap(),
            None,
        )
        .unwrap()
        .execute()
        .unwrap_err();
        panic!("replacement failed: {error}");
    }

    /// The tie holds to the parent this process has, is refused for any
    /// other, and the refusal reads as `ESRCH`. The death signal is unset
    /// again before the test returns.
    #[test]
    fn a_process_ends_with_its_own_parent_and_no_other() {
        let parent = getppid().expect("a test process has a parent");
        end_with_parent(parent, Signal::TERM).unwrap();
        let other = Pid::from_raw(parent.as_raw_pid().wrapping_add(1).max(2)).unwrap();
        let refused = end_with_parent(other, Signal::TERM).unwrap_err();
        assert!(
            matches!(refused, ParentDeathError::ParentGone { expected, now: Some(now) } if expected == other && now == parent)
        );
        assert_eq!(
            std::io::Error::from(refused).raw_os_error(),
            Some(Errno::SRCH.raw_os_error())
        );
        set_parent_process_death_signal(None).unwrap();
    }
}
