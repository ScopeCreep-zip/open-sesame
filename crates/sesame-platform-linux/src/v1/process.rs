//! A process's tie to the process that started it.

use std::fmt;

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

#[cfg(test)]
mod tests {
    use super::*;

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
