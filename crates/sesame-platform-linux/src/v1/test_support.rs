//! What this crate's tests share.

use std::os::fd::OwnedFd;
use std::time::Duration;

/// How long a test waits for the last write end of a pipe to close.
const LAST_CLOSE: Duration = Duration::from_secs(10);

/// A read of `read`'s pipe once its last write end is closed: `Ok(0)`, or
/// `EAGAIN` when one is still open after [`LAST_CLOSE`]. This crate's
/// tests start processes; a fork copies every open descriptor into the
/// child, where it stays until the child execs (each is close-on-exec), so
/// another test's child can hold a write end for a moment. The read end's
/// hangup is waited for (`POLLHUP` once no writer is open, `fs/pipe.c`
/// `pipe_poll`) and the pipe read then, never read at once.
pub(crate) fn read_after_last_close(read: &OwnedFd) -> rustix::io::Result<usize> {
    let wait = rustix::event::Timespec {
        tv_sec: i64::try_from(LAST_CLOSE.as_secs()).expect("the wait fits a timespec"),
        tv_nsec: 0,
    };
    let mut fds = [rustix::event::PollFd::new(
        read,
        rustix::event::PollFlags::IN,
    )];
    loop {
        match rustix::event::poll(&mut fds, Some(&wait)) {
            Err(rustix::io::Errno::INTR) => {}
            Ok(_) => return rustix::io::read(read, &mut [0_u8; 1]),
            Err(errno) => return Err(errno),
        }
    }
}
