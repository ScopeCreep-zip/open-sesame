//! The keeper of leases: one thread polls every pending lease's hold (for
//! `POLLIN`, the hangup of its last writer), every attached lease's
//! `cgroup.events` (for `POLLPRI`, `fs/kernfs/file.c:855-865`), and a wake
//! pipe. A wake-up is a reason to look, never the decision (logind
//! `session_may_gc`): each woken watch is read, a hold no writer keeps
//! open goes to [`LeaseCustody::hold_ended`] and an empty scope to
//! [`LeaseCustody::membership_ended`], each of which decides again under
//! custody's lock (systemd-homed `home_dispatch_pipe_eof`). A watch that
//! cannot be read stays watched: an unknown state is never an ended one.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};

use rustix::event::{PollFd, PollFlags};
use sesame_platform_unix::v1::custody::held;

use super::{LeaseCustody, LeaseCustodyError, Watch, Watched};

#[derive(Debug, thiserror::Error)]
pub enum KeeperError {
    #[error("lease custody: {0}")]
    Custody(#[from] LeaseCustodyError),
    #[error("the keeper's wake pipe: {0}")]
    Wake(#[source] std::io::Error),
    #[error("starting the keeper: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("the keeper has stopped")]
    Stopped,
}

/// Issues leases through custody and watches their holds.
pub struct Keeper {
    custody: Arc<LeaseCustody>,
    register: Mutex<Sender<Watch>>,
    wake: OwnedFd,
}

impl Keeper {
    /// Reopen what custody's leases are watched by (`LeaseCustody::watches`,
    /// scopes under `cgroupfs`), then watch them and every watch given
    /// later on a thread of its own.
    ///
    /// # Errors
    /// The watches cannot be reopened, or the thread cannot start.
    pub fn start(
        custody: Arc<LeaseCustody>,
        cgroupfs: BorrowedFd<'_>,
    ) -> Result<Arc<Self>, KeeperError> {
        let watches = custody.watches(cgroupfs)?;
        let (wake_read, wake) = rustix::pipe::pipe_with(
            rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC,
        )
        .map_err(|errno| KeeperError::Wake(errno.into()))?;
        let (register, registered) = mpsc::channel();
        let watching = Arc::clone(&custody);
        std::thread::Builder::new()
            .name("lease-keeper".to_owned())
            .spawn(move || watch(&watching, watches, &registered, &wake_read))
            .map_err(KeeperError::Spawn)?;
        Ok(Arc::new(Self {
            custody,
            register: Mutex::new(register),
            wake,
        }))
    }

    #[must_use]
    pub fn custody(&self) -> &LeaseCustody {
        &self.custody
    }

    /// Watch `watch` from now on.
    ///
    /// # Errors
    /// The keeper's thread has stopped, or its wake pipe failed.
    pub fn keep(&self, watch: Watch) -> Result<(), KeeperError> {
        self.register
            .lock()
            .map_err(|_| KeeperError::Stopped)?
            .send(watch)
            .map_err(|_| KeeperError::Stopped)?;
        match rustix::io::write(&self.wake, &[1]) {
            // A full wake pipe has wake-ups pending already.
            Ok(_) | Err(rustix::io::Errno::AGAIN) => Ok(()),
            Err(errno) => Err(KeeperError::Wake(errno.into())),
        }
    }
}

/// The keeper's thread: returns when the keeper is dropped or `poll`
/// fails, which is logged; holds are then kept until the helper restarts
/// and reopens them.
fn watch(
    custody: &LeaseCustody,
    mut watches: Vec<Watch>,
    registered: &Receiver<Watch>,
    wake: &OwnedFd,
) {
    loop {
        let ready = {
            let mut descriptors = Vec::with_capacity(watches.len() + 1);
            descriptors.push(PollFd::new(wake, PollFlags::IN));
            descriptors.extend(watches.iter().map(|watch| match &watch.watched {
                Watched::Hold(hold) => PollFd::from_borrowed_fd(hold.as_fd(), PollFlags::IN),
                Watched::Scope(events) => PollFd::from_borrowed_fd(events.as_fd(), PollFlags::PRI),
            }));
            match rustix::event::poll(&mut descriptors, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(errno) => {
                    tracing::error!(%errno, "lease keeper cannot poll its holds; they are kept until restart");
                    return;
                }
            }
            descriptors
                .iter()
                .skip(1)
                .map(|descriptor| !descriptor.revents().is_empty())
                .collect::<Vec<_>>()
        };
        drain(wake);
        let mut index = 0;
        watches.retain(|watch| {
            let woken = ready.get(index).copied().unwrap_or(false);
            index += 1;
            !woken || keeps(custody, watch)
        });
        loop {
            match registered.try_recv() {
                Ok(watch) => watches.push(watch),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
    }
}

/// Whether `watch` is still watched after a wake-up: read it, and when
/// what holds the lease has ended hand the lease to custody.
fn keeps(custody: &LeaseCustody, watch: &Watch) -> bool {
    type Unreadable = Box<dyn std::error::Error + Send + Sync>;
    let lease = watch.lease;
    let (holding, what): (Result<bool, Unreadable>, &str) = match &watch.watched {
        Watched::Hold(hold) => (held(hold).map_err(Unreadable::from), "hold"),
        Watched::Scope(events) => (events.populated().map_err(Unreadable::from), "scope"),
    };
    match holding {
        Ok(true) => true,
        Ok(false) => {
            let ended = match &watch.watched {
                Watched::Hold(_) => custody.hold_ended(lease),
                Watched::Scope(_) => custody.membership_ended(lease),
            };
            match ended {
                Ok(status) => {
                    tracing::info!(lease = %lease.lease_id, what, state = ?status.state, "lease holder ended");
                }
                Err(error) => {
                    tracing::error!(lease = %lease.lease_id, what, %error, "lease holder ended; custody did not record it");
                }
            }
            false
        }
        Err(error) => {
            tracing::error!(lease = %lease.lease_id, what, %error, "lease watch unreadable; still watched");
            true
        }
    }
}

fn drain(wake: &OwnedFd) {
    let mut bytes = [0_u8; 64];
    while matches!(rustix::io::read(wake, &mut bytes), Ok(read) if read > 0) {}
}
