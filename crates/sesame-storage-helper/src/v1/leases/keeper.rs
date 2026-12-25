//! The keeper of leases: one thread polls every pending lease's hold (for
//! `POLLIN`, the hangup of its last writer), every attached lease's
//! `cgroup.events` (for `POLLPRI`, `fs/kernfs/file.c:855-865`), and a wake
//! pipe. A wake-up is a reason to look, never the decision (logind
//! `session_may_gc`): each woken watch is read, a hold no writer keeps
//! open goes to [`LeaseCustody::hold_ended`] and an empty scope to
//! [`LeaseCustody::membership_ended`], each of which decides again under
//! custody's lock (systemd-homed `home_dispatch_pipe_eof`). A watch that
//! cannot be read is retried with backoff. On exhaustion custody retains
//! the suspension in the record or in memory for the next reconciliation.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use sesame_platform_unix::v1::custody::{Hold, held};
use sesame_storage_engine::v1::traits::Clock;

use super::{LeaseCustody, LeaseCustodyError, SuspensionReason, Watch, Watched};

#[derive(Debug, thiserror::Error)]
pub enum KeeperError {
    #[error("lease custody failed")]
    Custody(#[from] LeaseCustodyError),
    #[error("the keeper's wake pipe failed")]
    Wake(#[source] std::io::Error),
    #[error("starting the keeper failed")]
    Spawn(#[source] std::io::Error),
}

/// Issues leases through custody and watches their holds.
pub struct Keeper {
    custody: Arc<LeaseCustody>,
    register: Sender<Watch>,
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
        let (keeper, registered, wake_read) = Self::channel(custody)?;
        let watching = Arc::clone(&keeper.custody);
        std::thread::Builder::new()
            .name("lease-keeper".to_owned())
            .spawn(move || {
                watch(
                    watches,
                    registered,
                    &wake_read,
                    &watching,
                    rustix::event::poll,
                    |item, attempt| observe(&watching, item, attempt),
                );
            })
            .map_err(KeeperError::Spawn)?;
        Ok(Arc::new(keeper))
    }

    pub(super) fn channel(
        custody: Arc<LeaseCustody>,
    ) -> Result<(Self, Receiver<Watch>, OwnedFd), KeeperError> {
        let (wake_read, wake) = rustix::pipe::pipe_with(
            rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC,
        )
        .map_err(|errno| KeeperError::Wake(errno.into()))?;
        let (register, registered) = mpsc::channel();
        Ok((
            Self {
                custody,
                register,
                wake,
            },
            registered,
            wake_read,
        ))
    }

    #[must_use]
    pub fn custody(&self) -> &LeaseCustody {
        &self.custody
    }

    /// Watch `watch` from now on.
    ///
    /// # Errors
    /// Custody refuses admission or observation has permanently stopped.
    pub fn keep(&self, watch: Watch) -> Result<(), LeaseCustodyError> {
        // Serialize registration with shutdown. The wake pipe is nonblocking.
        let mut durability = self.custody.admit()?;
        if self.register.send(watch).is_err() {
            return Err(self.custody.stop_keeper(&mut durability));
        }
        loop {
            match rustix::io::write(&self.wake, &[1]) {
                Ok(_) | Err(rustix::io::Errno::AGAIN) => return Ok(()),
                Err(rustix::io::Errno::INTR) => {}
                Err(errno) => {
                    tracing::error!(%errno, "lease keeper wake failed");
                    return Err(self.custody.stop_keeper(&mut durability));
                }
            }
        }
    }
}

// After the final recheck, return the observation failure to custody.
const RETRIES: [Duration; 7] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(32),
];

const REGISTRATIONS_PER_POLL: usize = 64;

fn registrations(registered: &Receiver<Watch>, watches: &mut Vec<Watch>) -> Option<bool> {
    for _ in 0..REGISTRATIONS_PER_POLL {
        match registered.try_recv() {
            Ok(watch) => watches.push(watch),
            Err(TryRecvError::Empty) => return Some(false),
            Err(TryRecvError::Disconnected) => return None,
        }
    }
    Some(true)
}

/// A fatal poll error stops observation of every lease, including watches
/// waiting on a retry deadline or queued for registration.
pub(super) fn watch(
    mut watches: Vec<Watch>,
    registered: Receiver<Watch>,
    wake: &OwnedFd,
    custody: &LeaseCustody,
    mut poll: impl FnMut(
        &mut [PollFd<'_>],
        Option<&rustix::event::Timespec>,
    ) -> rustix::io::Result<usize>,
    mut observe_watch: impl FnMut(&Watch, usize) -> Observation,
) {
    let clock = custody.clock.as_ref();
    let mut retries = std::collections::BTreeMap::<Instant, Vec<(Watch, usize)>>::new();
    // Startup may have consumed the last buffered byte of a reopened FIFO
    // without a writer. There need not be another readiness notification.
    let mut backlog = watches.iter().any(Watch::has_data);
    loop {
        // A FIFO hangup stays ready; a cgroup notification can be consumed
        // by the first read. Recheck both on a timer outside the poll set.
        let Ok(timeout) = retries
            .first_key_value()
            .map(|(deadline, _)| {
                rustix::event::Timespec::try_from(
                    deadline.saturating_duration_since(clock.monotonic_now()),
                )
            })
            .transpose()
        else {
            tracing::error!("lease watch deadline cannot be represented; custody requires restart");
            break;
        };
        let ready = {
            let mut descriptors = Vec::with_capacity(watches.len() + 1);
            descriptors.push(PollFd::new(wake, PollFlags::IN));
            descriptors.extend(watches.iter().map(|watch| match &watch.watched {
                Watched::Hold { reader, .. } => {
                    PollFd::from_borrowed_fd(reader.as_fd(), PollFlags::IN)
                }
                Watched::Scope { events, .. } => {
                    PollFd::from_borrowed_fd(events.as_fd(), PollFlags::PRI)
                }
            }));
            // A full wake pipe coalesces notifications. After a full batch
            // poll once without waiting, even if no wake byte remains.
            let immediate = rustix::event::Timespec::default();
            let wait = if backlog {
                Some(&immediate)
            } else {
                timeout.as_ref()
            };
            match poll(&mut descriptors, wait) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(errno) => {
                    tracing::error!(%errno, "lease keeper cannot poll its holds");
                    break;
                }
            }
            let interests = descriptors.iter().skip(1);
            debug_assert_eq!(interests.len(), watches.len());
            interests
                .zip(&watches)
                .map(|(descriptor, watch)| !descriptor.revents().is_empty() || watch.has_data())
                .collect::<Vec<_>>()
        };
        // A remaining byte keeps the pipe readable for the next poll.
        // Continuous registrations must not starve existing observations.
        match rustix::io::read(wake, &mut [0_u8; REGISTRATIONS_PER_POLL]) {
            Ok(_) | Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {}
            Err(errno) => {
                tracing::error!(%errno, "lease keeper wake read failed");
                break;
            }
        }
        let mut pending = Vec::new();
        while retries
            .first_key_value()
            .is_some_and(|(due, _)| *due <= clock.monotonic_now())
        {
            if let Some((_, due)) = retries.pop_first() {
                pending.extend(due);
            }
        }
        for (index, woken) in ready.into_iter().enumerate().rev() {
            if woken {
                pending.push((watches.swap_remove(index), 0));
            }
        }
        for (mut watch, attempt) in pending {
            let decision = observe_watch(&watch, attempt);
            if let Watched::Hold { data, .. } = &mut watch.watched {
                *data = false;
            }
            match decision {
                Observation::Active => watches.push(watch),
                Observation::Finished => {}
                Observation::Retry { attempt, deadline } => {
                    retries.entry(deadline).or_default().push((watch, attempt));
                }
                Observation::Suspended(_)
                | Observation::Indeterminate
                | Observation::LockPoisoned => {
                    tracing::error!(lease = %watch.lease.lease_id, attempt, reason = ?decision, "lease watch stopped");
                }
            }
        }
        let Some(more) = registrations(&registered, &mut watches) else {
            return;
        };
        backlog = more;
    }
    // Keep the receiver alive until admission closes under the same lock
    // used by keep. Every registration that won the race is reconciled.
    match custody.decide() {
        Ok(mut durability) => {
            custody.stop_keeper(&mut durability);
        }
        Err(error) => tracing::error!(%error, "lease custody unavailable at keeper shutdown"),
    }
    drop(registered);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Observation {
    Active,
    Finished,
    Retry { attempt: usize, deadline: Instant },
    Suspended(SuspensionReason),
    // Custody refuses all decisions, including writing a suspension.
    Indeterminate,
    LockPoisoned,
}

impl Observation {
    fn retry(clock: &dyn Clock, attempt: usize) -> Self {
        let Some(delay) = RETRIES.get(attempt) else {
            return Self::Suspended(SuspensionReason::RetriesExhausted);
        };
        match clock.monotonic_now().checked_add(*delay) {
            Some(deadline) => Self::Retry {
                attempt: attempt + 1,
                deadline,
            },
            None => Self::Suspended(SuspensionReason::DeadlineOverflow),
        }
    }
}

impl Watch {
    fn has_data(&self) -> bool {
        matches!(self.watched, Watched::Hold { data: true, .. })
    }
}

pub(super) fn observe(custody: &LeaseCustody, watch: &Watch, attempt: usize) -> Observation {
    let lease = watch.lease;
    let (holding, what) = match &watch.watched {
        Watched::Hold { reader, data } => (
            if *data {
                Ok(Hold::Data)
            } else {
                held(reader).map_err(|error| super::native_cause(&error))
            },
            "hold",
        ),
        Watched::Scope { events, .. } => (
            events
                .populated()
                .map(|active| if active { Hold::Open } else { Hold::Closed })
                .map_err(|error| super::native_cause(&error)),
            "scope",
        ),
    };
    let decision = match holding {
        Ok(Hold::Data) => {
            if attempt == 0 {
                tracing::warn!(lease = %lease.lease_id, class = "unexpected hold data", "lease FIFO protocol violation");
            }
            Observation::retry(custody.clock.as_ref(), attempt)
        }
        Ok(Hold::Open) => Observation::Active,
        Ok(Hold::Closed) => {
            let ended = match &watch.watched {
                Watched::Hold { .. } => custody.hold_ended(lease),
                Watched::Scope { scope, .. } => custody.membership_ended(lease, scope),
            };
            match ended {
                Ok(status) => {
                    tracing::info!(lease = %lease.lease_id, what, retained = status.state.retains_mount(), "lease watch ended");
                    Observation::Finished
                }
                Err(LeaseCustodyError::Indeterminate) => Observation::Indeterminate,
                Err(LeaseCustodyError::LockPoisoned) => Observation::LockPoisoned,
                Err(error) => {
                    tracing::error!(lease = %lease.lease_id, what, %error, "lease holder ended; custody did not record it");
                    Observation::retry(custody.clock.as_ref(), attempt)
                }
            }
        }
        Err((class, errno)) => {
            tracing::error!(lease = %lease.lease_id, what, class, errno, "lease watch unreadable");
            Observation::retry(custody.clock.as_ref(), attempt)
        }
    };
    if let Observation::Suspended(reason) = decision {
        let scope = match &watch.watched {
            Watched::Hold { .. } => None,
            Watched::Scope { scope, .. } => Some(scope),
        };
        if let Err(error) = custody.suspend_watch(lease, scope, reason) {
            tracing::error!(lease = %lease.lease_id, %error, "lease suspension not persisted");
        }
    }
    decision
}
