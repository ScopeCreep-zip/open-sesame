//! The binary supplies the timer. Only a capacity owner can supply a release
//! notification; waiting for it never schedules another foreground turn.

use dcbor::bounded::governance::{Governor, Progress, Serialization};
use dcbor::bounded::{Ceilings, Recovery};
use std::future::{Future, poll_fn};
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

/// Byte admission belongs to the contract. A narrower transport envelope
/// can subtract its own overhead, but cannot enlarge this allowance.
///
/// A standalone payload declares its own ceiling and carries itself. A family
/// of private records with no single domain value declares a marker for the
/// family, which [`Carries`] each of them. Equal sizes alone never justify
/// sharing a contract.
pub trait Contract {
    const BYTES: usize;
}

// `TryFrom` is not const-stable. Widen only, with the width checked at
// monomorphization and no conversion through a signed integer.
const fn widen<const FROM: usize, const TO: usize>(source: [u8; FROM]) -> [u8; TO] {
    const { assert!(FROM <= TO) }
    let mut bytes = [0; TO];
    bytes.split_at_mut(FROM).0.copy_from_slice(&source);
    bytes
}

const fn file_bytes(bytes: usize) -> u64 {
    u64::from_le_bytes(widen(bytes.to_le_bytes()))
}

/// A transport direction admits only its declared payload projections.
pub trait Carries<P>: Contract {}

impl<P: Contract> Carries<P> for P {}

/// The transport supplies the grant in its native unsigned length domain.
pub trait TransportCeiling {
    const MESSAGE_BYTES: u32;
    const LIMIT: usize = usize::from_le_bytes(widen(Self::MESSAGE_BYTES.to_le_bytes()));
}

/// Another program's JSON document that carries a record as text: two
/// hexadecimal digits a byte, which JSON never escapes. The enclosing
/// contract owns its remaining fields and framing overhead.
pub trait JsonEnvelope {
    type Embedded: Contract;
    const OVERHEAD: usize;
    const DIGITS: usize = 2 * Self::Embedded::BYTES;
    const LIMIT: usize = Self::DIGITS + Self::OVERHEAD;
}

/// The codec turns one poll of a stepped call takes: at most 8 KiB, so a
/// message of a few fields completes in one poll and the longest never holds
/// a worker.
const SLICE: NonZeroU32 = NonZeroU32::new(128).unwrap();

/// The longest contract whose work may hold a worker without yielding: the
/// journal's line around one checkpoint, two slices long.
pub const UNSUSPENDED: usize = 16 * 1024;

/// Process lifetime authority: the one codec group every scope of the binary
/// is accounted to. A scope cannot survive the binary's owner.
pub struct Governance {
    active: AtomicUsize,
    governor: Governor,
    releases: Arc<Releases>,
}

impl std::fmt::Debug for Governance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Governance")
            .field("active", &self.active())
            .field("live", &self.governor.live_bytes())
            .finish_non_exhaustive()
    }
}

impl Governance {
    /// The group's lifetime allowances are unlimited: a finite one is never
    /// replenished, so a daemon would in the end refuse sound traffic. Each
    /// operation is bounded by its own contract.
    #[must_use]
    pub fn start() -> Self {
        Self::under(Ceilings::UNLIMITED)
    }

    fn under(ceilings: Ceilings) -> Self {
        let releases = Arc::<Releases>::default();
        let notified = Arc::clone(&releases);
        Self {
            active: AtomicUsize::new(0),
            governor: Governor::notifying(ceilings, move || notified.notify()),
            releases,
        }
    }

    /// Admitted operations, including handles awaiting their first poll
    /// and cancelled operations still draining.
    #[must_use]
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    #[must_use]
    pub const fn scope<T: Contract>(&self) -> Scope<'_, T> {
        Scope {
            owner: self,
            bytes: T::BYTES,
            contract: std::marker::PhantomData,
        }
    }
}

/// A scope cannot be substituted across payloads, even at equal limits.
///
/// ```compile_fail,E0308
/// use sesame_types::v1::exact::driver::{Contract, Governance, Scope};
/// struct Left;
/// struct Right;
/// impl Contract for Left { const BYTES: usize = 1; }
/// impl Contract for Right { const BYTES: usize = 1; }
/// let owner = Governance::start();
/// let _: Scope<'_, Right> = owner.scope::<Left>();
/// ```
pub struct Scope<'owner, T> {
    owner: &'owner Governance,
    bytes: usize,
    contract: std::marker::PhantomData<fn() -> T>,
}

impl<T: Contract> Scope<'_, T> {
    /// Full width for static framing calculations. For a narrowed scope
    /// use `file_bytes` to preserve its actual grant.
    pub const FILE_BYTES: u64 = file_bytes(T::BYTES);

    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// The same inclusive grant in the file API's length domain.
    #[must_use]
    pub const fn file_bytes(&self) -> u64 {
        file_bytes(self.bytes)
    }

    /// Constrain publication to the space granted by the transport. Repeated
    /// constraints cannot restore capacity removed by an enclosing frame.
    #[must_use]
    pub fn within_transport(&self, available: usize) -> Self {
        Self {
            bytes: self.bytes.min(available),
            ..*self
        }
    }

    /// One codec call's authority, accounted to the binary's group. The codec
    /// owner derives `ceilings` from this contract.
    pub(super) fn serialization(&self, ceilings: Ceilings) -> Serialization {
        let mut serialization = self.owner.governor.serialization(ceilings);
        serialization.slice(SLICE);
        serialization
    }

    /// Step a codec handle of this scope to its result ([`Governance::resumed`]).
    pub(super) fn resumed<R, E>(
        &self,
        resume: impl FnMut() -> Result<Progress<R>, E>,
        deadline: impl Future<Output = ()>,
    ) -> impl Future<Output = Result<Result<R, E>, Stopped>> {
        self.owner.resumed(resume, deadline)
    }

    /// Lend the original complete record only when it fits this contract.
    /// The protocol decides how to report an oversized incoming frame.
    #[must_use]
    pub fn admit<'input>(&self, input: &'input [u8]) -> Option<&'input [u8]> {
        (input.len() <= self.bytes()).then_some(input)
    }

    /// Take one step that cannot be suspended: a native transaction that
    /// reads records while it is open, or another program's text. The step
    /// holds its worker to the end, so its contract is at most
    /// [`UNSUSPENDED`] bytes; every other call of a task is a stepped one.
    /// Admission and cancellation ownership start when the handle is
    /// created. The callback runs only on its first turn.
    ///
    /// # Errors
    /// An expired deadline prevents admission or publication.
    ///
    /// ```compile_fail,E0080
    /// use sesame_types::v1::exact::driver::{Contract, Governance};
    /// struct Long;
    /// impl Contract for Long { const BYTES: usize = 16 * 1024 + 1; }
    /// let owner = Governance::start();
    /// let _ = owner.scope::<Long>().run(std::future::pending(), |_| ());
    /// ```
    pub fn run<R>(
        &self,
        deadline: impl Future<Output = ()>,
        call: impl FnOnce(&Self) -> R,
    ) -> impl Future<Output = Result<R, Stopped>> {
        const { assert!(T::BYTES <= UNSUSPENDED, "a long contract must be stepped") }
        self.owner.drive(Once(Some(move || call(self))), deadline)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Stopped {
    #[error("codec deadline expired")]
    Deadline,
    #[error("codec operation refused")]
    Refused,
}

pub enum Step<T> {
    Advanced,
    NextTurn,
    CapacityRelease,
    Stop,
    Complete(T),
}

/// One admitted operation, including its cleanup reservation. `poll_release`
/// must register the waker and detect releases since the refused step. An
/// operation without an independent releaser must return `Stop`.
pub trait Operation {
    type Output;
    fn resume(&mut self) -> Step<Self::Output>;
    fn poll_release(&mut self, cx: &mut Context<'_>) -> Poll<()>;
    /// Irreversibly stop and finish reclamation, including on task drop.
    fn cancel_and_drain(&mut self);
}

struct Once<F>(Option<F>);

impl<T, F: FnOnce() -> T> Operation for Once<F> {
    type Output = T;

    fn resume(&mut self) -> Step<T> {
        match self.0.take() {
            Some(call) => Step::Complete(call()),
            None => Step::Stop,
        }
    }

    fn poll_release(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }

    fn cancel_and_drain(&mut self) {
        self.0 = None;
    }
}

/// The releases of the group's storage, and the tasks asleep until the next.
#[derive(Default)]
struct Releases(Mutex<Released>);

#[derive(Default)]
struct Released {
    count: u64,
    tickets: u64,
    waiting: Vec<(u64, Waker)>,
}

impl Releases {
    // No code runs under the lock that could leave the state half written.
    fn state(&self) -> MutexGuard<'_, Released> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Called inside the codec's destructors on the thread that released, so
    /// it allocates nothing and wakes outside the lock: a waker may drop a
    /// task, and the task's own storage reports its release here.
    fn notify(&self) {
        let waiting = {
            let mut state = self.state();
            state.count = state.count.wrapping_add(1);
            std::mem::take(&mut state.waiting)
        };
        for (_, waker) in waiting {
            waker.wake();
        }
    }
}

/// One operation's place among the tasks asleep. The count is read before the
/// operation resumes, so a release between its refusal and its wait is seen.
struct Waiter<'a> {
    releases: &'a Releases,
    ticket: u64,
    seen: u64,
}

impl<'a> Waiter<'a> {
    fn new(releases: &'a Releases) -> Self {
        let mut state = releases.state();
        state.tickets = state.tickets.wrapping_add(1);
        Self {
            releases,
            ticket: state.tickets,
            seen: state.count,
        }
    }

    fn observe(&mut self) {
        self.seen = self.releases.state().count;
    }

    fn poll(&self, cx: &Context<'_>) -> Poll<()> {
        let mut state = self.releases.state();
        // Every release takes the whole list: none of it is this one's.
        if state.count != self.seen {
            return Poll::Ready(());
        }
        match state.waiting.iter_mut().find(|(at, _)| *at == self.ticket) {
            Some((_, waker)) => waker.clone_from(cx.waker()),
            None => state.waiting.push((self.ticket, cx.waker().clone())),
        }
        Poll::Pending
    }

    fn disarm(&self) {
        let mut state = self.releases.state();
        let at = state.waiting.iter().position(|(at, _)| *at == self.ticket);
        let waker = at.map(|at| state.waiting.swap_remove(at));
        // As in `notify`: the waker is dropped outside the lock.
        drop(state);
        drop(waker);
    }
}

/// A resumed codec call as an [`Operation`]. The callback holds the codec's
/// own handle, whose drop drains whatever the call had admitted.
struct Resumed<'a, F> {
    resume: Option<F>,
    waiter: Waiter<'a>,
}

impl<T, E, F: FnMut() -> Result<Progress<T>, E>> Operation for Resumed<'_, F> {
    type Output = Result<T, E>;

    fn resume(&mut self) -> Step<Self::Output> {
        let Some(resume) = &mut self.resume else {
            return Step::Stop;
        };
        self.waiter.observe();
        match resume() {
            Ok(Progress::Advanced) => Step::Advanced,
            Ok(Progress::Suspended(refusal)) => match refusal.recovery() {
                Recovery::NextTurn => Step::NextTurn,
                Recovery::CapacityRelease => Step::CapacityRelease,
                Recovery::Stop => Step::Stop,
            },
            Ok(Progress::Complete(value)) => Step::Complete(Ok(value)),
            Ok(Progress::Cancelled | Progress::Failed | Progress::Finished) => Step::Stop,
            Err(error) => Step::Complete(Err(error)),
        }
    }

    fn poll_release(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.waiter.poll(cx)
    }

    fn cancel_and_drain(&mut self) {
        self.waiter.disarm();
        self.resume = None;
    }
}

struct Active<'a, O: Operation> {
    owner: &'a Governance,
    operation: O,
    complete: bool,
}

impl<O: Operation> Drop for Active<'_, O> {
    fn drop(&mut self) {
        if !self.complete {
            self.operation.cancel_and_drain();
        }
        self.owner.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Governance {
    /// Step a codec handle to its result: `resume` holds the handle and calls
    /// its `resume`. A refusal for storage sleeps until some of the group's is
    /// released.
    ///
    /// # Errors
    /// As for [`Self::drive`]; the codec's own error is the output.
    pub(super) fn resumed<T, E>(
        &self,
        resume: impl FnMut() -> Result<Progress<T>, E>,
        deadline: impl Future<Output = ()>,
    ) -> impl Future<Output = Result<Result<T, E>, Stopped>> {
        let waiter = Waiter::new(&self.releases);
        self.drive(
            Resumed {
                resume: Some(resume),
                waiter,
            },
            deadline,
        )
    }

    /// Arm cancellation before the first poll. Neither a yield nor a capacity
    /// wake creates another operation or resets the deadline.
    ///
    /// # Errors
    /// Deadline expiry or terminal refusal drains the admitted operation.
    pub fn drive<O: Operation>(
        &self,
        operation: O,
        deadline: impl Future<Output = ()>,
    ) -> impl Future<Output = Result<O::Output, Stopped>> {
        self.active.fetch_add(1, Ordering::Relaxed);
        let mut active = Active {
            owner: self,
            operation,
            complete: false,
        };
        async move {
            let mut deadline = pin!(deadline);
            let mut waiting = false;
            poll_fn(move |cx| {
                if deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(Stopped::Deadline));
                }
                if waiting {
                    std::task::ready!(active.operation.poll_release(cx));
                    waiting = false;
                    // A release may race expiry during waiter disarm.
                    if deadline.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(Stopped::Deadline));
                    }
                }
                match active.operation.resume() {
                    Step::Complete(value) => {
                        active.complete = true;
                        if deadline.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Err(Stopped::Deadline));
                        }
                        return Poll::Ready(Ok(value));
                    }
                    Step::Stop => return Poll::Ready(Err(Stopped::Refused)),
                    Step::CapacityRelease => {
                        waiting = true;
                        std::task::ready!(active.operation.poll_release(cx));
                        waiting = false;
                    }
                    Step::Advanced | Step::NextTurn => {}
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::future::{pending, ready};
    use std::task::Waker;

    #[derive(Default)]
    struct Trace {
        steps: Cell<usize>,
        released: Cell<bool>,
        drains: Cell<usize>,
        waiter: Cell<Option<Waker>>,
    }

    impl Trace {
        fn release(&self) {
            self.released.set(true);
            if let Some(waiter) = self.waiter.take() {
                waiter.wake();
            }
        }
    }

    struct Script<'a>(&'a Trace, std::vec::IntoIter<Step<u8>>);

    impl Operation for Script<'_> {
        type Output = u8;

        fn resume(&mut self) -> Step<u8> {
            self.0.steps.set(self.0.steps.get() + 1);
            self.1.next().expect("operation restarted")
        }

        fn poll_release(&mut self, cx: &mut Context<'_>) -> Poll<()> {
            if self.0.released.take() {
                Poll::Ready(())
            } else {
                self.0.waiter.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        }

        fn cancel_and_drain(&mut self) {
            self.0.waiter.set(None);
            self.0.drains.set(self.0.drains.get() + 1);
        }
    }

    #[test]
    fn transport_space_never_replenishes_an_admission() {
        struct Packet;
        impl Contract for Packet {
            const BYTES: usize = 3;
        }
        impl TransportCeiling for Packet {
            const MESSAGE_BYTES: u32 = u32::MAX;
        }
        let owner = Governance::start();
        assert_eq!(Packet::LIMIT, usize::try_from(u32::MAX).unwrap());
        let scope = owner.scope::<Packet>();
        let smaller = scope.within_transport(2).within_transport(usize::MAX);
        assert_eq!(scope.file_bytes(), 3);
        assert_eq!(scope.within_transport(0).file_bytes(), 0);
        assert_eq!(smaller.file_bytes(), 2);
        assert_eq!(smaller.admit(b"123"), None);
        assert_eq!(smaller.admit(b"12"), Some(b"12".as_slice()));
        assert_eq!(scope.admit(b"123"), Some(b"123".as_slice()));
        assert_eq!(scope.within_transport(0).admit(b"x"), None);
    }

    #[test]
    fn capacity_wait_does_not_restart_foreground_work() {
        let trace = Trace::default();
        let steps = vec![
            Step::Advanced,
            Step::NextTurn,
            Step::CapacityRelease,
            Step::Complete(7),
        ];
        let owner = Governance::start();
        let mut task = pin!(owner.drive(Script(&trace, steps.into_iter()), pending()));
        assert_eq!(owner.active(), 1);
        let mut cx = Context::from_waker(Waker::noop());
        for expected in [1, 2, 3, 3] {
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(trace.steps.get(), expected);
        }
        trace.release();
        assert_eq!(task.as_mut().poll(&mut cx), Poll::Ready(Ok(7)));
        assert_eq!(owner.active(), 0);
        assert_eq!(trace.drains.get(), 0);
    }

    #[test]
    fn capacity_wait_wakes_only_for_its_release_and_disarms_on_cancel() {
        use std::sync::Arc;
        use std::task::Wake;

        #[derive(Default)]
        struct Wakes(AtomicUsize);
        impl Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let counter = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let owner = Governance::start();
        let waiting = Trace::default();
        let unrelated = Trace::default();
        {
            let steps = vec![Step::CapacityRelease, Step::CapacityRelease];
            let mut task = pin!(owner.drive(Script(&waiting, steps.into_iter()), pending()));
            assert!(task.as_mut().poll(&mut cx).is_pending());
            unrelated.release();
            assert_eq!(counter.0.load(Ordering::Relaxed), 0);
            waiting.release();
            assert_eq!(counter.0.load(Ordering::Relaxed), 1);
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(waiting.steps.get(), 2);
        }
        waiting.release();
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert_eq!(waiting.drains.get(), 1);
        assert_eq!(owner.active(), 0);
    }

    /// The codec's own encoding, refused for storage another result holds:
    /// asleep it is polled for nothing, the release wakes it once, and it
    /// completes. Dropped asleep, it leaves no waker and no storage behind.
    #[test]
    fn a_codec_release_wakes_the_call_refused_for_storage() {
        use std::task::Wake;

        #[derive(Default)]
        struct Wakes(AtomicUsize);
        impl Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let source = "hello".to_owned();
        let measuring = Governor::new(Ceilings::UNLIMITED);
        let result = measuring.encode(&source, Ceilings::UNLIMITED).unwrap();
        let kept = measuring.live_bytes();
        drop(result);
        let mut alone = measuring.serialization(Ceilings::UNLIMITED);
        let mut encoding = alone.start_encode(&source);
        while !matches!(encoding.resume().unwrap(), Progress::Complete(_)) {}
        drop(encoding);
        // One byte short of the held result and the call's own peak.
        let owner = Governance::under(Ceilings {
            live: alone.usage().peak + kept - 1,
            ..Ceilings::UNLIMITED
        });

        for dropped in [false, true] {
            let held = owner.governor.encode(&source, Ceilings::UNLIMITED).unwrap();
            let counter = Arc::new(Wakes::default());
            let waker = Waker::from(Arc::clone(&counter));
            let mut cx = Context::from_waker(&waker);
            let mut scope = owner.governor.serialization(Ceilings::UNLIMITED);
            let mut encoding = scope.start_encode(&source);
            {
                let mut task = pin!(owner.resumed(move || encoding.resume(), pending()));
                let asleep = |owner: &Governance| !owner.releases.state().waiting.is_empty();
                while !asleep(&owner) {
                    assert!(task.as_mut().poll(&mut cx).is_pending());
                }
                let before = counter.0.load(Ordering::Relaxed);
                assert!(task.as_mut().poll(&mut cx).is_pending());
                assert!(asleep(&owner), "a call resumed with nothing released");
                assert_eq!(counter.0.load(Ordering::Relaxed), before);
                if !dropped {
                    drop(held);
                    assert_eq!(counter.0.load(Ordering::Relaxed), before + 1);
                    let encoded = loop {
                        if let Poll::Ready(done) = task.as_mut().poll(&mut cx) {
                            break done.unwrap().unwrap();
                        }
                    };
                    assert_eq!(encoded.as_ref(), b"\x65hello");
                }
            }
            assert!(owner.releases.state().waiting.is_empty());
            assert_eq!(owner.active(), 0);
        }
        assert_eq!(owner.governor.live_bytes(), 0);
    }

    #[test]
    fn cancellation_and_deadline_drain_once_even_before_the_first_turn() {
        let trace = Trace::default();
        let waiting = || Script(&trace, vec![Step::CapacityRelease].into_iter());
        let mut cx = Context::from_waker(Waker::noop());
        let owner = Governance::start();
        drop(owner.drive(waiting(), pending()));
        assert_eq!(trace.drains.get(), 1);
        {
            let mut task = pin!(owner.drive(waiting(), pending()));
            assert!(task.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(trace.drains.get(), 2);
        let expired = Cell::new(false);
        let deadline = poll_fn(|_| {
            if expired.get() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let mut task = pin!(owner.drive(waiting(), deadline));
        assert!(task.as_mut().poll(&mut cx).is_pending());
        expired.set(true);
        assert_eq!(
            task.as_mut().poll(&mut cx),
            Poll::Ready(Err(Stopped::Deadline))
        );
        assert_eq!(trace.drains.get(), 3);
        let refusal = Script(&trace, vec![Step::Stop].into_iter());
        assert_eq!(
            pin!(owner.drive(refusal, pending())).poll(&mut cx),
            Poll::Ready(Err(Stopped::Refused))
        );
        assert_eq!(trace.drains.get(), 4);
        assert_eq!(owner.active(), 0);
        assert_eq!(trace.steps.get(), 3);
    }

    #[test]
    fn capacity_release_cannot_resume_work_after_the_deadline() {
        let trace = Trace::default();
        let owner = Governance::start();
        let steps = vec![Step::CapacityRelease, Step::Complete(1)];
        let mut cx = Context::from_waker(Waker::noop());
        let observed = Cell::new(false);
        let deadline = poll_fn(|_| {
            if observed.get() && !trace.released.get() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let mut task = pin!(owner.drive(Script(&trace, steps.into_iter()), deadline));
        assert!(task.as_mut().poll(&mut cx).is_pending());
        trace.release();
        observed.set(true);
        assert_eq!(
            task.as_mut().poll(&mut cx),
            Poll::Ready(Err(Stopped::Deadline))
        );
        assert_eq!(trace.steps.get(), 1);
        assert_eq!(trace.drains.get(), 1);
        assert_eq!(owner.active(), 0);
    }

    #[test]
    fn unpolled_scope_owns_and_releases_the_callback_without_running_it() {
        struct Packet;
        impl Contract for Packet {
            const BYTES: usize = 1;
        }
        let owner = Governance::start();
        let scope = owner.scope::<Packet>();
        let (release, observed) = std::sync::mpsc::channel::<()>();
        let task = scope.run(pending(), move |_| {
            release.send(()).unwrap();
        });
        assert_eq!(owner.active(), 1);
        assert_eq!(
            observed.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        );
        drop(task);
        assert_eq!(owner.active(), 0);
        assert_eq!(
            observed.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );
    }

    #[test]
    fn release_during_wait_registration_yields_before_resuming_and_never_restarts() {
        let owner = Governance::start();
        let trace = Trace::default();
        trace.release();
        let steps = vec![Step::CapacityRelease, Step::NextTurn, Step::Complete(42)];
        let mut task = pin!(owner.drive(Script(&trace, steps.into_iter()), pending()));
        let mut cx = Context::from_waker(Waker::noop());
        for expected in [1, 2] {
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(trace.steps.get(), expected);
            assert_eq!(owner.active(), 1);
            assert!(trace.waiter.take().is_none());
        }
        assert_eq!(task.as_mut().poll(&mut cx), Poll::Ready(Ok(42)));
        assert_eq!(trace.steps.get(), 3);
        assert_eq!(trace.drains.get(), 0);
        assert_eq!(owner.active(), 0);
    }

    #[test]
    fn deadline_precedes_admission_and_publication() {
        struct Payload;
        impl Contract for Payload {
            const BYTES: usize = 9;
        }
        let owner = Governance::start();
        let scope = owner.scope::<Payload>();
        let mut cx = Context::from_waker(Waker::noop());
        let skipped = scope.run::<()>(ready(()), |_| panic!("expired operation admitted"));
        assert_eq!(
            pin!(skipped).poll(&mut cx),
            Poll::Ready(Err(Stopped::Deadline))
        );
        let expired = Cell::new(false);
        let deadline = poll_fn(|_| {
            if expired.get() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let late = scope.run(deadline, |s| {
            expired.set(true);
            s.bytes()
        });
        assert_eq!(
            pin!(late).poll(&mut cx),
            Poll::Ready(Err(Stopped::Deadline))
        );
        assert_eq!(
            pin!(scope.run(pending(), Scope::bytes)).poll(&mut cx),
            Poll::Ready(Ok(9))
        );
    }
}
