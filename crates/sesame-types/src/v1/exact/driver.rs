//! The binary supplies the timer. Only a capacity owner can supply a release
//! notification; waiting for it never schedules another foreground turn.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

/// Byte admission belongs to the contract. A narrower transport envelope
/// can subtract its own overhead, but cannot enlarge this allowance.
///
/// A standalone payload declares its own ceiling. When a record has separate
/// read and write projections, their `archive::Record::Limits` names the
/// public domain owner. A family of private records with no single domain
/// value uses a dedicated marker for that family. Equal sizes alone never
/// justify sharing a contract.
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

/// A JSON string may expand each byte to a six-byte Unicode escape.
/// The enclosing contract owns its remaining fields and framing overhead.
pub trait JsonEnvelope {
    type Embedded: Contract;
    const OVERHEAD: usize;
    const LIMIT: usize = 6 * Self::Embedded::BYTES + Self::OVERHEAD;
}

/// Process lifetime authority. The current codecs account for bytes only.
/// A scope cannot survive the binary's owner.
#[derive(Debug)]
pub struct Governance {
    active: AtomicUsize,
}

impl Governance {
    #[must_use]
    pub const fn start() -> Self {
        Self {
            active: AtomicUsize::new(0),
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

    /// Lend the original complete record only when it fits this contract.
    /// The protocol decides how to report an oversized incoming frame.
    #[must_use]
    pub fn admit<'input>(&self, input: &'input [u8]) -> Option<&'input [u8]> {
        (input.len() <= self.bytes()).then_some(input)
    }

    /// Run the current synchronous codec under the same deadline as a
    /// resumable operation. Admission and cancellation ownership start when
    /// the handle is created. The callback runs only on its first turn.
    ///
    /// # Errors
    /// An expired deadline prevents admission or publication.
    pub fn run<R>(
        &self,
        deadline: impl Future<Output = ()>,
        call: impl FnOnce(&Self) -> R,
    ) -> impl Future<Output = Result<R, Stopped>> {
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
