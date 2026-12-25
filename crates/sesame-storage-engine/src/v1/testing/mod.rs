//! Test doubles for the coordinator seams. Each implements the
//! production trait and fails on any input that was not explicitly
//! queued. The time and entropy doubles are `test_seams`', which a host
//! composing the same seams tests with too.

pub(crate) mod authorization;
pub(crate) mod journal;
pub(crate) mod principal;

use std::sync::Arc;

use super::coordinator::Coordinator;
use super::test_seams::{FakeClock, FakeEntropy};

use super::test_seams::backend::{FakeAction, FakeBackend, FakeCondition};
pub(crate) use authorization::FakeAuthorizer;

/// The wire protocol version the test coordinators are constructed with,
/// as a host gives its own.
pub(crate) const PROTOCOL_VERSION: u32 = 3;
pub(crate) use journal::{FakeJournal, InjectedFailure};
pub(crate) use principal::TestPrincipal;

/// Recovery starts with persisted events and no entropy. Apply starts with
/// an empty journal and explicit token material.
pub(crate) struct Harness {
    pub(crate) backend: Arc<FakeBackend>,
    pub(crate) clock: FakeClock,
    pub(crate) journal: Arc<FakeJournal<FakeAction, FakeCondition>>,
    pub(crate) authorizer: Arc<FakeAuthorizer>,
    pub(crate) coordinator: Coordinator<FakeBackend>,
}

impl Harness {
    pub(crate) fn new(
        journal: FakeJournal<FakeAction, FakeCondition>,
        entropy: FakeEntropy,
    ) -> Self {
        let backend = Arc::new(FakeBackend::new());
        let clock = FakeClock::new();
        let journal = Arc::new(journal);
        let authorizer = Arc::new(FakeAuthorizer::new());
        let coordinator = Coordinator::new(
            Arc::new(sesame_types::v1::exact::driver::Governance::start()),
            Arc::clone(&backend),
            Arc::new(clock.clone()),
            Box::new(entropy),
            journal.clone(),
            authorizer.clone(),
            PROTOCOL_VERSION,
        );
        Self {
            backend,
            clock,
            journal,
            authorizer,
            coordinator,
        }
    }
}
