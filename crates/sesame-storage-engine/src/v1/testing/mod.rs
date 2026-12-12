//! Test doubles for the coordinator seams. Each implements the
//! production trait and fails on any input that was not explicitly
//! queued. The time and entropy doubles are `test_seams`', which a host
//! composing the same seams tests with too.

pub(crate) mod authorization;
pub(crate) mod backend;
pub(crate) mod journal;
pub(crate) mod principal;

pub(crate) use authorization::FakeAuthorizer;
pub(crate) use backend::{FakeAction, FakeBackend, FakeCondition};

/// The wire protocol version the test coordinators are constructed with,
/// as a host gives its own.
pub(crate) const PROTOCOL_VERSION: u32 = 3;
pub(crate) use journal::{FakeJournal, InjectedFailure};
pub(crate) use principal::TestPrincipal;
