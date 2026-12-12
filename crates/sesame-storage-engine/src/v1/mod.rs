//! Storage orchestration engine: coordinator, plan store, journal,
//! executor, and recovery, over the backend contract of
//! `sesame_storage_backend::v1`. Authenticated connection sessions
//! are owned by the helper transport composition.

pub mod authentication;
pub mod coordinator;
pub mod executor;
pub mod journal;
pub mod plan_store;
pub mod recovery;
pub mod traits;

#[cfg(any(test, feature = "test-seams"))]
pub mod test_seams;
#[cfg(test)]
pub(crate) mod testing;
