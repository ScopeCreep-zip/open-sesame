use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::v1::journal::{
    ChainDigest, FoldedJournal, JOURNAL_SCHEMA_VERSION, JournalEvent, JournalHeader, JournalRecord,
    RecordBody,
};
use crate::v1::traits::{JournalAppendError, JournalStore};
use sesame_storage_backend::v1::NativeIntent;

/// Injected outcome for one append, by zero-based append index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InjectedFailure {
    /// Nothing written; the store stays healthy.
    NotWritten,
    /// Written but durability unknown; the event is persisted and the
    /// store is poisoned (models a crash after write, before sync ack).
    IndeterminateAfterWrite,
    /// Durability unknown and the event is not persisted; poisoned.
    IndeterminateBeforeWrite,
}

struct Inner<A, C> {
    folded: FoldedJournal<A, C>,
    events: Vec<JournalEvent<A, C>>,
    appends: usize,
    failures: BTreeMap<usize, InjectedFailure>,
    poisoned: bool,
}

/// In-memory journal enforcing the same fold rules as the file store,
/// with crash-boundary injection and reload.
pub(crate) struct FakeJournal<A, C> {
    inner: Mutex<Inner<A, C>>,
}

fn header() -> JournalHeader {
    JournalHeader {
        schema_version: JOURNAL_SCHEMA_VERSION,
        journal_id: uuid::Uuid::nil(),
        product_domain: "test".into(),
        helper_version: "test".into(),
    }
}

impl<A: NativeIntent, C: NativeIntent> FakeJournal<A, C> {
    pub(crate) fn new() -> Self {
        Self::from_events(Vec::new())
    }

    /// Rebuild from persisted events, as a restarted helper would.
    pub(crate) fn from_events(events: Vec<JournalEvent<A, C>>) -> Self {
        let mut folded = FoldedJournal {
            header: Some(header()),
            next_sequence: 1,
            ..FoldedJournal::default()
        };
        for event in &events {
            folded.apply(event).unwrap();
            folded.next_sequence += 1;
        }
        Self {
            inner: Mutex::new(Inner {
                folded,
                events,
                appends: 0,
                failures: BTreeMap::new(),
                poisoned: false,
            }),
        }
    }

    pub(crate) fn fail_append(&self, index: usize, failure: InjectedFailure) {
        self.inner.lock().unwrap().failures.insert(index, failure);
    }

    /// Persisted events (what a restart would reload).
    pub(crate) fn events(&self) -> Vec<JournalEvent<A, C>> {
        self.inner.lock().unwrap().events.clone()
    }

    /// A fresh store over the persisted events (helper restart).
    pub(crate) fn reload(&self) -> Self {
        Self::from_events(self.events())
    }
}

impl<A: NativeIntent, C: NativeIntent> JournalStore<A, C> for FakeJournal<A, C> {
    fn append(&self, event: JournalEvent<A, C>) -> Result<JournalRecord<A, C>, JournalAppendError> {
        let mut inner = self.inner.lock().unwrap();
        if inner.poisoned {
            return Err(JournalAppendError::Poisoned);
        }
        let mut next = inner.folded.clone();
        next.apply(&event)
            .map_err(|detail| JournalAppendError::Rejected { detail })?;
        let index = inner.appends;
        inner.appends += 1;
        match inner.failures.get(&index).copied() {
            Some(InjectedFailure::NotWritten) => {
                return Err(JournalAppendError::NotWritten {
                    source: "injected not written".into(),
                });
            }
            Some(InjectedFailure::IndeterminateBeforeWrite) => {
                inner.poisoned = true;
                return Err(JournalAppendError::DurabilityIndeterminate {
                    source: "injected indeterminate".into(),
                });
            }
            Some(InjectedFailure::IndeterminateAfterWrite) => {
                inner.events.push(event);
                inner.poisoned = true;
                return Err(JournalAppendError::DurabilityIndeterminate {
                    source: "injected indeterminate after write".into(),
                });
            }
            None => {}
        }
        let sequence = next.next_sequence;
        next.next_sequence += 1;
        inner.folded = next;
        inner.events.push(event.clone());
        Ok(JournalRecord {
            sequence,
            prev: ChainDigest::GENESIS,
            digest: ChainDigest::GENESIS,
            body: RecordBody::Event(event),
        })
    }

    fn folded(&self) -> Result<FoldedJournal<A, C>, JournalAppendError> {
        let inner = self.inner.lock().unwrap();
        if inner.poisoned {
            return Err(JournalAppendError::Poisoned);
        }
        Ok(inner.folded.clone())
    }
}
