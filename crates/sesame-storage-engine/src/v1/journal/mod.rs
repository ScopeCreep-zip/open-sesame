//! Durable, append-only, hash-chained operation journal.
//!
//! Format (schema 1), one JSON record per newline-terminated line:
//!
//! ```text
//! {"sequence":0,"prev":"00…00","digest":"…","body":{"Header":{…}}}
//! {"sequence":1,"prev":"<digest 0>","digest":"…","body":{"Event":{…}}}
//! ```
//!
//! `digest = BLAKE3(prev ‖ JSON(sequence, body))`. Record 0 is the
//! header, binding schema, journal identity, and product domain.
//!
//! Integrity:
//! - a final line without a terminating newline is a torn tail; it is
//!   preserved as `<journal>.broken.<sequence>` evidence, then the file
//!   is truncated to the last valid record and synchronized;
//! - any terminated line that fails to parse, fails its digest, breaks
//!   the chain or sequence, or violates the state machine is
//!   corruption, and the journal refuses to open;
//! - one writer: a non-blocking exclusive lock is held for the store's
//!   lifetime;
//! - error permanence: after an append whose
//!   durability is indeterminate the store is poisoned and refuses
//!   every later append.
//!
//! The fold enforces the single operation state machine
//! (`sesame_storage_types::v1::operation`) and the action state
//! machine below, including strict intent order.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sesame_storage_types::v1::operation::{ActionId, OperationState, legal_transition};
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_storage_types::v1::plan::{Digest, OperationId, PlanId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;

use crate::v1::traits::{JournalAppendError, JournalStore};
use sesame_storage_backend::v1::{NativeAction, NativeIntent};
use sesame_storage_types::v1::authorization::principal::RecoveryPrincipal;
use sesame_storage_types::v1::identity::StorageIdentity;

/// Initial journal schema records validated cross-platform storage
/// identities and the durable [`RecoveryPrincipal`], never live admission.
pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Upper bound on the journal file size read at open.
pub const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

// ============================================================================
// Chain digest
// ============================================================================

/// BLAKE3 digest in the record chain, serialized as lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ChainDigest([u8; 32]);

impl ChainDigest {
    /// `prev` of the header record.
    pub const GENESIS: Self = Self([0; 32]);
}

impl fmt::Debug for ChainDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(blake3::Hash::from_bytes(self.0).to_hex().as_str())
    }
}

impl Serialize for ChainDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(blake3::Hash::from_bytes(self.0).to_hex().as_str())
    }
}

impl<'de> Deserialize<'de> for ChainDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        blake3::Hash::from_hex(text.as_bytes())
            .map(|hash| Self(*hash.as_bytes()))
            .map_err(|_| serde::de::Error::custom("chain digest is not 64 hex characters"))
    }
}

// ============================================================================
// Records
// ============================================================================

/// First record of every journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalHeader {
    pub schema_version: u32,
    pub journal_id: uuid::Uuid,
    /// Generated product domain; a different domain is a conflict.
    pub product_domain: String,
    /// Helper build that created the journal (diagnostic).
    pub helper_version: String,
}

/// Complete durable intent of one operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound = "A: NativeIntent, C: NativeIntent")]
pub struct OperationIntent<A, C> {
    pub operation_id: OperationId,
    pub plan_id: PlanId,
    /// Durable identity allowed to resume this intent. Excludes the
    /// ephemeral audit session and pidfs process binding.
    pub recovery_principal: RecoveryPrincipal,
    pub canonical_spec: WorkspaceStorageSpec,
    pub spec_digest: Digest,
    pub evidence_digest: Digest,
    pub effect_digest: Digest,
    pub effects: Vec<StorageEffect>,
    pub storage_identity: Option<StorageIdentity>,
    pub protocol_version: u32,
    pub backend_version: String,
    /// Exact actions in execution order.
    pub actions: Vec<NativeAction<A, C>>,
}

impl<A: NativeIntent, C: NativeIntent> OperationIntent<A, C> {
    /// The persisted action with `action_id`.
    #[must_use]
    pub fn action(&self, action_id: &ActionId) -> Option<&NativeAction<A, C>> {
        self.actions
            .iter()
            .find(|action| &action.action_id == action_id)
    }
}

/// Durable state of one action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionState {
    /// Recorded before the native command runs. A command that fails is
    /// run again under this one record while the action's precondition
    /// holds and its deadline has not passed.
    Started,
    /// The postcondition held before the helper acted; never
    /// attributed to or reverted by the helper.
    AlreadySatisfied {
        observed_identity: Option<StorageIdentity>,
    },
    /// The helper's action converged to its postcondition.
    Completed {
        observed_identity: Option<StorageIdentity>,
        deferred: Option<DeferralReason>,
    },
    /// Verified failure: postcondition unmet, precondition unchanged.
    Failed { error: String },
    /// Outcome unknown: postcondition unmet and precondition changed,
    /// or the command outcome could not be established.
    Indeterminate { error: String },
}

impl ActionState {
    /// The action needs no further execution.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        match self {
            Self::AlreadySatisfied { .. } | Self::Completed { .. } => true,
            Self::Started | Self::Failed { .. } | Self::Indeterminate { .. } => false,
        }
    }
}

/// Whether an action may move from `from` to `to`.
#[must_use]
pub const fn legal_action_transition(from: Option<&ActionState>, to: &ActionState) -> bool {
    use ActionState as S;
    match (from, to) {
        // Recovery retries a verified failure or an indeterminate action
        // whose precondition still holds, or records convergence it
        // observes afterwards.
        (None, S::Started | S::AlreadySatisfied { .. })
        | (Some(S::Started), S::Completed { .. } | S::Failed { .. } | S::Indeterminate { .. })
        | (Some(S::Failed { .. }), S::Started | S::Completed { .. })
        | (Some(S::Indeterminate { .. }), S::Started | S::Completed { .. } | S::Failed { .. }) => {
            true
        }
        (None, S::Completed { .. } | S::Failed { .. } | S::Indeterminate { .. })
        | (Some(S::Started), S::Started | S::AlreadySatisfied { .. })
        | (
            Some(S::Failed { .. }),
            S::AlreadySatisfied { .. } | S::Failed { .. } | S::Indeterminate { .. },
        )
        | (Some(S::Indeterminate { .. }), S::AlreadySatisfied { .. } | S::Indeterminate { .. })
        | (Some(S::AlreadySatisfied { .. } | S::Completed { .. }), _) => false,
    }
}

/// One journal event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "A: NativeIntent, C: NativeIntent")]
pub enum JournalEvent<A, C> {
    /// Complete intent became durable (state `Established`).
    Established { intent: Box<OperationIntent<A, C>> },
    /// Operation state transition (never `Established`).
    Transition {
        operation_id: OperationId,
        state: OperationState,
    },
    /// Action state transition.
    Action {
        operation_id: OperationId,
        action_id: ActionId,
        state: ActionState,
        detail: Option<String>,
    },
}

/// Record body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "A: NativeIntent, C: NativeIntent")]
pub enum RecordBody<A, C> {
    Header(JournalHeader),
    Event(JournalEvent<A, C>),
}

/// One chained record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound = "A: NativeIntent, C: NativeIntent")]
pub struct JournalRecord<A, C> {
    pub sequence: u64,
    pub prev: ChainDigest,
    pub digest: ChainDigest,
    pub body: RecordBody<A, C>,
}

fn chain_digest<A: NativeIntent, C: NativeIntent>(
    prev: ChainDigest,
    sequence: u64,
    body: &RecordBody<A, C>,
) -> Result<ChainDigest, serde_json::Error> {
    let canonical = serde_json::to_vec(&(sequence, body))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&prev.0);
    hasher.update(&canonical);
    Ok(ChainDigest(*hasher.finalize().as_bytes()))
}

// ============================================================================
// Fold
// ============================================================================

/// Folded state of one operation.
#[derive(Debug, Clone)]
pub struct FoldedOperation<A, C> {
    pub intent: OperationIntent<A, C>,
    pub state: OperationState,
    pub actions: BTreeMap<ActionId, ActionState>,
}

impl<A: NativeIntent, C: NativeIntent> FoldedOperation<A, C> {
    /// The first action in intent order that is not done.
    #[must_use]
    pub fn next_incomplete(&self) -> Option<&NativeAction<A, C>> {
        self.intent.actions.iter().find(|action| {
            !self
                .actions
                .get(&action.action_id)
                .is_some_and(ActionState::is_done)
        })
    }
}

/// Folded journal state.
#[derive(Debug, Clone)]
pub struct FoldedJournal<A, C> {
    pub header: Option<JournalHeader>,
    pub operations: BTreeMap<OperationId, FoldedOperation<A, C>>,
    pub next_sequence: u64,
    pub last_digest: ChainDigest,
}

impl<A: NativeIntent, C: NativeIntent> Default for FoldedJournal<A, C> {
    fn default() -> Self {
        Self {
            header: None,
            operations: BTreeMap::new(),
            next_sequence: 0,
            last_digest: ChainDigest::GENESIS,
        }
    }
}

impl<A: NativeIntent, C: NativeIntent> FoldedJournal<A, C> {
    /// Operations that still need recovery or authorization, in
    /// identifier (creation) order.
    #[must_use]
    pub fn incomplete(&self) -> Vec<&FoldedOperation<A, C>> {
        self.operations
            .values()
            .filter(|operation| operation.state.is_incomplete())
            .collect()
    }

    /// Validate and apply one event without writing it.
    ///
    /// # Errors
    ///
    /// Describes the violated rule.
    pub fn apply(&mut self, event: &JournalEvent<A, C>) -> Result<(), String> {
        if self.header.is_none() {
            return Err("event precedes journal header".into());
        }
        match event {
            JournalEvent::Established { intent } => self.establish(intent)?,
            JournalEvent::Transition {
                operation_id,
                state,
            } => {
                let operation = self
                    .operations
                    .get_mut(operation_id)
                    .ok_or_else(|| format!("transition for unknown operation {operation_id}"))?;
                if !legal_transition(Some(&operation.state), state) {
                    return Err(format!(
                        "illegal operation transition {:?} -> {state:?}",
                        operation.state
                    ));
                }
                match state {
                    OperationState::PendingAuthorization { action_id }
                    | OperationState::Recovering { action_id } => {
                        let next = operation.next_incomplete().map(|action| &action.action_id);
                        if next != Some(action_id) {
                            return Err(format!(
                                "authorization state names {action_id}, next incomplete is {next:?}"
                            ));
                        }
                    }
                    OperationState::Completed => {
                        if let Some(next) = operation.next_incomplete() {
                            return Err(format!(
                                "operation completed with incomplete action {}",
                                next.action_id
                            ));
                        }
                    }
                    OperationState::Established
                    | OperationState::RecoveryRequired { .. }
                    | OperationState::Failed { .. } => {}
                }
                operation.state = state.clone();
            }
            JournalEvent::Action {
                operation_id,
                action_id,
                state,
                ..
            } => {
                let operation = self
                    .operations
                    .get_mut(operation_id)
                    .ok_or_else(|| format!("action for unknown operation {operation_id}"))?;
                if operation.state.is_terminal() {
                    return Err(format!(
                        "action recorded after terminal state {:?}",
                        operation.state
                    ));
                }
                if operation.intent.action(action_id).is_none() {
                    return Err(format!("action {action_id} not in intent"));
                }
                let next = operation
                    .next_incomplete()
                    .map(|action| action.action_id.clone());
                if next.as_ref() != Some(action_id) {
                    return Err(format!(
                        "action {action_id} out of order; next incomplete is {next:?}"
                    ));
                }
                let previous = operation.actions.get(action_id);
                if !legal_action_transition(previous, state) {
                    return Err(format!(
                        "illegal action transition {previous:?} -> {state:?}"
                    ));
                }
                operation.actions.insert(action_id.clone(), state.clone());
            }
        }
        Ok(())
    }

    fn establish(&mut self, intent: &OperationIntent<A, C>) -> Result<(), String> {
        if self.operations.contains_key(&intent.operation_id) {
            return Err(format!(
                "operation {} established twice",
                intent.operation_id
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for action in &intent.actions {
            if !seen.insert(action.action_id.clone()) {
                return Err(format!("duplicate action id {}", action.action_id));
            }
        }
        if !legal_transition(None, &OperationState::Established) {
            return Err("state machine forbids establishment".into());
        }
        self.operations.insert(
            intent.operation_id,
            FoldedOperation {
                intent: intent.clone(),
                state: OperationState::Established,
                actions: BTreeMap::new(),
            },
        );
        Ok(())
    }
}

// ============================================================================
// Parsing
// ============================================================================

/// Why a journal cannot be opened.
#[derive(Debug, thiserror::Error)]
pub enum JournalOpenError {
    #[error("journal custody: {0}")]
    Custody(#[from] sesame_platform_unix::v1::custody::CustodyError),
    #[error("journal corrupt at record {sequence}: {detail}")]
    Corrupt { sequence: u64, detail: String },
    #[error("journal schema {found} is not supported (expected {JOURNAL_SCHEMA_VERSION})")]
    IncompatibleSchema { found: u32 },
    #[error("journal belongs to product {found}, not {expected}")]
    ProductConflict { found: String, expected: String },
    #[error("journal encoding: {0}")]
    Encoding(#[from] serde_json::Error),
}

/// Parsed file contents.
struct Parsed<A, C> {
    folded: FoldedJournal<A, C>,
    /// Byte length through the last valid record.
    valid_len: u64,
    /// A torn final line exists after `valid_len`.
    torn: bool,
}

fn parse<A: NativeIntent, C: NativeIntent>(bytes: &[u8]) -> Result<Parsed<A, C>, JournalOpenError> {
    let mut folded = FoldedJournal::default();
    let mut valid_len = 0_u64;
    for chunk in bytes.split_inclusive(|byte| *byte == b'\n') {
        let Some((b'\n', line)) = chunk.split_last() else {
            // Final chunk without a terminating newline: torn tail.
            return Ok(Parsed {
                folded,
                valid_len,
                torn: true,
            });
        };
        let sequence = folded.next_sequence;
        let corrupt = |detail: String| JournalOpenError::Corrupt { sequence, detail };
        let record: JournalRecord<A, C> =
            serde_json::from_slice(line).map_err(|error| corrupt(error.to_string()))?;
        if record.sequence != sequence {
            return Err(corrupt(format!(
                "sequence {} out of order",
                record.sequence
            )));
        }
        if record.prev != folded.last_digest {
            return Err(corrupt("chain broken".into()));
        }
        let expected = chain_digest(record.prev, record.sequence, &record.body)
            .map_err(|error| corrupt(error.to_string()))?;
        if expected != record.digest {
            return Err(corrupt("digest mismatch".into()));
        }
        match (&record.body, sequence) {
            (RecordBody::Header(header), 0) => {
                if header.schema_version != JOURNAL_SCHEMA_VERSION {
                    return Err(JournalOpenError::IncompatibleSchema {
                        found: header.schema_version,
                    });
                }
                folded.header = Some(header.clone());
            }
            (RecordBody::Header(_), _) => return Err(corrupt("header after record 0".into())),
            (RecordBody::Event(_), 0) => {
                return Err(corrupt("first record is not a header".into()));
            }
            (RecordBody::Event(event), _) => folded.apply(event).map_err(corrupt)?,
        }
        folded.next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| corrupt("sequence overflow".into()))?;
        folded.last_digest = record.digest;
        let chunk_len =
            u64::try_from(chunk.len()).map_err(|_| corrupt("record length overflow".into()))?;
        valid_len = valid_len
            .checked_add(chunk_len)
            .ok_or_else(|| corrupt("journal length overflow".into()))?;
    }
    Ok(Parsed {
        folded,
        valid_len,
        torn: false,
    })
}

fn encode_record<A: NativeIntent, C: NativeIntent>(
    folded: &FoldedJournal<A, C>,
    body: RecordBody<A, C>,
) -> Result<(JournalRecord<A, C>, Vec<u8>), serde_json::Error> {
    let sequence = folded.next_sequence;
    let prev = folded.last_digest;
    let digest = chain_digest(prev, sequence, &body)?;
    let record = JournalRecord {
        sequence,
        prev,
        digest,
        body,
    };
    let mut line = serde_json::to_vec(&record)?;
    line.push(b'\n');
    Ok((record, line))
}

// ============================================================================
// File store
// ============================================================================

struct Inner<A, C> {
    file: sesame_platform_unix::v1::custody::CustodyFile,
    folded: FoldedJournal<A, C>,
    len: u64,
    poisoned: bool,
}

/// File-backed journal under root custody.
pub struct FileJournal<A, C> {
    inner: Mutex<Inner<A, C>>,
}

/// Identity the journal header must match.
#[derive(Debug, Clone)]
pub struct JournalIdentity {
    pub product_domain: String,
    pub helper_version: String,
}

impl<A: NativeIntent, C: NativeIntent> FileJournal<A, C> {
    /// Open (creating if absent) `file_name` in `directory`, take the
    /// lifetime writer lock, repair a torn tail with preserved
    /// evidence, and validate every record.
    ///
    /// # Errors
    ///
    /// Custody violations, another live writer, corruption, schema or
    /// product conflicts.
    pub fn open(
        directory: &Path,
        custody: sesame_platform_unix::v1::custody::CustodyPolicy,
        file_name: &str,
        identity: &JournalIdentity,
    ) -> Result<Self, JournalOpenError> {
        let trusted =
            sesame_platform_unix::v1::custody::TrustedDirectory::open(directory, custody)?;
        let mut file = trusted.open_append(file_name)?;
        file.try_lock_exclusive_until_close()?;
        let bytes = file.read_all(MAX_JOURNAL_BYTES)?;
        let parsed = parse::<A, C>(&bytes)?;
        if parsed.torn {
            let evidence = format!("{file_name}.broken.{}", parsed.folded.next_sequence);
            trusted.preserve_copy(file_name, &evidence, MAX_JOURNAL_BYTES)?;
            file.truncate(parsed.valid_len)?;
            file.sync()?;
            tracing::warn!(evidence, "repaired torn journal tail");
        }
        let mut inner = Inner {
            file,
            folded: parsed.folded,
            len: parsed.valid_len,
            poisoned: false,
        };
        if let Some(header) = &inner.folded.header {
            if header.product_domain != identity.product_domain {
                return Err(JournalOpenError::ProductConflict {
                    found: header.product_domain.clone(),
                    expected: identity.product_domain.clone(),
                });
            }
        } else {
            let header = JournalHeader {
                schema_version: JOURNAL_SCHEMA_VERSION,
                journal_id: uuid::Uuid::now_v7(),
                product_domain: identity.product_domain.clone(),
                helper_version: identity.helper_version.clone(),
            };
            let (record, line) = encode_record(&inner.folded, RecordBody::Header(header.clone()))?;
            inner.file.append(&line)?;
            inner.file.sync()?;
            // Header is record 0 of an empty file.
            inner.len = u64::try_from(line.len()).map_err(|_| JournalOpenError::Corrupt {
                sequence: 0,
                detail: "header length overflow".into(),
            })?;
            inner.folded.header = Some(header);
            inner.folded.next_sequence = 1;
            inner.folded.last_digest = record.digest;
        }
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }
}

impl<A: NativeIntent, C: NativeIntent> JournalStore<A, C> for FileJournal<A, C> {
    fn append(&self, event: JournalEvent<A, C>) -> Result<JournalRecord<A, C>, JournalAppendError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| JournalAppendError::Poisoned)?;
        if inner.poisoned {
            return Err(JournalAppendError::Poisoned);
        }
        let mut next = inner.folded.clone();
        next.apply(&event)
            .map_err(|detail| JournalAppendError::Rejected { detail })?;
        let following_sequence = inner.folded.next_sequence.checked_add(1).ok_or_else(|| {
            JournalAppendError::Rejected {
                detail: "journal sequence exhausted".into(),
            }
        })?;
        let (record, line) =
            encode_record(&inner.folded, RecordBody::Event(event)).map_err(|error| {
                JournalAppendError::NotWritten {
                    source: Box::new(error),
                }
            })?;
        let original_len = inner.len;
        let appended_len = u64::try_from(line.len())
            .ok()
            .and_then(|len| original_len.checked_add(len))
            .ok_or_else(|| JournalAppendError::Rejected {
                detail: "journal length exhausted".into(),
            })?;
        if let Err(write_error) = inner.file.append(&line) {
            return if inner
                .file
                .truncate(original_len)
                .and_then(|()| inner.file.sync())
                .is_ok()
            {
                Err(JournalAppendError::NotWritten {
                    source: Box::new(write_error),
                })
            } else {
                inner.poisoned = true;
                Err(JournalAppendError::DurabilityIndeterminate {
                    source: Box::new(write_error),
                })
            };
        }
        if let Err(sync_error) = inner.file.sync() {
            inner.poisoned = true;
            return Err(JournalAppendError::DurabilityIndeterminate {
                source: Box::new(sync_error),
            });
        }
        next.next_sequence = following_sequence;
        next.last_digest = record.digest;
        inner.folded = next;
        inner.len = appended_len;
        Ok(record)
    }

    fn folded(&self) -> Result<FoldedJournal<A, C>, JournalAppendError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| JournalAppendError::Poisoned)?;
        if inner.poisoned {
            return Err(JournalAppendError::Poisoned);
        }
        Ok(inner.folded.clone())
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use sesame_platform_unix::v1::custody::CustodyPolicy;
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_storage_types::v1::plan::StorageEffect;
    use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};

    use super::*;

    type TestJournal = FileJournal<String, String>;

    fn identity() -> JournalIdentity {
        JournalIdentity {
            product_domain: "zip.scopecreep.open-sesame".into(),
            helper_version: "test".into(),
        }
    }

    fn action(id: &str) -> NativeAction<String, String> {
        NativeAction {
            action_id: ActionId::new(id).unwrap(),
            effect: StorageEffect::CreateStorage,
            action: format!("do-{id}"),
            precondition: "absent".into(),
            postcondition: "present".into(),
            recovery: RecoveryPolicy::RetryIfPreconditionsUnchanged,
            convergence: ConvergencePolicy::bounded(
                Duration::from_secs(1),
                Duration::from_millis(100),
            )
            .unwrap(),
        }
    }

    fn intent(operation_id: OperationId) -> Box<OperationIntent<String, String>> {
        Box::new(OperationIntent {
            operation_id,
            plan_id: PlanId::generate(),
            recovery_principal: crate::v1::testing::TestPrincipal::test_default()
                .recovery_principal(),
            canonical_spec: WorkspaceStorageSpec::default_for_user(
                sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
            ),
            spec_digest: Digest::from_bytes([1; 32]),
            evidence_digest: Digest::from_bytes([2; 32]),
            effect_digest: Digest::from_bytes([3; 32]),
            effects: vec![StorageEffect::CreateStorage],
            storage_identity: None,
            protocol_version: crate::v1::testing::PROTOCOL_VERSION,
            backend_version: "test".into(),
            actions: vec![action("one"), action("two")],
        })
    }

    fn open(path: &Path) -> TestJournal {
        TestJournal::open(path, CustodyPolicy::user_private(), "journal", &identity()).unwrap()
    }

    fn act(
        operation_id: OperationId,
        id: &str,
        state: ActionState,
    ) -> JournalEvent<String, String> {
        JournalEvent::Action {
            operation_id,
            action_id: ActionId::new(id).unwrap(),
            state,
            detail: None,
        }
    }

    fn completed() -> ActionState {
        ActionState::Completed {
            observed_identity: None,
            deferred: None,
        }
    }

    #[test]
    fn records_survive_reopen_and_fold_to_latest_state() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        {
            let journal = open(&path);
            journal
                .append(JournalEvent::Established { intent: intent(op) })
                .unwrap();
            journal
                .append(act(op, "one", ActionState::Started))
                .unwrap();
            journal.append(act(op, "one", completed())).unwrap();
        }
        let folded = open(&path).folded().unwrap();
        let operation = &folded.operations[&op];
        assert_eq!(operation.state, OperationState::Established);
        assert_eq!(
            operation.actions[&ActionId::new("one").unwrap()],
            completed()
        );
        assert_eq!(
            operation.next_incomplete().unwrap().action_id,
            ActionId::new("two").unwrap()
        );
        assert_eq!(folded.next_sequence, 4);
    }

    #[test]
    fn fold_regression_established_starts_with_no_action_states() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        let journal = open(&path);
        journal
            .append(JournalEvent::Established { intent: intent(op) })
            .unwrap();
        assert!(journal.folded().unwrap().operations[&op].actions.is_empty());
    }

    #[test]
    fn second_writer_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let _first = open(&path);
        assert!(matches!(
            TestJournal::open(&path, CustodyPolicy::user_private(), "journal", &identity()),
            Err(JournalOpenError::Custody(
                sesame_platform_unix::v1::custody::CustodyError::Locked { .. }
            ))
        ));
    }

    #[test]
    fn product_conflict_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        drop(open(&path));
        let other = JournalIdentity {
            product_domain: "io.example.other".into(),
            helper_version: "test".into(),
        };
        assert!(matches!(
            TestJournal::open(&path, CustodyPolicy::user_private(), "journal", &other),
            Err(JournalOpenError::ProductConflict { .. })
        ));
    }

    #[test]
    fn torn_tail_is_repaired_and_evidence_preserved() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        {
            let journal = open(&path);
            journal
                .append(JournalEvent::Established { intent: intent(op) })
                .unwrap();
        }
        let file = path.join("journal");
        let valid = std::fs::read(&file).unwrap();
        let mut torn = valid.clone();
        torn.extend_from_slice(b"{\"sequence\":2,\"prev\":\"ab");
        std::fs::write(&file, &torn).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let journal = open(&path);
        assert_eq!(std::fs::read(&file).unwrap(), valid);
        assert_eq!(std::fs::read(path.join("journal.broken.2")).unwrap(), torn);
        journal
            .append(act(op, "one", ActionState::Started))
            .unwrap();
    }

    #[test]
    fn tampered_middle_record_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        {
            let journal = open(&path);
            journal
                .append(JournalEvent::Established { intent: intent(op) })
                .unwrap();
            journal
                .append(act(op, "one", ActionState::Started))
                .unwrap();
        }
        let file = path.join("journal");
        let text = std::fs::read_to_string(&file).unwrap();
        let tampered = text.replacen("\"do-one\"", "\"do-evil\"", 1);
        assert_ne!(text, tampered);
        std::fs::write(&file, tampered).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            TestJournal::open(&path, CustodyPolicy::user_private(), "journal", &identity()),
            Err(JournalOpenError::Corrupt { sequence: 1, .. })
        ));
    }

    #[test]
    fn removed_middle_record_breaks_chain() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        {
            let journal = open(&path);
            journal
                .append(JournalEvent::Established { intent: intent(op) })
                .unwrap();
            journal
                .append(act(op, "one", ActionState::Started))
                .unwrap();
            journal.append(act(op, "one", completed())).unwrap();
        }
        let file = path.join("journal");
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let spliced = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[3]);
        std::fs::write(&file, spliced).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            TestJournal::open(&path, CustodyPolicy::user_private(), "journal", &identity()),
            Err(JournalOpenError::Corrupt { sequence: 2, .. })
        ));
    }

    #[test]
    fn illegal_events_are_rejected_without_writing() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        let journal = open(&path);
        journal
            .append(JournalEvent::Established { intent: intent(op) })
            .unwrap();
        let before = std::fs::read(path.join("journal")).unwrap();
        for event in [
            act(op, "one", completed()),
            act(op, "two", ActionState::Started),
            act(op, "absent", ActionState::Started),
            JournalEvent::Established { intent: intent(op) },
            JournalEvent::Transition {
                operation_id: op,
                state: OperationState::Completed,
            },
            JournalEvent::Transition {
                operation_id: op,
                state: OperationState::Recovering {
                    action_id: ActionId::new("one").unwrap(),
                },
            },
            JournalEvent::Transition {
                operation_id: op,
                state: OperationState::PendingAuthorization {
                    action_id: ActionId::new("two").unwrap(),
                },
            },
        ] {
            assert!(
                matches!(
                    journal.append(event.clone()),
                    Err(JournalAppendError::Rejected { .. })
                ),
                "{event:?}"
            );
        }
        assert_eq!(std::fs::read(path.join("journal")).unwrap(), before);
    }

    #[test]
    fn already_satisfied_is_only_legal_first() {
        assert!(legal_action_transition(
            None,
            &ActionState::AlreadySatisfied {
                observed_identity: None
            }
        ));
        assert!(!legal_action_transition(
            Some(&ActionState::Started),
            &ActionState::AlreadySatisfied {
                observed_identity: None
            }
        ));
    }

    #[test]
    fn pending_and_recovering_name_next_incomplete_action() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        let journal = open(&path);
        journal
            .append(JournalEvent::Established { intent: intent(op) })
            .unwrap();
        journal
            .append(act(op, "one", ActionState::Started))
            .unwrap();
        journal.append(act(op, "one", completed())).unwrap();
        let two = ActionId::new("two").unwrap();
        journal
            .append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::PendingAuthorization {
                    action_id: two.clone(),
                },
            })
            .unwrap();
        journal
            .append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::Recovering {
                    action_id: two.clone(),
                },
            })
            .unwrap();
        journal
            .append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::PendingAuthorization { action_id: two },
            })
            .unwrap();
    }

    #[test]
    fn completion_requires_every_action_done() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let op = OperationId::generate();
        let journal = open(&path);
        journal
            .append(JournalEvent::Established { intent: intent(op) })
            .unwrap();
        journal
            .append(act(
                op,
                "one",
                ActionState::AlreadySatisfied {
                    observed_identity: None,
                },
            ))
            .unwrap();
        journal
            .append(act(op, "two", ActionState::Started))
            .unwrap();
        journal.append(act(op, "two", completed())).unwrap();
        journal
            .append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::Completed,
            })
            .unwrap();
        assert!(journal.folded().unwrap().incomplete().is_empty());
        assert!(matches!(
            journal.append(act(op, "two", ActionState::Started)),
            Err(JournalAppendError::Rejected { .. })
        ));
    }

    #[test]
    fn journal_file_has_exact_custody_mode() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        drop(open(&path));
        let mode = std::fs::metadata(path.join("journal"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o600);
    }
}
