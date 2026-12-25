//! Durable, append-only, hash-chained operation journal.
//!
//! Format (schema 2), one JSON record per newline-terminated line:
//!
//! ```text
//! {"sequence":0,"prev":"00…00","digest":"…","body":{"Header":{…}}}
//! {"sequence":1,"prev":"<digest 0>","digest":"…","body":{"Event":{…}}}
//! ```
//!
//! `digest = BLAKE3(domain ‖ prev ‖ u64be(sequence) ‖ u64be(len(body)) ‖ body)`.
//! Record 0 binds schema, journal identity and product domain. The link
//! detects inconsistent edits; it cannot prove that a suffix is present.
//!
//! Integrity:
//! - only a matching complete header permits repair. A subsequent
//!   incomplete frame shorter than the frame limit is a torn tail; it is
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
//! Replay retains one bounded frame and a fold with a separate entry
//! budget. Preservation streams the locked file again and compares its
//! fingerprint before publishing the evidence.
//!
//! The fold enforces the single operation state machine
//! (`sesame_storage_types::v1::operation`) and the action state
//! machine below, including strict intent order. Establishment and replay
//! require exact agreement between authorized effects and native actions.

use std::collections::BTreeMap;
use std::collections::btree_map::{Entry, OccupiedEntry};
use std::fmt;
use std::io::{self, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyFile, Evidence};
use sesame_storage_types::v1::operation::{ActionId, OperationState, legal_transition};
use sesame_storage_types::v1::outcome::{Completion, DeferralReason};
use sesame_storage_types::v1::plan::{Digest, OperationId, PlanId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::RecoveryPolicy;

use crate::v1::traits::{JournalAppendError, JournalStore};
use sesame_storage_backend::v1::{NativeAction, NativeIntent};
use sesame_storage_types::v1::authorization::principal::RecoveryPrincipal;
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_types::v1::exact::{Decode, DecodeOwned, Encode, Payload};
use sesame_types::v1::log_frame::{Failure, Frame, Link, Replay, Step, Writer, end_position};

/// Selects the domain-separated binary link over the stored JSON body.
pub const JOURNAL_SCHEMA_VERSION: u32 = 2;

/// Inclusive bound on the journal, including every terminating LF.
pub const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

// An intent carries the full native plan. Subsequent records each report
// one action or operation state, including its disposition and identity.
const STATE_FRAME_BYTES: u64 = 64 * 1024;
const INTENT_FRAME_BYTES: u64 = 4 * 1024 * 1024;

// Leave room for the envelope, fixed fields, action identifier and LF.
const IDENTITY_BYTES: u64 = 32 * 1024;

#[cfg(test)]
std::thread_local! {
    pub(super) static REFUSE_IDENTITY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Never shorten or discard an identity to turn an observation into success.
pub(super) fn admits_identity(identity: &StorageIdentity) -> bool {
    let capacity = IDENTITY_BYTES;
    #[cfg(test)]
    let capacity = if REFUSE_IDENTITY.replace(false) {
        1
    } else {
        capacity
    };
    let mut writer = Writer::new(capacity + 1);
    sesame_types::v1::archive::write(&mut writer, identity).is_ok()
        && sesame_types::v1::archive::decode::<StorageIdentity>(writer.payload_mut())
            .is_ok_and(|decoded| &decoded == identity)
}

// Cardinality is independent of file length: a short effect name or
// action can expand into a larger typed value and a tree entry. Account
// for every future action state before accepting the operation.
const MAX_FOLD_ENTRIES: usize = 65_536;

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
/// Keys: 0 `schema_version`, 1 `journal_id`, 2 `product_domain`, 3 `helper_version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalHeader {
    pub schema_version: u32,
    pub journal_id: uuid::Uuid,
    /// Generated product domain; a different domain is a conflict.
    #[serde(with = "sesame_types::v1::exact::identifier::product_domain")]
    pub product_domain: String,
    /// Helper build that created the journal (diagnostic).
    #[serde(with = "sesame_types::v1::exact::identifier::build")]
    pub helper_version: String,
}

/// Complete durable intent of one operation.
/// Keys: 0 `operation_id`, 1 `plan_id`, 2 `recovery_principal`, 3 `canonical_spec`,
/// 4 `spec_digest`, 5 `evidence_digest`, 6 `effect_digest`, 7 `effects`,
/// 8 `storage_identity`, 9 `protocol_version`, 10 `backend_version`, 11 `actions`.
///
/// ```compile_fail,E0599
/// use sesame_storage_backend::v1::NativeIntent;
/// use sesame_storage_engine::v1::journal::OperationIntent;
/// fn duplicate<A: NativeIntent, C: NativeIntent>(intent: OperationIntent<A, C>) {
///     let _ = intent.clone();
/// }
/// ```
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(
    serialize = "NativeAction<A, C>: Encode",
    deserialize = "NativeAction<A, C>: Decode<'de>"
))]
pub struct OperationIntent<A: NativeIntent, C: NativeIntent> {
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
    #[serde(with = "sesame_types::v1::exact::identifier::build")]
    pub backend_version: String,
    /// Exact actions in execution order.
    pub actions: Vec<NativeAction<A, C>>,
}

impl<A: NativeIntent, C: NativeIntent> TryFrom<&Self> for OperationIntent<A, C> {
    type Error = std::collections::TryReserveError;

    fn try_from(intent: &Self) -> Result<Self, Self::Error> {
        Ok(Self {
            recovery_principal: RecoveryPrincipal::try_from(&intent.recovery_principal)?,
            canonical_spec: WorkspaceStorageSpec::try_from(&intent.canonical_spec)?,
            effects: super::plan_store::retain_effects(&intent.effects)?,
            storage_identity: intent
                .storage_identity
                .as_ref()
                .map(StorageIdentity::try_from)
                .transpose()?,
            backend_version: sesame_types::v1::own_text(&intent.backend_version)?,
            actions: NativeAction::retain_all(&intent.actions)?,
            ..*intent
        })
    }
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
/// Variants: 0 `Started`, 1 `AlreadySatisfied` (0 `observed_identity`),
/// 2 `Completed` (0 `observed_identity`, 1 `disposition`), 3 `Failed`, 4 `Indeterminate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[repr(u8)]
pub enum ActionState {
    /// Recorded before the native command runs. A command that fails is
    /// run again under this one record while the action's precondition
    /// holds and its deadline has not passed.
    Started = 0,
    /// The postcondition held before the helper acted; never
    /// attributed to or reverted by the helper.
    AlreadySatisfied {
        observed_identity: Option<StorageIdentity>,
    } = 1,
    /// The helper's action converged to its postcondition.
    Completed {
        observed_identity: Option<StorageIdentity>,
        disposition: Disposition,
    } = 2,
    /// Verified failure: postcondition unmet, precondition unchanged.
    Failed = 3,
    /// Outcome unknown: postcondition unmet and precondition changed,
    /// or the command outcome could not be established.
    Indeterminate = 4,
}

/// Result of convergence. Variants: 0 `Completed`, 1 `Deferred`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Disposition {
    Completed(Completion) = 0,
    Deferred(DeferralReason) = 1,
}

impl TryFrom<&Self> for ActionState {
    type Error = std::collections::TryReserveError;

    fn try_from(state: &Self) -> Result<Self, Self::Error> {
        Ok(match state {
            Self::Started => Self::Started,
            Self::AlreadySatisfied { observed_identity } => Self::AlreadySatisfied {
                observed_identity: observed_identity
                    .as_ref()
                    .map(StorageIdentity::try_from)
                    .transpose()?,
            },
            Self::Completed {
                observed_identity,
                disposition,
            } => Self::Completed {
                observed_identity: observed_identity
                    .as_ref()
                    .map(StorageIdentity::try_from)
                    .transpose()?,
                disposition: *disposition,
            },
            Self::Failed => Self::Failed,
            Self::Indeterminate => Self::Indeterminate,
        })
    }
}

impl ActionState {
    /// The action needs no further execution.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        match self {
            Self::AlreadySatisfied { .. } | Self::Completed { .. } => true,
            Self::Started | Self::Failed | Self::Indeterminate => false,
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
        | (Some(S::Started), S::Completed { .. } | S::Failed | S::Indeterminate)
        | (Some(S::Failed), S::Started | S::Completed { .. })
        | (Some(S::Indeterminate), S::Started | S::Completed { .. } | S::Failed) => true,
        (None, S::Completed { .. } | S::Failed | S::Indeterminate)
        | (Some(S::Started), S::Started | S::AlreadySatisfied { .. })
        | (Some(S::Failed), S::AlreadySatisfied { .. } | S::Failed | S::Indeterminate)
        | (Some(S::Indeterminate), S::AlreadySatisfied { .. } | S::Indeterminate)
        | (Some(S::AlreadySatisfied { .. } | S::Completed { .. }), _) => false,
    }
}

/// One journal event.
/// Variants: 0 `Established` (0 `intent`), 1 `Transition` (0 `operation_id`,
/// 1 `state`), 2 `Action` (0 `operation_id`, 1 `action_id`, 2 `state`).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[repr(u8)]
#[serde(bound(
    serialize = "OperationIntent<A, C>: Encode",
    deserialize = "OperationIntent<A, C>: Decode<'de>"
))]
#[expect(
    clippy::large_enum_variant,
    reason = "each event, including each fake journal slot, pays for an inline intent to avoid infallible Box allocation"
)]
pub enum JournalEvent<A: NativeIntent, C: NativeIntent> {
    /// Complete intent became durable (state `Established`).
    Established { intent: OperationIntent<A, C> },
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
    },
}

/// Record body.
/// Variants: 0 `Header` (0 `header`), 1 `Event` (0 `event`).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[repr(u8)]
#[serde(bound(
    serialize = "JournalEvent<A, C>: Encode",
    deserialize = "JournalEvent<A, C>: Decode<'de>"
))]
#[expect(
    clippy::large_enum_variant,
    reason = "even headers reserve intent-sized storage; replay retains only the current frame and its conversion"
)]
pub enum RecordBody<A: NativeIntent, C: NativeIntent> {
    Header(JournalHeader),
    Event(JournalEvent<A, C>),
}

/// One chained record.
///
/// Even a header cannot instantiate a journal with guarded action storage.
///
/// ```compile_fail,E0277
/// use sesame_storage_engine::v1::journal::JournalRecord;
/// use sesame_storage_backend::v1::NativeIntent;
/// use sesame_types::v1::{GuardedRecord, exact::Payload};
/// struct Credential;
/// impl Payload for Credential { type Storage = GuardedRecord; }
/// fn invalid<C: NativeIntent>(_: &JournalRecord<Credential, C>) {}
/// ```
#[derive(Debug)]
pub struct JournalRecord<A: NativeIntent, C: NativeIntent> {
    pub sequence: u64,
    pub prev: ChainDigest,
    pub digest: ChainDigest,
    pub body: RecordBody<A, C>,
}

/// Keys: 0 `sequence`, 1 `prev`, 2 `digest`, 3 `body`. The frame owns
/// the bytes covered by the link, including whitespace inside the body.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Wire<B> {
    sequence: u64,
    prev: ChainDigest,
    digest: ChainDigest,
    body: B,
}

impl<A: NativeIntent, C: NativeIntent> TryFrom<&Wire<RecordBody<A, C>>> for JournalRecord<A, C> {
    type Error = std::collections::TryReserveError;

    fn try_from(wire: &Wire<RecordBody<A, C>>) -> Result<Self, Self::Error> {
        use sesame_types::v1::own_text;
        let body = match &wire.body {
            RecordBody::Header(header) => RecordBody::Header(JournalHeader {
                product_domain: own_text(&header.product_domain)?,
                helper_version: own_text(&header.helper_version)?,
                ..*header
            }),
            RecordBody::Event(event) => RecordBody::Event(JournalEvent::try_from(event)?),
        };
        Ok(Self {
            sequence: wire.sequence,
            prev: wire.prev,
            digest: wire.digest,
            body,
        })
    }
}

impl<A: NativeIntent, C: NativeIntent> TryFrom<&Self> for JournalEvent<A, C> {
    type Error = std::collections::TryReserveError;

    fn try_from(event: &Self) -> Result<Self, Self::Error> {
        Ok(match event {
            Self::Established { intent } => Self::Established {
                intent: OperationIntent::try_from(intent)?,
            },
            Self::Action {
                operation_id,
                action_id,
                state,
            } => Self::Action {
                operation_id: *operation_id,
                action_id: ActionId::try_from(action_id)?,
                state: ActionState::try_from(state)?,
            },
            Self::Transition {
                operation_id,
                state,
            } => Self::Transition {
                operation_id: *operation_id,
                state: OperationState::try_from(state)?,
            },
        })
    }
}

impl<A: NativeIntent, C: NativeIntent> Payload for RecordBody<A, C> {
    type Storage = Vec<u8>;
}

// Keep the authenticated input attached to the decoded body until retention.
struct Received<'frame, A: NativeIntent, C: NativeIntent> {
    wire: Wire<RecordBody<A, C>>,
    covered: &'frame [u8],
}

impl<A: NativeIntent, C: NativeIntent> Received<'_, A, C> {
    fn retain(&self) -> Result<JournalRecord<A, C>, JournalOpenError> {
        let wire = &self.wire;
        let digest = chain_digest(wire.prev, wire.sequence, self.covered)
            .map_err(JournalOpenError::Encoding)?;
        if digest != wire.digest {
            return Err(JournalOpenError::Corrupt {
                sequence: wire.sequence,
                detail: "digest mismatch".into(),
            });
        }
        JournalRecord::try_from(wire).map_err(JournalOpenError::from)
    }
}

impl<A: NativeIntent, C: NativeIntent> RecordBody<A, C> {
    fn frame_limit(&self) -> u64 {
        match self {
            Self::Event(JournalEvent::Established { .. }) => INTENT_FRAME_BYTES,
            Self::Header(_)
            | Self::Event(JournalEvent::Action { .. } | JournalEvent::Transition { .. }) => {
                STATE_FRAME_BYTES
            }
        }
    }
}

// The envelope fixes the outer field order and lowercase hex spelling. The
// body is the last value, so it needs no delimiter search or re-encoding.
fn prefix(sequence: u64, prev: ChainDigest, digest: ChainDigest) -> String {
    let prev = blake3::Hash::from_bytes(prev.0).to_hex();
    let digest = blake3::Hash::from_bytes(digest.0).to_hex();
    format!("{{\"sequence\":{sequence},\"prev\":\"{prev}\",\"digest\":\"{digest}\",\"body\":")
}

fn chain_digest(
    prev: ChainDigest,
    sequence: u64,
    body: &[u8],
) -> Result<ChainDigest, &'static str> {
    let mut hasher = blake3::Hasher::new();
    Link::StorageV2
        .feed(&prev.0, sequence, body, |part| {
            hasher.update(part);
        })
        .map_err(|_| "journal body length exceeds u64")?;
    Ok(ChainDigest(*hasher.finalize().as_bytes()))
}

// ============================================================================
// Fold
// ============================================================================

/// Folded state of one operation.
#[derive(Debug)]
pub struct FoldedOperation<A: NativeIntent, C: NativeIntent> {
    pub intent: Arc<OperationIntent<A, C>>,
    pub state: OperationState,
    pub actions: BTreeMap<ActionId, ActionState>,
}

// Only the mutable fold is copied. Deriving Clone would also require
// infallible duplication of both kinds of native field.
impl<A: NativeIntent, C: NativeIntent> Clone for FoldedOperation<A, C> {
    fn clone(&self) -> Self {
        Self {
            intent: Arc::clone(&self.intent),
            state: self.state.clone(),
            actions: self.actions.clone(),
        }
    }
}

impl<A: NativeIntent, C: NativeIntent> FoldedOperation<A, C> {
    /// Only the next unfinished action can enter an authorization state.
    pub(super) fn authorization_effect(&self, id: &ActionId) -> Option<StorageEffect> {
        self.next_incomplete()
            .filter(|action| {
                &action.action_id == id
                    && action.recovery == RecoveryPolicy::RequiresFreshAuthorization
            })
            .map(|action| action.effect)
    }

    /// The first action in intent order that is not done.
    #[must_use]
    pub fn next_incomplete(&self) -> Option<&NativeAction<A, C>> {
        // Strict intent order makes recorded actions a prefix. Only its
        // last member can still be unfinished.
        let recorded = self.actions.len();
        if let Some(last) = recorded
            .checked_sub(1)
            .and_then(|i| self.intent.actions.get(i))
            && !self
                .actions
                .get(&last.action_id)
                .is_some_and(ActionState::is_done)
        {
            return Some(last);
        }
        self.intent.actions.get(recorded)
    }

    fn check_transition(&self, state: &OperationState) -> Result<(), String> {
        if !legal_transition(Some(&self.state), state) {
            return Err(format!(
                "illegal operation transition {:?} -> {state:?}",
                self.state
            ));
        }
        match state {
            OperationState::PendingAuthorization { action_id }
            | OperationState::Recovering { action_id } => {
                if self.authorization_effect(action_id).is_none() {
                    return Err(format!(
                        "action {action_id} is not the next unfinished action requiring fresh authorization"
                    ));
                }
            }
            OperationState::Completed => {
                if let Some(next) = self.next_incomplete() {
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
        Ok(())
    }

    fn reserved_slots(&self) -> usize {
        let started = self.next_incomplete().is_some_and(|action| {
            matches!(
                self.actions.get(&action.action_id),
                Some(ActionState::Started)
            )
        });
        self.slots_for(self.actions.len(), started)
    }

    fn slots_for(&self, recorded: usize, started: bool) -> usize {
        match self.state {
            OperationState::Completed
            | OperationState::Failed { .. }
            | OperationState::PendingAuthorization { .. } => 0,
            OperationState::RecoveryRequired { .. } if !started => 0,
            OperationState::Established
            | OperationState::Recovering { .. }
            | OperationState::RecoveryRequired { .. } => {
                // Establishment charges two entries per action and one per
                // operation, so the sum fits the fold's entry budget.
                1 + usize::from(started) + 2 * (self.intent.actions.len() - recorded)
            }
        }
    }
}

/// Folded journal state.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
pub struct FoldedJournal<A: NativeIntent, C: NativeIntent> {
    pub header: Option<JournalHeader>,
    pub(super) operations: BTreeMap<OperationId, FoldedOperation<A, C>>,
    pub next_sequence: u64,
    pub last_digest: ChainDigest,
    pub(crate) remaining_entries: usize,
    pub(super) reserved_slots: usize,
}

impl<A: NativeIntent, C: NativeIntent> Default for FoldedJournal<A, C> {
    fn default() -> Self {
        Self {
            header: None,
            operations: BTreeMap::new(),
            next_sequence: 0,
            last_digest: ChainDigest::GENESIS,
            remaining_entries: MAX_FOLD_ENTRIES,
            reserved_slots: 0,
        }
    }
}

// Only one map entry or state changes under the writer mutex. Keep its
// previous value until sync, without copying the historical intents.
enum Undo<'a, A: NativeIntent, C: NativeIntent> {
    Establish {
        entry: OccupiedEntry<'a, OperationId, FoldedOperation<A, C>>,
        remaining: &'a mut usize,
        previous: usize,
    },
    Transition(&'a mut OperationState, OperationState),
    Replace(&'a mut ActionState, ActionState),
    Insert(OccupiedEntry<'a, ActionId, ActionState>),
}

/// Until sync, the changed entry is exclusively borrowed. Every exit
/// except explicit commit restores it and leaves the old reservation live.
#[must_use]
pub(super) struct Staged<'a, A: NativeIntent, C: NativeIntent> {
    undo: Option<Undo<'a, A, C>>,
    reserved: &'a mut usize,
    proposed: usize,
}

impl<A: NativeIntent, C: NativeIntent> Drop for Staged<'_, A, C> {
    fn drop(&mut self) {
        match self.undo.take() {
            None => {}
            Some(Undo::Establish {
                entry,
                remaining,
                previous,
            }) => {
                entry.remove_entry();
                *remaining = previous;
            }
            Some(Undo::Transition(current, prior)) => *current = prior,
            Some(Undo::Replace(current, prior)) => *current = prior,
            Some(Undo::Insert(entry)) => {
                entry.remove_entry();
            }
        }
    }
}

impl<A: NativeIntent, C: NativeIntent> Staged<'_, A, C> {
    pub(super) fn commit(mut self) {
        *self.reserved = self.proposed;
        self.undo = None;
    }

    // A pause spends the current attempt's final transition. Resumption
    // must reserve again before mutation, including a retry that runs
    // directly from RecoveryRequired without a Recovering transition.
    fn can_finish(&self, remaining: u64) -> bool {
        u64::try_from(self.proposed).is_ok_and(|slots| slots <= remaining / STATE_FRAME_BYTES)
    }
}

impl<A: NativeIntent, C: NativeIntent> FoldedJournal<A, C> {
    /// Operations that still need recovery or authorization, in
    /// identifier order.
    #[must_use]
    pub fn incomplete(&self) -> Vec<OperationId> {
        self.operations
            .values()
            .filter(|operation| operation.state.is_incomplete())
            .map(|operation| operation.intent.operation_id)
            .collect()
    }

    /// Validate and apply one event without writing it.
    ///
    /// # Errors
    ///
    /// Describes the violated rule.
    pub fn apply(&mut self, event: JournalEvent<A, C>) -> Result<(), String> {
        self.stage(event).map(Staged::commit)
    }

    pub(super) fn stage(&mut self, event: JournalEvent<A, C>) -> Result<Staged<'_, A, C>, String> {
        if self.header.is_none() {
            return Err("event precedes journal header".into());
        }
        let (undo, proposed) = match event {
            JournalEvent::Established { intent } => {
                return self.establish(intent);
            }
            JournalEvent::Transition {
                operation_id,
                state,
            } => {
                let operation = self
                    .operations
                    .get_mut(&operation_id)
                    .ok_or_else(|| format!("transition for unknown operation {operation_id}"))?;
                operation.check_transition(&state)?;
                let others = self.reserved_slots - operation.reserved_slots();
                let prior = std::mem::replace(&mut operation.state, state);
                let proposed = others + operation.reserved_slots();
                (Undo::Transition(&mut operation.state, prior), proposed)
            }
            JournalEvent::Action {
                operation_id,
                action_id,
                state,
            } => {
                let operation = self
                    .operations
                    .get_mut(&operation_id)
                    .ok_or_else(|| format!("action for unknown operation {operation_id}"))?;
                match operation.state {
                    OperationState::PendingAuthorization { .. } => {
                        return Err("action recorded while awaiting authorization".into());
                    }
                    OperationState::Completed | OperationState::Failed { .. } => {
                        return Err("action recorded after terminal state".into());
                    }
                    OperationState::Established
                    | OperationState::Recovering { .. }
                    | OperationState::RecoveryRequired { .. } => {}
                }
                let next = operation.next_incomplete().map(|action| &action.action_id);
                if next != Some(&action_id) {
                    return Err(format!(
                        "action {action_id} out of order; next incomplete is {next:?}"
                    ));
                }
                let previous = operation.actions.get(&action_id);
                if !legal_action_transition(previous, &state) {
                    return Err("illegal action transition".into());
                }
                let others = self.reserved_slots - operation.reserved_slots();
                let recorded = operation.actions.len();
                let proposed = others
                    + operation.slots_for(
                        recorded + usize::from(previous.is_none()),
                        matches!(state, ActionState::Started),
                    );
                let undo = match operation.actions.entry(action_id) {
                    Entry::Vacant(entry) => Undo::Insert(entry.insert_entry(state)),
                    Entry::Occupied(mut entry) => {
                        let prior = entry.insert(state);
                        Undo::Replace(entry.into_mut(), prior)
                    }
                };
                (undo, proposed)
            }
        };
        Ok(Staged {
            undo: Some(undo),
            reserved: &mut self.reserved_slots,
            proposed,
        })
    }

    fn establish(&mut self, intent: OperationIntent<A, C>) -> Result<Staged<'_, A, C>, String> {
        if !sesame_storage_backend::v1::effects_match(&intent.effects, &intent.actions) {
            return Err("native actions disagree with authorized effects".into());
        }
        let remaining = self
            .remaining_entries
            .checked_sub(1)
            .and_then(|n| n.checked_sub(intent.effects.len()))
            .and_then(|n| n.checked_sub(intent.actions.len().checked_mul(2)?))
            .ok_or_else(|| "journal fold entry budget exhausted".to_owned())?;
        let Entry::Vacant(entry) = self.operations.entry(intent.operation_id) else {
            return Err(format!(
                "operation {} established twice",
                intent.operation_id
            ));
        };
        let mut seen = std::collections::BTreeSet::new();
        for action in &intent.actions {
            if !seen.insert(&action.action_id) {
                return Err(format!("duplicate action id {}", action.action_id));
            }
        }
        if !legal_transition(None, &OperationState::Established) {
            return Err("state machine forbids establishment".into());
        }
        let operation = FoldedOperation {
            intent: Arc::new(intent),
            state: OperationState::Established,
            actions: BTreeMap::new(),
        };
        let proposed = self.reserved_slots + operation.reserved_slots();
        let entry = entry.insert_entry(operation);
        let previous = std::mem::replace(&mut self.remaining_entries, remaining);
        Ok(Staged {
            undo: Some(Undo::Establish {
                entry,
                remaining: &mut self.remaining_entries,
                previous,
            }),
            reserved: &mut self.reserved_slots,
            proposed,
        })
    }
}

// ============================================================================
// Parsing
// ============================================================================

/// Why a journal cannot be opened.
#[derive(Debug, thiserror::Error)]
pub enum JournalOpenError {
    #[error("journal custody failed")]
    Custody(#[from] CustodyError),
    #[error("journal replay failed")]
    Replay(#[from] io::Error),
    #[error("journal corrupt at record {sequence}")]
    Corrupt { sequence: u64, detail: String },
    #[error("journal schema {found} is not supported for this operation")]
    UnsupportedSchema { found: u32 },
    #[error("journal belongs to another product")]
    ProductConflict { found: String, expected: String },
    #[error("journal header cannot be persisted: {0}")]
    Encoding(&'static str),
}

impl From<std::collections::TryReserveError> for JournalOpenError {
    fn from(_: std::collections::TryReserveError) -> Self {
        Self::Replay(io::ErrorKind::OutOfMemory.into())
    }
}

/// Parsed file contents.
struct Parsed<A: NativeIntent, C: NativeIntent> {
    folded: FoldedJournal<A, C>,
    fingerprint: blake3::Hash,
    /// Byte length through the last valid record.
    valid_len: u64,
    torn: bool,
}

fn parse<A: NativeIntent, C: NativeIntent>(
    file: &mut CustodyFile,
    identity: &JournalIdentity,
) -> Result<Parsed<A, C>, JournalOpenError>
where
    NativeAction<A, C>: DecodeOwned,
{
    let length = file.len()?;
    if length > MAX_JOURNAL_BYTES {
        return Err(CustodyError::TooLarge {
            path: file.path().to_owned(),
            limit: MAX_JOURNAL_BYTES,
        }
        .into());
    }
    let mut log = Replay::new(BufReader::new(file.reader()?), MAX_JOURNAL_BYTES);
    let mut fingerprint = blake3::Hasher::new();
    let mut folded = FoldedJournal::default();
    let changed = || io::Error::other("journal length changed during replay");
    let torn = loop {
        let sequence = folded.next_sequence;
        let corrupt = |detail: String| JournalOpenError::Corrupt { sequence, detail };
        let limit = if sequence == 0 {
            STATE_FRAME_BYTES
        } else {
            INTENT_FRAME_BYTES
        };
        let frame = match log.read(limit) {
            Err(Failure::Input(error)) => return Err(error.into()),
            Err(Failure::Invalid(_)) => return Err(corrupt("invalid journal framing".into())),
            Ok(Step::End) => {
                if log.position() != length {
                    return Err(changed().into());
                }
                break false;
            }
            Ok(Step::Incomplete(tail)) => {
                if end_position(log.position(), tail.len(), length) != Some(length) {
                    return Err(changed().into());
                }
                fingerprint.update(&tail);
                break true;
            }
            Ok(Step::Complete(frame)) => frame,
        };
        if log.position() > length {
            return Err(changed().into());
        }
        fingerprint.update(frame.stored());
        let record = envelope(&folded, &frame)?.retain()?;
        match (record.body, sequence) {
            (RecordBody::Header(header), 0) => {
                if header.product_domain != identity.product_domain {
                    return Err(JournalOpenError::ProductConflict {
                        found: header.product_domain,
                        expected: sesame_types::v1::own_text(&identity.product_domain)?,
                    });
                }
                folded.header = Some(header);
                Ok(())
            }
            (RecordBody::Header(_), _) => Err(corrupt("header after record 0".into())),
            (RecordBody::Event(_), 0) => Err(corrupt("first record is not a header".into())),
            (RecordBody::Event(event), _) => folded.apply(event).map_err(corrupt),
        }?;
        folded.next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| corrupt("sequence overflow".into()))?;
        folded.last_digest = record.digest;
    };
    if torn && folded.header.is_none() {
        return Err(JournalOpenError::Corrupt {
            sequence: 0,
            detail: "incomplete journal header".into(),
        });
    }
    Ok(Parsed {
        folded,
        fingerprint: fingerprint.finalize(),
        valid_len: log.position(),
        torn,
    })
}

// A second pass through the locked descriptor avoids retaining the whole
// file. A changed source must fail before the temporary is published.
fn verify_evidence(expected: blake3::Hash) -> impl FnMut(Evidence<'_>) -> io::Result<()> {
    let mut fingerprint = blake3::Hasher::new();
    move |event| match event {
        Evidence::Chunk(bytes) => {
            fingerprint.update(bytes);
            Ok(())
        }
        Evidence::End if fingerprint.finalize() == expected => Ok(()),
        Evidence::End => Err(io::Error::other("journal changed before preservation")),
    }
}

fn envelope<'frame, A: NativeIntent, C: NativeIntent>(
    folded: &FoldedJournal<A, C>,
    frame: &'frame Frame,
) -> Result<Received<'frame, A, C>, JournalOpenError>
where
    NativeAction<A, C>: DecodeOwned,
{
    let corrupt = |detail: &'static str| JournalOpenError::Corrupt {
        sequence: folded.next_sequence,
        detail: detail.into(),
    };
    let line = frame.payload();
    let record: Wire<RecordBody<A, C>> =
        sesame_types::v1::archive::decode(line).map_err(|error| {
            if error.codec_class() == sesame_types::v1::exact::DecodeError::LocalResource {
                JournalOpenError::Replay(io::ErrorKind::OutOfMemory.into())
            } else {
                corrupt("invalid journal record")
            }
        })?;
    if end_position(0, frame.stored().len(), record.body.frame_limit()).is_none() {
        return Err(corrupt("journal frame too large"));
    }
    let expected = prefix(folded.next_sequence, folded.last_digest, record.digest);
    let body = line
        .strip_prefix(expected.as_bytes())
        .and_then(|rest| rest.strip_suffix(b"}"))
        .ok_or_else(|| corrupt("invalid journal sequence, predecessor or envelope"))?;
    // An unsupported header can only refuse admission. It cannot authorize
    // repair, even if its product identity matches and the suffix is torn.
    if let RecordBody::Header(header) = &record.body
        && header.schema_version != JOURNAL_SCHEMA_VERSION
    {
        return Err(JournalOpenError::UnsupportedSchema {
            found: header.schema_version,
        });
    }
    Ok(Received {
        wire: record,
        covered: body,
    })
}

fn encode_record<A: NativeIntent, C: NativeIntent>(
    folded: &FoldedJournal<A, C>,
    body: &RecordBody<A, C>,
) -> Result<(JournalRecord<A, C>, Frame), JournalOpenError>
where
    NativeAction<A, C>: Encode + DecodeOwned,
{
    let frame = linked_frame(
        folded.next_sequence,
        folded.last_digest,
        body.frame_limit(),
        |writer| {
            sesame_types::v1::archive::write(writer, body).map_err(|_| "journal encoding refused")
        },
    )
    .map_err(JournalOpenError::Encoding)?;
    let record = envelope(folded, &frame)
        .and_then(|received| received.retain())
        .map_err(|error| match error {
            JournalOpenError::Corrupt { .. } => {
                JournalOpenError::Encoding("journal encoding cannot reopen")
            }
            other => other,
        })?;
    if &record.body != body {
        return Err(JournalOpenError::Encoding(
            "journal encoding changes intent",
        ));
    }
    Ok((record, frame))
}

fn linked_frame(
    sequence: u64,
    prev: ChainDigest,
    limit: u64,
    write_body: impl FnOnce(&mut Writer) -> Result<(), &'static str>,
) -> Result<Frame, &'static str> {
    let mut writer = Writer::new(limit);
    let envelope = prefix(sequence, prev, ChainDigest::GENESIS);
    writer
        .write_all(envelope.as_bytes())
        .map_err(|_| "journal encoding refused")?;
    let start = envelope.len();
    write_body(&mut writer)?;
    let line = writer.payload_mut();
    let digest = chain_digest(prev, sequence, &line[start..])?;
    line[..start].copy_from_slice(prefix(sequence, prev, digest).as_bytes());
    writer
        .write_all(b"}")
        .map_err(|_| "journal encoding refused")?;
    writer.finish().map_err(|_| "invalid journal framing")
}

// ============================================================================
// File store
// ============================================================================

struct Inner<A: NativeIntent, C: NativeIntent> {
    file: CustodyFile,
    folded: FoldedJournal<A, C>,
    len: u64,
    poisoned: bool,
}

/// File-backed journal under root custody.
pub struct FileJournal<A: NativeIntent, C: NativeIntent> {
    inner: Mutex<Inner<A, C>>,
}

/// Identity the journal header must match.
#[derive(Debug, Clone)]
pub struct JournalIdentity {
    pub product_domain: String,
    pub helper_version: String,
}

impl<A: NativeIntent, C: NativeIntent> FileJournal<A, C>
where
    NativeAction<A, C>: Encode + DecodeOwned,
{
    /// Open (creating if absent) `file_name` in `directory`, take the
    /// lifetime writer lock and validate every complete record and
    /// the product identity before preserving and repairing a torn tail.
    /// An unsupported schema leaves the entire file untouched.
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
        let mut file = {
            let _guard = trusted.lock_exclusive()?;
            let file = trusted.open_append(file_name)?;
            file.try_lock_exclusive_until_close()?;
            file
        };
        let parsed = parse::<A, C>(&mut file, identity)?;
        if parsed.torn {
            let evidence = format!("{file_name}.broken.{}", parsed.folded.next_sequence);
            trusted.preserve_copy(
                &mut file,
                &evidence,
                MAX_JOURNAL_BYTES,
                verify_evidence(parsed.fingerprint),
            )?;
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
        if inner.folded.header.is_none() {
            let header = RecordBody::Header(JournalHeader {
                schema_version: JOURNAL_SCHEMA_VERSION,
                journal_id: uuid::Uuid::now_v7(),
                product_domain: sesame_types::v1::own_text(&identity.product_domain)?,
                helper_version: sesame_types::v1::own_text(&identity.helper_version)?,
            });
            let (record, line) = encode_record(&inner.folded, &header)?;
            let RecordBody::Header(header) = record.body else {
                return Err(JournalOpenError::Encoding(
                    "journal header changed record type",
                ));
            };
            inner.len = end_position(0, line.stored().len(), MAX_JOURNAL_BYTES)
                .ok_or(JournalOpenError::Encoding("header exceeds journal limit"))?;
            inner.file.append(line.stored())?;
            inner.file.sync()?;
            // Header is record 0 of an empty file.
            inner.folded.header = Some(header);
            inner.folded.next_sequence = 1;
            inner.folded.last_digest = record.digest;
        }
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }
}

#[derive(thiserror::Error)]
#[error("journal append and restoration failed")]
struct RestorationError {
    write: CustodyError,
    #[source]
    restore: CustodyError,
}

impl fmt::Debug for RestorationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use sesame_types::v1::PrivateCause;
        f.debug_struct("RestorationError")
            .field("write_errno", &PrivateCause::errno(&self.write))
            .field("restore_errno", &PrivateCause::errno(&self.restore))
            .finish()
    }
}

#[derive(Clone, Copy)]
enum FileStep<'a> {
    Append(&'a [u8]),
    Truncate(u64),
    Sync,
}

fn execute_step(step: FileStep<'_>, file: &mut CustodyFile) -> Result<(), CustodyError> {
    match step {
        FileStep::Append(bytes) => file.append(bytes),
        FileStep::Truncate(len) => file.truncate(len),
        FileStep::Sync => file.sync(),
    }
}

impl<A: NativeIntent, C: NativeIntent> FileJournal<A, C>
where
    NativeAction<A, C>: Encode + DecodeOwned,
{
    fn append_with(
        &self,
        event: JournalEvent<A, C>,
        mut perform: impl FnMut(FileStep<'_>, &mut CustodyFile) -> Result<(), CustodyError>,
    ) -> Result<JournalRecord<A, C>, JournalAppendError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| JournalAppendError::Poisoned)?;
        if inner.poisoned {
            return Err(JournalAppendError::Poisoned);
        }
        let following_sequence = inner.folded.next_sequence.checked_add(1).ok_or_else(|| {
            JournalAppendError::Rejected {
                detail: "journal sequence exhausted".into(),
            }
        })?;
        let body = RecordBody::Event(event);
        let (record, line) = encode_record(&inner.folded, &body).map_err(|error| match error {
            JournalOpenError::Replay(source) => JournalAppendError::NotWritten {
                source: Box::new(source),
            },
            JournalOpenError::Encoding(detail) => JournalAppendError::Rejected {
                detail: detail.into(),
            },
            other => JournalAppendError::NotWritten {
                source: Box::new(other),
            },
        })?;
        let original_len = inner.len;
        let appended_len = end_position(original_len, line.stored().len(), MAX_JOURNAL_BYTES)
            .ok_or_else(|| JournalAppendError::Rejected {
                detail: "journal length exhausted".into(),
            })?;
        let RecordBody::Event(event) = body else {
            unreachable!("append constructs an event")
        };
        let inner = &mut *inner;
        let staged = inner
            .folded
            .stage(event)
            .map_err(|detail| JournalAppendError::Rejected { detail })?;
        if !staged.can_finish(MAX_JOURNAL_BYTES - appended_len) {
            return Err(JournalAppendError::Rejected {
                detail: "insufficient journal space for completion".into(),
            });
        }
        if let Err(write_error) = perform(FileStep::Append(line.stored()), &mut inner.file) {
            return match perform(FileStep::Truncate(original_len), &mut inner.file)
                .and_then(|()| perform(FileStep::Sync, &mut inner.file))
            {
                Ok(()) => Err(JournalAppendError::NotWritten {
                    source: Box::new(write_error),
                }),
                Err(restore) => {
                    inner.poisoned = true;
                    Err(JournalAppendError::DurabilityIndeterminate {
                        source: Box::new(RestorationError {
                            write: write_error,
                            restore,
                        }),
                    })
                }
            };
        }
        if let Err(sync_error) = perform(FileStep::Sync, &mut inner.file) {
            inner.poisoned = true;
            return Err(JournalAppendError::DurabilityIndeterminate {
                source: Box::new(sync_error),
            });
        }
        staged.commit();
        inner.folded.next_sequence = following_sequence;
        inner.folded.last_digest = record.digest;
        inner.len = appended_len;
        Ok(record)
    }
}

impl<A: NativeIntent, C: NativeIntent> JournalStore<A, C> for FileJournal<A, C>
where
    NativeAction<A, C>: Encode + DecodeOwned,
{
    fn append(&self, event: JournalEvent<A, C>) -> Result<JournalRecord<A, C>, JournalAppendError> {
        self.append_with(event, execute_step)
    }

    fn operation(
        &self,
        id: OperationId,
    ) -> Result<Option<FoldedOperation<A, C>>, JournalAppendError> {
        self.inspect(|folded| folded.operations.get(&id).cloned())
    }

    fn incomplete(&self) -> Result<Vec<OperationId>, JournalAppendError> {
        self.inspect(FoldedJournal::incomplete)
    }
}

impl<A: NativeIntent, C: NativeIntent> FileJournal<A, C> {
    fn inspect<T>(
        &self,
        project: impl FnOnce(&FoldedJournal<A, C>) -> T,
    ) -> Result<T, JournalAppendError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| JournalAppendError::Poisoned)?;
        if inner.poisoned {
            return Err(JournalAppendError::Poisoned);
        }
        Ok(project(&inner.folded))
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
    use sesame_storage_types::v1::operation::OperationFailure;
    use sesame_storage_types::v1::plan::StorageEffect;
    use sesame_storage_types::v1::recovery::ConvergencePolicy;
    use sesame_types::v1::archive;

    use super::*;

    use crate::v1::test_seams::backend::{FakeAction, FakeCondition, REFUSE_CONDITION, RELEASES};
    type TestJournal = FileJournal<FakeAction, FakeCondition>;

    impl TestJournal {
        fn snapshot(&self) -> Result<FoldedJournal<FakeAction, FakeCondition>, JournalAppendError> {
            self.inspect(Clone::clone)
        }
    }

    fn identity() -> JournalIdentity {
        JournalIdentity {
            product_domain: "zip.scopecreep.open-sesame".into(),
            helper_version: "test".into(),
        }
    }

    fn action(id: &str) -> NativeAction<FakeAction, FakeCondition> {
        NativeAction {
            action_id: ActionId::new(id).unwrap(),
            effect: StorageEffect::CreateStorage,
            action: FakeAction(format!("do-{id}")).into(),
            precondition: FakeCondition("absent".into()).into(),
            postcondition: FakeCondition("present".into()).into(),
            recovery: RecoveryPolicy::RetryIfPreconditionsUnchanged,
            convergence: ConvergencePolicy::bounded(
                Duration::from_secs(1),
                Duration::from_millis(100),
            )
            .unwrap(),
        }
    }

    fn intent(operation_id: OperationId) -> OperationIntent<FakeAction, FakeCondition> {
        OperationIntent {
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
            effects: vec![StorageEffect::CreateStorage; 2],
            storage_identity: None,
            protocol_version: crate::v1::testing::PROTOCOL_VERSION,
            backend_version: "test".into(),
            actions: vec![action("one"), action("two")],
        }
    }

    fn open(path: &Path) -> TestJournal {
        TestJournal::open(path, CustodyPolicy::user_private(), "journal", &identity()).unwrap()
    }

    fn act(
        operation_id: OperationId,
        id: &str,
        state: ActionState,
    ) -> JournalEvent<FakeAction, FakeCondition> {
        JournalEvent::Action {
            operation_id,
            action_id: ActionId::new(id).unwrap(),
            state,
        }
    }

    fn completed() -> ActionState {
        ActionState::Completed {
            observed_identity: None,
            disposition: Disposition::Completed(Completion::Executed),
        }
    }

    #[test]
    fn action_dispositions_have_independent_positional_vectors() {
        use sesame_types::v1::exact;
        for (literal, state) in [
            (&[0_u8][..], ActionState::Started),
            (
                &[1, 0],
                ActionState::AlreadySatisfied {
                    observed_identity: None,
                },
            ),
            (&[2, 0, 0, 0], completed()),
            (
                &[2, 0, 1, 1],
                ActionState::Completed {
                    observed_identity: None,
                    disposition: Disposition::Deferred(DeferralReason::ApprovalRequired),
                },
            ),
            (&[3], ActionState::Failed),
            (&[4], ActionState::Indeterminate),
        ] {
            assert_eq!(exact::decode::<ActionState>(literal).unwrap(), state);
        }
        for invalid in [
            &[5_u8][..],
            &[1, 2],
            &[2, 2, 0, 0],
            &[2, 0, 2, 0],
            &[2, 0, 0, 3],
            &[2, 0, 1, 2],
            &[3, 0],
            &[4, 0],
        ] {
            assert!(
                exact::decode::<ActionState>(invalid).is_err(),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn action_states_retain_closed_outcomes_and_refuse_narratives() {
        for state in [
            ActionState::Started,
            ActionState::AlreadySatisfied {
                observed_identity: None,
            },
            completed(),
            ActionState::Failed,
            ActionState::Indeterminate,
        ] {
            let retained = ActionState::try_from(&state).unwrap();
            assert_eq!(retained, state);
        }
        for invalid in [
            r#"{"Failed":{"error":"native stderr"}}"#,
            r#"{"Indeterminate":{"error":"native stderr"}}"#,
            r#"{"Completed":{"observed_identity":null,"disposition":{"Completed":"unknown"}}}"#,
            r#"{"Completed":{"observed_identity":null,"disposition":{"Deferred":"unknown"}}}"#,
        ] {
            assert!(
                archive::decode::<ActionState>(invalid.as_bytes()).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn rejected_intent_reclaims_actions_before_the_enclosing_record_exists() {
        type Intent = OperationIntent<FakeAction, FakeCondition>;

        let source = intent(OperationId::generate());
        let text = serde_json::to_string(&source).unwrap();
        let prefix = text.strip_suffix('}').unwrap();
        for (invalid, acquired) in [
            (text.replace("\"do-two\"", "\"\""), 3),
            (format!("{prefix},\"unknown\":0}}"), 6),
            (format!("{prefix},\"actions\":[]}}"), 6),
            (format!("{text}[]"), 6),
        ] {
            RELEASES.set(0);
            assert!(sesame_types::v1::archive::decode::<Intent>(invalid.as_bytes()).is_err());
            assert_eq!(RELEASES.get(), acquired);
            let retried = sesame_types::v1::archive::decode::<Intent>(text.as_bytes()).unwrap();
            assert_eq!(retried, source);
            assert_eq!(RELEASES.get(), acquired);
            drop(retried);
            assert_eq!(RELEASES.get(), acquired + 6);
        }
    }

    #[test]
    fn retention_failure_before_append_is_retryable_without_a_written_prefix() {
        use crate::v1::testing::FakeJournal;

        let root = CustodyRoot::new();
        let journal = open(root.path());
        let id = OperationId::generate();
        let original = intent(id);
        let condition_count = original.actions.len() * 2;
        let event = || JournalEvent::Established {
            intent: OperationIntent::try_from(&original).unwrap(),
        };
        let sequence = journal.snapshot().unwrap().next_sequence;
        let memory = FakeJournal::new();
        let stores: [&dyn JournalStore<FakeAction, FakeCondition>; 2] = [&journal, &memory];
        for store in stores {
            for acquired in 0..condition_count {
                let pending = event();
                REFUSE_CONDITION.set(Some(acquired));
                let Err(JournalAppendError::NotWritten { source }) = store.append(pending) else {
                    panic!("retention failure must precede publication");
                };
                let error = source.downcast_ref::<io::Error>().unwrap();
                assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
                assert_eq!(REFUSE_CONDITION.get(), None);
                assert!(store.operation(id).unwrap().is_none());
            }
        }
        assert_eq!(journal.snapshot().unwrap().next_sequence, sequence);
        assert_eq!(memory.events().len(), 0);
        memory.append(event()).unwrap();
        assert!(memory.reload().operation(id).unwrap().is_some());
        assert_eq!(journal.append(event()).unwrap().sequence, sequence);
        drop(journal);
        assert!(open(root.path()).operation(id).unwrap().is_some());
    }

    #[test]
    fn native_retention_refusal_leaves_the_wire_and_fold_usable() {
        let id = OperationId::generate();
        let root = CustodyRoot::new();
        let mut fold = open(root.path()).snapshot().unwrap();
        let source = RecordBody::Event(JournalEvent::Established { intent: intent(id) });
        let (_, frame) = encode_record(&fold, &source).unwrap();
        let received = envelope(&fold, &frame).unwrap();
        RELEASES.set(0);
        REFUSE_CONDITION.set(Some(3));
        assert!(
            matches!(received.retain(), Err(JournalOpenError::Replay(error))
            if error.kind() == io::ErrorKind::OutOfMemory)
        );
        assert_eq!(RELEASES.get(), 5);
        let record = received.retain().unwrap();
        drop(received);
        drop(frame);
        assert_eq!(RELEASES.get(), 11);
        assert_eq!(record.body, source);
        let RecordBody::Event(event) = record.body else {
            panic!("missing event")
        };
        fold.apply(event).unwrap();
        let snapshot = fold.operations[&id].clone();
        assert!(Arc::ptr_eq(&snapshot.intent, &fold.operations[&id].intent));
        drop(fold);
        assert_eq!(RELEASES.get(), 11);
        assert_eq!(
            snapshot.intent.actions[1].postcondition.as_ref().0,
            "present"
        );
        drop(snapshot);
        assert_eq!(RELEASES.get(), 17);
        drop(source);
        assert_eq!(RELEASES.get(), 23);
    }

    #[test]
    fn retained_intent_survives_wire_reclamation_and_frame_release() {
        let operation_id = OperationId::generate();
        let source = RecordBody::Event(JournalEvent::Established {
            intent: intent(operation_id),
        });
        let folded = FoldedJournal::default();
        let (expected, frame) = encode_record(&folded, &source).unwrap();
        drop(source);
        let received = envelope(&folded, &frame).unwrap();
        let retained = received.retain().unwrap();
        assert_eq!(
            chain_digest(retained.prev, retained.sequence, received.covered).unwrap(),
            retained.digest
        );
        let RecordBody::Event(JournalEvent::Established { intent: wire }) = &received.wire.body
        else {
            panic!("expected durable intent")
        };
        let RecordBody::Event(JournalEvent::Established { intent }) = &retained.body else {
            panic!("expected retained intent")
        };
        assert_ne!(
            wire.backend_version.as_ptr(),
            intent.backend_version.as_ptr()
        );
        assert_ne!(wire.effects.as_ptr(), intent.effects.as_ptr());
        assert_ne!(wire.actions.as_ptr(), intent.actions.as_ptr());
        for (original, owned) in wire.actions.iter().zip(&intent.actions) {
            assert_ne!(
                original.action_id.as_str().as_ptr(),
                owned.action_id.as_str().as_ptr()
            );
            assert_ne!(
                original.action.as_ref().0.as_ptr(),
                owned.action.as_ref().0.as_ptr()
            );
            assert_ne!(
                original.precondition.as_ref().0.as_ptr(),
                owned.precondition.as_ref().0.as_ptr()
            );
            assert_ne!(
                original.postcondition.as_ref().0.as_ptr(),
                owned.postcondition.as_ref().0.as_ptr()
            );
        }
        drop(received);
        drop(frame);
        assert_eq!(intent.operation_id, operation_id);
        assert_eq!(intent.actions[1].action.as_ref().0, "do-two");
        assert_eq!(retained.body, expected.body);
    }

    #[test]
    fn rollback_removes_the_inserted_entry_even_with_a_nonprefix_snapshot() {
        let root = CustodyRoot::new();
        let mut fold = open(root.path()).snapshot().unwrap();
        let id = OperationId::generate();
        fold.apply(JournalEvent::Established { intent: intent(id) })
            .unwrap();
        // Deliberately break the prefix assumption. The first missing action
        // now differs from the action at the map's current length.
        let second = ActionId::new("two").unwrap();
        fold.operations
            .get_mut(&id)
            .unwrap()
            .actions
            .insert(second.clone(), completed());
        let before = fold.reserved_slots;
        drop(fold.stage(act(id, "one", ActionState::Started)).unwrap());
        assert_eq!(fold.reserved_slots, before);
        assert_eq!(
            fold.operations[&id].actions,
            BTreeMap::from([(second, completed())])
        );
    }

    #[test]
    fn staged_reservations_match_full_recomputation_on_commit_and_rollback() {
        fn recompute(fold: &FoldedJournal<FakeAction, FakeCondition>) -> usize {
            fold.operations
                .values()
                .map(|op| {
                    let mut slots = 1;
                    let mut started = false;
                    for action in &op.intent.actions {
                        match op.actions.get(&action.action_id) {
                            None => slots += 2,
                            Some(ActionState::Started) => {
                                started = true;
                                slots += 1;
                            }
                            Some(
                                ActionState::Completed { .. }
                                | ActionState::AlreadySatisfied { .. }
                                | ActionState::Failed
                                | ActionState::Indeterminate,
                            ) => {}
                        }
                    }
                    match op.state {
                        OperationState::Completed
                        | OperationState::Failed { .. }
                        | OperationState::PendingAuthorization { .. } => 0,
                        OperationState::RecoveryRequired { .. } if !started => 0,
                        OperationState::Established
                        | OperationState::Recovering { .. }
                        | OperationState::RecoveryRequired { .. } => slots,
                    }
                })
                .sum()
        }

        let root = CustodyRoot::new();
        let mut fold = open(root.path()).snapshot().unwrap();
        let a = OperationId::generate();
        let b = OperationId::generate();
        let mut plan = intent(a);
        plan.actions[0].recovery = RecoveryPolicy::RequiresFreshAuthorization;
        let transition = |operation_id, state| JournalEvent::Transition {
            operation_id,
            state,
        };
        for event in [
            JournalEvent::Established { intent: plan },
            JournalEvent::Established { intent: intent(b) },
            transition(
                a,
                OperationState::PendingAuthorization {
                    action_id: ActionId::new("one").unwrap(),
                },
            ),
            transition(
                a,
                OperationState::Recovering {
                    action_id: ActionId::new("one").unwrap(),
                },
            ),
            act(a, "one", ActionState::Started),
            act(a, "one", ActionState::Indeterminate),
            act(a, "one", ActionState::Failed),
            transition(
                a,
                OperationState::RecoveryRequired {
                    reason: OperationFailure::Application,
                },
            ),
            act(a, "one", ActionState::Started),
            act(a, "one", completed()),
            act(
                a,
                "two",
                ActionState::AlreadySatisfied {
                    observed_identity: None,
                },
            ),
            transition(a, OperationState::Completed),
            transition(
                b,
                OperationState::Failed {
                    reason: OperationFailure::Verification,
                },
            ),
        ] {
            let before = recompute(&fold);
            let proposed = fold
                .stage(JournalEvent::try_from(&event).unwrap())
                .unwrap()
                .proposed;
            assert_eq!(fold.reserved_slots, before);
            assert_eq!(recompute(&fold), before);
            fold.apply(event).unwrap();
            assert_eq!(fold.reserved_slots, proposed);
            assert_eq!(fold.reserved_slots, recompute(&fold));
        }
        assert_eq!(fold.reserved_slots, 0);
    }

    #[test]
    fn partial_append_restores_each_kind_of_fold_change_before_retry() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let path = root.path().join("journal");
        let op = OperationId::generate();
        for event in [
            JournalEvent::Established { intent: intent(op) },
            act(op, "one", ActionState::Started),
            act(op, "one", completed()),
            JournalEvent::Transition {
                operation_id: op,
                state: OperationState::RecoveryRequired {
                    reason: OperationFailure::Inspection,
                },
            },
        ] {
            let before = std::fs::read(&path).unwrap();
            let previous = journal.snapshot().unwrap();
            let mut steps = Vec::new();
            let retry = JournalEvent::try_from(&event).unwrap();
            let result = journal.append_with(retry, |step, file| {
                match step {
                    FileStep::Append(bytes) => {
                        steps.push("write");
                        file.append(&bytes[..bytes.len() / 2])?;
                        return Err(injected(file, "write"));
                    }
                    FileStep::Truncate(_) => steps.push("truncate"),
                    FileStep::Sync => steps.push("sync"),
                }
                execute_step(step, file)
            });
            assert!(matches!(result, Err(JournalAppendError::NotWritten { .. })));
            assert_eq!(steps, ["write", "truncate", "sync"]);
            assert_eq!(std::fs::read(&path).unwrap(), before);
            let restored = journal.snapshot().unwrap();
            assert_eq!(restored.next_sequence, previous.next_sequence);
            assert_eq!(restored.remaining_entries, previous.remaining_entries);
            assert_eq!(restored.reserved_slots, previous.reserved_slots);
            assert_eq!(restored.last_digest, previous.last_digest);
            assert_eq!(
                restored.operations.get(&op).map(|o| (&o.state, &o.actions)),
                previous.operations.get(&op).map(|o| (&o.state, &o.actions))
            );
            journal.append(event).unwrap();
        }
        drop(journal);
        assert_eq!(open(root.path()).snapshot().unwrap().next_sequence, 5);
    }

    fn injected(file: &CustodyFile, operation: &'static str) -> CustodyError {
        CustodyError::Io {
            operation,
            path: file.path().to_owned(),
            source: io::Error::other("injected failure"),
        }
    }

    fn assert_restoration(source: &(dyn std::error::Error + 'static), operation: &str) {
        let failure = source.downcast_ref::<RestorationError>().unwrap();
        assert_eq!(failure.to_string(), "journal append and restoration failed");
        assert!(!format!("{failure:?}").contains("injected failure"));
        for (cause, expected) in [(&failure.write, "write"), (&failure.restore, operation)] {
            let CustodyError::Io {
                operation, source, ..
            } = cause
            else {
                panic!("lost native custody failure");
            };
            assert_eq!(*operation, expected);
            assert_eq!(source.to_string(), "injected failure");
        }
    }

    #[test]
    fn failed_restoration_or_commit_sync_poison_until_reopen() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Fault {
            Truncate,
            RestoreSync,
            CommitSync,
        }
        for fault in [Fault::Truncate, Fault::RestoreSync, Fault::CommitSync] {
            let root = CustodyRoot::new();
            let journal = open(root.path());
            let op = OperationId::generate();
            let event = JournalEvent::Established { intent: intent(op) };
            let path = root.path().join("journal");
            let before = std::fs::read(&path).unwrap();
            let retry = JournalEvent::try_from(&event).unwrap();
            let result = journal.append_with(retry, |step, file| match step {
                FileStep::Append(bytes) if fault != Fault::CommitSync => {
                    file.append(&bytes[..10])?;
                    Err(injected(file, "write"))
                }
                FileStep::Truncate(_) if fault == Fault::Truncate => {
                    Err(injected(file, "truncate"))
                }
                FileStep::Sync => Err(injected(file, "sync")),
                FileStep::Append(_) | FileStep::Truncate(_) => execute_step(step, file),
            });
            let Err(JournalAppendError::DurabilityIndeterminate { source }) = result else {
                panic!("failed durability must be indeterminate");
            };
            assert!(matches!(
                journal.operation(op),
                Err(JournalAppendError::Poisoned)
            ));
            assert!(matches!(
                journal.append(event),
                Err(JournalAppendError::Poisoned)
            ));
            let bytes = std::fs::read(&path).unwrap();
            drop(journal);
            let reopened = open(root.path()).snapshot().unwrap();
            assert_eq!(
                reopened.operations.contains_key(&op),
                fault == Fault::CommitSync
            );
            match fault {
                Fault::Truncate => {
                    assert_eq!(bytes.len(), before.len() + 10);
                    assert_eq!(
                        std::fs::read(root.path().join("journal.broken.1")).unwrap(),
                        bytes
                    );
                    assert_eq!(std::fs::read(&path).unwrap(), before);
                    assert_restoration(source.as_ref(), "truncate");
                }
                Fault::RestoreSync => {
                    assert_eq!(bytes, before);
                    assert_restoration(source.as_ref(), "sync");
                }
                Fault::CommitSync => {
                    assert!(bytes.len() > before.len());
                    assert!(source.to_string().contains("sync"));
                }
            }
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
        let folded = open(&path).snapshot().unwrap();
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
        let before = journal.operation(op).unwrap().unwrap();
        assert!(before.actions.is_empty());
        assert_eq!(journal.incomplete().unwrap(), [op]);
        assert!(
            journal
                .operation(OperationId::generate())
                .unwrap()
                .is_none()
        );
        journal
            .append(act(op, "one", ActionState::Started))
            .unwrap();
        let after = journal.operation(op).unwrap().unwrap();
        assert!(Arc::ptr_eq(&before.intent, &after.intent));
        assert!(before.actions.is_empty());
        assert_eq!(after.actions.len(), 1);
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
    fn unidentified_torn_journal_is_untouched() {
        let root = CustodyRoot::new();
        root.held().create_file("journal", b"{partial").unwrap();
        assert!(matches!(
            TestJournal::open(
                root.path(),
                CustodyPolicy::user_private(),
                "journal",
                &identity()
            ),
            Err(JournalOpenError::Corrupt { sequence: 0, .. })
        ));
        assert_eq!(
            std::fs::read(root.path().join("journal")).unwrap(),
            b"{partial"
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn foreign_header_does_not_authorize_tail_repair() {
        let root = CustodyRoot::new();
        drop(open(root.path()));
        let file = root.path().join("journal");
        let mut original = std::fs::read(&file).unwrap();
        original.extend_from_slice(b"torn");
        std::fs::write(&file, &original).unwrap();
        let other = JournalIdentity {
            product_domain: "io.example.other".into(),
            ..identity()
        };
        assert!(matches!(
            TestJournal::open(
                root.path(),
                CustodyPolicy::user_private(),
                "journal",
                &other
            ),
            Err(JournalOpenError::ProductConflict { .. })
        ));
        assert_eq!(std::fs::read(file).unwrap(), original);
        assert!(!root.path().join("journal.broken.1").exists());
    }

    #[test]
    fn body_whitespace_is_part_of_the_link() {
        let root = CustodyRoot::new();
        drop(open(root.path()));
        let file = root.path().join("journal");
        let text = std::fs::read_to_string(&file).unwrap();
        let changed = text.replace("\"Header\":", "\"Header\": ");
        assert_ne!(text, changed);
        std::fs::write(file, changed).unwrap();
        assert!(matches!(
            TestJournal::open(
                root.path(),
                CustodyPolicy::user_private(),
                "journal",
                &identity()
            ),
            Err(JournalOpenError::Corrupt { sequence: 0, .. })
        ));
    }

    #[track_caller]
    fn rejected_on_append_and_replay(
        root: &CustodyRoot,
        journal: TestJournal,
        event: JournalEvent<FakeAction, FakeCondition>,
        sequence: u64,
    ) {
        let snapshot = journal.snapshot().unwrap();
        assert_eq!(snapshot.next_sequence, sequence);
        let body = RecordBody::Event(JournalEvent::try_from(&event).unwrap());
        let (_, frame) = encode_record(&snapshot, &body).unwrap();
        let path = root.path().join("journal");
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            journal.append(event),
            Err(JournalAppendError::Rejected { .. })
        ));
        assert_eq!(journal.incomplete().unwrap(), snapshot.incomplete());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(journal);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(frame.stored())
            .unwrap();
        assert!(matches!(
            TestJournal::open(root.path(), CustodyPolicy::user_private(), "journal", &identity()),
            Err(JournalOpenError::Corrupt { sequence: found, .. }) if found == sequence
        ));
    }

    #[test]
    fn unauthorized_action_sequences_fail_before_append_and_on_replay() {
        for effects in [
            vec![StorageEffect::Mount],
            vec![StorageEffect::Mount, StorageEffect::CreateStorage],
            vec![StorageEffect::CreateStorage, StorageEffect::DestroyStorage],
            vec![
                StorageEffect::CreateStorage,
                StorageEffect::Mount,
                StorageEffect::Mount,
            ],
        ] {
            let root = CustodyRoot::new();
            let journal = open(root.path());
            let mut plan = intent(OperationId::generate());
            plan.actions[1].effect = StorageEffect::Mount;
            plan.effects = effects;
            let event = JournalEvent::Established { intent: plan };
            rejected_on_append_and_replay(&root, journal, event, 1);
        }
    }

    #[test]
    fn retained_entries_are_reserved_across_operations_and_replay() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let op = OperationId::generate();
        // Each group retains 1 + 341 * (effect + action + state) entries.
        // Terminal operations release file reservations but retain the fold.
        for index in 0..64 {
            let id = if index == 63 {
                op
            } else {
                OperationId::generate()
            };
            let mut plan = intent(id);
            plan.actions
                .extend((2..341).map(|n| action(&format!("action-{n}"))));
            plan.effects = vec![StorageEffect::CreateStorage; 341];
            journal
                .append(JournalEvent::Established { intent: plan })
                .unwrap();
            if id != op {
                journal
                    .append(JournalEvent::Transition {
                        operation_id: id,
                        state: OperationState::Failed {
                            reason: OperationFailure::Verification,
                        },
                    })
                    .unwrap();
            }
        }
        journal
            .append(act(op, "one", ActionState::Started))
            .unwrap();
        journal.append(act(op, "one", completed())).unwrap();
        drop(journal);
        let journal = open(root.path());
        let mut next = intent(OperationId::generate());
        next.actions.clear();
        next.effects.clear();
        let extra = JournalEvent::Established { intent: next };
        rejected_on_append_and_replay(&root, journal, extra, 130);
    }

    #[test]
    fn establishment_reserves_space_for_action_outcomes_and_terminal_state() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        journal.inner.lock().unwrap().len = MAX_JOURNAL_BYTES - 4096;
        assert!(matches!(
            journal.append(JournalEvent::Established {
                intent: intent(OperationId::generate())
            }),
            Err(JournalAppendError::Rejected { .. })
        ));
        assert!(journal.snapshot().unwrap().operations.is_empty());
    }

    #[test]
    fn failed_attempt_can_spend_its_outcome_and_recovery_reservation() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let op = OperationId::generate();
        let mut plan = intent(op);
        plan.actions.truncate(1);
        plan.effects.truncate(1);
        journal
            .append(JournalEvent::Established { intent: plan })
            .unwrap();
        journal
            .append(act(op, "one", ActionState::Started))
            .unwrap();
        let outcome = || act(op, "one", ActionState::Indeterminate);
        let (_, frame) =
            encode_record(&journal.snapshot().unwrap(), &RecordBody::Event(outcome())).unwrap();
        let required = STATE_FRAME_BYTES + u64::try_from(frame.stored().len()).unwrap();
        journal.inner.lock().unwrap().len = MAX_JOURNAL_BYTES - required + 1;
        assert!(matches!(
            journal.append(outcome()),
            Err(JournalAppendError::Rejected { .. })
        ));
        journal.inner.lock().unwrap().len = MAX_JOURNAL_BYTES - required;
        journal.append(outcome()).unwrap();
        assert_eq!(
            journal.inner.lock().unwrap().len,
            MAX_JOURNAL_BYTES - STATE_FRAME_BYTES
        );
        journal
            .append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::RecoveryRequired {
                    reason: OperationFailure::Indeterminate,
                },
            })
            .unwrap();
        assert!(matches!(
            journal.append(act(op, "one", ActionState::Started)),
            Err(JournalAppendError::Rejected { .. })
        ));
        drop(journal);
        assert_eq!(
            open(root.path()).operation(op).unwrap().unwrap().state,
            OperationState::RecoveryRequired {
                reason: OperationFailure::Indeterminate
            }
        );
    }

    #[test]
    fn failed_final_verification_can_spend_the_last_transition() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let op = OperationId::generate();
        let mut plan = intent(op);
        plan.actions.clear();
        plan.effects.clear();
        journal
            .append(JournalEvent::Established { intent: plan })
            .unwrap();
        journal.inner.lock().unwrap().len = MAX_JOURNAL_BYTES - STATE_FRAME_BYTES;
        journal
            .append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::RecoveryRequired {
                    reason: OperationFailure::Verification,
                },
            })
            .unwrap();
        drop(journal);
        assert!(matches!(
            open(root.path()).operation(op).unwrap().unwrap().state,
            OperationState::RecoveryRequired { .. }
        ));
    }

    #[test]
    fn appending_an_action_keeps_the_existing_intent_allocation() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let op = OperationId::generate();
        journal
            .append(JournalEvent::Established { intent: intent(op) })
            .unwrap();
        let actions = || {
            journal.inner.lock().unwrap().folded.operations[&op]
                .intent
                .actions
                .as_ptr()
        };
        let before = actions();
        journal
            .append(act(op, "one", ActionState::Started))
            .unwrap();
        assert_eq!(before, actions());
    }

    #[test]
    fn authorization_for_an_automatic_action_fails_on_append_and_replay() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let op = OperationId::generate();
        journal
            .append(JournalEvent::Established { intent: intent(op) })
            .unwrap();
        let event = JournalEvent::Transition {
            operation_id: op,
            state: OperationState::PendingAuthorization {
                action_id: ActionId::new("one").unwrap(),
            },
        };
        rejected_on_append_and_replay(&root, journal, event, 2);
    }

    #[test]
    fn pending_authorization_cannot_advance_the_action() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let op = OperationId::generate();
        let mut plan = intent(op);
        plan.actions[0].recovery = RecoveryPolicy::RequiresFreshAuthorization;
        journal
            .append(JournalEvent::Established { intent: plan })
            .unwrap();
        journal
            .append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::PendingAuthorization {
                    action_id: ActionId::new("one").unwrap(),
                },
            })
            .unwrap();
        rejected_on_append_and_replay(&root, journal, act(op, "one", ActionState::Started), 3);
    }

    fn terminal_prefix(root: &CustodyRoot, op: OperationId) -> u64 {
        use std::io::Write;

        let path = root.path().join("journal");
        let journal = open(root.path());
        let mut plan = intent(op);
        plan.actions.truncate(1);
        plan.effects.truncate(1);
        journal
            .append(JournalEvent::Established { intent: plan })
            .unwrap();
        let mut folded = journal.snapshot().unwrap();
        drop(journal);

        // Build a real chain of unsuccessful attempts without thousands of
        // syncs. Reopen must independently validate all of it before append.
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        let remaining = MAX_JOURNAL_BYTES - file.metadata().unwrap().len();
        // Distribute authenticated JSON whitespace evenly over the failures.
        // Reserve the terminal frame at its actual sequence (decimal width).
        let attempts = remaining.div_ceil(STATE_FRAME_BYTES);
        folded.next_sequence += 2 * attempts;
        let (_, exact) = encode_record(
            &folded,
            &RecordBody::Event(terminal(op, OperationFailure::Verification)),
        )
        .unwrap();
        folded.next_sequence -= 2 * attempts;
        let available = remaining
            .checked_sub(u64::try_from(exact.stored().len()).unwrap())
            .unwrap();
        for index in 0..attempts {
            let budget = available / attempts + u64::from(index < available % attempts);
            let (record, start) = encode_record(
                &folded,
                &RecordBody::Event(act(op, "one", ActionState::Started)),
            )
            .unwrap();
            file.write_all(start.stored()).unwrap();
            folded.next_sequence += 1;
            folded.last_digest = record.digest;

            let (failure, frame) = encode_record(
                &folded,
                &RecordBody::Event(act(op, "one", ActionState::Failed)),
            )
            .unwrap();
            let padding = usize::try_from(budget)
                .unwrap()
                .checked_sub(start.stored().len() + frame.stored().len())
                .expect("attempt must fit its share of the journal");
            let body = envelope(&folded, &frame).unwrap().covered;
            let padded = linked_frame(
                failure.sequence,
                failure.prev,
                failure.body.frame_limit(),
                |writer| {
                    writer.write_all(body).unwrap();
                    writer.write_all(&vec![b' '; padding]).unwrap();
                    Ok(())
                },
            )
            .unwrap();
            let linked = envelope(&folded, &padded).unwrap().retain().unwrap();
            file.write_all(padded.stored()).unwrap();
            folded.next_sequence += 1;
            folded.last_digest = linked.digest;
        }
        file.sync_all().unwrap();
        let length = file.metadata().unwrap().len();
        assert_eq!(
            length + u64::try_from(exact.stored().len()).unwrap(),
            MAX_JOURNAL_BYTES
        );
        length
    }

    fn terminal(
        op: OperationId,
        reason: OperationFailure,
    ) -> JournalEvent<FakeAction, FakeCondition> {
        JournalEvent::Transition {
            operation_id: op,
            state: OperationState::Failed { reason },
        }
    }

    #[test]
    fn terminal_frame_obeys_the_inclusive_file_limit() {
        use std::io::Write;

        let root = CustodyRoot::new();
        let path = root.path().join("journal");
        let op = OperationId::generate();
        let prefix_len = terminal_prefix(&root, op);
        let journal = open(root.path());
        assert!(matches!(
            journal.append(terminal(op, OperationFailure::Indeterminate)),
            Err(JournalAppendError::Rejected { .. })
        ));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), prefix_len);
        journal
            .append(terminal(op, OperationFailure::Application))
            .unwrap();
        drop(journal);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            MAX_JOURNAL_BYTES - 1
        );
        assert!(
            open(root.path())
                .operation(op)
                .unwrap()
                .unwrap()
                .state
                .is_terminal()
        );

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.set_len(prefix_len).unwrap();
        let journal = open(root.path());
        journal
            .append(terminal(op, OperationFailure::Verification))
            .unwrap();
        drop(journal);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), MAX_JOURNAL_BYTES);
        assert!(
            open(root.path())
                .operation(op)
                .unwrap()
                .unwrap()
                .state
                .is_terminal()
        );
        file.write_all(b"x").unwrap();
        assert!(matches!(
            TestJournal::open(
                root.path(),
                CustodyPolicy::user_private(),
                "journal",
                &identity()
            ),
            Err(JournalOpenError::Custody(_))
        ));
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            MAX_JOURNAL_BYTES + 1
        );
    }

    #[test]
    fn an_intent_that_cannot_reopen_is_rejected_before_write() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let file = root.path().join("journal");
        let before = std::fs::read(&file).unwrap();
        let mut invalid = intent(OperationId::generate());
        invalid.actions[1].action = FakeAction(String::new()).into();
        assert!(matches!(
            journal.append(JournalEvent::Established { intent: invalid }),
            Err(JournalAppendError::Rejected { .. })
        ));
        assert_eq!(std::fs::read(file).unwrap(), before);
        assert!(journal.snapshot().unwrap().operations.is_empty());
    }

    #[test]
    fn append_refuses_a_frame_one_byte_past_the_reopen_limit() {
        let root = CustodyRoot::new();
        let journal = open(root.path());
        let file = root.path().join("journal");
        let before = std::fs::read(&file).unwrap();
        let event = JournalEvent::Established {
            intent: intent(OperationId::generate()),
        };
        let (_, line) = encode_record(
            &journal.snapshot().unwrap(),
            &RecordBody::Event(JournalEvent::try_from(&event).unwrap()),
        )
        .unwrap();
        journal.inner.lock().unwrap().len =
            MAX_JOURNAL_BYTES - u64::try_from(line.stored().len()).unwrap() + 1;
        assert!(matches!(
            journal.append(event),
            Err(JournalAppendError::Rejected { .. })
        ));
        assert_eq!(std::fs::read(file).unwrap(), before);
        assert!(journal.snapshot().unwrap().operations.is_empty());
    }

    #[test]
    fn unsupported_headers_never_authorize_repair() {
        use std::os::unix::fs::MetadataExt;

        for version in [0, 1, JOURNAL_SCHEMA_VERSION + 1, u32::MAX] {
            let root = CustodyRoot::new();
            let path = root.path().join("journal");
            let mut header = open(root.path()).snapshot().unwrap().header.unwrap();
            header.schema_version = version;
            // The chain is valid. Only the version can refuse this header.
            let body = RecordBody::<FakeAction, FakeCondition>::Header(header);
            let frame = linked_frame(0, ChainDigest::GENESIS, body.frame_limit(), |writer| {
                archive::write(writer, &body).unwrap();
                Ok(())
            })
            .unwrap();
            let bytes = [frame.stored(), b"{partial"].concat();
            std::fs::write(&path, &bytes).unwrap();
            let original = std::fs::metadata(&path).unwrap();
            for _ in 0..2 {
                assert!(matches!(
                    TestJournal::open(root.path(), CustodyPolicy::user_private(), "journal", &identity()),
                    Err(JournalOpenError::UnsupportedSchema { found }) if found == version
                ));
                let current = std::fs::metadata(&path).unwrap();
                assert_eq!(
                    (current.dev(), current.ino()),
                    (original.dev(), original.ino())
                );
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                assert_eq!(root.held().file_names("", "").unwrap(), ["journal"]);
            }
        }
    }

    #[test]
    fn journal_identifiers_are_checked_before_retention_and_publication() {
        let literal = r#"{"schema_version":2,"journal_id":"00000000-0000-0000-0000-000000000001","product_domain":"io.example","helper_version":"v1"}"#;
        let header: JournalHeader = archive::decode(literal.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&header).unwrap(), literal);
        for (valid, invalid) in [("io.example", "io..example"), ("v1", "v/1")] {
            let wire = literal.replace(valid, invalid);
            assert!(archive::decode::<JournalHeader>(wire.as_bytes()).is_err());
        }
        let mut invalid = header.clone();
        invalid.product_domain = "single".into();
        assert!(serde_json::to_vec(&invalid).is_err());
        let mut invalid = header;
        invalid.helper_version = "v/1".into();
        assert!(serde_json::to_vec(&invalid).is_err());

        let mut plan = intent(OperationId::generate());
        let wire = serde_json::to_string(&plan).unwrap();
        let malformed = wire.replace(r#""backend_version":"test""#, r#""backend_version":"a/b""#);
        assert_ne!(wire, malformed);
        assert!(
            archive::decode::<OperationIntent<FakeAction, FakeCondition>>(malformed.as_bytes())
                .is_err()
        );
        plan.backend_version.clear();
        assert!(serde_json::to_vec(&plan).is_err());
    }

    #[test]
    fn schema_two_header_matches_the_binary_transcript() {
        let expected = concat!(
            r#"{"sequence":0,"prev":"0000000000000000000000000000000000000000000000000000000000000000","#,
            r#""digest":"9d446e222ebc5555e86bd7b99ddb210e3628bb385d96a1ea2bdae6b073f5d8c1","body":"#,
            r#"{"Header":{"schema_version":2,"journal_id":"00000000-0000-0000-0000-000000000001","#,
            r#""product_domain":"zip.scopecreep.open-sesame","helper_version":"test"}}}"#,
            "\n"
        );
        let root = CustodyRoot::new();
        root.held()
            .create_file("journal", expected.as_bytes())
            .unwrap();
        let state = open(root.path()).snapshot().unwrap();
        let header = state.header.unwrap();
        assert_eq!(header.journal_id, uuid::Uuid::from_u128(1));
        let (record, frame) = encode_record(
            &FoldedJournal::<FakeAction, FakeCondition>::default(),
            &RecordBody::Header(header),
        )
        .unwrap();
        assert_eq!(frame.stored(), expected.as_bytes());
        let wire = Wire {
            sequence: record.sequence,
            prev: record.prev,
            digest: record.digest,
            body: &record.body,
        };
        assert_eq!(serde_json::to_vec(&wire).unwrap(), frame.payload());
        assert_eq!(
            prefix(record.sequence, record.prev, record.digest),
            expected.split_once(r#"{"Header":"#).unwrap().0
        );
    }

    #[test]
    fn impossible_frame_prefix_is_never_truncated_as_a_torn_write() {
        let root = CustodyRoot::new();
        drop(open(root.path()));
        let path = root.path().join("journal");
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let size = file.metadata().unwrap().len() + INTENT_FRAME_BYTES;
        file.set_len(size).unwrap();
        assert!(matches!(
            TestJournal::open(
                root.path(),
                CustodyPolicy::user_private(),
                "journal",
                &identity()
            ),
            Err(JournalOpenError::Corrupt { sequence: 1, .. })
        ));
        assert_eq!(file.metadata().unwrap().len(), size);
        assert!(!root.path().join("journal.broken.1").exists());
    }

    #[test]
    fn a_changed_second_pass_cannot_publish_evidence() {
        let root = CustodyRoot::new();
        let dir = root.held();
        let mut bytes = vec![b'x'; 20_000];
        let expected = blake3::hash(&bytes);
        bytes[19_999] = b'y';
        let mut source = dir.open_append("journal").unwrap();
        source.try_lock_exclusive_until_close().unwrap();
        source.append(&bytes).unwrap();
        assert!(
            dir.preserve_copy(
                &mut source,
                "evidence",
                MAX_JOURNAL_BYTES,
                verify_evidence(expected)
            )
            .is_err()
        );
        assert!(!dir.exists("evidence").unwrap());
        bytes[19_999] = b'x';
        source.truncate(0).unwrap();
        source.append(&bytes).unwrap();
        dir.preserve_copy(
            &mut source,
            "evidence",
            MAX_JOURNAL_BYTES,
            verify_evidence(expected),
        )
        .unwrap();
        assert_eq!(std::fs::read(root.path().join("evidence")).unwrap(), bytes);
    }

    #[test]
    fn evidence_collision_leaves_both_files_intact() {
        let root = CustodyRoot::new();
        drop(open(root.path()));
        let path = root.path().join("journal");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"{partial");
        std::fs::write(&path, &bytes).unwrap();
        root.held()
            .create_file("journal.broken.1", b"prior")
            .unwrap();
        assert!(matches!(
            TestJournal::open(
                root.path(),
                CustodyPolicy::user_private(),
                "journal",
                &identity()
            ),
            Err(JournalOpenError::Custody(
                sesame_platform_unix::v1::custody::CustodyError::AlreadyExists { .. }
            ))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::read(root.path().join("journal.broken.1")).unwrap(),
            b"prior"
        );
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
                    journal.append(JournalEvent::try_from(&event).unwrap()),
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
        let mut plan = intent(op);
        plan.actions[1].recovery = RecoveryPolicy::RequiresFreshAuthorization;
        journal
            .append(JournalEvent::Established { intent: plan })
            .unwrap();
        assert!(matches!(
            journal.append(JournalEvent::Transition {
                operation_id: op,
                state: OperationState::PendingAuthorization {
                    action_id: ActionId::new("two").unwrap(),
                },
            }),
            Err(JournalAppendError::Rejected { .. })
        ));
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
        assert_eq!(journal.incomplete().unwrap(), []);
        drop(journal);
        let journal = open(&path);
        assert_eq!(journal.incomplete().unwrap(), []);
        assert_eq!(
            journal.operation(op).unwrap().unwrap().state,
            OperationState::Completed
        );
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
