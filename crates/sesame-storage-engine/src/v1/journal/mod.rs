//! Durable, append-only, hash-chained operation journal.
//!
//! Format (schema 3): stored records of `sesame_types::v1::log_frame`, each
//! holding one envelope in deterministic CBOR:
//!
//! ```text
//! {0: sequence, 1: prev (32 bytes), 2: digest (32 bytes), 3: body (bytes)}
//! ```
//!
//! `body` is a byte string holding the record's body, `[0, header]` or
//! `[1, event]`, as it was encoded once. Those bytes are what the link
//! covers and what a reader decodes, so nothing is ever encoded again to be
//! checked.
//!
//! `digest = BLAKE3(domain ‖ prev ‖ u64be(sequence) ‖ u64be(len(body)) ‖ body)`.
//! Record 0 binds schema, journal identity and product domain. The link
//! detects inconsistent edits; it cannot prove that a suffix is present.
//!
//! Integrity:
//! - only a matching complete header permits repair. A record its file
//!   cannot hold whole is a torn tail; it is preserved as
//!   `<journal>.broken.<sequence>` evidence, then the file is truncated to
//!   the last valid record and synchronized;
//! - any complete record that is no envelope, fails its digest, breaks the
//!   chain or sequence, or violates the state machine is corruption, and
//!   the journal refuses to open;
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
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::{Arc, Mutex};

use dcbor::bounded::encoding::ByteSlice;
use dcbor::{
    ByteString, CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, FixedBytes, TryClone,
    TryReserveError,
};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyFile, Evidence};
use sesame_storage_types::v1::ids::JournalId;
use sesame_storage_types::v1::operation::{ActionId, OperationState, legal_transition};
use sesame_storage_types::v1::outcome::{Completion, DeferralReason};
use sesame_storage_types::v1::plan::{Digest, OperationId, PlanId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::RecoveryPolicy;

use crate::v1::traits::{JournalAppendError, JournalStore};
use sesame_storage_backend::v1::{
    ActionRecord, NativeAction, NativeIntent, OwnedIntent, ReplayError,
};
use sesame_storage_types::v1::authorization::principal::RecoveryPrincipal;
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_types::v1::exact::driver::{Carries, Contract, Governance, Scope};
use sesame_types::v1::exact::identifier::{Build, ProductDomain};
use sesame_types::v1::exact::{self, DecodeError, EncodeError, Payload};
use sesame_types::v1::log_frame::{Failure, Frame, HEADER, Link, Replay, Step, end_position};

/// Selects the record format and the domain-separated link over each
/// record's stored body.
pub const JOURNAL_SCHEMA_VERSION: u32 = 3;

/// Inclusive bound on the journal: every stored record, whole.
pub const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

/// A record that states the header, or one action's or operation's state
/// with its disposition and identity: its envelope's ceiling.
pub enum StateFrame {}

/// A record that establishes an operation and so carries its full native
/// plan: its envelope's ceiling, and that of any record's body.
pub enum IntentFrame {}

// A stored record is its header and its payload, so each ceiling is what a
// record of 64 KiB or of 4 MiB leaves for the payload. `stored_bytes` holds
// the eight bytes to the frame's own header.
impl Contract for StateFrame {
    const BYTES: usize = 64 * 1024 - 8;
}

impl Contract for IntentFrame {
    const BYTES: usize = 4 * 1024 * 1024 - 8;
}

/// The most a stored record of contract `T` occupies: its header and a
/// payload at the ceiling, which is a multiple of eight, so no zeros follow.
const fn stored_bytes<T: Contract>() -> u64 {
    assert!(HEADER == 8 && T::BYTES % HEADER == 0);
    Scope::<'static, T>::FILE_BYTES + 8
}

const STATE_FRAME_BYTES: u64 = stored_bytes::<StateFrame>();
const INTENT_FRAME_BYTES: u64 = stored_bytes::<IntentFrame>();

impl<B> Carries<Envelope<B>> for StateFrame {}
impl<B> Carries<Envelope<B>> for IntentFrame {}
impl<X, Y> Carries<BodyRecord<X, Y>> for IntentFrame {}

/// An identity an action observed, as a state record can hold it: room is
/// left for the envelope, the fixed fields and the action's identifier.
pub enum ObservedIdentity {}

impl Contract for ObservedIdentity {
    const BYTES: usize = 32 * 1024;
}

impl Carries<StorageIdentity> for ObservedIdentity {}

#[cfg(test)]
std::thread_local! {
    pub(super) static REFUSE_IDENTITY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Never shorten or discard an identity to turn an observation into success.
pub(super) fn admits_identity(owner: &Governance, identity: &StorageIdentity) -> bool {
    #[cfg(test)]
    if REFUSE_IDENTITY.replace(false) {
        return false;
    }
    exact::encode_bounded(&owner.scope::<ObservedIdentity>(), identity).is_ok()
}

// Cardinality is independent of file length: a short effect name or
// action can expand into a larger typed value and a tree entry. Account
// for every future action state before accepting the operation.
const MAX_FOLD_ENTRIES: usize = 65_536;

// ============================================================================
// Chain digest
// ============================================================================

/// BLAKE3 digest in the record chain: its 32 bytes on the wire, lowercase
/// hexadecimal in a diagnostic.
#[derive(Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ChainDigest(FixedBytes<32>);

impl ChainDigest {
    /// `prev` of the header record.
    pub const GENESIS: Self = Self(FixedBytes::new([0; 32]));
}

impl fmt::Debug for ChainDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            blake3::Hash::from_bytes(*self.0.as_array())
                .to_hex()
                .as_str(),
        )
    }
}

// ============================================================================
// Records
// ============================================================================

/// First record of every journal. A closed record.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct JournalHeader {
    #[cbor(n = 0)]
    pub schema_version: u32,
    #[cbor(n = 1)]
    pub journal_id: JournalId,
    /// Generated product domain; a different domain is a conflict.
    #[cbor(n = 2)]
    pub product_domain: ProductDomain,
    /// Helper build that created the journal (diagnostic).
    #[cbor(n = 3)]
    pub helper_version: Build,
}

/// Complete durable intent of one operation, over how its actions hold
/// their native intent (`X` an action, `Y` a condition): native values in
/// memory ([`OperationIntent`]), their durable forms in a record read back.
/// A closed record, the same keys either way.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct OperationRecord<X, Y> {
    #[cbor(n = 0)]
    pub operation_id: OperationId,
    #[cbor(n = 1)]
    pub plan_id: PlanId,
    /// Durable identity allowed to resume this intent. Excludes the
    /// ephemeral audit session and pidfs process binding.
    #[cbor(n = 2)]
    pub recovery_principal: RecoveryPrincipal,
    #[cbor(n = 3)]
    pub canonical_spec: WorkspaceStorageSpec,
    #[cbor(n = 4)]
    pub spec_digest: Digest,
    #[cbor(n = 5)]
    pub evidence_digest: Digest,
    #[cbor(n = 6)]
    pub effect_digest: Digest,
    #[cbor(n = 7)]
    pub effects: Vec<StorageEffect>,
    #[cbor(n = 8)]
    pub storage_identity: Option<StorageIdentity>,
    #[cbor(n = 9)]
    pub protocol_version: u32,
    #[cbor(n = 10)]
    pub backend_version: Build,
    /// Exact actions in execution order.
    #[cbor(n = 11)]
    pub actions: Vec<ActionRecord<X, Y>>,
}

/// An operation's intent as the engine holds and executes it.
///
/// ```compile_fail,E0599
/// use sesame_storage_backend::v1::NativeIntent;
/// use sesame_storage_engine::v1::journal::OperationIntent;
/// fn duplicate<A: NativeIntent, C: NativeIntent>(intent: OperationIntent<A, C>) {
///     let _ = intent.clone();
/// }
/// ```
pub type OperationIntent<A, C> = OperationRecord<OwnedIntent<A>, OwnedIntent<C>>;

impl<A: NativeIntent, C: NativeIntent> OperationIntent<A, C> {
    /// The intent a record states, each native intent replayed from its
    /// durable form and every other field copied.
    fn replay(stored: &OperationRecord<A::Durable, C::Durable>) -> Result<Self, ReplayError> {
        Ok(Self {
            operation_id: stored.operation_id,
            plan_id: stored.plan_id,
            recovery_principal: stored.recovery_principal.try_clone()?,
            canonical_spec: stored.canonical_spec.try_clone()?,
            spec_digest: stored.spec_digest,
            evidence_digest: stored.evidence_digest,
            effect_digest: stored.effect_digest,
            effects: stored.effects.try_clone()?,
            storage_identity: stored.storage_identity.try_clone()?,
            protocol_version: stored.protocol_version,
            backend_version: stored.backend_version.try_clone()?,
            actions: NativeAction::<A, C>::replay_all(&stored.actions)?,
        })
    }

    /// The persisted action with `action_id`.
    #[must_use]
    pub fn action(&self, action_id: &ActionId) -> Option<&NativeAction<A, C>> {
        self.actions
            .iter()
            .find(|action| &action.action_id == action_id)
    }
}

/// Durable state of one action. An identity is stated only where one was
/// observed.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum ActionState {
    /// Recorded before the native command runs. A command that fails is
    /// run again under this one record while the action's precondition
    /// holds and its deadline has not passed.
    #[cbor(n = 0)]
    Started,
    /// The postcondition held before the helper acted; never
    /// attributed to or reverted by the helper.
    #[cbor(n = 1)]
    AlreadySatisfied {
        #[cbor(n = 0)]
        observed_identity: Option<StorageIdentity>,
    },
    /// The helper's action converged to its postcondition.
    #[cbor(n = 2)]
    Completed {
        #[cbor(n = 0)]
        observed_identity: Option<StorageIdentity>,
        #[cbor(n = 1)]
        disposition: Disposition,
    },
    /// Verified failure: postcondition unmet, precondition unchanged.
    #[cbor(n = 3)]
    Failed,
    /// Outcome unknown: postcondition unmet and precondition changed,
    /// or the command outcome could not be established.
    #[cbor(n = 4)]
    Indeterminate,
}

/// Result of convergence.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum Disposition {
    #[cbor(n = 0)]
    Completed(Completion),
    #[cbor(n = 1)]
    Deferred(DeferralReason),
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

/// One journal event, over how an established intent holds its native
/// intent (as [`OperationRecord`]).
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
#[expect(
    clippy::large_enum_variant,
    reason = "each event, including each fake journal slot, pays for an inline intent to avoid infallible Box allocation"
)]
pub enum EventRecord<X, Y> {
    /// Complete intent became durable (state `Established`).
    #[cbor(n = 0)]
    Established {
        #[cbor(n = 0)]
        intent: OperationRecord<X, Y>,
    },
    /// Operation state transition (never `Established`).
    #[cbor(n = 1)]
    Transition {
        #[cbor(n = 0)]
        operation_id: OperationId,
        #[cbor(n = 1)]
        state: OperationState,
    },
    /// Action state transition.
    #[cbor(n = 2)]
    Action {
        #[cbor(n = 0)]
        operation_id: OperationId,
        #[cbor(n = 1)]
        action_id: ActionId,
        #[cbor(n = 2)]
        state: ActionState,
    },
}

/// An event as the engine makes and folds it.
pub type JournalEvent<A, C> = EventRecord<OwnedIntent<A>, OwnedIntent<C>>;

/// A record's body: what its link covers, in the bytes it was encoded as.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
#[expect(
    clippy::large_enum_variant,
    reason = "even headers reserve intent-sized storage; replay retains only the current frame and its conversion"
)]
pub enum BodyRecord<X, Y> {
    #[cbor(n = 0)]
    Header(JournalHeader),
    #[cbor(n = 1)]
    Event(EventRecord<X, Y>),
}

/// A body as the engine holds it.
pub type RecordBody<A, C> = BodyRecord<OwnedIntent<A>, OwnedIntent<C>>;

/// A body as a stored record lends it: each native intent in its durable
/// form, native again only through [`RecordBody::replay`].
type StoredBody<A, C> = BodyRecord<<A as NativeIntent>::Durable, <C as NativeIntent>::Durable>;

/// A journal's records are public, because the native intent they hold is
/// declared so.
impl<X: Payload<Storage = Vec<u8>>, Y: Payload<Storage = Vec<u8>>> Payload for BodyRecord<X, Y> {
    type Storage = Vec<u8>;
}

/// One chained record.
#[derive(Debug)]
pub struct JournalRecord<A: NativeIntent, C: NativeIntent> {
    pub sequence: u64,
    pub prev: ChainDigest,
    pub digest: ChainDigest,
    pub body: RecordBody<A, C>,
}

/// What one stored record holds. `body` is the encoded [`BodyRecord`] as a
/// byte string (`B` borrows it to write, owns it once read): the link covers
/// those bytes and a reader decodes those bytes.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
struct Envelope<B> {
    #[cbor(n = 0)]
    sequence: u64,
    #[cbor(n = 1)]
    prev: ChainDigest,
    #[cbor(n = 2)]
    digest: ChainDigest,
    #[cbor(n = 3)]
    body: B,
}

impl<B: Payload<Storage = Vec<u8>>> Payload for Envelope<B> {
    type Storage = Vec<u8>;
}

/// A [`BodyRecord`] as it was encoded, borrowed to be written. Bytes alone
/// carry no classification; these are a public record's.
#[derive(CBORBoundedEncodable)]
struct EncodedBody<'a>(ByteSlice<'a>);

impl Payload for EncodedBody<'_> {
    type Storage = Vec<u8>;
}

impl<A: NativeIntent, C: NativeIntent> JournalEvent<A, C> {
    /// The event a record states, in storage of its own.
    fn replay(stored: &EventRecord<A::Durable, C::Durable>) -> Result<Self, ReplayError> {
        Ok(match stored {
            EventRecord::Established { intent } => Self::Established {
                intent: OperationIntent::<A, C>::replay(intent)?,
            },
            EventRecord::Transition {
                operation_id,
                state,
            } => Self::Transition {
                operation_id: *operation_id,
                state: state.try_clone()?,
            },
            EventRecord::Action {
                operation_id,
                action_id,
                state,
            } => Self::Action {
                operation_id: *operation_id,
                action_id: action_id.try_clone()?,
                state: state.try_clone()?,
            },
        })
    }
}

impl<X, Y> BodyRecord<X, Y> {
    /// Whether the record establishes an operation, and so is held to the
    /// intent's ceiling and not a state's.
    const fn establishes(&self) -> bool {
        match self {
            Self::Event(EventRecord::Established { .. }) => true,
            Self::Header(_)
            | Self::Event(EventRecord::Action { .. } | EventRecord::Transition { .. }) => false,
        }
    }

    /// The most a stored record of this kind occupies.
    const fn frame_limit(&self) -> u64 {
        if self.establishes() {
            INTENT_FRAME_BYTES
        } else {
            STATE_FRAME_BYTES
        }
    }
}

impl<A: NativeIntent, C: NativeIntent> RecordBody<A, C> {
    /// The body a stored record states, in storage of its own: every native
    /// intent replayed from its durable form, every other field copied. The
    /// record stays with whoever lent it.
    fn replay(stored: &StoredBody<A, C>) -> Result<Self, ReplayError> {
        Ok(match stored {
            BodyRecord::Header(header) => Self::Header(header.try_clone()?),
            BodyRecord::Event(event) => Self::Event(JournalEvent::<A, C>::replay(event)?),
        })
    }
}

fn chain_digest(
    prev: ChainDigest,
    sequence: u64,
    body: &[u8],
) -> Result<ChainDigest, &'static str> {
    let mut hasher = blake3::Hasher::new();
    Link::StorageV3
        .feed(prev.0.as_array(), sequence, body, |part| {
            hasher.update(part);
        })
        .map_err(|_| "journal body length exceeds u64")?;
    Ok(ChainDigest(FixedBytes::new(*hasher.finalize().as_bytes())))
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

impl From<TryReserveError> for JournalOpenError {
    fn from(_: TryReserveError) -> Self {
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
    owner: &Governance,
    file: &mut CustodyFile,
    identity: &JournalIdentity,
) -> Result<Parsed<A, C>, JournalOpenError> {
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
        // A payload's ceiling: the header's is a state's, and any later
        // record may establish an operation.
        let limit = if sequence == 0 {
            Scope::<StateFrame>::FILE_BYTES
        } else {
            Scope::<IntentFrame>::FILE_BYTES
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
        let record = admit(owner, &folded, &frame)?;
        match (record.body, sequence) {
            (RecordBody::Header(header), 0) => {
                if header.product_domain != identity.product_domain {
                    return Err(JournalOpenError::ProductConflict {
                        found: header.product_domain.into_string(),
                        expected: identity.product_domain.try_clone()?.into_string(),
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

/// A refusal to read one record's bytes: local exhaustion is the reader's,
/// and anything else is what the file holds.
fn unread(sequence: u64) -> impl Fn(DecodeError) -> JournalOpenError {
    move |refusal| match refusal {
        DecodeError::LocalResource => JournalOpenError::Replay(io::ErrorKind::OutOfMemory.into()),
        DecodeError::Malformed
        | DecodeError::Trailing
        | DecodeError::Unsupported
        | DecodeError::DepthLimit => JournalOpenError::Corrupt {
            sequence,
            detail: "invalid journal record".into(),
        },
    }
}

/// The record `frame` holds, as the next record of `folded`: its envelope
/// and its body decoded from the stored bytes and lent, its place in the
/// chain and its link checked against those same bytes, and only then its
/// values made in storage of their own.
fn admit<A: NativeIntent, C: NativeIntent>(
    owner: &Governance,
    folded: &FoldedJournal<A, C>,
    frame: &Frame,
) -> Result<JournalRecord<A, C>, JournalOpenError> {
    let sequence = folded.next_sequence;
    let corrupt = |detail: &'static str| JournalOpenError::Corrupt {
        sequence,
        detail: detail.into(),
    };
    let scope = owner.scope::<IntentFrame>();
    let stored = frame.stored().len();
    scope
        .decode(frame.payload(), |envelope: &Envelope<ByteString>| {
            let covered = envelope.body.data();
            scope
                .decode(covered, |body: &StoredBody<A, C>| {
                    if end_position(0, stored, body.frame_limit()).is_none() {
                        return Err(corrupt("journal frame too large"));
                    }
                    if envelope.sequence != sequence || envelope.prev != folded.last_digest {
                        return Err(corrupt("invalid journal sequence or predecessor"));
                    }
                    // An unsupported header can only refuse admission. It
                    // cannot authorize repair, even if its product identity
                    // matches and the suffix is torn.
                    if let BodyRecord::Header(header) = body
                        && header.schema_version != JOURNAL_SCHEMA_VERSION
                    {
                        return Err(JournalOpenError::UnsupportedSchema {
                            found: header.schema_version,
                        });
                    }
                    let digest = chain_digest(envelope.prev, envelope.sequence, covered)
                        .map_err(JournalOpenError::Encoding)?;
                    if digest != envelope.digest {
                        return Err(corrupt("digest mismatch"));
                    }
                    let body = RecordBody::replay(body).map_err(|refusal| match refusal {
                        ReplayError::Storage(_) => {
                            JournalOpenError::Replay(io::ErrorKind::OutOfMemory.into())
                        }
                        ReplayError::Invalid(_) => corrupt("invalid native intent"),
                    })?;
                    Ok(JournalRecord {
                        sequence,
                        prev: envelope.prev,
                        digest,
                        body,
                    })
                })
                .map_err(unread(sequence))?
        })
        .map_err(unread(sequence))?
}

/// Why a record was not encoded: local exhaustion is retryable, and a
/// value its frame or the codec refuses is the caller's.
impl From<EncodeError> for JournalOpenError {
    fn from(refusal: EncodeError) -> Self {
        match refusal {
            EncodeError::Allocation(_) | EncodeError::Unavailable => {
                Self::Replay(io::ErrorKind::OutOfMemory.into())
            }
            EncodeError::TooLarge => Self::Encoding("journal frame too large"),
            EncodeError::Codec(_) => Self::Encoding("journal encoding refused"),
        }
    }
}

fn encode_record<A: NativeIntent, C: NativeIntent>(
    owner: &Governance,
    folded: &FoldedJournal<A, C>,
    body: &RecordBody<A, C>,
) -> Result<(JournalRecord<A, C>, Frame), JournalOpenError> {
    let covered = exact::encode_bounded(&owner.scope::<IntentFrame>(), body)?;
    let frame = linked_frame(
        owner,
        folded.next_sequence,
        folded.last_digest,
        body.establishes(),
        &covered,
    )?;
    let record = admit(owner, folded, &frame).map_err(|error| match error {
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

/// The one builder of a stored record: the link over `covered`, then the
/// envelope around those bytes, written once into a frame of its exact
/// length under the ceiling of its kind.
fn linked_frame(
    owner: &Governance,
    sequence: u64,
    prev: ChainDigest,
    establishes: bool,
    covered: &[u8],
) -> Result<Frame, JournalOpenError> {
    let digest = chain_digest(prev, sequence, covered).map_err(JournalOpenError::Encoding)?;
    let envelope = Envelope {
        sequence,
        prev,
        digest,
        body: EncodedBody(ByteSlice(covered)),
    };
    Ok(if establishes {
        exact::encode_frame(&owner.scope::<IntentFrame>(), &envelope)?
    } else {
        exact::encode_frame(&owner.scope::<StateFrame>(), &envelope)?
    })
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
    owner: Arc<Governance>,
    inner: Mutex<Inner<A, C>>,
}

/// Identity the journal header must match.
#[derive(Debug)]
pub struct JournalIdentity {
    pub product_domain: ProductDomain,
    pub helper_version: Build,
}

impl<A: NativeIntent, C: NativeIntent> FileJournal<A, C> {
    /// Open (creating if absent) `file_name` in `directory`, take the
    /// lifetime writer lock and validate every complete record and
    /// the product identity before preserving and repairing a torn tail.
    /// An unsupported schema leaves the entire file untouched. Every record
    /// is read and written under `owner`, the binary's codec authority.
    ///
    /// # Errors
    ///
    /// Custody violations, another live writer, corruption, schema or
    /// product conflicts.
    pub fn open(
        owner: Arc<Governance>,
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
        let parsed = parse::<A, C>(&owner, &mut file, identity)?;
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
                journal_id: JournalId::generate(),
                product_domain: identity.product_domain.try_clone()?,
                helper_version: identity.helper_version.try_clone()?,
            });
            let (record, line) = encode_record(&owner, &inner.folded, &header)?;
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
            owner,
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

impl<A: NativeIntent, C: NativeIntent> FileJournal<A, C> {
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
        let encoded = encode_record(&self.owner, &inner.folded, &body);
        let (record, line) = encoded.map_err(|error| match error {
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

impl<A: NativeIntent, C: NativeIntent> JournalStore<A, C> for FileJournal<A, C> {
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
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use sesame_platform_unix::v1::custody::CustodyPolicy;
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_storage_types::v1::operation::OperationFailure;
    use sesame_storage_types::v1::plan::StorageEffect;
    use sesame_storage_types::v1::recovery::ConvergencePolicy;
    use sesame_types::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    use super::*;

    use crate::v1::test_seams::backend::{FakeAction, FakeCondition, REFUSE_CONDITION, RELEASES};
    type TestJournal = FileJournal<FakeAction, FakeCondition>;
    type TestBody = RecordBody<FakeAction, FakeCondition>;

    impl TestJournal {
        fn snapshot(&self) -> Result<FoldedJournal<FakeAction, FakeCondition>, JournalAppendError> {
            self.inspect(Clone::clone)
        }
    }

    fn owner() -> Arc<Governance> {
        Arc::new(Governance::start())
    }

    fn identity() -> JournalIdentity {
        identified("zip.scopecreep.open-sesame")
    }

    fn identified(product_domain: &str) -> JournalIdentity {
        JournalIdentity {
            product_domain: ProductDomain::new(product_domain).unwrap(),
            helper_version: Build::new("test").unwrap(),
        }
    }

    /// A stored record its file cannot hold whole: its header states sixteen
    /// bytes and three follow.
    const TORN: &[u8] = b"\x10\0\0\0\0\0\0\0abc";

    /// The stored record of `body` as the next record of `folded`.
    fn recorded(folded: &FoldedJournal<FakeAction, FakeCondition>, body: &TestBody) -> Frame {
        encode_record(&owner(), folded, body).unwrap().1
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
            backend_version: Build::new("test").unwrap(),
            actions: vec![action("one"), action("two")],
        }
    }

    fn open(path: &Path) -> TestJournal {
        reopen(path, &identity()).unwrap()
    }

    fn reopen(path: &Path, identity: &JournalIdentity) -> Result<TestJournal, JournalOpenError> {
        TestJournal::open(
            owner(),
            path,
            CustodyPolicy::user_private(),
            "journal",
            identity,
        )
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

    /// An action's state is its number, with its fields where it has any:
    /// an identity only where one was observed, a disposition always.
    #[test]
    fn action_states_are_closed_and_numbered() {
        wire_cases(&[
            (&[0x00][..], ActionState::Started),
            (
                // `[1, {}]`
                &[0x82, 0x01, 0xa0],
                ActionState::AlreadySatisfied {
                    observed_identity: None,
                },
            ),
            // `[2, {1: [0, 0]}]`
            (&[0x82, 0x02, 0xa1, 0x01, 0x82, 0x00, 0x00], completed()),
            (&[0x03], ActionState::Failed),
            (&[0x04], ActionState::Indeterminate),
        ]);
        // `[2, {1: [1, 1]}]`
        vector(
            &ActionState::Completed {
                observed_identity: None,
                disposition: Disposition::Deferred(DeferralReason::ApprovalRequired),
            },
            &[0x82, 0x02, 0xa1, 0x01, 0x82, 0x01, 0x01],
        );
        for invalid in [
            // A completion and a deferral past the last, and a third
            // disposition.
            &[0x82, 0x02, 0xa1, 0x01, 0x82, 0x00, 0x03][..],
            &[0x82, 0x02, 0xa1, 0x01, 0x82, 0x01, 0x02],
            &[0x82, 0x02, 0xa1, 0x01, 0x82, 0x02, 0x00],
            // Completed without a disposition, and an identity stated as null.
            &[0x82, 0x02, 0xa0],
            &[0x82, 0x01, 0xa1, 0x00, 0xf6],
            // A narrative beside a failure, in either failed state.
            &[0x82, 0x03, 0xa1, 0x00, 0x61, b'x'],
            &[0x82, 0x04, 0xa1, 0x00, 0x61, b'x'],
        ] {
            refuses::<ActionState>(invalid);
        }
        for state in [
            ActionState::Started,
            ActionState::AlreadySatisfied {
                observed_identity: None,
            },
            completed(),
            ActionState::Failed,
            ActionState::Indeterminate,
        ] {
            assert_eq!(state.try_clone().unwrap(), state);
        }
    }

    /// An intent whose second action is outside its native domain is
    /// written, and replays to nothing: the first action's three values are
    /// reclaimed, and the record lent is unchanged for the next reader.
    #[test]
    fn a_refused_intent_reclaims_the_actions_replayed_before_it() {
        let owner = owner();
        let scope = owner.scope::<IntentFrame>();
        let established = |intent| TestBody::Event(JournalEvent::Established { intent });
        let mut invalid = intent(OperationId::generate());
        invalid.actions[1].action = FakeAction(String::new()).into();
        let invalid = exact::encode_bounded(&scope, &established(invalid)).unwrap();
        let source = established(intent(OperationId::generate()));
        let valid = exact::encode_bounded(&scope, &source).unwrap();

        RELEASES.set(0);
        let refused = scope
            .decode(
                &invalid,
                |stored: &StoredBody<FakeAction, FakeCondition>| TestBody::replay(stored),
            )
            .unwrap();
        assert!(matches!(refused, Err(ReplayError::Invalid(_))));
        assert_eq!(RELEASES.get(), 3);
        let replayed = scope
            .decode(&valid, |stored: &StoredBody<FakeAction, FakeCondition>| {
                TestBody::replay(stored)
            })
            .unwrap()
            .unwrap();
        assert_eq!(replayed, source);
        assert_eq!(RELEASES.get(), 3);
        drop(replayed);
        assert_eq!(RELEASES.get(), 9);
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
            intent: original.try_clone().unwrap(),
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
    fn native_retention_refusal_leaves_the_frame_and_fold_usable() {
        let id = OperationId::generate();
        let root = CustodyRoot::new();
        let owner = owner();
        let mut fold = open(root.path()).snapshot().unwrap();
        let source = RecordBody::Event(JournalEvent::Established { intent: intent(id) });
        let frame = recorded(&fold, &source);
        let stored = frame.stored().to_vec();
        RELEASES.set(0);
        REFUSE_CONDITION.set(Some(3));
        assert!(
            matches!(admit(&owner, &fold, &frame), Err(JournalOpenError::Replay(error))
            if error.kind() == io::ErrorKind::OutOfMemory)
        );
        // The first action's three values and the second's first two.
        assert_eq!(RELEASES.get(), 5);
        assert_eq!(frame.stored(), stored);
        let record = admit(&owner, &fold, &frame).unwrap();
        // A lent record holds no native value, so releasing it reclaims none.
        drop(frame);
        assert_eq!(RELEASES.get(), 5);
        assert_eq!(record.body, source);
        let RecordBody::Event(event) = record.body else {
            panic!("missing event")
        };
        fold.apply(event).unwrap();
        let snapshot = fold.operations[&id].clone();
        assert!(Arc::ptr_eq(&snapshot.intent, &fold.operations[&id].intent));
        drop(fold);
        assert_eq!(RELEASES.get(), 5);
        assert_eq!(
            snapshot.intent.actions[1].postcondition.as_ref().0,
            "present"
        );
        drop(snapshot);
        assert_eq!(RELEASES.get(), 11);
        drop(source);
        assert_eq!(RELEASES.get(), 17);
    }

    /// What a record's link covers is its body as it was encoded once, and
    /// the intent replayed from it outlives the frame it was read from.
    #[test]
    fn a_replayed_intent_outlives_its_frame_and_is_linked_by_its_stored_body() {
        let operation_id = OperationId::generate();
        let owner = owner();
        let source = RecordBody::Event(JournalEvent::Established {
            intent: intent(operation_id),
        });
        let folded = FoldedJournal::default();
        let (expected, frame) = encode_record(&owner, &folded, &source).unwrap();
        let covered = exact::encode_bounded(&owner.scope::<IntentFrame>(), &source).unwrap();
        drop(source);
        let retained = admit(&owner, &folded, &frame).unwrap();
        assert_eq!(
            chain_digest(retained.prev, retained.sequence, &covered).unwrap(),
            retained.digest
        );
        // The stored record holds those bytes whole, once.
        let payload = frame.payload();
        assert!(payload.ends_with(&covered));
        drop(frame);
        let RecordBody::Event(JournalEvent::Established { intent }) = &retained.body else {
            panic!("expected retained intent")
        };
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
            let proposed = fold.stage(event.try_clone().unwrap()).unwrap().proposed;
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
            let retry = event.try_clone().unwrap();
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
            let retry = event.try_clone().unwrap();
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
            reopen(&path, &identity()),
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
        assert!(matches!(
            reopen(&path, &identified("io.example.other")),
            Err(JournalOpenError::ProductConflict { found, expected })
                if found == "zip.scopecreep.open-sesame" && expected == "io.example.other"
        ));
    }

    /// A file that begins with a torn record, or with bytes of another
    /// format, has no header to authorize a repair: it is left as it is.
    #[test]
    fn unidentified_torn_journal_is_untouched() {
        for content in [TORN, &b"{\"sequence\":0,\"prev\":\"00"[..]] {
            let root = CustodyRoot::new();
            root.held().create_file("journal", content).unwrap();
            assert!(matches!(
                reopen(root.path(), &identity()),
                Err(JournalOpenError::Corrupt { sequence: 0, .. })
            ));
            assert_eq!(std::fs::read(root.path().join("journal")).unwrap(), content);
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn foreign_header_does_not_authorize_tail_repair() {
        let root = CustodyRoot::new();
        drop(open(root.path()));
        let file = root.path().join("journal");
        let mut original = std::fs::read(&file).unwrap();
        original.extend_from_slice(TORN);
        std::fs::write(&file, &original).unwrap();
        assert!(matches!(
            reopen(root.path(), &identified("io.example.other")),
            Err(JournalOpenError::ProductConflict { .. })
        ));
        assert_eq!(std::fs::read(file).unwrap(), original);
        assert!(!root.path().join("journal.broken.1").exists());
    }

    /// Every byte of a stored body is covered by its link: one changed
    /// letter of the helper's build label, still a build label, is refused.
    #[test]
    fn every_byte_of_a_body_is_part_of_the_link() {
        let root = CustodyRoot::new();
        drop(open(root.path()));
        let file = root.path().join("journal");
        let mut stored = std::fs::read(&file).unwrap();
        let label = stored
            .windows(5)
            .rposition(|window| window == b"\x64test")
            .unwrap();
        stored[label + 4] = b'u';
        std::fs::write(file, stored).unwrap();
        assert!(matches!(
            reopen(root.path(), &identity()),
            Err(JournalOpenError::Corrupt { sequence: 0, detail }) if detail == "digest mismatch"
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
        let body = RecordBody::Event(event.try_clone().unwrap());
        let frame = recorded(&snapshot, &body);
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
            reopen(root.path(), &identity()),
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
        let frame = recorded(&journal.snapshot().unwrap(), &RecordBody::Event(outcome()));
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

    fn stored_len(frame: &Frame) -> u64 {
        u64::try_from(frame.stored().len()).unwrap()
    }

    /// A journal holding `op`, established, and a real chain after it that
    /// ends `left(exact)` bytes before the limit, `exact` being what `op`'s
    /// terminal record occupies there. Reopen must validate all of it.
    ///
    /// The chain is operations with no actions, each established and then
    /// failed, so none holds a reservation. An establishing record is as
    /// long as its build label makes it, which is how the last one is made
    /// to end where it must.
    fn terminal_prefix(root: &CustodyRoot, op: OperationId, left: impl Fn(u64) -> u64) -> u64 {
        let owner = owner();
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

        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        let mut length = file.metadata().unwrap().len();
        let failed = |id| TestBody::Event(terminal(id, OperationFailure::Verification));
        let established = |id, label: usize| {
            let mut plan = intent(id);
            plan.actions.clear();
            plan.effects.clear();
            plan.backend_version = Build::new("x".repeat(label)).unwrap();
            TestBody::Event(JournalEvent::Established { intent: plan })
        };
        // A failure's record `ahead` records on: every failure is one size
        // but for the width of its sequence.
        let failure_len = |folded: &mut FoldedJournal<FakeAction, FakeCondition>, ahead: u64| {
            folded.next_sequence += ahead;
            let size = stored_len(&recorded(folded, &failed(op)));
            folded.next_sequence -= ahead;
            size
        };
        loop {
            // After this establishment come its own failure and, were it
            // the last, what is left for the terminal record.
            let reserved = failure_len(&mut folded, 1) + left(failure_len(&mut folded, 2));
            let space = MAX_JOURNAL_BYTES - length - reserved;
            let last = space <= INTENT_FRAME_BYTES;
            let target = if last { space } else { INTENT_FRAME_BYTES / 2 };

            let id = OperationId::generate();
            let shortest = stored_len(&recorded(&folded, &established(id, 1)));
            // A label's head and its envelope's grow by a few bytes with
            // it: start short of the target and close in.
            let mut label = usize::try_from(target - shortest)
                .unwrap()
                .saturating_sub(16)
                + 1;
            let establishment = loop {
                let encoded = encode_record(&owner, &folded, &established(id, label)).unwrap();
                if stored_len(&encoded.1) >= target {
                    break encoded;
                }
                label += 1;
            };
            assert_eq!(stored_len(&establishment.1), target);
            // Each record is written before the next is linked to it.
            let mut chain =
                |folded: &mut FoldedJournal<FakeAction, FakeCondition>,
                 (record, frame): (JournalRecord<_, _>, Frame)| {
                    file.write_all(frame.stored()).unwrap();
                    length += stored_len(&frame);
                    folded.next_sequence += 1;
                    folded.last_digest = record.digest;
                };
            chain(&mut folded, establishment);
            let failure = encode_record(&owner, &folded, &failed(id)).unwrap();
            chain(&mut folded, failure);
            if last {
                break;
            }
        }
        file.sync_all().unwrap();
        assert_eq!(length, file.metadata().unwrap().len());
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

    /// A stored record is a multiple of eight bytes, so the limit is met one
    /// such unit short, exactly, and with one to spare.
    #[test]
    fn terminal_frame_obeys_the_inclusive_file_limit() {
        let failure = |op| terminal(op, OperationFailure::Verification);

        // Eight bytes short of the terminal record's room: refused whole.
        let root = CustodyRoot::new();
        let path = root.path().join("journal");
        let op = OperationId::generate();
        let prefix_len = terminal_prefix(&root, op, |exact| exact - 8);
        let journal = open(root.path());
        assert!(matches!(
            journal.append(failure(op)),
            Err(JournalAppendError::Rejected { .. })
        ));
        drop(journal);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), prefix_len);

        for spare in [8, 0] {
            let root = CustodyRoot::new();
            let path = root.path().join("journal");
            let op = OperationId::generate();
            terminal_prefix(&root, op, |exact| exact + spare);
            let journal = open(root.path());
            journal.append(failure(op)).unwrap();
            drop(journal);
            assert_eq!(
                std::fs::metadata(&path).unwrap().len(),
                MAX_JOURNAL_BYTES - spare
            );
            assert!(
                open(root.path())
                    .operation(op)
                    .unwrap()
                    .unwrap()
                    .state
                    .is_terminal()
            );
            if spare == 0 {
                // One byte past the limit is no journal of this store.
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap()
                    .write_all(b"x")
                    .unwrap();
                assert!(matches!(
                    reopen(root.path(), &identity()),
                    Err(JournalOpenError::Custody(_))
                ));
                assert_eq!(
                    std::fs::metadata(&path).unwrap().len(),
                    MAX_JOURNAL_BYTES + 1
                );
            }
        }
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
        let line = recorded(
            &journal.snapshot().unwrap(),
            &RecordBody::Event(event.try_clone().unwrap()),
        );
        journal.inner.lock().unwrap().len = MAX_JOURNAL_BYTES - stored_len(&line) + 1;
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
            let owner = owner();
            let body = TestBody::Header(header);
            let covered = exact::encode_bounded(&owner.scope::<IntentFrame>(), &body).unwrap();
            let frame = linked_frame(&owner, 0, ChainDigest::GENESIS, false, &covered).unwrap();
            let bytes = [frame.stored(), TORN].concat();
            std::fs::write(&path, &bytes).unwrap();
            let original = std::fs::metadata(&path).unwrap();
            for _ in 0..2 {
                assert!(matches!(
                    reopen(root.path(), &identity()),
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

    /// `{0: 3, 1: h'00…01', 2: "io.example", 3: "v1"}`: a header's fields are
    /// held to their rules where it is read, as where it is made.
    #[test]
    fn a_header_is_closed_and_its_identifiers_are_ruled() {
        const HEADER: &[u8] = b"\xa4\x00\x03\x01\x50\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\
            \x02\x6aio.example\x03\x62v1";
        let header = JournalHeader {
            schema_version: 3,
            journal_id: JournalId::new(uuid::Uuid::from_u128(1)).unwrap(),
            product_domain: ProductDomain::new("io.example").unwrap(),
            helper_version: Build::new("v1").unwrap(),
        };
        vector(&header, HEADER);
        let retained = header.try_clone().unwrap();
        assert_eq!(retained, header);
        assert_ne!(
            retained.product_domain.as_ref().as_ptr(),
            header.product_domain.as_ref().as_ptr()
        );
        let replaced = |from: &[u8], to: &[u8]| {
            let at = HEADER.windows(from.len()).position(|w| w == from).unwrap();
            [&HEADER[..at], to, &HEADER[at + from.len()..]].concat()
        };
        for invalid in [
            // A domain with an empty label, and one of one label.
            replaced(b"\x6aio.example", b"\x6bio..example"),
            replaced(b"\x6aio.example", b"\x66single"),
            // A build label with a separator.
            replaced(b"\x62v1", b"\x63v/1"),
            // The nil journal, and a fifth field.
            replaced(b"\x01\x02", b"\x00\x02"),
            [&[0xa5][..], &HEADER[1..], &[0x04, 0x00]].concat(),
        ] {
            refuses::<JournalHeader>(&invalid);
        }
        assert!(ProductDomain::new("single").is_err());
        assert!(Build::new("v/1").is_err());
        assert!(Build::new("").is_err());
    }

    /// The stored header record, written by hand: its eight-byte record
    /// header (134 bytes of payload, two zeros after it), the envelope
    /// `{0: 0, 1: h'00…', 2: digest, 3: h'body'}` and the 58-byte body
    /// `[0, {0: 3, 1: h'00…01', 2: "zip.scopecreep.open-sesame", 3: "test"}]`.
    ///
    /// The digest is `b3sum` of the 132-byte transcript written apart from
    /// this code: `sesame.storage.journal.v3\0`, 32 zero bytes, the sequence
    /// and the body's length as big-endian `u64`, then the body.
    #[test]
    fn schema_three_header_matches_the_binary_transcript() {
        const BODY: &[u8] = b"\x82\x00\xa4\x00\x03\x01\x50\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\
            \x02\x78\x1azip.scopecreep.open-sesame\x03\x64test";
        const DIGEST: [u8; 32] = [
            0x31, 0xea, 0x4e, 0xae, 0xc7, 0x27, 0x73, 0x28, 0x6e, 0xca, 0xde, 0xf9, 0xdc, 0x01,
            0xe5, 0x85, 0xd6, 0xaa, 0x6b, 0xde, 0x76, 0x26, 0x1e, 0xf6, 0xdb, 0x31, 0x14, 0x70,
            0xd5, 0x79, 0x1a, 0x59,
        ];
        assert_eq!(BODY.len(), 58);
        let expected = [
            &b"\x86\0\0\0\0\0\0\x02"[..],
            b"\xa4\x00\x00\x01\x58\x20",
            &[0; 32],
            b"\x02\x58\x20",
            &DIGEST,
            b"\x03\x58\x3a",
            BODY,
            &[0; 2],
        ]
        .concat();
        assert_eq!(expected.len(), 144);

        let root = CustodyRoot::new();
        root.held().create_file("journal", &expected).unwrap();
        let state = open(root.path()).snapshot().unwrap();
        assert_eq!(state.next_sequence, 1);
        assert_eq!(
            format!("{:?}", state.last_digest),
            blake3::Hash::from_bytes(DIGEST).to_hex().as_str()
        );
        let header = state.header.unwrap();
        assert_eq!(*header.journal_id.as_uuid(), uuid::Uuid::from_u128(1));
        let (record, frame) = encode_record(
            &owner(),
            &FoldedJournal::<FakeAction, FakeCondition>::default(),
            &RecordBody::Header(header),
        )
        .unwrap();
        assert_eq!(frame.stored(), expected);
        assert_eq!(record.digest, state.last_digest);
        // The body is one closed value of two kinds.
        complete(BODY, |body: &StoredBody<FakeAction, FakeCondition>| {
            assert!(matches!(body, BodyRecord::Header(_)));
        });
        refuses::<StoredBody<FakeAction, FakeCondition>>(&[&[0x82, 0x02][..], &BODY[2..]].concat());
    }

    #[test]
    fn impossible_frame_prefix_is_never_truncated_as_a_torn_write() {
        let root = CustodyRoot::new();
        drop(open(root.path()));
        let path = root.path().join("journal");
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let size = file.metadata().unwrap().len() + INTENT_FRAME_BYTES;
        // Zeros state a record of no length, which no writer makes.
        file.set_len(size).unwrap();
        assert!(matches!(
            reopen(root.path(), &identity()),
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
        bytes.extend_from_slice(TORN);
        std::fs::write(&path, &bytes).unwrap();
        root.held()
            .create_file("journal.broken.1", b"prior")
            .unwrap();
        assert!(matches!(
            reopen(root.path(), &identity()),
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
        // The next record, cut off inside its header and inside its payload.
        let journal = open(&path);
        let next = recorded(
            &journal.snapshot().unwrap(),
            &RecordBody::Event(act(op, "one", ActionState::Started)),
        );
        drop(journal);
        for cut in [3, HEADER, next.stored().len() - 1] {
            let mut torn = valid.clone();
            torn.extend_from_slice(&next.stored()[..cut]);
            std::fs::write(&file, &torn).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            let evidence = path.join("journal.broken.2");
            drop(open(&path));
            assert_eq!(std::fs::read(&file).unwrap(), valid);
            assert_eq!(std::fs::read(&evidence).unwrap(), torn);
            std::fs::remove_file(evidence).unwrap();
        }
        let mut torn = valid.clone();
        torn.extend_from_slice(TORN);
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
        // Another action of the same length, so only the link refuses it.
        let mut tampered = std::fs::read(&file).unwrap();
        let name = tampered
            .windows(6)
            .position(|window| window == b"do-one")
            .unwrap();
        tampered[name..name + 6].copy_from_slice(b"do-bad");
        std::fs::write(&file, tampered).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            reopen(&path, &identity()),
            Err(JournalOpenError::Corrupt { sequence: 1, detail }) if detail == "digest mismatch"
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
        let stored = std::fs::read(&file).unwrap();
        let mut log = Replay::new(&stored[..], MAX_JOURNAL_BYTES);
        let mut records = Vec::new();
        while let Step::Complete(frame) = log.read(Scope::<IntentFrame>::FILE_BYTES).unwrap() {
            records.push(frame);
        }
        assert_eq!(records.len(), 4);
        let spliced = [0, 1, 3].map(|index| records[index].stored()).concat();
        std::fs::write(&file, spliced).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            reopen(&path, &identity()),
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
                    journal.append(event.try_clone().unwrap()),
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
