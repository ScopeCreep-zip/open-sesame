//! Ephemeral, single-owner prepared-plan authority.
//!
//! The store retains owner, token hash and expiry for replay checks.
//! The ready slot owns the only [`PreparedPlanRecord`]. Reservation moves
//! it to the caller; release returns a live plan. Observed expiry drops
//! the payload and leaves an owner-checked tombstone until the next prepare. Prepared
//! authority is lost on helper restart; started operations are
//! recoverable from the journal.
//!
//! Reservation is a typestate: [`PlanStore::reserve`] atomically
//! validates and moves `Ready → Reserved`, returning a
//! [`ReservedPlan`] whose only exits are `release` (`→ Ready` or `→ Expired`),
//! `cancel` (`→ Cancelled`), and `consume` (`→ Consumed`). Dropping a
//! `ReservedPlan` performs no transition: the record stays `Reserved`
//! and unusable (fail-closed quarantine).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use dcbor::{TryClone, TryReserveError};
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, Digest, PLAN_TOKEN_LIFETIME_SECS, PlanId, PlanToken, StorageEffect,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_types::v1::exact::duration::WallTime;
use sesame_types::v1::exact::identifier::Build;

use super::authentication::AuthenticatedClient;
use super::traits::{Clock, Entropy, EntropyError};
use sesame_storage_types::v1::authorization::effects::requirement_for_effects;
use sesame_storage_types::v1::authorization::principal::PrincipalMismatch;
use sesame_storage_types::v1::identity::StorageIdentity;

/// Lifetime of a prepared plan.
pub const PLAN_LIFETIME: Duration = Duration::from_secs(PLAN_TOKEN_LIFETIME_SECS);

/// Immutable plan data held by the ready slot or its single reservation.
pub struct PreparedPlanRecord<P> {
    pub plan_id: PlanId,
    pub canonical_spec: WorkspaceStorageSpec,
    pub payload: P,
    pub spec_digest: Digest,
    pub evidence_digest: Digest,
    pub effect_digest: Digest,
    pub effects: Vec<StorageEffect>,
    /// Derived from `effects` by the store; never supplied.
    pub authorization: AuthorizationRequirement,
    pub storage_identity: Option<StorageIdentity>,
    pub protocol_version: u32,
    pub backend_version: Build,
}

struct Entry<P> {
    token_hash: [u8; 32],
    client: std::sync::Arc<dyn AuthenticatedClient>,
    expires_at: Instant,
    slot: Slot<P>,
}

enum Slot<P> {
    Ready(Box<PreparedPlanRecord<P>>),
    Expired,
    Reserved,
    Consumed,
    Cancelled,
}

impl<P> Slot<P> {
    fn state(&self) -> PlanState {
        match self {
            Self::Ready(_) => PlanState::Ready,
            Self::Expired => PlanState::Expired,
            Self::Reserved => PlanState::Reserved,
            Self::Consumed => PlanState::Consumed,
            Self::Cancelled => PlanState::Cancelled,
        }
    }
}

/// Lifecycle of a prepared plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanState {
    Ready,
    Expired,
    Reserved,
    Consumed,
    Cancelled,
}

impl PlanState {
    const fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Expired => "expired",
            Self::Reserved => "reserved",
            Self::Consumed => "consumed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Inputs whose ownership moves atomically into a prepared record.
/// Contains no authorization requirement.
pub struct PreparePlan<P> {
    pub canonical_spec: WorkspaceStorageSpec,
    pub payload: P,
    pub spec_digest: Digest,
    pub evidence_digest: Digest,
    pub effect_digest: Digest,
    pub effects: Vec<StorageEffect>,
    pub storage_identity: Option<StorageIdentity>,
    pub protocol_version: u32,
    pub backend_version: Build,
}

/// Values returned to the client for a prepared plan.
pub struct PreparedPlan {
    pub plan_id: PlanId,
    pub token: PlanToken,
    pub effects: Vec<StorageEffect>,
    pub authorization: AuthorizationRequirement,
    pub monotonic_expiry: Instant,
    /// When the plan expires by the wall clock, as the plan states it to
    /// its client. The store decides expiry by the monotonic clock alone.
    pub wall_expiry: WallTime,
}

impl std::fmt::Debug for PreparedPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedPlan")
            .field("plan_id", &self.plan_id)
            .field("effects", &self.effects)
            .field("authorization", &self.authorization)
            .field("monotonic_expiry", &self.monotonic_expiry)
            .field("wall_expiry", &self.wall_expiry)
            .finish_non_exhaustive()
    }
}

/// Plan store failure.
#[derive(Debug, thiserror::Error)]
pub enum PlanStoreError {
    #[error("plan storage unavailable")]
    Storage(#[from] TryReserveError),
    #[error(transparent)]
    Entropy(#[from] EntropyError),
    /// The wall clock is before the Unix epoch, or cannot state the plan's
    /// expiry.
    #[error("the wall clock cannot represent the plan's expiry")]
    Clock,
    #[error("generated plan token collided")]
    TokenCollision,
    #[error("generated plan identifier collided")]
    PlanIdCollision,
    #[error("unknown plan")]
    UnknownPlan,
    #[error("invalid plan token")]
    InvalidToken,
    #[error("plan belongs to another principal: {0}")]
    PrincipalMismatch(PrincipalMismatch),
    #[error("plan already consumed")]
    AlreadyConsumed,
    #[error("plan was cancelled")]
    Cancelled,
    #[error("plan is reserved by another apply")]
    AlreadyReserved,
    #[error("plan expired")]
    Expired,
    #[error("illegal plan transition {} -> {}", .from.name(), .to.name())]
    InvalidTransition { from: PlanState, to: PlanState },
    #[error("plan store lock poisoned")]
    Poisoned,
}

/// Ephemeral prepared-plan store.
pub struct PlanStore<P> {
    clock: std::sync::Arc<dyn Clock>,
    entropy: Box<dyn Entropy>,
    records: Mutex<HashMap<PlanId, Entry<P>>>,
}

impl<P> PlanStore<P> {
    pub fn new(clock: std::sync::Arc<dyn Clock>, entropy: Box<dyn Entropy>) -> Self {
        Self {
            clock,
            entropy,
            records: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, HashMap<PlanId, Entry<P>>>, PlanStoreError> {
        self.records.lock().map_err(|_| PlanStoreError::Poisoned)
    }

    /// Store a prepared plan for `client`; the authorization
    /// requirement is derived here from `prepared.effects`.
    ///
    /// # Errors
    ///
    /// Entropy failure, collisions, unavailable storage or a poisoned store.
    pub fn prepare(
        &self,
        client: &dyn AuthenticatedClient,
        prepared: PreparePlan<P>,
    ) -> Result<PreparedPlan, PlanStoreError> {
        let token = PlanToken::try_generate(|bytes| self.entropy.fill(bytes))?;
        let token_hash = *blake3::hash(token.as_bytes()).as_bytes();
        let plan_id = PlanId::generate();
        let authorization = requirement_for_effects(&prepared.effects);
        let mut records = self.lock()?;
        let now = self.clock.monotonic_now();
        // Stated before the plan is stored: a clock that cannot state the
        // expiry prepares nothing.
        let wall_expiry = self
            .clock
            .wall_now()
            .checked_add(PLAN_LIFETIME)
            .and_then(|expiry| WallTime::try_from(expiry).ok())
            .ok_or(PlanStoreError::Clock)?;
        let expires_at = now + PLAN_LIFETIME;

        records
            .retain(|_, record| matches!(record.slot, Slot::Reserved) || now < record.expires_at);
        if records.contains_key(&plan_id) {
            return Err(PlanStoreError::PlanIdCollision);
        }
        if records
            .values()
            .any(|record| constant_time_eq(&record.token_hash, &token_hash))
        {
            return Err(PlanStoreError::TokenCollision);
        }
        let effects = prepared.effects.try_clone()?;
        records.try_reserve(1)?;
        records.insert(
            plan_id,
            Entry {
                token_hash,
                client: client.retained(),
                expires_at,
                slot: Slot::Ready(Box::new(PreparedPlanRecord {
                    plan_id,
                    canonical_spec: prepared.canonical_spec,
                    payload: prepared.payload,
                    spec_digest: prepared.spec_digest,
                    evidence_digest: prepared.evidence_digest,
                    effect_digest: prepared.effect_digest,
                    effects: prepared.effects,
                    authorization,
                    storage_identity: prepared.storage_identity,
                    protocol_version: prepared.protocol_version,
                    backend_version: prepared.backend_version,
                })),
            },
        );
        Ok(PreparedPlan {
            plan_id,
            token,
            effects,
            authorization,
            monotonic_expiry: expires_at,
            wall_expiry,
        })
    }

    /// Atomically validate and reserve (`Ready → Reserved`).
    ///
    /// Order: existence, constant-time token, exact prepared-plan owner
    /// (including the audit session or pidfs process binding), state,
    /// expiry.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn reserve(
        &self,
        plan_id: &PlanId,
        token: &PlanToken,
        client: &dyn AuthenticatedClient,
    ) -> Result<ReservedPlan<'_, P>, PlanStoreError> {
        let (record, expires_at) = self.take_ready(plan_id, token, client, Slot::Reserved)?;
        Ok(ReservedPlan {
            store: self,
            record,
            expires_at,
        })
    }

    /// Cancel a prepared plan that is not reserved (`Ready → Cancelled`).
    ///
    /// # Errors
    ///
    /// Token, principal, and state failures.
    pub fn cancel_prepared(
        &self,
        plan_id: &PlanId,
        token: &PlanToken,
        client: &dyn AuthenticatedClient,
    ) -> Result<(), PlanStoreError> {
        self.take_ready(plan_id, token, client, Slot::Cancelled)?;
        Ok(())
    }

    fn take_ready(
        &self,
        plan_id: &PlanId,
        token: &PlanToken,
        client: &dyn AuthenticatedClient,
        destination: Slot<P>,
    ) -> Result<(Box<PreparedPlanRecord<P>>, Instant), PlanStoreError> {
        let mut records = self.lock()?;
        let record = records
            .get_mut(plan_id)
            .ok_or(PlanStoreError::UnknownPlan)?;
        check_owner(record, token, client)?;
        let previous = std::mem::replace(&mut record.slot, destination);
        let refusal = match previous {
            Slot::Ready(plan) => {
                if self.clock.monotonic_now() >= record.expires_at {
                    record.slot = Slot::Expired;
                    drop(records);
                    return Err(PlanStoreError::Expired);
                }
                return Ok((plan, record.expires_at));
            }
            Slot::Expired => PlanStoreError::Expired,
            Slot::Reserved => PlanStoreError::AlreadyReserved,
            Slot::Consumed => PlanStoreError::AlreadyConsumed,
            Slot::Cancelled => PlanStoreError::Cancelled,
        };
        record.slot = previous;
        Err(refusal)
    }

    fn transition(&self, plan_id: &PlanId, to: Slot<P>) -> Result<(), PlanStoreError> {
        let mut records = self.lock()?;
        let record = records
            .get_mut(plan_id)
            .ok_or(PlanStoreError::UnknownPlan)?;
        if !matches!(record.slot, Slot::Reserved) {
            return Err(PlanStoreError::InvalidTransition {
                from: record.slot.state(),
                to: to.state(),
            });
        }
        if matches!(to, Slot::Ready(_)) && self.clock.monotonic_now() >= record.expires_at {
            record.slot = Slot::Expired;
        } else {
            record.slot = to;
        }
        Ok(())
    }
}

fn check_owner<P>(
    record: &Entry<P>,
    token: &PlanToken,
    client: &dyn AuthenticatedClient,
) -> Result<(), PlanStoreError> {
    let supplied = *blake3::hash(token.as_bytes()).as_bytes();
    if !constant_time_eq(&record.token_hash, &supplied) {
        return Err(PlanStoreError::InvalidToken);
    }
    record
        .client
        .matches_prepared_plan_owner(client)
        .map_err(PlanStoreError::PrincipalMismatch)
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

/// A plan held in `Reserved`. Every exit is an explicit, fallible
/// transition; dropping leaves the plan quarantined in `Reserved`.
#[must_use = "a reservation must be released, cancelled, or consumed"]
pub struct ReservedPlan<'a, P> {
    store: &'a PlanStore<P>,
    record: Box<PreparedPlanRecord<P>>,
    expires_at: Instant,
}

impl<P> ReservedPlan<'_, P> {
    /// Only for retryable work before intent publication. Drift and uncertain
    /// durability require a different exit and must stay outside this path.
    pub(super) fn retryable<T, E: From<PlanStoreError>>(
        self,
        work: impl FnOnce(&PreparedPlanRecord<P>) -> Result<T, E>,
    ) -> Result<(Self, T), E> {
        match work(self.record()) {
            Ok(value) => Ok((self, value)),
            Err(error) => {
                self.release()?;
                Err(error)
            }
        }
    }

    /// Borrow the reserved record until the reservation exits.
    #[must_use]
    pub const fn record(&self) -> &PreparedPlanRecord<P> {
        &self.record
    }

    /// Whether the plan expired, per the store's monotonic clock.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.store.clock.monotonic_now() >= self.expires_at
    }

    /// Return a live plan to `Ready` or discard its payload at expiry.
    ///
    /// # Errors
    ///
    /// The store is poisoned or the record is no longer `Reserved`.
    pub fn release(self) -> Result<(), PlanStoreError> {
        let id = self.record.plan_id;
        self.store.transition(&id, Slot::Ready(self.record))
    }

    /// `Reserved → Cancelled`: the plan can never be used.
    ///
    /// # Errors
    ///
    /// The store is poisoned or the record is no longer `Reserved`.
    pub fn cancel(self) -> Result<(), PlanStoreError> {
        self.store.transition(&self.record.plan_id, Slot::Cancelled)
    }

    /// `Reserved → Consumed`: authority is spent exactly once.
    ///
    /// # Errors
    ///
    /// The store is poisoned or the record is no longer `Reserved`.
    pub fn consume(self) -> Result<(), PlanStoreError> {
        self.store.transition(&self.record.plan_id, Slot::Consumed)
    }
}

#[cfg(test)]
impl<P> PlanStore<P> {
    pub(crate) fn state_for_test(&self, plan_id: &PlanId) -> PlanState {
        self.lock().unwrap().get(plan_id).unwrap().slot.state()
    }

    /// Simulate an internal inconsistency between the stored
    /// requirement and the stored effects.
    pub(crate) fn tamper_authorization_for_test(
        &self,
        plan_id: &PlanId,
        requirement: AuthorizationRequirement,
    ) {
        let mut records = self.lock().unwrap();
        let Slot::Ready(plan) = &mut records.get_mut(plan_id).unwrap().slot else {
            panic!("fixture requires a ready plan");
        };
        plan.authorization = requirement;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::v1::test_seams::{FakeClock, FakeEntropy};
    use crate::v1::testing::{PROTOCOL_VERSION, TestPrincipal as AuthenticatedClient};

    fn spec() -> WorkspaceStorageSpec {
        WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        )
    }

    fn input(effects: Vec<StorageEffect>) -> PreparePlan<u8> {
        PreparePlan {
            canonical_spec: spec(),
            payload: 42,
            spec_digest: Digest::from_bytes([1; 32]),
            evidence_digest: Digest::from_bytes([2; 32]),
            effect_digest: Digest::from_bytes([3; 32]),
            effects,
            storage_identity: None,
            protocol_version: PROTOCOL_VERSION,
            backend_version: Build::new("test").unwrap(),
        }
    }

    fn store(clock: &FakeClock, tokens: &[[u8; 32]]) -> PlanStore<u8> {
        let entropy = FakeEntropy::new();
        for token in tokens {
            entropy.push(token.to_vec());
        }
        PlanStore::new(Arc::new(clock.clone()), Box::new(entropy))
    }

    fn prepared(store: &PlanStore<u8>) -> PreparedPlan {
        store
            .prepare(
                &AuthenticatedClient::test_default(),
                input(vec![StorageEffect::CreateStorage]),
            )
            .unwrap()
    }

    #[test]
    fn transition_diagnostics_name_both_states() {
        let states = [
            PlanState::Ready,
            PlanState::Expired,
            PlanState::Reserved,
            PlanState::Consumed,
            PlanState::Cancelled,
        ];
        assert_eq!(
            states.map(PlanState::name),
            ["ready", "expired", "reserved", "consumed", "cancelled"]
        );
        let error = PlanStoreError::InvalidTransition {
            from: PlanState::Consumed,
            to: PlanState::Ready,
        };
        assert_eq!(
            error.to_string(),
            "illegal plan transition consumed -> ready"
        );
    }

    #[test]
    fn prepared_diagnostics_omit_the_token_field() {
        let plan = prepared(&store(&FakeClock::new(), &[[93; 32]]));
        for text in [format!("{plan:?}"), format!("{plan:#?}")] {
            assert!(text.contains("CreateStorage"));
            assert!(!text.contains("token"));
            assert!(!text.contains("PlanToken"));
        }
    }

    #[test]
    fn prepare_derives_authorization_from_effects() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[1; 32], [2; 32]]);
        let admin = store
            .prepare(
                &AuthenticatedClient::test_default(),
                input(vec![StorageEffect::Mount]),
            )
            .unwrap();
        assert_eq!(
            admin.authorization,
            AuthorizationRequirement::Administrative
        );
        let destroy = store
            .prepare(
                &AuthenticatedClient::test_default(),
                input(vec![StorageEffect::Mount, StorageEffect::DestroyStorage]),
            )
            .unwrap();
        assert_eq!(destroy.authorization, AuthorizationRequirement::Destructive);
    }

    #[test]
    fn entropy_failure_prevents_plan_creation() {
        let clock = FakeClock::new();
        let entropy = FakeEntropy::new();
        entropy.fail();
        let store: PlanStore<u8> = PlanStore::new(Arc::new(clock), Box::new(entropy));
        assert!(matches!(
            store.prepare(&AuthenticatedClient::test_default(), input(vec![])),
            Err(PlanStoreError::Entropy(_))
        ));
    }

    #[test]
    fn duplicate_token_is_rejected() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[7; 32], [7; 32]]);
        prepared(&store);
        assert!(matches!(
            store.prepare(&AuthenticatedClient::test_default(), input(vec![])),
            Err(PlanStoreError::TokenCollision)
        ));
    }

    #[test]
    fn release_transfers_the_same_nonclone_payload_and_terminal_exits_drop_it() {
        struct Payload(Arc<()>);
        for exit in [
            PlanState::Consumed,
            PlanState::Cancelled,
            PlanState::Reserved,
        ] {
            let entropy = FakeEntropy::new();
            entropy.push(vec![9; 32]);
            let store = PlanStore::new(Arc::new(FakeClock::new()), Box::new(entropy));
            let client = AuthenticatedClient::test_default();
            let owner = Arc::new(());
            let fields = input(vec![StorageEffect::Mount]);
            let plan = store
                .prepare(
                    &client,
                    PreparePlan {
                        payload: Payload(Arc::clone(&owner)),
                        canonical_spec: fields.canonical_spec,
                        spec_digest: fields.spec_digest,
                        evidence_digest: fields.evidence_digest,
                        effect_digest: fields.effect_digest,
                        effects: fields.effects,
                        storage_identity: fields.storage_identity,
                        protocol_version: fields.protocol_version,
                        backend_version: fields.backend_version,
                    },
                )
                .unwrap();
            let reserve = || store.reserve(&plan.plan_id, &plan.token, &client).unwrap();
            let first = reserve();
            let address = std::ptr::from_ref(first.record());
            assert!(Arc::ptr_eq(&first.record().payload.0, &owner));
            first.release().unwrap();
            let second = reserve();
            assert_eq!(address, std::ptr::from_ref(second.record()));
            match exit {
                PlanState::Consumed => second.consume().unwrap(),
                PlanState::Cancelled => second.cancel().unwrap(),
                PlanState::Reserved => drop(second),
                PlanState::Ready | PlanState::Expired => unreachable!(),
            }
            assert_eq!(store.state_for_test(&plan.plan_id), exit);
            assert_eq!(Arc::strong_count(&owner), 1);
        }
    }

    #[test]
    fn reserve_then_consume_is_single_use() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[9; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        let reserved = store.reserve(&plan.plan_id, &plan.token, &client).unwrap();
        assert_eq!(reserved.record().payload, 42);
        assert_eq!(store.state_for_test(&plan.plan_id), PlanState::Reserved);
        reserved.consume().unwrap();
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &client),
            Err(PlanStoreError::AlreadyConsumed)
        ));
    }

    #[test]
    fn release_returns_to_ready() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[3; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        store
            .reserve(&plan.plan_id, &plan.token, &client)
            .unwrap()
            .release()
            .unwrap();
        assert_eq!(store.state_for_test(&plan.plan_id), PlanState::Ready);
        assert!(store.reserve(&plan.plan_id, &plan.token, &client).is_ok());
    }

    #[test]
    fn cancel_is_final() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[4; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        store
            .reserve(&plan.plan_id, &plan.token, &client)
            .unwrap()
            .cancel()
            .unwrap();
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &client),
            Err(PlanStoreError::Cancelled)
        ));
    }

    #[test]
    fn dropped_reservation_is_quarantined() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[5; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        drop(store.reserve(&plan.plan_id, &plan.token, &client).unwrap());
        assert_eq!(store.state_for_test(&plan.plan_id), PlanState::Reserved);
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &client),
            Err(PlanStoreError::AlreadyReserved)
        ));
    }

    #[test]
    fn contention_has_one_winner() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[6; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        let winner = store.reserve(&plan.plan_id, &plan.token, &client).unwrap();
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &client),
            Err(PlanStoreError::AlreadyReserved)
        ));
        winner.release().unwrap();
    }

    #[test]
    fn wrong_token_and_principal_are_rejected_before_state() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[8; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        assert!(matches!(
            store.reserve(&plan.plan_id, &PlanToken::from_entropy([0; 32]), &client),
            Err(PlanStoreError::InvalidToken)
        ));
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &client.clone().with_session(7)),
            Err(PlanStoreError::PrincipalMismatch(
                PrincipalMismatch::PlanBinding
            ))
        ));
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &client.clone().with_uid(0)),
            Err(PlanStoreError::PrincipalMismatch(
                PrincipalMismatch::EffectiveUid
            ))
        ));
        assert_eq!(store.state_for_test(&plan.plan_id), PlanState::Ready);
    }

    #[test]
    fn linux_plan_is_bound_to_the_preparing_process() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[14; 32]]);
        let owner = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41);
        let plan = store
            .prepare(&owner, input(vec![StorageEffect::CreateStorage]))
            .unwrap();
        let other_process = AuthenticatedClient::unix_peer(1000, 1000, &[27], 42);
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &other_process),
            Err(PlanStoreError::PrincipalMismatch(
                PrincipalMismatch::PlanBinding
            ))
        ));
        let same_process_reconnected = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41);
        store
            .reserve(&plan.plan_id, &plan.token, &same_process_reconnected)
            .unwrap()
            .release()
            .unwrap();
    }

    #[test]
    fn expiry_boundary_is_exact() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[10; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        clock.advance(
            PLAN_LIFETIME
                .checked_sub(Duration::from_nanos(1))
                .expect("a plan's lifetime is longer than a nanosecond"),
        );
        store
            .reserve(&plan.plan_id, &plan.token, &client)
            .unwrap()
            .release()
            .unwrap();
        clock.advance(Duration::from_nanos(1));
        assert!(matches!(
            store.reserve(&plan.plan_id, &plan.token, &client),
            Err(PlanStoreError::Expired)
        ));
    }

    #[test]
    fn expiry_discards_the_payload_and_preserves_owner_checks() {
        for reserved_at_expiry in [false, true] {
            let clock = FakeClock::new();
            let store = store(&clock, &[[15; 32]]);
            let plan = prepared(&store);
            let client = AuthenticatedClient::test_default();
            let reserve = || store.reserve(&plan.plan_id, &plan.token, &client);
            let held = reserved_at_expiry.then(|| reserve().unwrap());
            clock.advance(PLAN_LIFETIME);
            if let Some(held) = held {
                held.release().unwrap();
            } else {
                assert!(matches!(
                    store.cancel_prepared(&plan.plan_id, &plan.token, &client),
                    Err(PlanStoreError::Expired)
                ));
            }
            assert_eq!(store.state_for_test(&plan.plan_id), PlanState::Expired);
            assert!(matches!(reserve(), Err(PlanStoreError::Expired)));
            assert!(matches!(
                store.cancel_prepared(&plan.plan_id, &plan.token, &client.clone().with_uid(0)),
                Err(PlanStoreError::PrincipalMismatch(_))
            ));
            assert_eq!(store.state_for_test(&plan.plan_id), PlanState::Expired);
        }
    }

    #[test]
    fn reserved_plan_observes_expiry_after_reservation() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[11; 32]]);
        let plan = prepared(&store);
        let reserved = store
            .reserve(
                &plan.plan_id,
                &plan.token,
                &AuthenticatedClient::test_default(),
            )
            .unwrap();
        assert!(!reserved.is_expired());
        clock.advance(PLAN_LIFETIME);
        assert!(reserved.is_expired());
        reserved.cancel().unwrap();
    }

    #[test]
    fn cancel_prepared_requires_ready_and_owner() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[12; 32]]);
        let plan = prepared(&store);
        let client = AuthenticatedClient::test_default();
        assert!(matches!(
            store.cancel_prepared(&plan.plan_id, &plan.token, &client.clone().with_uid(0)),
            Err(PlanStoreError::PrincipalMismatch(_))
        ));
        let reserved = store.reserve(&plan.plan_id, &plan.token, &client).unwrap();
        assert!(matches!(
            store.cancel_prepared(&plan.plan_id, &plan.token, &client),
            Err(PlanStoreError::AlreadyReserved)
        ));
        reserved.release().unwrap();
        store
            .cancel_prepared(&plan.plan_id, &plan.token, &client)
            .unwrap();
        assert_eq!(store.state_for_test(&plan.plan_id), PlanState::Cancelled);
    }

    #[test]
    fn wall_expiry_comes_from_injected_clock() {
        let clock = FakeClock::new();
        let store = store(&clock, &[[13; 32]]);
        let plan = prepared(&store);
        assert_eq!(
            plan.wall_expiry.get(),
            Some(clock.wall_now() + PLAN_LIFETIME)
        );
    }
}
