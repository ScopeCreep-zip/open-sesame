//! Ephemeral, single-owner prepared-plan authority.
//!
//! [`PreparedPlanRecord`] is the sole prepared authority: principal,
//! canonical specification, helper-private payload, effects, the
//! authorization requirement derived from them, evidence and effect
//! digests, storage identity, expiry, and a token hash. Prepared
//! authority is lost on helper restart; started operations are
//! recoverable from the journal.
//!
//! Reservation is a typestate: [`PlanStore::reserve`] atomically
//! validates and moves `Ready → Reserved`, returning a
//! [`ReservedPlan`] whose only exits are `release` (`→ Ready`),
//! `cancel` (`→ Cancelled`), and `consume` (`→ Consumed`). Dropping a
//! `ReservedPlan` performs no transition: the record stays `Reserved`
//! and unusable (fail-closed quarantine).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, Digest, PLAN_TOKEN_LENGTH, PLAN_TOKEN_LIFETIME_SECS, PlanId,
    PlanToken, StorageEffect,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;

use super::authentication::AuthenticatedClient;
use super::traits::{Clock, Entropy, EntropyError};
use sesame_storage_types::v1::authorization::effects::requirement_for_effects;
use sesame_storage_types::v1::authorization::principal::PrincipalMismatch;
use sesame_storage_types::v1::identity::StorageIdentity;

/// Lifetime of a prepared plan.
pub const PLAN_LIFETIME: Duration = Duration::from_secs(PLAN_TOKEN_LIFETIME_SECS);

/// Server-side aggregate containing all prepared authority.
#[derive(Debug, Clone)]
pub struct PreparedPlanRecord<P> {
    pub plan_id: PlanId,
    token_hash: [u8; 32],
    pub client: std::sync::Arc<dyn AuthenticatedClient>,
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
    pub backend_version: String,
    pub created_at: Instant,
    pub expires_at: Instant,
    state: PlanState,
}

impl<P> PreparedPlanRecord<P> {
    #[must_use]
    pub const fn state(&self) -> PlanState {
        self.state
    }
}

/// Lifecycle of a prepared plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanState {
    Ready,
    Reserved,
    Consumed,
    Cancelled,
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
    pub backend_version: String,
}

/// Values returned to the client for a prepared plan.
#[derive(Debug)]
pub struct PreparedPlan {
    pub plan_id: PlanId,
    pub token: PlanToken,
    pub effects: Vec<StorageEffect>,
    pub authorization: AuthorizationRequirement,
    pub monotonic_expiry: Instant,
    pub wall_expiry: SystemTime,
}

/// Plan store failure.
#[derive(Debug, thiserror::Error)]
pub enum PlanStoreError {
    #[error(transparent)]
    Entropy(#[from] EntropyError),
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
    #[error("illegal plan transition {from:?} -> {to:?}")]
    InvalidTransition { from: PlanState, to: PlanState },
    #[error("plan store lock poisoned")]
    Poisoned,
}

/// Ephemeral prepared-plan store.
pub struct PlanStore<P> {
    clock: std::sync::Arc<dyn Clock>,
    entropy: Box<dyn Entropy>,
    records: Mutex<HashMap<PlanId, PreparedPlanRecord<P>>>,
}

impl<P: Clone> PlanStore<P> {
    pub fn new(clock: std::sync::Arc<dyn Clock>, entropy: Box<dyn Entropy>) -> Self {
        Self {
            clock,
            entropy,
            records: Mutex::new(HashMap::new()),
        }
    }

    fn lock(
        &self,
    ) -> Result<MutexGuard<'_, HashMap<PlanId, PreparedPlanRecord<P>>>, PlanStoreError> {
        self.records.lock().map_err(|_| PlanStoreError::Poisoned)
    }

    /// Store a prepared plan for `client`; the authorization
    /// requirement is derived here from `prepared.effects`.
    ///
    /// # Errors
    ///
    /// Entropy failure and collisions.
    pub fn prepare(
        &self,
        client: &dyn AuthenticatedClient,
        prepared: PreparePlan<P>,
    ) -> Result<PreparedPlan, PlanStoreError> {
        let mut token = [0_u8; PLAN_TOKEN_LENGTH];
        self.entropy.fill(&mut token)?;
        let token_hash = *blake3::hash(&token).as_bytes();
        let plan_id = PlanId::generate();
        let now = self.clock.monotonic_now();
        let wall_now = self.clock.wall_now();
        let expires_at = now + PLAN_LIFETIME;
        let authorization = requirement_for_effects(&prepared.effects);

        let mut records = self.lock()?;
        records.retain(|_, record| record.state == PlanState::Reserved || now < record.expires_at);
        if records.contains_key(&plan_id) {
            return Err(PlanStoreError::PlanIdCollision);
        }
        if records
            .values()
            .any(|record| constant_time_eq(&record.token_hash, &token_hash))
        {
            return Err(PlanStoreError::TokenCollision);
        }
        let effects = prepared.effects.clone();
        records.insert(
            plan_id,
            PreparedPlanRecord {
                plan_id,
                token_hash,
                client: client.retained(),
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
                created_at: now,
                expires_at,
                state: PlanState::Ready,
            },
        );
        Ok(PreparedPlan {
            plan_id,
            token: PlanToken::from_entropy(token),
            effects,
            authorization,
            monotonic_expiry: expires_at,
            wall_expiry: wall_now + PLAN_LIFETIME,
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
        let now = self.clock.monotonic_now();
        let mut records = self.lock()?;
        let record = records
            .get_mut(plan_id)
            .ok_or(PlanStoreError::UnknownPlan)?;
        check_owner(record, token, client)?;
        check_ready(record, now)?;
        record.state = PlanState::Reserved;
        Ok(ReservedPlan {
            store: self,
            record: record.clone(),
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
        let now = self.clock.monotonic_now();
        let mut records = self.lock()?;
        let record = records
            .get_mut(plan_id)
            .ok_or(PlanStoreError::UnknownPlan)?;
        check_owner(record, token, client)?;
        check_ready(record, now)?;
        record.state = PlanState::Cancelled;
        Ok(())
    }

    fn transition(
        &self,
        plan_id: &PlanId,
        to: PlanState,
    ) -> Result<PreparedPlanRecord<P>, PlanStoreError> {
        let mut records = self.lock()?;
        let record = records
            .get_mut(plan_id)
            .ok_or(PlanStoreError::UnknownPlan)?;
        if record.state != PlanState::Reserved {
            return Err(PlanStoreError::InvalidTransition {
                from: record.state,
                to,
            });
        }
        record.state = to;
        Ok(record.clone())
    }
}

fn check_owner<P>(
    record: &PreparedPlanRecord<P>,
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

fn check_ready<P>(record: &PreparedPlanRecord<P>, now: Instant) -> Result<(), PlanStoreError> {
    match record.state {
        PlanState::Ready => {}
        PlanState::Reserved => return Err(PlanStoreError::AlreadyReserved),
        PlanState::Consumed => return Err(PlanStoreError::AlreadyConsumed),
        PlanState::Cancelled => return Err(PlanStoreError::Cancelled),
    }
    if now >= record.expires_at {
        return Err(PlanStoreError::Expired);
    }
    Ok(())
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
pub struct ReservedPlan<'a, P: Clone> {
    store: &'a PlanStore<P>,
    record: PreparedPlanRecord<P>,
}

impl<P: Clone> ReservedPlan<'_, P> {
    /// Snapshot of the reserved record.
    #[must_use]
    pub const fn record(&self) -> &PreparedPlanRecord<P> {
        &self.record
    }

    /// Whether the plan expired, per the store's monotonic clock.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.store.clock.monotonic_now() >= self.record.expires_at
    }

    /// `Reserved → Ready`: the plan remains usable.
    ///
    /// # Errors
    ///
    /// The store is poisoned or the record is no longer `Reserved`.
    pub fn release(self) -> Result<(), PlanStoreError> {
        self.store
            .transition(&self.record.plan_id, PlanState::Ready)
            .map(|_| ())
    }

    /// `Reserved → Cancelled`: the plan can never be used.
    ///
    /// # Errors
    ///
    /// The store is poisoned or the record is no longer `Reserved`.
    pub fn cancel(self) -> Result<(), PlanStoreError> {
        self.store
            .transition(&self.record.plan_id, PlanState::Cancelled)
            .map(|_| ())
    }

    /// `Reserved → Consumed`: authority is spent exactly once.
    ///
    /// # Errors
    ///
    /// The store is poisoned or the record is no longer `Reserved`.
    pub fn consume(self) -> Result<PreparedPlanRecord<P>, PlanStoreError> {
        self.store
            .transition(&self.record.plan_id, PlanState::Consumed)
    }
}

#[cfg(test)]
impl<P: Clone> PlanStore<P> {
    pub(crate) fn state_for_test(&self, plan_id: &PlanId) -> PlanState {
        self.lock().unwrap().get(plan_id).unwrap().state
    }

    /// Simulate an internal inconsistency between the stored
    /// requirement and the stored effects.
    pub(crate) fn tamper_authorization_for_test(
        &self,
        plan_id: &PlanId,
        requirement: AuthorizationRequirement,
    ) {
        self.lock().unwrap().get_mut(plan_id).unwrap().authorization = requirement;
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
            backend_version: "test".into(),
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
        assert_eq!(plan.wall_expiry, clock.wall_now() + PLAN_LIFETIME);
    }
}
