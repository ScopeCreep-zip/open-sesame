use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use crate::v1::test_seams::FakeClock;
use serde::{Deserialize, Serialize};
use sesame_storage_types::v1::operation::ActionId;
use sesame_storage_types::v1::plan::{InterruptionRequirement, OperationId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::state::{
    BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
    StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
};

use sesame_storage_backend::v1::{
    ActionOutcome, BackendError, ConditionResult, DerivedPlan, InvalidIntent, NativeAction,
    NativeIntent, StorageBackend, Verification,
};
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FakeAction(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FakeCondition(pub String);

thread_local! {
    pub(crate) static REFUSE_CONDITION: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    pub(crate) static RELEASES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl sesame_types::v1::exact::Payload for FakeAction {
    type Storage = Vec<u8>;
}

impl sesame_types::v1::exact::Payload for FakeCondition {
    type Storage = Vec<u8>;
}

impl NativeIntent for FakeAction {
    type Durable = Self;
    fn try_retain(&self) -> Result<Self, std::collections::TryReserveError> {
        sesame_types::v1::own_text(&self.0).map(Self)
    }
    fn durable(&self) -> &Self {
        self
    }
    fn replay(value: Self) -> Result<Self, InvalidIntent> {
        (!value.0.is_empty()).then_some(value).ok_or(InvalidIntent)
    }
    fn reclaim(self) {
        RELEASES.set(RELEASES.get() + 1);
        drop(self.0);
    }
}

impl NativeIntent for FakeCondition {
    type Durable = Self;
    fn try_retain(&self) -> Result<Self, std::collections::TryReserveError> {
        if let Some(left) = REFUSE_CONDITION.take() {
            if left == 0 {
                Vec::<u8>::new().try_reserve_exact(usize::MAX)?;
            } else {
                REFUSE_CONDITION.set(Some(left - 1));
            }
        }
        sesame_types::v1::own_text(&self.0).map(Self)
    }
    fn durable(&self) -> &Self {
        self
    }
    fn replay(value: Self) -> Result<Self, InvalidIntent> {
        (!value.0.is_empty()).then_some(value).ok_or(InvalidIntent)
    }
    fn reclaim(self) {
        RELEASES.set(RELEASES.get() + 1);
        drop(self.0);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct FakeEvidence {
    bytes: Vec<u8>,
    #[cfg(test)]
    fault: Option<EvidenceFault>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum EvidenceFault {
    OmittedField,
    Refused,
}

impl FakeEvidence {
    fn observed(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            #[cfg(test)]
            fault: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn omitted_field(bytes: &[u8]) -> Self {
        Self {
            fault: Some(EvidenceFault::OmittedField),
            ..Self::observed(bytes)
        }
    }

    #[cfg(test)]
    pub(crate) fn refused() -> Self {
        Self {
            fault: Some(EvidenceFault::Refused),
            ..Self::default()
        }
    }
}

impl sesame_types::v1::exact::Payload for FakeEvidence {
    type Storage = Vec<u8>;
}

impl Serialize for FakeEvidence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[cfg(test)]
        if self.fault == Some(EvidenceFault::Refused) {
            use serde::ser::SerializeSeq;
            let mut sequence = serializer.serialize_seq(None)?;
            sequence.serialize_element(&42_u8)?;
            return Err(serde::ser::Error::custom("private adapter detail"));
        }
        // OmittedField participates in equality but deliberately not in the commitment.
        self.bytes.serialize(serializer)
    }
}

#[derive(Debug)]
pub(crate) struct FakePlan(pub Vec<NativeAction<FakeAction, FakeCondition>>);

/// Every backend call, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BackendCall {
    Inspect,
    Derive,
    PlanActions(OperationId),
    Apply(String),
    Condition(String),
    VerifyFinal(Option<StorageIdentity>),
}

/// Queue-driven backend. Every unqueued response is an error.
pub(crate) struct FakeBackend {
    inspections: Mutex<VecDeque<(WorkspaceStorageState, FakeEvidence)>>,
    plans: Mutex<VecDeque<DerivedPlan<FakePlan>>>,
    materialization_delay: Mutex<Option<(FakeClock, Duration)>>,
    executions: Mutex<BTreeMap<String, VecDeque<Result<ActionOutcome, BackendError>>>>,
    conditions: Mutex<BTreeMap<String, VecDeque<ConditionResult>>>,
    finals: Mutex<VecDeque<Verification>>,
    calls: Mutex<Vec<BackendCall>>,
    /// The identity each application and each condition inspection is
    /// given, by the action's or the condition's name, in order.
    established: Mutex<Vec<(String, Option<StorageIdentity>)>>,
}

fn unqueued(what: &str) -> BackendError {
    BackendError::Inconsistent {
        detail: format!("fake backend: no queued {what}"),
    }
}

impl FakeBackend {
    pub(crate) fn new() -> Self {
        Self {
            inspections: Mutex::new(VecDeque::new()),
            plans: Mutex::new(VecDeque::new()),
            materialization_delay: Mutex::new(None),
            executions: Mutex::new(BTreeMap::new()),
            conditions: Mutex::new(BTreeMap::new()),
            finals: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
            established: Mutex::new(Vec::new()),
        }
    }

    /// The identity `name` (an action or a condition) is given, each
    /// time it is applied or inspected.
    #[cfg(test)]
    pub(crate) fn established_for(&self, name: &str) -> Vec<Option<StorageIdentity>> {
        self.established
            .lock()
            .unwrap()
            .iter()
            .filter(|(seen, _)| seen == name)
            .map(|(_, identity)| identity.clone())
            .collect()
    }

    pub(crate) fn queue_inspection(&self, evidence: &[u8]) {
        self.queue_evidence(FakeEvidence::observed(evidence));
    }

    pub(crate) fn queue_evidence(&self, evidence: FakeEvidence) {
        self.inspections
            .lock()
            .unwrap()
            .push_back((state(StorageAvailability::Absent), evidence));
    }

    #[cfg(test)]
    pub(crate) fn queue_inspection_state(&self, state: WorkspaceStorageState, evidence: &[u8]) {
        self.inspections
            .lock()
            .unwrap()
            .push_back((state, FakeEvidence::observed(evidence)));
    }

    pub(crate) fn queue_plan(&self, plan: DerivedPlan<FakePlan>) {
        self.plans.lock().unwrap().push_back(plan);
    }

    #[cfg(test)]
    pub(crate) fn delay_materialization(&self, clock: FakeClock, duration: Duration) {
        *self.materialization_delay.lock().unwrap() = Some((clock, duration));
    }

    pub(crate) fn queue_execution(
        &self,
        action: &str,
        result: Result<ActionOutcome, BackendError>,
    ) {
        self.executions
            .lock()
            .unwrap()
            .entry(action.to_owned())
            .or_default()
            .push_back(result);
    }

    pub(crate) fn queue_condition(&self, condition: &str, satisfied: bool) {
        self.queue_condition_result(
            condition,
            ConditionResult {
                satisfied,
                observed_identity: None,
            },
        );
    }

    pub(crate) fn queue_condition_result(&self, condition: &str, result: ConditionResult) {
        self.conditions
            .lock()
            .unwrap()
            .entry(condition.to_owned())
            .or_default()
            .push_back(result);
    }

    #[cfg(test)]
    pub(crate) fn queue_final(&self, all_satisfied: bool) {
        self.finals.lock().unwrap().push_back(Verification {
            state: state(StorageAvailability::Available),
            all_satisfied,
        });
    }

    #[cfg(test)]
    pub(crate) fn calls(&self) -> Vec<BackendCall> {
        self.calls.lock().unwrap().clone()
    }

    #[cfg(test)]
    pub(crate) fn applied(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter_map(|call| match call {
                BackendCall::Apply(name) => Some(name),
                _ => None,
            })
            .collect()
    }

    fn record(&self, call: BackendCall) {
        self.calls.lock().unwrap().push(call);
    }
}

pub(crate) fn state(availability: StorageAvailability) -> WorkspaceStorageState {
    WorkspaceStorageState {
        availability,
        identity: StorageIdentityState::None,
        mount: MountState::NotApplicable,
        encryption: EncryptionState::NotApplicable,
        ownership: OwnershipState::NotApplicable,
        boot: BootIntegrationState::NotApplicable,
        health: StorageHealth::Unknown,
        capabilities: WorkspaceStorageCapabilities {
            global_mount: true,
            boot_mount: true,
            dedicated_encryption: true,
            platform_encryption: false,
            privilege_escalation: true,
        },
        diagnostics: Vec::new(),
    }
}

/// An action named `name` with conditions `<name>.pre` / `<name>.post`.
pub(crate) fn action(
    name: &str,
    effect: StorageEffect,
    recovery: RecoveryPolicy,
) -> NativeAction<FakeAction, FakeCondition> {
    NativeAction {
        action_id: ActionId::new(name).unwrap(),
        effect,
        action: FakeAction(name.to_owned()).into(),
        precondition: FakeCondition(format!("{name}.pre")).into(),
        postcondition: FakeCondition(format!("{name}.post")).into(),
        recovery,
        convergence: ConvergencePolicy::bounded(Duration::from_secs(2), Duration::from_millis(500))
            .unwrap(),
    }
}

pub(crate) fn derived(
    actions: Vec<NativeAction<FakeAction, FakeCondition>>,
) -> DerivedPlan<FakePlan> {
    DerivedPlan {
        effects: actions.iter().map(|action| action.effect).collect(),
        risks: Vec::new(),
        interruption: InterruptionRequirement::None,
        native_plan: FakePlan(actions),
        storage_identity: None,
        backend_version: "fake-1".into(),
    }
}

#[test]
fn failed_materialization_retains_the_reservation_and_allows_retry() {
    use std::error::Error;

    let backend = FakeBackend::new();
    let plan = FakePlan(vec![action(
        "create",
        StorageEffect::CreateStorage,
        RecoveryPolicy::VerifyOnly,
    )]);
    let id = OperationId::generate();
    REFUSE_CONDITION.set(Some(1));
    let error = backend.plan_actions(&plan, &id).unwrap_err();
    assert!(
        error
            .source()
            .unwrap()
            .is::<std::collections::TryReserveError>()
    );
    assert_eq!(error.to_string(), "native action storage unavailable");
    assert_eq!(backend.plan_actions(&plan, &id).unwrap(), plan.0);
    assert_eq!(backend.applied(), Vec::<String>::new());
}

impl StorageBackend for FakeBackend {
    type Evidence = FakeEvidence;
    type NativePlan = FakePlan;
    type Action = FakeAction;
    type Condition = FakeCondition;

    fn inspect(
        &self,
        _spec: &WorkspaceStorageSpec,
    ) -> Result<(WorkspaceStorageState, FakeEvidence), BackendError> {
        self.record(BackendCall::Inspect);
        self.inspections
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| unqueued("inspection"))
    }

    fn derive_plan(
        &self,
        _spec: &WorkspaceStorageSpec,
        _evidence: &FakeEvidence,
    ) -> Result<DerivedPlan<FakePlan>, BackendError> {
        self.record(BackendCall::Derive);
        self.plans
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| unqueued("plan"))
    }

    fn plan_actions(
        &self,
        plan: &FakePlan,
        operation: &OperationId,
    ) -> Result<Vec<NativeAction<FakeAction, FakeCondition>>, BackendError> {
        self.record(BackendCall::PlanActions(*operation));
        if let Some((clock, duration)) = self.materialization_delay.lock().unwrap().take() {
            clock.advance(duration);
        }
        NativeAction::retain_all(&plan.0).map_err(BackendError::Reservation)
    }

    fn apply_action(
        &self,
        action: &FakeAction,
        established: Option<&StorageIdentity>,
    ) -> Result<ActionOutcome, BackendError> {
        self.record(BackendCall::Apply(action.0.clone()));
        self.established
            .lock()
            .unwrap()
            .push((action.0.clone(), established.cloned()));
        self.executions
            .lock()
            .unwrap()
            .get_mut(&action.0)
            .and_then(VecDeque::pop_front)
            .unwrap_or_else(|| Err(unqueued(&format!("execution of {}", action.0))))
    }

    fn inspect_condition(
        &self,
        _spec: &WorkspaceStorageSpec,
        condition: &FakeCondition,
        established: Option<&StorageIdentity>,
    ) -> Result<ConditionResult, BackendError> {
        self.record(BackendCall::Condition(condition.0.clone()));
        self.established
            .lock()
            .unwrap()
            .push((condition.0.clone(), established.cloned()));
        self.conditions
            .lock()
            .unwrap()
            .get_mut(&condition.0)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| unqueued(&format!("condition {}", condition.0)))
    }

    fn verify_final(
        &self,
        _spec: &WorkspaceStorageSpec,
        identity: Option<&StorageIdentity>,
    ) -> Result<Verification, BackendError> {
        self.record(BackendCall::VerifyFinal(identity.cloned()));
        self.finals
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| unqueued("final verification"))
    }
}
