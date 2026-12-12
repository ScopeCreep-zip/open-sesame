use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sesame_storage_types::v1::operation::ActionId;
use sesame_storage_types::v1::plan::{Digest, InterruptionRequirement, OperationId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::state::{
    BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
    StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
};

use sesame_storage_backend::v1::{
    ActionOutcome, BackendError, ConditionResult, DerivedPlan, NativeAction, StorageBackend,
    Verification,
};
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FakeAction(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FakeCondition(pub String);

#[derive(Debug, Clone)]
pub(crate) struct FakeEvidence(pub Vec<u8>);

#[derive(Debug, Clone)]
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
            executions: Mutex::new(BTreeMap::new()),
            conditions: Mutex::new(BTreeMap::new()),
            finals: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
            established: Mutex::new(Vec::new()),
        }
    }

    /// The identity `name` (an action or a condition) is given, each
    /// time it is applied or inspected.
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
        self.inspections.lock().unwrap().push_back((
            state(StorageAvailability::Absent),
            FakeEvidence(evidence.to_vec()),
        ));
    }

    pub(crate) fn queue_inspection_state(&self, state: WorkspaceStorageState, evidence: &[u8]) {
        self.inspections
            .lock()
            .unwrap()
            .push_back((state, FakeEvidence(evidence.to_vec())));
    }

    pub(crate) fn queue_plan(&self, plan: DerivedPlan<FakePlan>) {
        self.plans.lock().unwrap().push_back(plan);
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
                detail: format!("{condition}={satisfied}"),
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

    pub(crate) fn queue_final(&self, all_satisfied: bool) {
        self.finals.lock().unwrap().push_back(Verification {
            state: state(StorageAvailability::Available),
            all_satisfied,
            detail: format!("final={all_satisfied}"),
        });
    }

    pub(crate) fn calls(&self) -> Vec<BackendCall> {
        self.calls.lock().unwrap().clone()
    }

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
        action: FakeAction(name.to_owned()),
        precondition: FakeCondition(format!("{name}.pre")),
        postcondition: FakeCondition(format!("{name}.post")),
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

    fn evidence_digest(&self, evidence: &FakeEvidence) -> Result<Digest, BackendError> {
        Ok(Digest::from_bytes(*blake3::hash(&evidence.0).as_bytes()))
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
        Ok(plan.0.clone())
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
