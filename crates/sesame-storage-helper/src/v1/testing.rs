//! Helper-owned protocol fixtures; no native authority is synthesized here.

use super::authentication::context::AuthenticatedClient;
use super::session::WorkspaceHelperService;
use sesame_storage_engine::v1::coordinator::CoordinatorError;
use sesame_storage_protocol::v1::{
    ApplyRequest, ApplyResponse, AuthorizeRecoveryRequest, CancelRequest, CancelResponse,
    InspectRequest, InspectResponse, PrepareRequest, PrepareResponse, RecoveryAuthorizedResponse,
    StatusRequest, StatusResponse, VerifyRequest, VerifyResponse,
};
use std::sync::Mutex;

use sesame_storage_types::v1::state::{
    BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
    StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
};

/// Session and socket tests must observe every dispatch, including refusals.
#[derive(Default)]
pub(crate) struct RecordingService {
    pub(crate) principals: Mutex<Vec<AuthenticatedClient>>,
}

impl RecordingService {
    fn seen(&self, client: &AuthenticatedClient) {
        self.principals.lock().unwrap().push(client.clone());
    }
}

impl WorkspaceHelperService for RecordingService {
    fn inspect(
        &self,
        client: &AuthenticatedClient,
        _: &InspectRequest,
    ) -> Result<InspectResponse, CoordinatorError> {
        self.seen(client);
        Ok(InspectResponse {
            state: state(StorageAvailability::Available),
        })
    }
    fn prepare(
        &self,
        client: &AuthenticatedClient,
        _: &PrepareRequest,
    ) -> Result<PrepareResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::MutationBusy)
    }
    fn apply(
        &self,
        client: &AuthenticatedClient,
        _: &ApplyRequest,
    ) -> Result<ApplyResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::MutationBusy)
    }
    fn status(
        &self,
        client: &AuthenticatedClient,
        _: &StatusRequest,
    ) -> Result<StatusResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
    }
    fn verify(
        &self,
        client: &AuthenticatedClient,
        _: &VerifyRequest,
    ) -> Result<VerifyResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
    }
    fn cancel(
        &self,
        client: &AuthenticatedClient,
        _: &CancelRequest,
    ) -> Result<CancelResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
    }
    fn authorize_recovery(
        &self,
        client: &AuthenticatedClient,
        _: &AuthorizeRecoveryRequest,
    ) -> Result<RecoveryAuthorizedResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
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
            global_mount: false,
            boot_mount: false,
            dedicated_encryption: false,
            platform_encryption: false,
            privilege_escalation: false,
        },
        diagnostics: Vec::new(),
    }
}
