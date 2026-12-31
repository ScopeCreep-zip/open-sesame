//! Helper-owned protocol fixtures; no native authority is synthesized here.

use super::authentication::context::AuthenticatedClient;
use super::session::WorkspaceHelperService;
use sesame_storage_engine::v1::coordinator::CoordinatorError;
use sesame_storage_protocol::v1::{
    self as protocol, ApplyRequest, ApplyResponse, AuthorizeRecoveryRequest, CancelRequest,
    CancelResponse, ClientHello, HelperCall, HelperResponse, InspectRequest, InspectResponse,
    Message, PROTOCOL_VERSION, PrepareRequest, PrepareResponse, RecoveryAuthorizedResponse,
    StatusRequest, StatusResponse, VerifyRequest, VerifyResponse,
};
use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::identifier::Build;
use std::sync::Mutex;

/// The record a client sends for `request` under `id`: the protocol's own
/// encoding, taken from the call that makes it and sent nowhere.
pub(crate) fn frame_as<R: HelperCall>(id: &str, request: R) -> Vec<u8> {
    let owner = Governance::start();
    let rpc = protocol::HelperRpc::new(&owner);
    let mut sent = Vec::new();
    if R::DESCRIPTORS == 0 {
        let unsent = protocol::call(
            &rpc,
            |record| {
                sent = record.to_vec();
                Err(())
            },
            id,
            request,
        );
        assert!(matches!(unsent, Err(protocol::CallError::Exchange(()))));
    } else {
        let unsent = protocol::call_holding(
            &rpc,
            |record| {
                sent = record.to_vec();
                Err::<(_, Option<()>), ()>(())
            },
            id,
            request,
        );
        assert!(matches!(unsent, Err(protocol::CallError::Exchange(()))));
    }
    sent
}

/// A hello of protocol `protocol_version` and build `client_version`.
pub(crate) fn hello(protocol_version: u32, client_version: &str) -> ClientHello {
    ClientHello {
        protocol_version,
        client_version: Build::new(client_version).unwrap(),
    }
}

/// This build's hello.
pub(crate) fn current_hello() -> ClientHello {
    hello(PROTOCOL_VERSION, "test")
}

/// The owner every reply of the crate's tests is held under, for their life.
static READER: std::sync::LazyLock<Governance> = std::sync::LazyLock::new(Governance::start);

/// A reply record as its reader holds it.
pub(crate) fn held(record: &[u8]) -> Held<HelperResponse> {
    READER
        .scope::<Message<HelperResponse>>()
        .hold::<HelperResponse>(record)
        .unwrap()
}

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
