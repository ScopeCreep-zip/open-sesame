//! Domain adapter for the safe platform XPC listener.

#![forbid(unsafe_code)]

use std::sync::Arc;

use sesame_platform_macos::v1::xpc::{
    AuthenticatedRecordHandler, ConnectionFactory, LibXpcListener, ListenerError,
    MacOsAdmissionEvidence,
};
use sesame_storage_backend::v1::StorageBackend;
use sesame_storage_engine::v1::coordinator::Coordinator;
use sesame_storage_protocol::v1::MAX_MESSAGE_SIZE;
use sesame_storage_types::v1::authorization::principal::{
    AppleCodeIdentity, GroupId, SigningIdentifier, TeamIdentifier, UserId,
};

use crate::v1::audit_custody::AuditCustodian;
use crate::v1::authentication::OperationAuthorizer;
use crate::v1::authentication::context::{AuditSessionId, AuthenticatedClient};
use crate::v1::session::{Session, WorkspaceHelperService};
use crate::v1::transport::frame::AuthenticatedFrame;

struct SessionFactory {
    owner: Arc<sesame_types::v1::exact::driver::Governance>,
    service: Arc<dyn WorkspaceHelperService>,
    audit: Arc<AuditCustodian>,
}

impl ConnectionFactory for SessionFactory {
    fn admit(
        &self,
        evidence: MacOsAdmissionEvidence,
    ) -> Result<Box<dyn AuthenticatedRecordHandler>, ListenerError> {
        let team = TeamIdentifier::new(evidence.team_identifier())
            .map_err(|error| ListenerError::Rejected(error.to_string()))?;
        let signing = SigningIdentifier::new(evidence.signing_identifier())
            .map_err(|error| ListenerError::Rejected(error.to_string()))?;
        let audit_session = AuditSessionId::from_xpc_asid(evidence.audit_session())
            .map_err(|error| ListenerError::Rejected(error.to_string()))?;
        let client = AuthenticatedClient::from_macos_admission(
            AppleCodeIdentity::new(team, signing),
            UserId::new(evidence.effective_uid()),
            GroupId::new(evidence.effective_gid()),
            audit_session,
        );
        Ok(Box::new(SessionHandler {
            session: Session::new(Arc::clone(&self.owner), Arc::clone(&self.service), client)
                .with_audit_custody(Arc::clone(&self.audit)),
        }))
    }
}

struct SessionHandler {
    session: Session,
}

impl AuthenticatedRecordHandler for SessionHandler {
    /// The reply's record. A macOS session offers no lease (a lease's hold
    /// is a FIFO, which custody keeps on Linux), so no reply here carries
    /// a hold.
    fn handle(&mut self, record: &[u8]) -> Option<sesame_types::v1::GuardedRecord> {
        let frame = AuthenticatedFrame::from_authenticated(record);
        let reply = self.session.handle(&frame).ok()?;
        if reply.hold.is_some() {
            return None;
        }
        Some(reply.record)
    }
}

/// Run the launchd-installed helper until the process is terminated,
/// audit enrollment asked of `authorizer`, the coordinator's authority.
///
/// # Errors
///
/// Listener setup failures before activation.
pub fn run_workspace_helper_listener<B: StorageBackend + 'static>(
    owner: Arc<sesame_types::v1::exact::driver::Governance>,
    coordinator: Arc<Coordinator<B>>,
    authorizer: Arc<dyn OperationAuthorizer>,
) -> Result<(), super::ServiceError> {
    let service: Arc<dyn WorkspaceHelperService> = coordinator;
    let audit = Arc::new(AuditCustodian::installed(Arc::clone(&owner), authorizer)?);
    LibXpcListener::run_installed(
        Box::new(SessionFactory {
            owner,
            service,
            audit,
        }),
        MAX_MESSAGE_SIZE,
    )?;
    Ok(())
}
