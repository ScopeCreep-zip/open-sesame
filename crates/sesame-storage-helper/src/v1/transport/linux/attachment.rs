//! The stage's attachment to its lease on Linux.
//!
//! The stage's connection is admitted with its pidfd. Attachment, under
//! lease custody's lock and after the token's consumption is durable:
//!
//! ```text
//! re-verify the stage's live credentials on its pidfd
//! → StartTransientUnit(<domain>-workspace-<lease>.scope,
//!     Slice=user-<uid>.slice, PIDFDs=[stage])        (logind's form)
//! → the stage's cgroup id from its pidfd (PIDFD_GET_INFO)
//! → the scope opened by that id (open_by_handle_at, FILEID_KERNFS), no path
//! → CgroupScope::verify: the stage is in it and it is populated
//! → the scope's handle recorded as the lease's WorkloadScope
//! → the keeper watches the scope's cgroup.events until it is empty
//! ```

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use sesame_platform_linux::v1::membership::{CgroupScope, MembershipError, ScopeEvents};
use sesame_platform_linux::v1::peer::PeerError;
use sesame_platform_linux::v1::peer::credentials::PeerIdentity;
use sesame_platform_linux::v1::systemd::{ScopeUnit, SystemManager, UnitError};
use sesame_storage_engine::v1::authentication::{AuthorizationError, AuthorizationRefusal};
use sesame_storage_protocol::v1::HelperError;
use sesame_storage_protocol::v1::session::{AttachRequest, AttachResponse};
use sesame_storage_types::v1::identity::WorkloadScope;
use sesame_storage_types::v1::ids::BootId;
use sesame_storage_types::v1::session::LeaseReference;
use sesame_types::v1::PRODUCT_DOMAIN;

use crate::v1::authentication::context::AuthenticatedClient;
use crate::v1::leases::keeper::Keeper;
use crate::v1::leases::{Watch, Watched};
use crate::v1::session::{AttachmentService, lease_error};

/// What every attachment on this host shares: the system's service
/// manager and the runtime its calls run on, the cgroup filesystem's
/// mount, the boot.
pub struct Units {
    pub manager: SystemManager,
    pub runtime: tokio::runtime::Handle,
    pub cgroupfs: OwnedFd,
    pub boot: BootId,
}

/// Why native membership was not established.
#[derive(Debug, thiserror::Error)]
pub enum AttachmentError {
    #[error("the workload's scope: {0}")]
    Unit(#[from] UnitError),
    #[error("the stage's process: {0}")]
    Peer(#[from] PeerError),
    #[error("the workload's membership: {0}")]
    Membership(#[from] MembershipError),
}

/// One stage connection's attachment authority.
pub struct LinuxAttachment {
    identity: PeerIdentity,
    keeper: Arc<Keeper>,
    units: Arc<Units>,
}

impl LinuxAttachment {
    #[must_use]
    pub fn new(identity: PeerIdentity, keeper: Arc<Keeper>, units: Arc<Units>) -> Self {
        Self {
            identity,
            keeper,
            units,
        }
    }

    /// Place the stage in its lease's scope and return the scope's
    /// recorded form and its events, observed after placement.
    fn establish(
        &self,
        lease: LeaseReference,
    ) -> Result<(WorkloadScope, ScopeEvents), AttachmentError> {
        let name = scope_name(lease);
        let slice = format!("user-{}.slice", self.identity.effective_uid());
        let unit = ScopeUnit {
            name: &name,
            description: "Open Sesame workspace session",
            slice: &slice,
        };
        self.units.runtime.block_on(
            self.units
                .manager
                .start_scope(&unit, self.identity.process_handle()),
        )?;
        let id = self.identity.cgroup_identity()?;
        let scope = CgroupScope::of_cgroup(self.units.cgroupfs.as_fd(), id)?;
        scope.verify(&self.identity)?;
        let handle = scope.handle()?;
        let events = scope.events()?;
        Ok((
            WorkloadScope::LinuxCgroup {
                boot_id: self.units.boot,
                handle_type: handle.kind,
                handle: handle.bytes,
            },
            events,
        ))
    }
}

impl AttachmentService for LinuxAttachment {
    fn attach(
        &self,
        client: &AuthenticatedClient,
        request: AttachRequest,
    ) -> Result<AttachResponse, HelperError> {
        let lease = request.lease;
        let mut events = None;
        let attached = self.keeper.custody().attach(
            client,
            &request,
            // The admission's evidence holds now, just before the native
            // action: the same live process, the same credentials.
            || {
                self.identity
                    .verify_live()
                    .map_err(|error| AuthorizationError {
                        refusal: AuthorizationRefusal::Denied,
                        source: Box::new(error),
                    })
            },
            || {
                let (scope, observed) = self.establish(lease)?;
                events = Some(observed);
                Ok::<_, AttachmentError>(scope)
            },
        );
        let response = attached.map_err(|error| {
            tracing::warn!(identity = %client.audit(), %error, "stage not attached");
            lease_error(&error)
        })?;
        if let Some(events) = events
            && let Err(error) = self.keeper.keep(Watch {
                lease,
                watched: Watched::Scope(events),
            })
        {
            // Attached and recorded: a restarted keeper reopens the scope
            // by its recorded handle.
            tracing::error!(lease = %lease.lease_id, %error, "attached lease not watched until the keeper restarts");
        }
        Ok(response)
    }
}

/// The scope's unit name: the product's domain, then the lease.
fn scope_name(lease: LeaseReference) -> String {
    format!(
        "{PRODUCT_DOMAIN}-workspace-{}-{}.scope",
        lease.lease_id,
        lease.generation.value()
    )
}
