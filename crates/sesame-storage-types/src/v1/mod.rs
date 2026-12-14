//! Generation one of shared storage data contracts.
//!
//! Values in this crate describe intent and observations. Constructing or
//! deserializing them does not authenticate a caller, authorize a mutation,
//! or establish that an observed resource is still the mutation target.
//! Native inspection, policy evaluation, and execution belong to consumers.

pub mod activation;
pub mod authorization;
pub mod credential;
pub mod diagnostic;
pub mod digest;
pub mod effect;
pub mod error;
pub mod identity;
pub mod ids;
pub mod lifecycle;
pub mod operation;
pub mod outcome;
pub mod permission;
pub mod plan;
pub mod policy;
pub mod recovery;
pub mod resource;
pub mod scope;
pub mod session;
pub mod specification;
pub mod state;

pub use diagnostic::{DiagnosticSeverity, DiagnosticValue, StorageDiagnostic};
pub use digest::ContentDigest;
pub use effect::ScopedEffect;
pub use error::{TransportErrorKind, WorkspaceStorageError};
pub use lifecycle::{EffectScope, PermissionSet, RequestedOutcome, ResourceRef, StoragePermission};
pub use operation::{ActionId, OperationState, OperationStatus};
pub use outcome::{
    CompletedAction, DeferralReason, DeferredAction, StorageOutcomeKind, WorkspaceStorageOutcome,
};
pub use plan::{
    AuthorizationRequirement, AuthorizedPlan, Digest, InterruptionRequirement, OperationId, PlanId,
    PlanRisk, PlanRiskSeverity, PlanToken, StorageEffect, WorkspaceStoragePlan,
    WorkspaceStoragePreview,
};
pub use policy::{
    AdoptionPolicy, AvailabilityPolicy, ConflictResolution, DestructionPolicy,
    EncryptionEnforcement, EncryptionPolicy, EncryptionScope, MountPointError, SpecificationError,
    UnlockPolicy, WorkspaceMountPoint, WorkspaceStorageSpec,
};
pub use recovery::{
    ConvergencePolicy, ConvergencePolicyError, OperatorAttestation, RecoveryPolicy,
};
pub use resource::{CreationDiscovery, CreationDiscriminator, CreationMarker};
pub use specification::{StorageConfiguration, StorageRequest, StorageShape};
pub use state::{
    BootIntegrationState, EncryptionState, Inspection, MountState, OwnershipObservation,
    OwnershipState, StorageAvailability, StorageHealth, StorageIdentityState, StorageInspection,
    UnlockState, WorkspaceStorageCapabilities, WorkspaceStorageState,
};
