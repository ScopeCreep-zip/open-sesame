//! macOS plan derivation: evidence → exact ordered actions.
//!
//! Effects, risks, interruption, recovery policy, and convergence for
//! every action are decided here and nowhere else, from the evidence and
//! the specification alone.
//!
//! A volume is created under a name reserved for the operation, so that
//! the creation's postcondition observes exactly the volume this
//! operation creates and never one that shares the display label. The
//! actions after it name the volume the operation establishes
//! ([`VolumeRef::Established`]).
//!
//! Establishment runs in the order in which each step's precondition
//! comes to hold: the volume and its label, its enrollment, the synthetic
//! mount point, the `fstab` entry (which the first mount takes its
//! options from), the mount, ownership on the mounted volume, the boot
//! service. Purging runs the other way and removes each of them.

use std::time::Duration;

use sesame_storage_backend::v1::{BackendError, DerivedPlan, NativeAction};
use sesame_storage_types::v1::identity::ResourceUuid;
use sesame_storage_types::v1::operation::ActionId;
use sesame_storage_types::v1::plan::{
    InterruptionRequirement, OperationId, PlanRisk, StorageEffect,
};
use sesame_storage_types::v1::policy::{
    AvailabilityPolicy, DestructionPolicy, WorkspaceStorageSpec,
};
use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_types::v1::exact::identifier::Build;
use sesame_types::v1::{
    CONVERGENCE_POLL_INTERVAL, MOUNT_CONVERGENCE_DEADLINE, MOUNTER_LAUNCHD_LABEL,
    SYNTHETIC_CONVERGENCE_DEADLINE, VOLUME_CONVERGENCE_DEADLINE,
};

use super::action::MacOsAction;
use super::condition::{self, MacOsCondition, Name, Target, VolumeRef};
use super::evidence::{
    FstabEvidence, MacOsEvidence, MountEvidence, SyntheticEvidence, TargetConflict,
    TargetResolution, VolumeEvidence,
};

/// Helper-private plan: what to do and the facts it was derived from. Every
/// name, path, identity and mode in it is in the domain of the actions it
/// becomes, so materializing them refuses nothing the plan admitted.
#[derive(Debug, Clone)]
pub struct MacOsNativePlan {
    steps: Vec<Step>,
    mount_point: Target,
    mount_name: Name,
    label: Name,
    case_sensitive: bool,
}

impl MacOsNativePlan {
    /// Whether this plan creates a volume, so the identity it establishes
    /// is observed at execution time rather than known at planning time.
    #[must_use]
    pub fn creates_volume(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, Step::Create { .. }))
    }
}

/// The name a volume has before it is renamed to the display label.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Named {
    /// The name reserved for the operation that creates it.
    Reserved,
    /// The name the evidence shows.
    As(Name),
    /// The evidence shows no name.
    Nothing,
}

/// A planned step before the operation identifier binds the reserved
/// name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Create {
        container: ResourceUuid,
        container_reference: Name,
    },
    Rename {
        volume: VolumeRef,
        from: Named,
    },
    Enroll {
        volume: VolumeRef,
    },
    Synthetic,
    Fstab {
        volume: VolumeRef,
    },
    UnmountAutomount {
        container: ResourceUuid,
        volume: ResourceUuid,
        path: Target,
    },
    Mount {
        volume: VolumeRef,
    },
    EnableOwnership {
        volume: VolumeRef,
    },
    Ownership {
        volume: VolumeRef,
        uid: u32,
        gid: u32,
        mode: PermissionMode,
    },
    BootService,
    RemoveBootService,
    RemoveFstab {
        volume: ResourceUuid,
    },
    UnmountForRemoval {
        container: ResourceUuid,
        volume: ResourceUuid,
        path: Target,
    },
    Delete {
        volume: ResourceUuid,
    },
    Forget {
        container: ResourceUuid,
        volume: ResourceUuid,
    },
    RemoveSynthetic,
}

impl Step {
    const fn effect(&self) -> StorageEffect {
        match self {
            Self::Create { .. } | Self::Rename { .. } => StorageEffect::CreateStorage,
            Self::Enroll { .. } => StorageEffect::InstallMountHelper,
            Self::Synthetic => StorageEffect::ConfigureMountPoint,
            Self::Fstab { .. } => StorageEffect::ConfigurePersistentMount,
            Self::UnmountAutomount { .. } => StorageEffect::UnmountIncorrect,
            Self::Mount { .. } => StorageEffect::Mount,
            Self::EnableOwnership { .. } | Self::Ownership { .. } => StorageEffect::RepairOwnership,
            Self::BootService => StorageEffect::ConfigureBootAvailability,
            Self::RemoveBootService
            | Self::RemoveFstab { .. }
            | Self::Forget { .. }
            | Self::RemoveSynthetic => StorageEffect::RemoveObsoleteConfiguration,
            Self::UnmountForRemoval { .. } | Self::Delete { .. } => StorageEffect::DestroyStorage,
        }
    }
}

/// Convergence within `deadline`, its evidence read every
/// [`CONVERGENCE_POLL_INTERVAL`].
fn bounded(deadline: Duration) -> Result<ConvergencePolicy, BackendError> {
    ConvergencePolicy::bounded(deadline, CONVERGENCE_POLL_INTERVAL).map_err(|error| {
        BackendError::Inconsistent {
            detail: format!(
                "convergence policy of {deadline:?} polled every {CONVERGENCE_POLL_INTERVAL:?}: {error}"
            ),
        }
    })
}

fn refused(detail: String) -> BackendError {
    BackendError::Inconsistent { detail }
}

/// Derive the plan from fresh evidence.
///
/// # Errors
///
/// Conflicts (never planned against), a host with no startup container
/// to create in, a purge of storage this host is not enrolled to, and a
/// label, mount point or listed name that no action can be stated over.
pub(super) fn derive(
    spec: &WorkspaceStorageSpec,
    evidence: &MacOsEvidence,
    backend_version: &str,
) -> Result<DerivedPlan<MacOsNativePlan>, BackendError> {
    if spec.destruction == DestructionPolicy::PurgeAll {
        return purge(spec, evidence, backend_version);
    }
    let mut steps = Vec::new();
    let mut risks = Vec::new();

    let target = match &evidence.target {
        TargetResolution::Conflict(conflict) => return Err(conflict_refusal(spec, conflict)),
        TargetResolution::Absent => None,
        TargetResolution::Enrolled(volume) | TargetResolution::Adoptable(volume) => Some(volume),
    };

    let subject = subject(spec, evidence, target, &mut steps, &mut risks)?;
    let known = target.map(|volume| volume.volume);

    if let Some(volume) = target
        && volume.name() != Some(spec.volume_name.as_str())
    {
        steps.push(Step::Rename {
            volume: subject,
            from: match volume.name() {
                Some(listed) => Named::As(condition::name(listed)?),
                None => Named::Nothing,
            },
        });
    }

    // An enrolled target is enrolled by definition; every other one is
    // enrolled here.
    if !matches!(&evidence.target, TargetResolution::Enrolled(_)) {
        steps.push(Step::Enroll { volume: subject });
    }

    mount_point_steps(spec, evidence, target, subject, &mut steps)?;

    // Ownership is enabled on the mounted volume, and only where the
    // volume does not report it enabled.
    if evidence.ownership_enabled != Some(true) {
        steps.push(Step::EnableOwnership { volume: subject });
    }

    let ownership_correct = evidence.root == evidence.requested_root()
        && known.is_some_and(|volume| evidence.mount.is(volume));
    if !ownership_correct {
        steps.push(Step::Ownership {
            volume: subject,
            uid: evidence.owner.uid,
            gid: evidence.owner.gid,
            mode: evidence.requested_mode,
        });
    }

    if spec.availability == AvailabilityPolicy::AtBoot && !evidence.boot_service.is_current() {
        steps.push(Step::BootService);
    }

    finish(spec, evidence, steps, risks, backend_version)
}

/// The volume the plan acts on: the resolved `target`, or one created in
/// the startup container under the operation's reserved name and renamed
/// to the display label (those steps and their risk added).
fn subject(
    spec: &WorkspaceStorageSpec,
    evidence: &MacOsEvidence,
    target: Option<&VolumeEvidence>,
    steps: &mut Vec<Step>,
    risks: &mut Vec<PlanRisk>,
) -> Result<VolumeRef, BackendError> {
    if let Some(volume) = target {
        return Ok(VolumeRef::Known {
            container: volume.container,
            volume: volume.volume,
        });
    }
    let Some(startup) = &evidence.startup else {
        return Err(refused(format!(
            "no APFS container holds a volume with the System role, so there is no startup \
             container to create the workspace volume {:?} in",
            spec.volume_name.as_str()
        )));
    };
    steps.push(Step::Create {
        container: startup.container,
        container_reference: startup.reference.clone(),
    });
    risks.push(PlanRisk::CreateStartupVolume);
    steps.push(Step::Rename {
        volume: VolumeRef::Established,
        from: Named::Reserved,
    });
    Ok(VolumeRef::Established)
}

/// The steps that bring the mount point to `subject` mounted there: the
/// synthetic entry, the `fstab` entry, and the mount (after an automount
/// of `target` elsewhere is undone). A conflicting entry, or another
/// filesystem mounted there, is refused.
fn mount_point_steps(
    spec: &WorkspaceStorageSpec,
    evidence: &MacOsEvidence,
    target: Option<&VolumeEvidence>,
    subject: VolumeRef,
    steps: &mut Vec<Step>,
) -> Result<(), BackendError> {
    let known = target.map(|volume| volume.volume);
    match &evidence.synthetic {
        SyntheticEvidence::Present => {}
        SyntheticEvidence::Missing => steps.push(Step::Synthetic),
        SyntheticEvidence::Conflicting { line } => {
            return Err(refused(format!(
                "synthetic.conf holds an entry for {:?} that is not a plain directory ({:?}); \
                 the workspace mount point takes the line {:?} alone; remove the other entry",
                evidence.mount_name.as_str(),
                line.as_str(),
                evidence.mount_name.as_str()
            )));
        }
    }

    match &evidence.fstab {
        FstabEvidence::Present { volume } if Some(*volume) == known => {}
        FstabEvidence::Present { .. }
        | FstabEvidence::OtherOptions { .. }
        | FstabEvidence::Missing => steps.push(Step::Fstab { volume: subject }),
        FstabEvidence::Conflicting { line } => {
            return Err(refused(format!(
                "fstab holds an entry for {} that does not name a volume by UUID ({:?}); \
                 the workspace volume is named by UUID alone; remove the other entry",
                spec.mount_point,
                line.as_str()
            )));
        }
    }

    match &evidence.mount {
        MountEvidence::Volume { volume, .. } if Some(*volume) == known => {}
        MountEvidence::Volume { volume, .. } => {
            return Err(refused(format!(
                "volume {} is mounted at {}, which is not the workspace volume; nothing \
                 is unmounted; unmount it or enroll it",
                volume.as_uuid(),
                spec.mount_point
            )));
        }
        MountEvidence::Unidentified => {
            return Err(refused(format!(
                "a filesystem that reports no volume UUID is mounted at {}; nothing is \
                 unmounted; unmount it",
                spec.mount_point
            )));
        }
        MountEvidence::Nothing | MountEvidence::MountPointAbsent => {
            if let (Some(volume), Some(path)) = (target, &evidence.automounted_at) {
                steps.push(Step::UnmountAutomount {
                    container: volume.container,
                    volume: volume.volume,
                    path: path.clone(),
                });
            }
            steps.push(Step::Mount { volume: subject });
        }
    }
    Ok(())
}

fn conflict_refusal(spec: &WorkspaceStorageSpec, conflict: &TargetConflict) -> BackendError {
    let label = spec.volume_name.as_str();
    refused(match conflict {
        TargetConflict::EnrolledVolumeMissing { container, volume } => format!(
            "this host is enrolled to APFS volume {} of container {}, and no \
             such volume is listed; nothing is created in its place; attach the volume, or \
             plan with destruction = PurgeAll to remove the enrollment and its configuration",
            volume.as_uuid(),
            container.as_uuid()
        ),
        TargetConflict::EnrolledVolumeMoved {
            expected_container,
            actual_container,
            volume,
        } => format!(
            "this host is enrolled to APFS volume {} of container {}, \
             and the volume is listed in container {}; a volume that changes \
             container is not the enrolled one; nothing is changed",
            volume.as_uuid(),
            expected_container.as_uuid(),
            actual_container.as_uuid()
        ),
        TargetConflict::DuplicateLabel { volumes } => format!(
            "{} APFS volumes are named {label:?} ({:?}) and this host is enrolled to \
             none; a label does not select one of several; rename or remove all but one, then \
             plan with conflict_resolution = AdoptIfValid",
            volumes.len(),
            volumes
                .iter()
                .map(ResourceUuid::as_uuid)
                .collect::<Vec<_>>()
        ),
        TargetConflict::UnenrolledLabel { volume } => format!(
            "APFS volume {} is named {label:?} and this host is not enrolled to it; the \
             specification says conflict_resolution = Reject, so it is not taken; plan with \
             conflict_resolution = AdoptIfValid to use it, or rename it",
            volume.as_uuid()
        ),
        TargetConflict::MalformedIdentity { device_identifier } => format!(
            "diskutil lists {} without a volume UUID or without its \
             container's UUID; a volume with no identity is never taken as the workspace \
             volume {label:?}",
            device_identifier.as_str()
        ),
        TargetConflict::EnrollmentNotApfs => format!(
            "this host's enrollment names storage that is not an APFS volume; the APFS backend \
             manages APFS volumes alone and changes nothing for {label:?}"
        ),
    })
}

/// The plan that removes the workspace storage and everything
/// establishing it wrote: the boot service, the `fstab` entry, the
/// volume (unmounted first), the enrollment, the synthetic entry.
///
/// Only the volume this host is enrolled to is deleted. A volume that
/// carries the display label without an enrollment is another's until
/// it is adopted, and is not deleted.
fn purge(
    spec: &WorkspaceStorageSpec,
    evidence: &MacOsEvidence,
    backend_version: &str,
) -> Result<DerivedPlan<MacOsNativePlan>, BackendError> {
    // The enrolled identity, and the volume when it is listed.
    let (enrolled, volume): (
        Option<(ResourceUuid, ResourceUuid)>,
        Option<&VolumeEvidence>,
    ) = match &evidence.target {
        TargetResolution::Absent => (None, None),
        TargetResolution::Enrolled(volume) => {
            (Some((volume.container, volume.volume)), Some(volume))
        }
        TargetResolution::Conflict(TargetConflict::EnrolledVolumeMissing { container, volume }) => {
            (Some((*container, *volume)), None)
        }
        TargetResolution::Adoptable(volume) => {
            return Err(refused(format!(
                "APFS volume {} is named {:?} and this host is not enrolled to it; \
                     destruction = PurgeAll deletes the enrolled volume alone, so nothing is \
                     deleted; delete it with diskutil, or adopt it first",
                volume.volume.as_uuid(),
                spec.volume_name.as_str()
            )));
        }
        TargetResolution::Conflict(conflict) => return Err(conflict_refusal(spec, conflict)),
    };

    let mut steps = Vec::new();
    let mut risks = Vec::new();
    if !evidence.boot_service.is_absent() {
        steps.push(Step::RemoveBootService);
    }
    if let Some((_, enrolled_volume)) = enrolled
        && evidence.fstab.names() == Some(enrolled_volume)
    {
        steps.push(Step::RemoveFstab {
            volume: enrolled_volume,
        });
    }
    if let Some(volume) = volume {
        let mounted_at = if evidence.mount.is(volume.volume) {
            Some(condition::target(spec.mount_point.as_path())?)
        } else {
            evidence.automounted_at.clone()
        };
        if let Some(path) = mounted_at {
            steps.push(Step::UnmountForRemoval {
                container: volume.container,
                volume: volume.volume,
                path,
            });
        }
        steps.push(Step::Delete {
            volume: volume.volume,
        });
        risks.push(PlanRisk::DeleteVolume {
            volume: volume.volume,
        });
    }
    if let Some((container, volume)) = enrolled {
        steps.push(Step::Forget { container, volume });
    }
    if evidence.synthetic == SyntheticEvidence::Present {
        steps.push(Step::RemoveSynthetic);
    }

    finish(spec, evidence, steps, risks, backend_version)
}

/// The derived plan over `steps`: the specification's mount point and
/// label held as the path and the name its actions are stated over.
fn finish(
    spec: &WorkspaceStorageSpec,
    evidence: &MacOsEvidence,
    steps: Vec<Step>,
    risks: Vec<PlanRisk>,
    backend_version: &str,
) -> Result<DerivedPlan<MacOsNativePlan>, BackendError> {
    // `apfs.util -t` materializes a synthetic entry without a reboot; the
    // executor reports `RebootRequired` as a deferral only if it does not,
    // so no interruption is promised at planning time.
    Ok(DerivedPlan {
        effects: steps.iter().map(Step::effect).collect(),
        risks,
        interruption: InterruptionRequirement::None,
        native_plan: MacOsNativePlan {
            steps,
            mount_point: condition::target(spec.mount_point.as_path())?,
            mount_name: evidence.mount_name.clone(),
            label: condition::name(spec.volume_name.as_str())?,
            case_sensitive: spec.case_sensitive,
        },
        storage_identity: evidence.identity(),
        backend_version: Build::new(backend_version).map_err(|_| {
            refused(format!(
                "backend version {backend_version:?} is no build label"
            ))
        })?,
    })
}

/// The reserved creation name for `operation`: display label plus the
/// last twelve hexadecimal digits of the operation identifier, unique
/// per operation and never equal to the display label.
#[must_use]
pub fn reserved_name(label: &str, operation: &OperationId) -> String {
    let simple = operation.as_uuid().as_simple().to_string();
    let suffix = simple
        .get(simple.len().saturating_sub(12)..)
        .unwrap_or(&simple);
    format!("{label}-{suffix}")
}

/// Materialize exact actions for `operation`.
///
/// # Errors
///
/// Invalid action identifiers or convergence policies (programming
/// errors surfaced as typed failures), and a label whose reserved name is
/// longer than a volume's name may be.
#[expect(
    clippy::too_many_lines,
    reason = "one exhaustive match, an arm per step: each is the exact action, conditions and \
              policies of its step"
)]
pub(super) fn actions(
    plan: &MacOsNativePlan,
    operation: &OperationId,
) -> Result<Vec<NativeAction<MacOsAction, MacOsCondition>>, BackendError> {
    let reserved = condition::name(&reserved_name(plan.label.as_str(), operation))?;
    let mount_point = plan.mount_point.clone();
    let service = condition::name(MOUNTER_LAUNCHD_LABEL)?;
    let label = || service.clone();
    let retry = RecoveryPolicy::RetryIfPreconditionsUnchanged;
    let mut out = Vec::with_capacity(plan.steps.len());
    for (index, step) in plan.steps.iter().enumerate() {
        let action_id = |kind: &str| {
            ActionId::new(format!("{index:02}-{kind}"))
                .map_err(|error| refused(format!("action identifier {index:02}-{kind}: {error}")))
        };
        let effect = step.effect();
        let action = match step {
            Step::Create {
                container,
                container_reference,
            } => NativeAction {
                action_id: action_id("create-volume")?,
                effect,
                action: MacOsAction::CreateVolume {
                    container: *container,
                    container_reference: container_reference.clone(),
                    reserved_name: reserved.clone(),
                    case_sensitive: plan.case_sensitive,
                }
                .into(),
                precondition: MacOsCondition::NoVolumeNamed {
                    name: reserved.clone(),
                }
                .into(),
                postcondition: MacOsCondition::UniqueVolumeNamed {
                    container: *container,
                    name: reserved.clone(),
                }
                .into(),
                recovery: RecoveryPolicy::ManualInterventionOnIndeterminate,
                convergence: bounded(VOLUME_CONVERGENCE_DEADLINE)?,
            },
            Step::Rename { volume, from } => NativeAction {
                action_id: action_id("rename-volume")?,
                effect,
                action: MacOsAction::RenameVolume {
                    volume: *volume,
                    name: plan.label.clone(),
                }
                .into(),
                precondition: match from {
                    Named::Reserved => MacOsCondition::VolumeNamed {
                        volume: *volume,
                        name: reserved.clone(),
                    },
                    Named::As(name) => MacOsCondition::VolumeNamed {
                        volume: *volume,
                        name: name.clone(),
                    },
                    Named::Nothing => MacOsCondition::VolumeIdentity { volume: *volume },
                }
                .into(),
                postcondition: MacOsCondition::VolumeNamed {
                    volume: *volume,
                    name: plan.label.clone(),
                }
                .into(),
                recovery: retry,
                convergence: bounded(VOLUME_CONVERGENCE_DEADLINE)?,
            },
            Step::Enroll { volume } => NativeAction {
                action_id: action_id("enroll")?,
                effect,
                action: MacOsAction::RecordEnrollment {
                    volume: *volume,
                    label: plan.label.clone(),
                    mount_point: mount_point.clone(),
                }
                .into(),
                precondition: MacOsCondition::VolumeIdentity { volume: *volume }.into(),
                postcondition: MacOsCondition::Enrolled {
                    volume: *volume,
                    mount_point: mount_point.clone(),
                }
                .into(),
                recovery: retry,
                convergence: ConvergencePolicy::IMMEDIATE,
            },
            Step::Synthetic => NativeAction {
                action_id: action_id("synthetic-entry")?,
                effect,
                action: MacOsAction::WriteSyntheticEntry {
                    name: plan.mount_name.clone(),
                }
                .into(),
                precondition: MacOsCondition::SyntheticEntry {
                    name: plan.mount_name.clone(),
                    present: false,
                }
                .into(),
                postcondition: MacOsCondition::SyntheticEntry {
                    name: plan.mount_name.clone(),
                    present: true,
                }
                .into(),
                recovery: retry,
                convergence: bounded(SYNTHETIC_CONVERGENCE_DEADLINE)?,
            },
            Step::Fstab { volume } => NativeAction {
                action_id: action_id("fstab-entry")?,
                effect,
                action: MacOsAction::WriteFstabEntry {
                    volume: *volume,
                    mount_point: mount_point.clone(),
                }
                .into(),
                precondition: MacOsCondition::FstabEntry {
                    mount_point: mount_point.clone(),
                    volume: *volume,
                    present: false,
                }
                .into(),
                postcondition: MacOsCondition::FstabEntry {
                    mount_point: mount_point.clone(),
                    volume: *volume,
                    present: true,
                }
                .into(),
                recovery: retry,
                convergence: ConvergencePolicy::IMMEDIATE,
            },
            Step::UnmountAutomount {
                container,
                volume,
                path,
            } => NativeAction {
                action_id: action_id("unmount-automount")?,
                effect,
                action: MacOsAction::Unmount {
                    volume: *volume,
                    path: path.clone(),
                    force: false,
                }
                .into(),
                precondition: MacOsCondition::MountedAt {
                    mount_point: path.clone(),
                    volume: VolumeRef::Known {
                        container: *container,
                        volume: *volume,
                    },
                }
                .into(),
                postcondition: MacOsCondition::NothingMountedAt { path: path.clone() }.into(),
                recovery: retry,
                convergence: bounded(MOUNT_CONVERGENCE_DEADLINE)?,
            },
            Step::Mount { volume } => NativeAction {
                action_id: action_id("mount")?,
                effect,
                action: MacOsAction::Mount {
                    volume: *volume,
                    mount_point: mount_point.clone(),
                }
                .into(),
                precondition: MacOsCondition::MountPointExists {
                    name: plan.mount_name.clone(),
                }
                .into(),
                postcondition: MacOsCondition::MountedAt {
                    mount_point: mount_point.clone(),
                    volume: *volume,
                }
                .into(),
                recovery: retry,
                convergence: bounded(MOUNT_CONVERGENCE_DEADLINE)?,
            },
            Step::EnableOwnership { volume } => NativeAction {
                action_id: action_id("enable-ownership")?,
                effect,
                action: MacOsAction::EnableOwnership { volume: *volume }.into(),
                precondition: MacOsCondition::MountedAt {
                    mount_point: mount_point.clone(),
                    volume: *volume,
                }
                .into(),
                postcondition: MacOsCondition::OwnershipEnabled { volume: *volume }.into(),
                recovery: retry,
                convergence: bounded(VOLUME_CONVERGENCE_DEADLINE)?,
            },
            Step::Ownership {
                volume,
                uid,
                gid,
                mode,
            } => NativeAction {
                action_id: action_id("root-ownership")?,
                effect,
                action: MacOsAction::SetRootOwnership {
                    volume: *volume,
                    mount_point: mount_point.clone(),
                    uid: *uid,
                    gid: *gid,
                    mode: *mode,
                }
                .into(),
                precondition: MacOsCondition::MountedAt {
                    mount_point: mount_point.clone(),
                    volume: *volume,
                }
                .into(),
                postcondition: MacOsCondition::RootOwnership {
                    mount_point: mount_point.clone(),
                    volume: *volume,
                    uid: *uid,
                    gid: *gid,
                    mode: *mode,
                }
                .into(),
                recovery: retry,
                convergence: ConvergencePolicy::IMMEDIATE,
            },
            Step::BootService => NativeAction {
                action_id: action_id("boot-service")?,
                effect,
                action: MacOsAction::EnsureBootService.into(),
                precondition: MacOsCondition::EnrollmentRecorded {
                    mount_point: mount_point.clone(),
                }
                .into(),
                postcondition: MacOsCondition::BootServiceCurrent { label: label() }.into(),
                recovery: RecoveryPolicy::RequiresFreshAuthorization,
                convergence: bounded(MOUNT_CONVERGENCE_DEADLINE)?,
            },
            Step::RemoveBootService => NativeAction {
                action_id: action_id("remove-boot-service")?,
                effect,
                action: MacOsAction::RemoveBootService.into(),
                precondition: MacOsCondition::BootServiceInstalled { label: label() }.into(),
                postcondition: MacOsCondition::BootServiceAbsent { label: label() }.into(),
                recovery: RecoveryPolicy::RequiresFreshAuthorization,
                convergence: bounded(MOUNT_CONVERGENCE_DEADLINE)?,
            },
            Step::RemoveFstab { volume } => NativeAction {
                action_id: action_id("remove-fstab-entry")?,
                effect,
                action: MacOsAction::RemoveFstabEntry {
                    mount_point: mount_point.clone(),
                }
                .into(),
                precondition: MacOsCondition::FstabNames {
                    mount_point: mount_point.clone(),
                    volume: *volume,
                }
                .into(),
                postcondition: MacOsCondition::NoFstabEntry {
                    mount_point: mount_point.clone(),
                }
                .into(),
                recovery: retry,
                convergence: ConvergencePolicy::IMMEDIATE,
            },
            Step::UnmountForRemoval {
                container,
                volume,
                path,
            } => NativeAction {
                action_id: action_id("unmount-volume")?,
                effect,
                action: MacOsAction::Unmount {
                    volume: *volume,
                    path: path.clone(),
                    force: true,
                }
                .into(),
                precondition: MacOsCondition::MountedAt {
                    mount_point: path.clone(),
                    volume: VolumeRef::Known {
                        container: *container,
                        volume: *volume,
                    },
                }
                .into(),
                // The deletion that follows runs on what `diskutil`
                // reports of the volume, not on the unmount's exit.
                postcondition: MacOsCondition::VolumeNotMounted { volume: *volume }.into(),
                recovery: RecoveryPolicy::RequiresFreshAuthorization,
                convergence: bounded(MOUNT_CONVERGENCE_DEADLINE)?,
            },
            Step::Delete { volume } => NativeAction {
                action_id: action_id("delete-volume")?,
                effect,
                action: MacOsAction::DeleteVolume { volume: *volume }.into(),
                precondition: MacOsCondition::VolumeNotMounted { volume: *volume }.into(),
                postcondition: MacOsCondition::VolumeAbsent { volume: *volume }.into(),
                recovery: RecoveryPolicy::RequiresFreshAuthorization,
                convergence: bounded(VOLUME_CONVERGENCE_DEADLINE)?,
            },
            Step::Forget { container, volume } => NativeAction {
                action_id: action_id("forget-enrollment")?,
                effect,
                action: MacOsAction::ForgetEnrollment.into(),
                precondition: MacOsCondition::Enrolled {
                    volume: VolumeRef::Known {
                        container: *container,
                        volume: *volume,
                    },
                    mount_point: mount_point.clone(),
                }
                .into(),
                postcondition: MacOsCondition::NotEnrolled.into(),
                recovery: retry,
                convergence: ConvergencePolicy::IMMEDIATE,
            },
            Step::RemoveSynthetic => NativeAction {
                action_id: action_id("remove-synthetic-entry")?,
                effect,
                action: MacOsAction::RemoveSyntheticEntry {
                    name: plan.mount_name.clone(),
                }
                .into(),
                precondition: MacOsCondition::SyntheticEntry {
                    name: plan.mount_name.clone(),
                    present: true,
                }
                .into(),
                postcondition: MacOsCondition::SyntheticEntry {
                    name: plan.mount_name.clone(),
                    present: false,
                }
                .into(),
                recovery: retry,
                convergence: ConvergencePolicy::IMMEDIATE,
            },
        };
        out.push(action);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::condition::literals::{CONTAINER, VOLUME, at, id, known, named};
    use super::super::evidence::samples::{CURRENT, bits, established, host, volume};
    use sesame_storage_backend::v1::specification::Node;

    use super::super::evidence::{BootServiceEvidence, PlistEvidence};
    use super::*;

    fn spec() -> WorkspaceStorageSpec {
        WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        )
    }

    fn purging() -> WorkspaceStorageSpec {
        let mut spec = spec();
        spec.destruction = DestructionPolicy::PurgeAll;
        spec
    }

    fn ids(plan: &MacOsNativePlan) -> Vec<String> {
        actions(plan, &OperationId::generate())
            .unwrap()
            .iter()
            .map(|action| action.action_id.as_str().to_owned())
            .collect()
    }

    #[test]
    fn a_host_with_no_volume_plans_the_whole_establishment_in_order() {
        let derived = derive(&spec(), &host(TargetResolution::Absent), "test").unwrap();
        assert_eq!(
            ids(&derived.native_plan),
            [
                "00-create-volume",
                "01-rename-volume",
                "02-enroll",
                "03-synthetic-entry",
                "04-fstab-entry",
                "05-mount",
                "06-enable-ownership",
                "07-root-ownership",
                "08-boot-service",
            ]
        );
        assert!(
            derived.storage_identity.is_none(),
            "identity is observed at creation"
        );
        assert!(derived.native_plan.creates_volume());
        assert_eq!(derived.risks, [PlanRisk::CreateStartupVolume]);

        let operation = OperationId::generate();
        let actions = actions(&derived.native_plan, &operation).unwrap();
        let reserved = reserved_name("Workspace", &operation);
        assert!(matches!(
            actions[0].action.as_ref(),
            MacOsAction::CreateVolume { reserved_name, .. } if reserved_name.as_str() == reserved
        ));
        assert_eq!(
            actions[1].precondition.as_ref(),
            &MacOsCondition::VolumeNamed {
                volume: VolumeRef::Established,
                name: named(&reserved),
            }
        );
        assert_eq!(
            actions[0].recovery,
            RecoveryPolicy::ManualInterventionOnIndeterminate
        );
        assert_eq!(
            actions[8].recovery,
            RecoveryPolicy::RequiresFreshAuthorization
        );
    }

    /// An identity is never nil, so a plan that creates its volume has no
    /// identity to state: every action after the creation names the volume
    /// the operation establishes.
    #[test]
    fn no_action_of_a_plan_that_creates_names_a_volume_before_it_exists() {
        let derived = derive(&spec(), &host(TargetResolution::Absent), "test").unwrap();
        let planned = actions(&derived.native_plan, &OperationId::generate()).unwrap();
        for (index, action) in planned.iter().enumerate() {
            match action.action.as_ref() {
                MacOsAction::CreateVolume { container, .. } => {
                    assert_eq!((index, *container), (0, id(CONTAINER)));
                }
                MacOsAction::RenameVolume { volume, .. }
                | MacOsAction::RecordEnrollment { volume, .. }
                | MacOsAction::WriteFstabEntry { volume, .. }
                | MacOsAction::Mount { volume, .. }
                | MacOsAction::EnableOwnership { volume }
                | MacOsAction::SetRootOwnership { volume, .. } => {
                    assert_eq!(*volume, VolumeRef::Established, "{index}");
                }
                MacOsAction::WriteSyntheticEntry { .. } | MacOsAction::EnsureBootService => {}
                other => panic!("an establishment plans no {other:?}"),
            }
        }
    }

    #[test]
    fn the_fstab_entry_precedes_the_mount_and_ownership_follows_it() {
        let derived = derive(&spec(), &host(TargetResolution::Absent), "test").unwrap();
        let ids = ids(&derived.native_plan);
        let at = |kind: &str| ids.iter().position(|id| id.ends_with(kind)).unwrap();
        assert!(at("fstab-entry") < at("mount"));
        assert!(at("mount") < at("enable-ownership"));
        assert!(at("enable-ownership") < at("root-ownership"));
    }

    #[test]
    fn reserved_name_is_unique_per_operation_and_not_the_label() {
        let a = OperationId::generate();
        let b = OperationId::generate();
        assert_ne!(
            reserved_name("Workspace", &a),
            reserved_name("Workspace", &b)
        );
        assert_ne!(reserved_name("Workspace", &a), "Workspace");
        assert!(reserved_name("Workspace", &a).starts_with("Workspace-"));
    }

    #[test]
    fn an_established_host_plans_nothing() {
        let derived = derive(&spec(), &established(), "test").unwrap();
        assert_eq!(derived.effects, []);
        assert_eq!(ids(&derived.native_plan), Vec::<String>::new());
        assert_eq!(derived.storage_identity, Some(volume().identity()));
        assert_eq!(derived.backend_version.as_ref(), "test");
        // A version that is no build label is no plan.
        let error = derive(&spec(), &established(), "not a label")
            .unwrap_err()
            .to_string();
        assert!(error.contains("no build label"), "{error}");
    }

    /// A part of an established host made not as asked: its name, the
    /// change, and the one action that change plans.
    type Departure = (&'static str, fn(&mut MacOsEvidence), &'static str);

    #[test]
    fn each_part_that_is_not_as_asked_plans_its_own_action_and_no_other() {
        let cases: [Departure; 6] = [
            (
                "label",
                |e| {
                    let mut renamed = volume();
                    renamed.name = Some("Workspace-0123456789ab".into());
                    e.target = TargetResolution::Enrolled(renamed);
                },
                "00-rename-volume",
            ),
            (
                "fstab options",
                |e| {
                    e.fstab = FstabEvidence::OtherOptions { volume: id(VOLUME) };
                },
                "00-fstab-entry",
            ),
            (
                "ownership disabled",
                |e| e.ownership_enabled = Some(false),
                "00-enable-ownership",
            ),
            (
                "root mode",
                |e| {
                    e.root = Node::Directory {
                        uid: 501,
                        gid: 20,
                        mode: bits(0o700),
                    };
                },
                "00-root-ownership",
            ),
            (
                "stale plist",
                |e| {
                    e.boot_service = BootServiceEvidence {
                        loaded: true,
                        plist: PlistEvidence::Differs,
                    };
                },
                "00-boot-service",
            ),
            (
                "service not loaded",
                |e| {
                    e.boot_service = BootServiceEvidence {
                        loaded: false,
                        plist: PlistEvidence::Current,
                    };
                },
                "00-boot-service",
            ),
        ];
        for (what, change, expected) in cases {
            let mut evidence = established();
            change(&mut evidence);
            let derived = derive(&spec(), &evidence, "test").unwrap();
            assert_eq!(ids(&derived.native_plan), [expected], "{what}");
        }
        // A rename of a volume that exists names it by its identity and
        // by the name the evidence shows.
        let mut evidence = established();
        let mut renamed = volume();
        renamed.name = Some("Other".into());
        evidence.target = TargetResolution::Enrolled(renamed);
        let derived = derive(&spec(), &evidence, "test").unwrap();
        let rename = &actions(&derived.native_plan, &OperationId::generate()).unwrap()[0];
        assert_eq!(
            rename.precondition.as_ref(),
            &MacOsCondition::VolumeNamed {
                volume: known(),
                name: named("Other"),
            }
        );
        // A listed name that is no single name has no condition to be
        // stated under, so the rename is not planned at all.
        let mut evidence = established();
        let mut unnameable = volume();
        unnameable.name = Some("Work/space".into());
        evidence.target = TargetResolution::Enrolled(unnameable);
        let error = derive(&spec(), &evidence, "test").unwrap_err().to_string();
        assert!(error.contains("is not one name"), "{error}");
    }

    #[test]
    fn an_adopted_volume_is_enrolled_and_unmounted_from_where_it_is_automounted() {
        let mut found = host(TargetResolution::Adoptable(volume()));
        found.automounted_at = Some(at("/Volumes/Workspace"));
        found.ownership_enabled = Some(true);
        let derived = derive(&spec(), &found, "test").unwrap();
        assert_eq!(
            ids(&derived.native_plan),
            [
                "00-enroll",
                "01-synthetic-entry",
                "02-fstab-entry",
                "03-unmount-automount",
                "04-mount",
                "05-root-ownership",
                "06-boot-service",
            ]
        );
    }

    #[test]
    fn conflicts_are_never_planned_against_and_say_what_resolves_them() {
        let duplicate = host(TargetResolution::Conflict(TargetConflict::DuplicateLabel {
            volumes: vec![id(VOLUME), id(CONTAINER)],
        }));
        let error = derive(&spec(), &duplicate, "test").unwrap_err().to_string();
        assert!(
            error.contains("2 APFS volumes are named \"Workspace\""),
            "{error}"
        );
        assert!(error.contains("AdoptIfValid"), "{error}");

        let mut occupied = host(TargetResolution::Enrolled(volume()));
        occupied.mount = MountEvidence::Volume {
            volume: id(CONTAINER),
            container: None,
        };
        let error = derive(&spec(), &occupied, "test").unwrap_err().to_string();
        assert!(error.contains("nothing is unmounted"), "{error}");
    }

    #[test]
    fn a_purge_removes_everything_establishing_wrote_in_reverse() {
        let derived = derive(&purging(), &established(), "test").unwrap();
        assert_eq!(
            ids(&derived.native_plan),
            [
                "00-remove-boot-service",
                "01-remove-fstab-entry",
                "02-unmount-volume",
                "03-delete-volume",
                "04-forget-enrollment",
                "05-remove-synthetic-entry",
            ]
        );
        assert_eq!(derived.risks.len(), 1);
        assert_eq!(
            derived.risks[0],
            PlanRisk::DeleteVolume { volume: id(VOLUME) }
        );
        let actions = actions(&derived.native_plan, &OperationId::generate()).unwrap();
        assert_eq!(
            actions[2].action.as_ref(),
            &MacOsAction::Unmount {
                volume: id(VOLUME),
                path: at("/workspace"),
                force: true,
            }
        );
        assert_eq!(
            actions[2].postcondition.as_ref(),
            &MacOsCondition::VolumeNotMounted { volume: id(VOLUME) }
        );
        assert_eq!(actions[2].postcondition, actions[3].precondition);
        assert_eq!(
            actions[3].recovery,
            RecoveryPolicy::RequiresFreshAuthorization
        );
    }

    #[test]
    fn a_purge_deletes_the_enrolled_volume_and_no_volume_that_only_carries_the_label() {
        let error = derive(
            &purging(),
            &host(TargetResolution::Adoptable(volume())),
            "test",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("nothing is deleted"), "{error}");
    }

    #[test]
    fn a_purge_of_an_enrollment_whose_volume_is_gone_removes_what_is_left() {
        let mut gone = host(TargetResolution::Conflict(
            TargetConflict::EnrolledVolumeMissing {
                container: id(CONTAINER),
                volume: id(VOLUME),
            },
        ));
        gone.enrollment = Some(volume().identity());
        gone.synthetic = SyntheticEvidence::Present;
        gone.fstab = FstabEvidence::Present { volume: id(VOLUME) };
        gone.boot_service = CURRENT;
        let derived = derive(&purging(), &gone, "test").unwrap();
        assert_eq!(
            ids(&derived.native_plan),
            [
                "00-remove-boot-service",
                "01-remove-fstab-entry",
                "02-forget-enrollment",
                "03-remove-synthetic-entry",
            ]
        );
        assert!(derived.risks.is_empty(), "no volume is deleted");
        // Without the purge the same evidence is refused, and the refusal
        // names the purge.
        let error = derive(&spec(), &gone, "test").unwrap_err().to_string();
        assert!(error.contains("destruction = PurgeAll"), "{error}");
    }

    #[test]
    fn a_purged_host_plans_nothing() {
        let derived = derive(&purging(), &host(TargetResolution::Absent), "test").unwrap();
        assert_eq!(derived.effects, []);
        assert_eq!(ids(&derived.native_plan), Vec::<String>::new());
    }

    #[test]
    fn a_host_with_no_startup_container_cannot_create() {
        let mut no_container = host(TargetResolution::Absent);
        no_container.startup = None;
        let error = derive(&spec(), &no_container, "test")
            .unwrap_err()
            .to_string();
        assert!(error.contains("System role"), "{error}");
    }

    #[test]
    fn no_boot_service_when_on_demand() {
        let mut spec = spec();
        spec.availability = AvailabilityPolicy::OnDemand;
        let derived = derive(&spec, &host(TargetResolution::Absent), "test").unwrap();
        assert!(
            !derived
                .effects
                .contains(&StorageEffect::ConfigureBootAvailability)
        );
    }

    #[test]
    fn the_effects_a_plan_declares_are_the_effects_of_its_actions() {
        for evidence in [host(TargetResolution::Absent), established()] {
            for spec in [spec(), purging()] {
                let derived = derive(&spec, &evidence, "test").unwrap();
                let actual: Vec<_> = actions(&derived.native_plan, &OperationId::generate())
                    .unwrap()
                    .iter()
                    .map(|action| action.effect)
                    .collect();
                assert_eq!(derived.effects, actual);
            }
        }
    }
}
