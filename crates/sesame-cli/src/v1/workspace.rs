use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_config::v1::{WorkspaceAutoMode, WorkspaceConfig};
use sesame_layout::v1::Layout;
use sesame_types::v1::TrustProfileName;
use sesame_types::v1::exact::driver::Governance;
use sesame_workspace::v1::git::{CloneTarget, RemoteProbe};
use sesame_workspace::v1::listing::{self, ColumnId};
use sesame_workspace::v1::{
    CloneFailureKind, DiscoveredWorkspace, Field, InspectionResult, RemoteTarget, WorkspaceError,
    WorkspaceLayout,
};
use sesame_workspace_types::v1::{
    GitHost, NamespacePath, RemoteEndpoint, RemoteIdentity, WorkspaceCoordinate, WorkspaceKind,
};

use crate::v1::cli::{
    ProfileSpecs, WorkspaceCmd, WorkspaceConfigCmd, WorkspaceListFormat, WorkspaceStorageCmd,
    WorkspaceWorktreeCmd, WorktreeRepositoryArg,
};
use crate::v1::ipc::{Bus, fetch_multi_profile_secrets};

pub(crate) async fn cmd_workspace(bus: &mut Bus, cmd: WorkspaceCmd) -> anyhow::Result<ExitCode> {
    let layout = &bus.layout().clone();
    let done = |result: anyhow::Result<()>| result.map(|()| ExitCode::SUCCESS);
    match cmd {
        WorkspaceCmd::Init { root, ask } => {
            done(init(bus.owner(), layout, root, ask.interaction()).await)
        }
        WorkspaceCmd::Clone {
            url,
            depth,
            profile,
            adopt,
            workspace_init,
            workspace_update,
            no_workspace,
            force,
            project,
            include_forks,
            include_archived,
            include_private,
        } => done(clone(
            layout,
            &CloneRequest {
                url: &url,
                depth,
                profile: profile.as_ref(),
                adopt,
                org: OrgFlags {
                    setup: OrgSetup::from_flags(no_workspace, workspace_init || workspace_update),
                    force,
                },
                project,
                filters: sesame_workspace::v1::forge::ListOptions {
                    include_forks,
                    include_archived,
                    include_private,
                },
            },
        )),
        WorkspaceCmd::List {
            server,
            org,
            profile,
            repo,
            dirty,
            stale,
            remote,
            multi_remote,
            no_worktrees,
            columns,
            format,
        } => done(list(
            layout,
            &ListRequest {
                server: server.as_deref(),
                org: org.as_deref(),
                profile: profile.as_ref(),
                repo: repo.as_deref(),
                worktrees: !no_worktrees,
                dirty,
                stale: stale.as_deref(),
                remotes: RemoteFilter {
                    containing: remote.map(|text| text.to_ascii_lowercase()),
                    several: multi_remote,
                },
                columns: columns.as_deref(),
                format,
            },
        )),
        WorkspaceCmd::Status { path, verbose } => done(status(layout, path, verbose)),
        WorkspaceCmd::Link { profile, path } => done(link(layout, &profile, path)),
        WorkspaceCmd::Unlink { path } => done(unlink(layout, path)),
        WorkspaceCmd::Shell {
            profile,
            inherited_profiles,
            path,
            shell,
            prefix,
            command,
        } => {
            run_shell(
                bus,
                ShellRequest {
                    profile,
                    inherited_profiles,
                    path,
                    shell,
                    prefix,
                    command,
                },
            )
            .await
        }
        WorkspaceCmd::Worktree(cmd) => done(worktree(layout, cmd)),
        WorkspaceCmd::Config(WorkspaceConfigCmd::Show { path }) => done(config_show(layout, path)),
        WorkspaceCmd::Normalize { apply } => done(normalize(layout, apply)),
        WorkspaceCmd::Storage(cmd) => done(storage_operation(bus.owner(), layout, cmd).await),
    }
}

/// The workspace path argument, or the current directory. A current
/// directory that cannot be determined is an error, never `"."`.
fn resolve_workspace_path(path: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    match path {
        Some(p) => Ok(p),
        None => std::env::current_dir().context("failed to determine current directory"),
    }
}

/// The workspace configuration and the workspace layout it places.
fn load_layout(layout: &Layout) -> anyhow::Result<(WorkspaceConfig, WorkspaceLayout)> {
    let config = sesame_config::v1::load_workspace_config(layout)?;
    let workspaces = WorkspaceLayout::from_config(layout, &config)?;
    Ok((config, workspaces))
}

/// Write a profile link for `path`, keyed by its physical path.
fn write_link(layout: &Layout, path: &Path, profile: &TrustProfileName) -> anyhow::Result<()> {
    let physical = sesame_workspace::v1::config::physical_path(path)?;
    Ok(sesame_config::v1::edit::set_workspace_link(
        layout, &physical, profile,
    )?)
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

/// Establish the workspace root, then the login user's directory in it,
/// and record the root in `workspaces.toml`.
///
/// The canonical root is the storage helper's: inspected, planned, shown,
/// confirmed when the plan needs the platform's authorization, applied
/// under it (`interaction` states whether the user may be asked), and
/// reported. Any other root is created as the login user
/// (`sesame_workspace::v1::platform::ensure_root`), whose refusal names
/// the canonical root when a root needs privilege.
async fn init(
    governance: &Governance,
    layout: &Layout,
    root: Option<PathBuf>,
    interaction: sesame_types::v1::AuthorizationInteraction,
) -> anyhow::Result<()> {
    let user = sesame_workspace::v1::login_user(layout)?;
    let root = match root {
        Some(root) => root,
        None => load_layout(layout)?.1.root,
    };

    if root == Path::new(sesame_types::v1::CANONICAL_WORKSPACE_MOUNT) {
        if !establish_canonical_root(governance, layout, &user, interaction).await? {
            println!("Cancelled.");
            return Ok(());
        }
    } else {
        sesame_workspace::v1::platform::ensure_root(&root)?;
    }

    // The root exists now, so the layout holds its physical path.
    let workspaces = WorkspaceLayout::new(&root, user)?;
    let user_dir = workspaces.user_dir();
    std::fs::create_dir_all(&user_dir)
        .with_context(|| format!("failed to create {}", user_dir.display()))?;

    sesame_config::v1::edit::set_workspace_root(layout, &workspaces.root)?;

    println!("Workspace initialized: {}", user_dir.display());
    println!("Config written: {}", layout.workspaces_file()?.display());
    Ok(())
}

/// Bring the canonical root to the storage `user` is the owner of,
/// through the storage helper `layout` places: its diagnostics, its plan's
/// effects and risks, a confirmation when the plan needs the platform's
/// authorization (a declined plan is cancelled at the helper, not left to
/// expire), the apply, and what it did, deferred and requires. `false` when
/// the user declined.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn establish_canonical_root(
    governance: &Governance,
    layout: &Layout,
    user: &sesame_workspace_types::v1::WorkspaceUser,
    interaction: sesame_types::v1::AuthorizationInteraction,
) -> anyhow::Result<bool> {
    use sesame_storage_types::v1::diagnostic::DiagnosticSeverity;
    use sesame_storage_types::v1::plan::{AuthorizationRequirement, PlanRisk};

    let owner = sesame_storage_types::v1::scope::AccountName::new(user.as_str())
        .with_context(|| format!("'{}' is not a storage account name", user.as_str()))?;
    let spec = sesame_storage_types::v1::policy::WorkspaceStorageSpec::default_for_user(owner);
    let mut storage = crate::v1::storage::installed(governance, layout, interaction);

    let inspected = storage
        .inspect(&spec)
        .await
        .context("inspecting workspace storage")?;
    for diagnostic in &inspected.state.diagnostics {
        match diagnostic.severity() {
            DiagnosticSeverity::Error | DiagnosticSeverity::Warning => {
                eprintln!(
                    "{}",
                    StorageNotice(diagnostic, Some(spec.mount_point.as_path()))
                );
            }
            DiagnosticSeverity::Info => {
                tracing::info!(code = diagnostic.code(), "workspace storage");
            }
        }
    }

    drop(inspected);

    // The reply holds the plan and its token until this function returns.
    let prepared = storage
        .plan(&spec)
        .await
        .context("planning workspace storage")?;
    let plan = &prepared.plan;
    if !plan.effects().is_empty() {
        eprintln!("Workspace storage plan:");
        for effect in plan.effects() {
            eprintln!("  - {effect}");
        }
        for risk in plan.risks() {
            let severity = risk.severity();
            match risk {
                PlanRisk::CreateStartupVolume => {
                    eprintln!(
                        "  risk ({severity:?}): a new APFS volume will be created in the startup container"
                    );
                    eprintln!(
                        "    mitigation: the volume shares free space with the startup volume"
                    );
                }
                PlanRisk::DeleteVolume { volume } => eprintln!(
                    "  risk ({severity:?}): APFS volume {} ({:?}) and all of its data will be permanently deleted",
                    volume.as_uuid(),
                    spec.volume_name.as_str()
                ),
            }
        }
    }
    if plan.authorization() != AuthorizationRequirement::None
        && !crate::v1::prompt::confirm("Apply this plan with administrator authorization?")?
    {
        storage
            .cancel(plan.approve())
            .await
            .context("cancelling the declined workspace storage plan")?;
        return Ok(false);
    }

    let applied = storage
        .apply(plan.approve())
        .await
        .context("applying the workspace storage plan")?;
    report_outcome(&applied.outcome);
    Ok(true)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct StorageNotice<'a>(
    &'a sesame_storage_types::v1::StorageDiagnostic,
    Option<&'a std::path::Path>,
);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::fmt::Display for StorageNotice<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use sesame_storage_types::v1::StorageDiagnostic as Fact;
        use std::os::unix::ffi::OsStrExt;
        write!(f, "[{}] {}: ", self.0.severity(), self.0.code())?;
        let target = self.1.map_or_else(
            || "the workspace mount point".to_owned(),
            |path| format!("\"{}\"", path.as_os_str().as_bytes().escape_ascii()),
        );
        match self.0 {
            Fact::NotDirectory { kind } => write!(f, "{target} is a {kind:?}, not a directory"),
            Fact::Mode { expected, actual } => write!(
                f,
                "mode is {:o}, expected {:o}",
                actual.bits(),
                expected.bits()
            ),
            Fact::ForeignOwner { expected, actual } => write!(
                f,
                "{target} exists with owner {}; expected {}. Set conflict_resolution = AdoptIfValid to transfer ownership, or remove the directory",
                account(*actual),
                account(*expected)
            ),
            Fact::EnrolledVolumeMissing => {
                f.write_str("the enrolled workspace volume is not present")
            }
            Fact::EnrolledVolumeMoved => {
                f.write_str("the enrolled workspace volume is in a different container")
            }
            Fact::DuplicateLabel => f.write_str("multiple APFS volumes carry the workspace label"),
            Fact::UnenrolledLabel => {
                f.write_str("a volume carries the workspace label but is not enrolled")
            }
            Fact::MalformedIdentity => {
                f.write_str("diskutil reported a volume without a UUID pair")
            }
            Fact::EnrollmentNotApfs => {
                f.write_str("the enrollment names storage that is not an APFS volume")
            }
            Fact::UnenrolledVolume { volume } => write!(
                f,
                "volume {} carries the workspace label and will be adopted",
                volume.as_uuid()
            ),
            Fact::ForeignVolume { volume } => write!(
                f,
                "a different volume ({}) is mounted at the workspace mount point",
                volume.as_uuid()
            ),
            Fact::UnidentifiedMount => f.write_str(
                "a filesystem without a valid volume UUID is mounted at the workspace mount point",
            ),
            Fact::StalePlist => {
                f.write_str("the installed boot mounter plist differs from this version")
            }
            Fact::SyntheticConflict => {
                f.write_str("synthetic.conf has a conflicting entry for the workspace mount")
            }
            Fact::FstabConflict => {
                f.write_str("fstab has a conflicting entry for the workspace mount point")
            }
            Fact::LockedVolume => f.write_str(
                "the workspace volume is encrypted and locked; no credential is available",
            ),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn account(owner: sesame_storage_types::v1::state::DirectoryOwner) -> String {
    format!("{}:{}", owner.uid.as_raw(), owner.gid.as_raw())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ownership(state: sesame_storage_types::v1::OwnershipState) -> String {
    use sesame_storage_types::v1::OwnershipState;
    match state {
        OwnershipState::Correct => "correct".into(),
        OwnershipState::Unknown => "unknown".into(),
        OwnershipState::NotApplicable => "not applicable".into(),
        OwnershipState::Incorrect {
            expected_owner,
            actual_owner,
            expected_mode,
            actual_mode,
        } => format!(
            "{} mode {:o}, expected {} mode {:o}",
            account(actual_owner),
            actual_mode.bits(),
            account(expected_owner),
            expected_mode.bits()
        ),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn storage_identity(state: &sesame_storage_types::v1::StorageIdentityState) -> String {
    use sesame_storage_types::v1::StorageIdentityState;
    use sesame_storage_types::v1::identity::StorageIdentity;
    let describe = |identity: &StorageIdentity| match identity {
        StorageIdentity::Apfs {
            container_uuid,
            volume_uuid,
        } => format!(
            "APFS {}:{}",
            container_uuid.as_uuid(),
            volume_uuid.as_uuid()
        ),
        StorageIdentity::LinuxDedicated {
            filesystem_uuid, ..
        } => format!("filesystem {}", filesystem_uuid.as_uuid()),
        StorageIdentity::Directory { handle } => {
            format!("directory on {}", handle.filesystem_uuid.as_uuid())
        }
    };
    match state {
        StorageIdentityState::None => "none".into(),
        StorageIdentityState::Unknown => "unknown".into(),
        StorageIdentityState::Known { identity } => describe(identity),
        StorageIdentityState::Mismatched { expected, observed } => {
            format!("{}; expected {}", describe(observed), describe(expected))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn foreign_owner_diagnostic_names_the_resolution_and_both_accounts() {
    use sesame_storage_types::v1::state::DirectoryOwner;
    use std::os::unix::ffi::OsStrExt;
    let notice = sesame_storage_types::v1::StorageDiagnostic::ForeignOwner {
        expected: DirectoryOwner::new(501, 20),
        actual: DirectoryOwner::new(0, 0),
    };
    let mount = std::path::Path::new("/srv/custom");
    let text = StorageNotice(&notice, Some(mount)).to_string();
    assert!(text.starts_with("[error] storage.workspace.foreign-owner: \"/srv/custom\""));
    assert!(text.contains("owner 0:0; expected 501:20"));
    assert!(text.contains("conflict_resolution = AdoptIfValid"));
    let wrong_node = sesame_storage_types::v1::StorageDiagnostic::NotDirectory {
        kind: sesame_storage_types::v1::diagnostic::NonDirectory::Symlink,
    };
    for fact in [&notice, &wrong_node] {
        let native = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/srv/\xff\n\""));
        assert!(
            StorageNotice(fact, Some(native))
                .to_string()
                .contains(r#"/srv/\xff\n\""#)
        );
        assert!(
            StorageNotice(fact, Some(mount))
                .to_string()
                .contains("/srv/custom")
        );
        assert!(
            StorageNotice(fact, None)
                .to_string()
                .contains("the workspace mount point")
        );
    }
}

/// What an apply or a recovery did, deferred and requires, under the
/// operation's ID (`sesame workspace storage` takes it).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn report_outcome(outcome: &sesame_storage_types::v1::outcome::WorkspaceStorageOutcome) {
    use sesame_storage_types::v1::outcome::Completion;
    use sesame_storage_types::v1::plan::InterruptionRequirement;

    eprintln!("Workspace storage operation {}:", outcome.operation_id());
    for action in outcome.completed() {
        let label = match action.completion {
            Completion::Executed => "done",
            Completion::ConvergedAfterError => "verified despite command error",
            Completion::VerifiedOnRecovery => "verified on recovery",
        };
        eprintln!("  {label}: {}", action.effect);
    }
    for effect in outcome.already_satisfied() {
        eprintln!("  already in place: {effect}");
    }
    for action in outcome.deferred() {
        eprintln!(
            "  deferred: {}: {}",
            action.effect,
            user_action(action.reason)
        );
    }
    for warning in outcome.warnings() {
        eprintln!(
            "  {}",
            StorageNotice(warning, outcome.state().mount.inspected_path())
        );
    }
    if outcome.interruption() != InterruptionRequirement::None {
        eprintln!("Note: {}", outcome.interruption());
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn user_action(reason: sesame_storage_types::v1::outcome::DeferralReason) -> &'static str {
    use sesame_storage_types::v1::outcome::DeferralReason;
    match reason {
        DeferralReason::RebootRequired => "Restart the computer",
        DeferralReason::ApprovalRequired => {
            "Approve Open Sesame in System Settings > General > Login Items"
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn every_deferral_has_a_distinct_user_action() {
    use sesame_storage_types::v1::outcome::DeferralReason;
    assert_eq!(
        user_action(DeferralReason::RebootRequired),
        "Restart the computer"
    );
    assert_eq!(
        user_action(DeferralReason::ApprovalRequired),
        "Approve Open Sesame in System Settings > General > Login Items"
    );
}

/// `sesame workspace storage`: an operation's status, the recovery of one
/// paused for authorization, or the verification of what one left. Status
/// and verification ask no authorization, so the user is never asked.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn storage_operation(
    governance: &Governance,
    layout: &Layout,
    cmd: WorkspaceStorageCmd,
) -> anyhow::Result<()> {
    use sesame_storage_types::v1::operation::OperationState;
    use sesame_storage_types::v1::plan::{AuthorizationRequirement, InterruptionRequirement};
    use sesame_types::v1::AuthorizationInteraction;

    let client = |interaction| crate::v1::storage::installed(governance, layout, interaction);
    match cmd {
        WorkspaceStorageCmd::Status { operation } => {
            let reply = client(AuthorizationInteraction::Refused)
                .status(operation)
                .await
                .with_context(|| format!("reading workspace storage operation {operation}"))?;
            let status = &reply.status;
            println!("Operation:    {operation}");
            println!("State:        {}", operation_state(&status.state));
            if status.pending_interruption != InterruptionRequirement::None {
                println!("Interruption: {}", status.pending_interruption);
            }
            if let OperationState::PendingAuthorization { .. } = status.state {
                let class = match status.authorization {
                    AuthorizationRequirement::None => "none",
                    AuthorizationRequirement::Administrative => "administrative",
                    AuthorizationRequirement::Destructive => "destructive",
                };
                println!("Waits for:    {class} authorization");
                println!("Resume with:  sesame workspace storage recover {operation}");
            }
            Ok(())
        }
        WorkspaceStorageCmd::Recover { operation, ask } => {
            let recovered = client(ask.interaction())
                .authorize_recovery(operation)
                .await
                .with_context(|| format!("recovering workspace storage operation {operation}"))?;
            report_outcome(&recovered.outcome);
            Ok(())
        }
        WorkspaceStorageCmd::Verify { operation } => {
            let verified = client(AuthorizationInteraction::Refused)
                .verify(operation)
                .await
                .with_context(|| format!("verifying workspace storage operation {operation}"))?;
            let state = &verified.state;
            println!("Operation:      {operation}");
            println!(
                "Postconditions: {}",
                if verified.postconditions_met {
                    "met"
                } else {
                    "not met"
                }
            );
            println!("Availability:   {:?}", state.availability);
            println!("Identity:       {}", storage_identity(&state.identity));
            println!("Mount:          {:?}", state.mount);
            println!("Encryption:     {:?}", state.encryption);
            println!("Ownership:      {}", ownership(state.ownership));
            println!("Boot:           {:?}", state.boot);
            println!("Health:         {:?}", state.health);
            if verified.interruption != InterruptionRequirement::None {
                println!("Interruption:   {}", verified.interruption);
            }
            for diagnostic in &state.diagnostics {
                eprintln!(
                    "{}",
                    StorageNotice(diagnostic, state.mount.inspected_path())
                );
            }
            anyhow::ensure!(
                verified.postconditions_met,
                "the storage operation {operation} left does not meet its postconditions"
            );
            Ok(())
        }
    }
}

/// An operation state as `sesame workspace storage status` prints it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn operation_state(state: &sesame_storage_types::v1::operation::OperationState) -> String {
    use sesame_storage_types::v1::operation::{OperationFailure, OperationState};
    let describe = |reason: &OperationFailure| match reason {
        OperationFailure::PlanConsumption => "plan consumption failed",
        OperationFailure::Verification => "final verification failed",
        OperationFailure::PostconditionsUnmet => "final postconditions were not met",
        OperationFailure::ManualIntervention => "manual intervention required",
        OperationFailure::Application => "action failed with unchanged preconditions",
        OperationFailure::FreshAuthorization => "fresh authorization required",
        OperationFailure::Indeterminate => "action outcome unknown",
        OperationFailure::Inspection => "condition inspection failed",
        OperationFailure::PreconditionChanged => "action precondition changed",
    };
    match state {
        OperationState::Established => "established (its actions are running)".to_owned(),
        OperationState::PendingAuthorization { action_id } => {
            format!("paused before {action_id}, waiting for authorization")
        }
        OperationState::Recovering { action_id } => format!("recovering ({action_id})"),
        OperationState::RecoveryRequired { reason } => {
            format!("recovery required: {}", describe(reason))
        }
        OperationState::Completed => "completed".to_owned(),
        OperationState::Failed { reason } => format!("failed: {}", describe(reason)),
    }
}

/// No storage helper serves this platform, so it holds no operation.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
async fn storage_operation(
    _governance: &Governance,
    _layout: &Layout,
    _cmd: WorkspaceStorageCmd,
) -> anyhow::Result<()> {
    anyhow::bail!(
        "workspace storage operations are the storage helper's, which this platform does not have"
    )
}

/// No storage helper serves this platform: the canonical root is the
/// helper's, so it is refused and any other root is created as the user.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
async fn establish_canonical_root(
    _governance: &Governance,
    _layout: &Layout,
    _user: &sesame_workspace_types::v1::WorkspaceUser,
    _interaction: sesame_types::v1::AuthorizationInteraction,
) -> anyhow::Result<bool> {
    anyhow::bail!(
        "the canonical workspace root {} is established by the storage helper, which this \
         platform does not have; pass --root with a directory you can create",
        sesame_types::v1::CANONICAL_WORKSPACE_MOUNT
    )
}

// ---------------------------------------------------------------------------
// clone
// ---------------------------------------------------------------------------

/// Whether org workspace setup runs for a clone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrgSetup {
    /// As the configured `workspace_auto` mode decides.
    Configured,
    /// In `always` mode (`--workspace-init`, `--workspace-update`).
    Always,
    /// Not at all (`--no-workspace`, which wins over the others).
    Skip,
}

impl OrgSetup {
    fn from_flags(no_workspace: bool, raise_to_always: bool) -> Self {
        match (no_workspace, raise_to_always) {
            (true, _) => Self::Skip,
            (false, true) => Self::Always,
            (false, false) => Self::Configured,
        }
    }
}

/// The org workspace options of `sesame workspace clone`.
#[derive(Debug, Clone, Copy)]
struct OrgFlags {
    setup: OrgSetup,
    /// `--force`: initialize around an existing directory.
    force: bool,
}

struct CloneRequest<'a> {
    url: &'a str,
    depth: Option<u32>,
    profile: Option<&'a TrustProfileName>,
    adopt: bool,
    org: OrgFlags,
    project: bool,
    filters: sesame_workspace::v1::forge::ListOptions,
}

/// What the org namespace directory holds before setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrgState {
    /// Nothing exists at the namespace directory.
    Absent,
    /// The namespace directory is a repository root (the workspace repository).
    Repository,
    /// The namespace directory exists and is not a repository root.
    Directory,
}

/// What org workspace setup does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrgAction {
    /// Nothing.
    Skip,
    /// Fast-forward the existing workspace repository.
    Update,
    /// Report when the workspace repository is behind its upstream.
    ReportDrift,
    /// Clone the workspace repository into the absent directory when the
    /// forge serves one. `required` (always mode) makes an unavailable
    /// workspace repository an error; auto mode logs it and continues.
    Clone { required: bool },
    /// Initialize the workspace repository around the existing directory;
    /// required, since only always mode with `--force` selects it.
    InitAround,
    /// The existing directory would be initialized but `--force` is
    /// missing: an error naming the command that would do it.
    RefuseInit,
    /// Report that the forge serves a workspace repository.
    Tip,
}

/// The one decision for org workspace setup, shared by single-repository
/// clones and `--project`.
///
/// `--workspace-init` and `--workspace-update` raise the configured
/// `workspace_auto` mode to `always`; `--no-workspace` disables setup.
/// An existing directory that is not a repository is initialized around
/// only with `--force`, because initialization checks out the workspace
/// repository's files into it.
fn org_action(state: OrgState, configured: WorkspaceAutoMode, flags: OrgFlags) -> OrgAction {
    let mode = match flags.setup {
        OrgSetup::Skip => return OrgAction::Skip,
        OrgSetup::Always => WorkspaceAutoMode::Always,
        OrgSetup::Configured => configured,
    };
    match (mode, state) {
        (WorkspaceAutoMode::Never, _) => OrgAction::Skip,
        (WorkspaceAutoMode::Always, OrgState::Repository) => OrgAction::Update,
        (WorkspaceAutoMode::Auto, OrgState::Repository) => OrgAction::ReportDrift,
        (WorkspaceAutoMode::Always, OrgState::Absent) => OrgAction::Clone { required: true },
        (WorkspaceAutoMode::Auto, OrgState::Absent) => OrgAction::Clone { required: false },
        (WorkspaceAutoMode::Always, OrgState::Directory) if flags.force => OrgAction::InitAround,
        (WorkspaceAutoMode::Always, OrgState::Directory) => OrgAction::RefuseInit,
        (WorkspaceAutoMode::Auto, OrgState::Directory) => OrgAction::Tip,
    }
}

/// Set up the org workspace repository of `host`/`namespace`.
///
/// The workspace repository is infrastructure, not a user-requested
/// clone: it is probed and cloned over HTTPS. In always mode (configured,
/// or via `--workspace-init`/`--workspace-update`) every setup failure
/// fails the clone, before the requested repository is cloned. In auto
/// mode a workspace repository the forge does not serve is logged and
/// skipped; local failures still fail the clone.
fn setup_org_workspace(
    layout: &WorkspaceLayout,
    config: &WorkspaceConfig,
    host: &GitHost,
    namespace: &NamespacePath,
    flags: OrgFlags,
    url: &str,
) -> anyhow::Result<()> {
    let org_dir = layout.checked_path(&WorkspaceCoordinate::from_remote_workspace_repository(
        host, namespace,
    ))?;
    let state = match std::fs::symlink_metadata(&org_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => OrgState::Absent,
        Err(e) => return Err(e.into()),
        Ok(_) if sesame_workspace::v1::git::git_marker(&org_dir)?.is_repository_root() => {
            OrgState::Repository
        }
        Ok(_) => OrgState::Directory,
    };
    let endpoint = RemoteEndpoint::https(RemoteIdentity::new(
        host.clone(),
        namespace.clone(),
        config.settings.workspace_repo.clone(),
    ));
    let ws_url = endpoint.to_url();

    let action = org_action(state, config.settings.workspace_auto, flags);
    let required = matches!(
        action,
        OrgAction::Clone { required: true } | OrgAction::InitAround
    );
    match action {
        OrgAction::Skip => {}
        OrgAction::Update => {
            eprintln!("Updating org workspace at {}...", org_dir.display());
            crate::v1::with_pipe_errors(|| sesame_workspace::v1::git::pull_ff_only(&org_dir))
                .with_context(|| format!("org workspace pull failed for {}", org_dir.display()))?;
            eprintln!("  Workspace updated.");
        }
        OrgAction::ReportDrift => report_drift(&org_dir, url).with_context(|| {
            format!(
                "cannot compare org workspace {} with its upstream",
                org_dir.display()
            )
        })?,
        OrgAction::Clone { .. } | OrgAction::InitAround => {
            match sesame_workspace::v1::git::probe_remote(&ws_url)? {
                RemoteProbe::Available => {
                    if state == OrgState::Directory {
                        eprintln!(
                            "Initializing workspace.git around existing {}...",
                            org_dir.display()
                        );
                    } else {
                        eprintln!("Setting up org workspace...");
                    }
                    let path = crate::v1::with_pipe_errors(|| {
                        sesame_workspace::v1::git::clone_workspace_git(
                            &endpoint,
                            &org_dir,
                            flags.force,
                        )
                    })
                    .with_context(|| format!("workspace.git setup failed for {ws_url}"))?;
                    eprintln!("  Workspace initialized: {}", path.display());
                }
                RemoteProbe::Unavailable { kind, message } if required => {
                    anyhow::bail!(
                        "workspace repository {ws_url} is unavailable: {message}{}",
                        auth_hint(kind)
                    );
                }
                RemoteProbe::Unavailable { message, .. } => {
                    tracing::info!(url = %ws_url, reason = %message, "no org workspace repository");
                }
            }
        }
        OrgAction::RefuseInit => anyhow::bail!(
            "initializing workspace.git would check its files out into the existing {}\n\
             Add --force to proceed: sesame workspace clone {url} --force",
            org_dir.display()
        ),
        OrgAction::Tip => match sesame_workspace::v1::git::probe_remote(&ws_url)? {
            RemoteProbe::Available => {
                eprintln!("Tip: workspace.git is available for this org.");
                eprintln!("  Initialize with: sesame workspace clone {url} --workspace-init");
                eprintln!("  Or directly: sesame workspace clone {ws_url}");
            }
            RemoteProbe::Unavailable { message, .. } => {
                tracing::info!(url = %ws_url, reason = %message, "no org workspace repository");
            }
        },
    }
    Ok(())
}

/// Print a note when the workspace repository differs from its upstream
/// as the remote advertises it now.
fn report_drift(org_dir: &Path, url: &str) -> anyhow::Result<()> {
    use sesame_workspace::v1::git::UpstreamDrift;
    match sesame_workspace::v1::git::upstream_drift(org_dir)? {
        UpstreamDrift::UpToDate { .. } => {}
        UpstreamDrift::Differs {
            branch,
            local,
            remote,
        } => {
            eprintln!(
                "Note: org workspace at {} is at {}, origin/{branch} is at {remote}",
                org_dir.display(),
                local.as_deref().unwrap_or("(unborn)"),
            );
            eprintln!("  Update with: sesame workspace clone {url} --workspace-update");
        }
        UpstreamDrift::BranchAbsentOnRemote { branch } => eprintln!(
            "Note: org workspace at {} is on {branch}, which origin does not have",
            org_dir.display()
        ),
        UpstreamDrift::Detached => eprintln!(
            "Note: org workspace at {} has a detached HEAD; not compared with origin",
            org_dir.display()
        ),
        UpstreamDrift::NoOrigin => eprintln!(
            "Note: org workspace at {} has no origin remote",
            org_dir.display()
        ),
    }
    Ok(())
}

/// Hint appended to a remote failure of `kind`.
fn auth_hint(kind: CloneFailureKind) -> &'static str {
    match kind {
        CloneFailureKind::Authentication => {
            " (authentication required: a private or absent repository, or credentials \
             missing or refused; configure a git credential helper)"
        }
        CloneFailureKind::Other => "",
    }
}

/// Hint appended to a clone failure, from its typed cause.
fn clone_failure_hint(e: &WorkspaceError) -> &'static str {
    match e {
        WorkspaceError::CloneFailed { kind, .. } => auth_hint(*kind),
        _ => "",
    }
}

fn clone(process_layout: &Layout, req: &CloneRequest<'_>) -> anyhow::Result<()> {
    let (config, layout) = load_layout(process_layout)?;
    let clone_input = sesame_workspace::v1::convention::parse_clone_input(
        req.url,
        &config.settings.default_server.to_string(),
        config.settings.transport,
        &config.settings.workspace_repo,
    )?;

    if req.project {
        // The URL identifies the server and org; a repository component
        // is ignored.
        let (host, namespace) = match &clone_input.target {
            RemoteTarget::Organization { host, namespace } => (host, namespace),
            RemoteTarget::Repository(endpoint) => {
                (endpoint.identity().host(), endpoint.identity().namespace())
            }
        };
        return clone_project(req, &config, &layout, host, namespace);
    }

    let RemoteTarget::Repository(endpoint) = &clone_input.target else {
        anyhow::bail!(
            "org-only URL requires --project to clone all repositories\n\
             usage: sesame workspace clone --project {}",
            req.url
        );
    };
    let target_path = layout.checked_path(&clone_input.coordinate)?;

    let result_path = match clone_input.coordinate.kind() {
        WorkspaceKind::Repository(_) => {
            // Org setup belongs to member clones; cloning the workspace
            // repository itself uses the requested endpoint below.
            setup_org_workspace(
                &layout,
                &config,
                endpoint.identity().host(),
                endpoint.identity().namespace(),
                req.org,
                req.url,
            )?;
            match sesame_workspace::v1::git::inspect_clone_target(
                &target_path,
                endpoint.identity(),
            )? {
                CloneTarget::SameRepository if req.adopt => {
                    eprintln!("Adopted existing repository");
                    target_path
                }
                CloneTarget::SameRepository => anyhow::bail!(
                    "{} already holds {}; --adopt false requires an absent target",
                    target_path.display(),
                    clone_input.display_url
                ),
                CloneTarget::Absent => crate::v1::with_pipe_errors(|| {
                    sesame_workspace::v1::git::clone_to(endpoint, &target_path, req.depth)
                })?,
            }
        }
        WorkspaceKind::WorkspaceRepository => {
            // An existing repository at the namespace directory must be
            // this workspace repository; any other existing directory is
            // initialized around by `clone_workspace_git`.
            if sesame_workspace::v1::git::git_marker(&target_path)?.is_repository_root() {
                sesame_workspace::v1::git::inspect_clone_target(&target_path, endpoint.identity())?;
            }
            let path = crate::v1::with_pipe_errors(|| {
                sesame_workspace::v1::git::clone_workspace_git(
                    endpoint,
                    &target_path,
                    req.org.force,
                )
            })?;
            eprintln!("Peer repos will be cloned as siblings inside this directory.");
            path
        }
        WorkspaceKind::Worktree { .. } | WorkspaceKind::Organization => {
            anyhow::bail!("org-only URL requires --project");
        }
    };
    println!("{}", result_path.display());

    if let Some(profile) = req.profile {
        write_link(process_layout, &result_path, profile)?;
        println!("Linked -> profile \"{profile}\"");
    }
    Ok(())
}

fn clone_project(
    req: &CloneRequest<'_>,
    config: &WorkspaceConfig,
    layout: &WorkspaceLayout,
    host: &GitHost,
    namespace: &NamespacePath,
) -> anyhow::Result<()> {
    let forge =
        sesame_workspace::v1::forge::forge_for_server(&host.as_str())?.ok_or_else(|| {
            anyhow::anyhow!("forge API not supported for server {host} (supported: github.com)")
        })?;
    forge.validate_options(&req.filters)?;
    setup_org_workspace(layout, config, host, namespace, req.org, req.url)?;

    let options = sesame_workspace::v1::project::ProjectCloneOptions {
        depth: req.depth,
        filters: req.filters.clone(),
        workspace_repo: config.settings.workspace_repo.clone(),
    };
    let mut cloned = 0usize;
    let mut existing = 0usize;
    let mut failed = 0usize;
    let report = |result: &sesame_workspace::v1::project::RepoResult| {
        use sesame_workspace::v1::project::RepoOutcome;
        match &result.outcome {
            RepoOutcome::Cloned(_) => {
                cloned += 1;
                eprintln!("  {} {}", "Cloned".green(), result.name);
            }
            RepoOutcome::Exists(_) => {
                existing += 1;
                eprintln!("  {} (exists)", result.name.dimmed());
            }
            RepoOutcome::Failed(e) => {
                failed += 1;
                eprintln!(
                    "  {} {}: {e}{}",
                    "Failed".red(),
                    result.name,
                    clone_failure_hint(e)
                );
            }
        }
    };
    let project = crate::v1::with_pipe_errors(|| {
        sesame_workspace::v1::project::clone_project(layout, host, namespace, &options, report)
    })?;
    eprintln!(
        "\nFound {} repositories in {host}/{namespace}, processed {} \
         (workspace repository excluded): {cloned} cloned, {existing} exist, {failed} failed",
        project.listed,
        project.results.len()
    );
    if failed > 0 {
        anyhow::bail!("{failed} repositories failed to clone");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

struct ListRequest<'a> {
    server: Option<&'a str>,
    org: Option<&'a str>,
    profile: Option<&'a TrustProfileName>,
    repo: Option<&'a str>,
    /// Whether linked worktrees are listed.
    worktrees: bool,
    dirty: bool,
    stale: Option<&'a str>,
    remotes: RemoteFilter,
    columns: Option<&'a str>,
    format: WorkspaceListFormat,
}

/// Which repositories a listing keeps by their remotes.
#[derive(Debug, Clone, Default)]
struct RemoteFilter {
    /// Lowercase text the name or a URL of some remote contains.
    containing: Option<String>,
    /// More than one remote.
    several: bool,
}

impl RemoteFilter {
    fn is_active(&self) -> bool {
        self.several || self.containing.is_some()
    }

    fn keeps(&self, remotes: &[sesame_workspace::v1::RemoteEntry]) -> bool {
        (!self.several || remotes.len() > 1)
            && self
                .containing
                .as_deref()
                .is_none_or(|text| remotes.iter().any(|remote| remote.matches(text)))
    }
}

/// The columns of a listing filtered by remotes, unless --columns states
/// others: what the filter selected is shown.
const REMOTE_COLUMNS: &[ColumnId] = &[
    ColumnId::Name,
    ColumnId::Branch,
    ColumnId::Commit,
    ColumnId::Remotes,
];

type Inspections = HashMap<PathBuf, InspectionResult>;

/// Apply the worktree, server, org, profile, and repository filters.
/// Filter values are matched against placement, so they are lowercased.
fn filter_workspaces(workspaces: &mut Vec<DiscoveredWorkspace>, req: &ListRequest<'_>) {
    if !req.worktrees {
        workspaces.retain(|w| !w.linked);
    }
    if let Some(server) = req.server {
        let needle = server.to_ascii_lowercase();
        workspaces.retain(|w| w.coordinate.host().to_string() == needle);
    }
    if let Some(org) = req.org {
        let needle = org.to_ascii_lowercase();
        workspaces.retain(|w| w.coordinate.namespace().root_segment() == needle);
    }
    if let Some(profile) = req.profile {
        workspaces.retain(|w| w.linked_profile.as_deref() == Some(profile.as_ref()));
    }
    if let Some(repo) = req.repo {
        let needle = repo.to_ascii_lowercase();
        workspaces.retain(|w| {
            w.coordinate
                .kind()
                .repository_dir()
                .is_some_and(|name| name.as_str().contains(&needle))
        });
    }
}

/// Apply the filters that need inspection: `--dirty` keeps repositories
/// with uncommitted changes, `--stale` those whose HEAD is older than the
/// threshold (seconds), `--remote` and `--multi-remote` those whose remotes
/// match. An uninspected repository matches none.
fn filter_inspected(
    workspaces: &mut Vec<DiscoveredWorkspace>,
    inspections: &Inspections,
    dirty: bool,
    stale_seconds: Option<u64>,
    remotes: &RemoteFilter,
) -> anyhow::Result<()> {
    if remotes.is_active() {
        workspaces.retain(|w| {
            inspections
                .get(&w.path)
                .and_then(|i| i.remotes.value())
                .is_some_and(|configured| remotes.keeps(configured))
        });
    }
    if dirty {
        workspaces.retain(|w| {
            inspections
                .get(&w.path)
                .and_then(|i| i.status.value().copied())
                .is_some_and(|s| s == sesame_workspace::v1::RepoStatus::Dirty)
        });
    }
    if let Some(threshold) = stale_seconds {
        let now = unix_now()?;
        workspaces.retain(|w| {
            inspections
                .get(&w.path)
                .and_then(|i| i.head_date.value().copied())
                .is_some_and(|epoch| age_secs(now, epoch) > threshold)
        });
    }
    Ok(())
}

/// Inspect every listed repository (members and workspace repositories).
fn inspect_all(
    workspaces: &[DiscoveredWorkspace],
    request: &sesame_workspace::v1::InspectionRequest,
) -> Inspections {
    let started = std::time::Instant::now();
    let jobs: Vec<sesame_workspace::v1::pool::InspectJob> = workspaces
        .iter()
        .enumerate()
        .map(|(index, ws)| sesame_workspace::v1::pool::InspectJob {
            path: ws.path.clone(),
            request: request.clone(),
            index,
            estimated_cost: sesame_workspace::v1::pool::estimate_cost(&ws.path),
        })
        .collect();
    let workers = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let progress = sesame_workspace::v1::progress::Progress::new();
    let results = crate::v1::with_pipe_errors(|| {
        sesame_workspace::v1::pool::run_inspections(
            jobs,
            workers,
            &cancel,
            |completed, total, name, elapsed_ms| {
                progress.update(completed, total, name, elapsed_ms);
            },
        )
    });
    progress.finish(results.len());

    let mut inspections = Inspections::new();
    let mut timings: Vec<(&Path, u64)> = Vec::with_capacity(results.len());
    for r in &results {
        let path = &workspaces[r.index].path;
        match &r.result {
            Ok(insp) => {
                inspections.insert(path.clone(), insp.clone());
            }
            Err(e) => tracing::warn!(
                path = %e.path.display(),
                error = %e.message,
                "repo inspection failed"
            ),
        }
        timings.push((path, r.elapsed_ms));
    }
    timings.sort_by_key(|t| std::cmp::Reverse(t.1));
    tracing::info!(
        repos = results.len(),
        total_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        workers,
        "workspace inspection complete"
    );
    for (path, ms) in timings.iter().take(15) {
        tracing::info!(ms, path = %path.display(), "slowest repo");
    }
    inspections
}

fn list(process_layout: &Layout, req: &ListRequest<'_>) -> anyhow::Result<()> {
    let stale_seconds = req
        .stale
        .map(sesame_workspace::v1::parse_stale_duration)
        .transpose()
        .map_err(anyhow::Error::msg)
        .context("invalid --stale")?;
    let active_columns = match req.columns {
        Some(spec) => listing::parse_columns(spec)
            .map_err(anyhow::Error::msg)
            .context("invalid --columns")?,
        None if req.remotes.is_active() => REMOTE_COLUMNS.to_vec(),
        None => listing::DEFAULT_COLUMNS.to_vec(),
    };

    let (config, layout) = load_layout(process_layout)?;
    let discovery = sesame_workspace::v1::discover::discover_workspaces(&layout, &config)?;
    let mut workspaces = discovery.workspaces;
    filter_workspaces(&mut workspaces, req);

    // What the columns and the filters read, and no more: a status or a size
    // walks every file of every repository. JSON has no default columns: it
    // reads every field until some are named.
    let request = match (req.format, req.columns) {
        (WorkspaceListFormat::Json, None) => sesame_workspace::v1::InspectionRequest::all(),
        (WorkspaceListFormat::Json, Some(_)) | (WorkspaceListFormat::Table, _) => {
            let mut request = listing::inspection_request(&active_columns);
            if req.dirty {
                request.insert(Field::Status);
            }
            if stale_seconds.is_some() {
                request.insert(Field::HeadDate);
            }
            if req.remotes.is_active() {
                request.insert(Field::Remotes);
            }
            request
        }
    };
    let inspections = if request.is_empty() {
        Inspections::new()
    } else {
        inspect_all(&workspaces, &request)
    };

    // Before the filters: a repository whose status or remotes could not be
    // read matches none of them, and would be left out without a word.
    let unread = UnreadFields::of(&workspaces, &inspections);
    filter_inspected(
        &mut workspaces,
        &inspections,
        req.dirty,
        stale_seconds,
        &req.remotes,
    )?;

    match req.format {
        WorkspaceListFormat::Table => {
            render_table(&workspaces, &inspections, &active_columns, unix_now()?);
            unread.warn();
            for issue in &discovery.issues {
                eprintln!("{} [{}] {}", "!".red(), issue.error.kind(), issue.error);
            }
            if !discovery.skipped.is_empty() {
                eprintln!(
                    "{} entries not followed (symlinks, unreadable content); \
                     --format json lists them",
                    discovery.skipped.len()
                );
            }
        }
        WorkspaceListFormat::Json => {
            use sesame_workspace::v1::listing::{
                IssueRecord, ListDocument, SkippedRecord, WorkspaceRecord,
            };
            let document = ListDocument {
                workspaces: workspaces
                    .iter()
                    .map(|ws| WorkspaceRecord::from_workspace(ws, inspections.get(&ws.path)))
                    .collect(),
                issues: discovery
                    .issues
                    .iter()
                    .map(IssueRecord::from_issue)
                    .collect(),
                skipped: discovery
                    .skipped
                    .iter()
                    .map(SkippedRecord::from_skipped)
                    .collect(),
            };
            println!("{}", serde_json::to_string_pretty(&document)?);
            unread.warn();
        }
    }

    if !discovery.issues.is_empty() {
        let hint = if discovery.issues.iter().any(|i| i.error.is_normalizable()) {
            "; run `sesame workspace normalize` to review renames"
        } else {
            ""
        };
        anyhow::bail!(
            "{} workspace entries are not where they belong{hint}",
            discovery.issues.len()
        );
    }
    Ok(())
}

/// The repositories whose status or remotes could not be read, by cause:
/// the table marks them `!` and the filters leave them out, and neither
/// says why.
#[derive(Debug, Default, PartialEq, Eq)]
struct UnreadFields {
    /// By missing content filter program (`git-lfs`), which many
    /// repositories share: the ones that need it.
    filters: std::collections::BTreeMap<String, Vec<PathBuf>>,
    /// Every other failure, one line each.
    others: Vec<String>,
}

impl UnreadFields {
    fn of(workspaces: &[DiscoveredWorkspace], inspections: &Inspections) -> Self {
        use sesame_workspace::v1::{FieldState, InspectionFailureKind};
        let mut unread = Self::default();
        for ws in workspaces {
            let Some(inspection) = inspections.get(&ws.path) else {
                continue;
            };
            let status = match &inspection.status {
                FieldState::Failed(failure) => Some(failure),
                _ => None,
            };
            let remotes = match &inspection.remotes {
                FieldState::Failed(failure) => Some(failure),
                _ => None,
            };
            for failure in status.into_iter().chain(remotes) {
                if failure.kind == InspectionFailureKind::FilterMissing {
                    unread
                        .filters
                        .entry(failure.message.clone())
                        .or_default()
                        .push(ws.path.clone());
                } else {
                    unread.others.push(format!(
                        "{}: {}: {}",
                        ws.path.display(),
                        failure.kind,
                        failure.message
                    ));
                }
            }
        }
        unread
    }

    fn warn(&self) {
        let warning = "warning".yellow().bold().to_string();
        for (filter, paths) in &self.filters {
            eprintln!("{warning}: {filter}; status not read for:");
            for path in paths {
                eprintln!("  {}", path.display());
            }
        }
        for other in &self.others {
            eprintln!("{warning}: {other}");
        }
    }
}

fn unix_now() -> anyhow::Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

/// Age in seconds of a Unix timestamp; pre-epoch timestamps count from the epoch.
fn age_secs(now: u64, epoch: i64) -> u64 {
    now.saturating_sub(u64::try_from(epoch).unwrap_or(0))
}

/// Render discovered workspaces as a table grouped by server and namespace.
///
/// A workspace repository is a row of its own namespace group, tagged
/// `(workspace)` in the group header.
fn render_table(
    workspaces: &[DiscoveredWorkspace],
    inspections: &Inspections,
    active_columns: &[ColumnId],
    now: u64,
) {
    if workspaces.is_empty() {
        println!("No workspaces found.");
        return;
    }

    let mut groups: std::collections::BTreeMap<(String, String), Vec<&DiscoveredWorkspace>> =
        std::collections::BTreeMap::new();
    for ws in workspaces {
        let key = (ws.coordinate.host().to_string(), ws.names_on_disk().0);
        groups.entry(key).or_default().push(ws);
    }

    let age_style = |text: String, epoch: Option<i64>| match epoch.map(|e| age_secs(now, e)) {
        Some(s) if s > 90 * 86400 => text.red().to_string(),
        Some(s) if s > 7 * 86400 => text.yellow().to_string(),
        Some(_) => text.green().to_string(),
        None => text.dimmed().to_string(),
    };

    let mut repo_count = 0usize;
    let mut worktree_count = 0usize;
    let mut workspace_count = 0usize;
    for ((srv, ns), entries) in &groups {
        let has_ws = entries
            .iter()
            .any(|e| *e.coordinate.kind() == WorkspaceKind::WorkspaceRepository);
        let ws_tag = if has_ws {
            format!(" {}", "(workspace)".dimmed())
        } else {
            String::new()
        };
        println!("{}{ws_tag}", format!("{srv}/{ns}").bold());

        for ws in entries {
            match ws.coordinate.kind() {
                _ if ws.linked => worktree_count += 1,
                WorkspaceKind::Repository(_) => repo_count += 1,
                WorkspaceKind::Worktree { .. } => worktree_count += 1,
                WorkspaceKind::WorkspaceRepository | WorkspaceKind::Organization => {
                    workspace_count += 1;
                }
            }
            let insp = inspections.get(&ws.path);
            let line = active_columns
                .iter()
                .map(|&col| {
                    let field = listing::extract_field(ws, insp, col, now);
                    let text = field.display().to_string();
                    let width = text.len();
                    let styled = match col {
                        ColumnId::Status if text == "clean" => text.green().to_string(),
                        ColumnId::Status if text == "dirty" => text.yellow().to_string(),
                        ColumnId::Commit => text.dimmed().to_string(),
                        ColumnId::LastCommit => {
                            age_style(text, insp.and_then(|i| i.head_date.value().copied()))
                        }
                        ColumnId::UpstreamDate => {
                            age_style(text, insp.and_then(|i| i.upstream_date.value().copied()))
                        }
                        ColumnId::Profile if !text.is_empty() => text.green().to_string(),
                        _ if text == "!" => text.red().to_string(),
                        _ if text == "-" => text.dimmed().to_string(),
                        _ => text,
                    };
                    let pad = col.column().min_width.saturating_sub(width);
                    format!("{styled}{:pad$}", "")
                })
                .collect::<Vec<_>>()
                .join(" ");
            println!("  {line}");
        }
    }

    let org_count = groups.len();
    let server_count = groups
        .keys()
        .map(|(s, _)| s.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    println!(
        "\n{}",
        format!(
            "{server_count} server{}, {org_count} org{}, {repo_count} repo{}, \
             {worktree_count} worktree{}, {workspace_count} workspace repo{}",
            plural(server_count),
            plural(org_count),
            plural(repo_count),
            plural(worktree_count),
            plural(workspace_count),
        )
        .dimmed(),
    );
}

// ---------------------------------------------------------------------------
// status, link, unlink, shell, config
// ---------------------------------------------------------------------------

fn status(process_layout: &Layout, path: Option<PathBuf>, verbose: bool) -> anyhow::Result<()> {
    let path = resolve_workspace_path(path)?;
    let (config, layout) = load_layout(process_layout)?;
    let parsed = sesame_workspace::v1::convention::parse_path(&layout.root, &path)?;

    // Use the single-open inspection API for all git metadata.
    let inspection = Some(
        crate::v1::with_pipe_errors(|| {
            sesame_workspace::v1::inspection::inspect(
                &path,
                &sesame_workspace::v1::InspectionRequest::all(),
            )
        })
        .with_context(|| format!("failed to inspect {}", path.display()))?,
    );
    let effective =
        sesame_workspace::v1::config::resolve_effective_config(&config, &layout, &path)?;
    let in_ws_git = sesame_workspace::v1::convention::is_inside_workspace_git(&path)?;

    println!("Workspace:  {}", path.display());
    if let Some(inspection) = &inspection {
        print_remotes(inspection);
    }
    if let Some(worktree) = &parsed.worktree {
        println!("Worktree:   {worktree}");
    }
    let branch_str = inspection
        .as_ref()
        .and_then(|i| i.branch.value().cloned())
        .unwrap_or_else(|| "unknown".into());
    println!("Branch:     {branch_str}");

    let head_short = inspection
        .as_ref()
        .and_then(|i| i.head_short.value().cloned())
        .unwrap_or_else(|| "(unborn)".into());
    let head_summary = inspection
        .as_ref()
        .and_then(|i| i.head_summary.value().cloned())
        .unwrap_or_default();
    let upstream_short = inspection
        .as_ref()
        .and_then(|i| i.upstream_short.value().cloned());

    print!("Commit:     {head_short}");
    if !head_summary.is_empty() {
        print!(" {head_summary}");
    }
    println!();
    if let Some(ref tracking) = upstream_short {
        if *tracking == head_short {
            println!("Tracking:   {tracking} (origin/{branch_str}, up to date)");
        } else {
            println!(
                "Tracking:   {tracking} (origin/{branch_str}, {})",
                "behind".yellow()
            );
        }
    }

    if let Some(inspection) = &inspection {
        print_status(inspection);
    }
    println!(
        "Profile:    {}",
        effective.profile.as_deref().unwrap_or("(none)")
    );
    println!(
        "Namespace:  {} ({})",
        parsed.namespace,
        if in_ws_git {
            "workspace.git"
        } else {
            "no workspace.git"
        }
    );

    if verbose {
        let repo_display = parsed.terminal.as_ref().map_or_else(
            || "(namespace root)".into(),
            |repository| match &parsed.worktree {
                Some(worktree) => format!("{} / {worktree}", repository.worktrees_dir_name()),
                None => repository.to_string(),
            },
        );
        println!(
            "Convention: {} / {} / {} / {} / {}",
            layout.root.display(),
            layout.user,
            parsed.host,
            parsed.namespace,
            repo_display,
        );
        if let Some(du) = inspection.as_ref().and_then(|i| i.disk_usage.value()) {
            println!(
                "Disk:       {} ({} in git)",
                sesame_workspace::v1::format_bytes(du.total_bytes),
                sesame_workspace::v1::format_bytes(du.git_bytes)
            );
        }
    }
    Ok(())
}

/// `origin`'s URL, and every remote when there are several.
fn print_remotes(inspection: &InspectionResult) {
    let origin = inspection.remote_url.value().map_or("unknown", |url| url);
    println!("Remote:     {origin}");
    if let Some(remotes) = inspection.remotes.value()
        && remotes.len() > 1
    {
        println!("Remotes:");
        for remote in remotes {
            println!("  {remote}");
        }
    }
}

/// Whether the working tree is clean, and on stderr why that is unknown.
fn print_status(inspection: &InspectionResult) {
    let status = match inspection.status.value() {
        Some(sesame_workspace::v1::RepoStatus::Clean) => "clean".green().to_string(),
        Some(sesame_workspace::v1::RepoStatus::Dirty) => "dirty".yellow().to_string(),
        None => "unknown".red().to_string(),
    };
    println!("Status:     {status}");
    if let sesame_workspace::v1::FieldState::Failed(failure) = &inspection.status {
        eprintln!(
            "{}: {}: {}",
            "warning".yellow().bold(),
            failure.kind,
            failure.message
        );
    }
}

// ---------------------------------------------------------------------------
// worktree
// ---------------------------------------------------------------------------

fn worktree(process_layout: &Layout, cmd: WorkspaceWorktreeCmd) -> anyhow::Result<()> {
    use sesame_workspace::v1::worktree::{self, Checkout, RemoveForce, WorktreeRepository};

    let (config, layout) = load_layout(process_layout)?;
    let repository = |argument: WorktreeRepositoryArg| -> anyhow::Result<WorktreeRepository> {
        Ok(match argument.repo {
            Some(repo) => WorktreeRepository::named(&layout, &config, &repo)?,
            None => WorktreeRepository::containing(&layout, &resolve_workspace_path(None)?)?,
        })
    };
    match cmd {
        WorkspaceWorktreeCmd::Add {
            branch,
            repository: argument,
            from,
            detach,
            fetch,
            name,
            profile,
        } => {
            let repository = repository(argument)?;
            if fetch {
                eprintln!("Fetching origin of {}...", repository.path().display());
                crate::v1::with_pipe_errors(|| {
                    sesame_workspace::v1::git::fetch_origin(repository.path())
                })?;
            }
            let checkout = if detach {
                Checkout::Detached { revision: &branch }
            } else {
                Checkout::Branch {
                    name: &branch,
                    from: from.as_deref(),
                }
            };
            let added = crate::v1::with_pipe_errors(|| {
                worktree::add(&layout, &repository, checkout, name)
            })?;
            eprintln!("{}", added_head(&added.head));
            println!("{}", added.path.display());
            if let Some(profile) = &profile {
                write_link(process_layout, &added.path, profile)?;
                eprintln!("Linked -> profile \"{profile}\"");
            }
        }
        WorkspaceWorktreeCmd::List {
            repository: argument,
            format,
        } => {
            let records = worktree::list(&layout, &repository(argument)?)?;
            match format {
                WorkspaceListFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&records)?);
                }
                WorkspaceListFormat::Table if records.is_empty() => println!("No worktrees."),
                WorkspaceListFormat::Table => {
                    for record in &records {
                        println!("{}", worktree_line(record));
                    }
                }
            }
        }
        WorkspaceWorktreeCmd::Remove {
            name,
            repository: argument,
            force,
        } => {
            let force = match force {
                0 => RemoveForce::Never,
                1 => RemoveForce::DiscardChanges,
                _ => RemoveForce::OverrideLock,
            };
            let repository = repository(argument)?;
            let removed = crate::v1::with_pipe_errors(|| {
                worktree::remove(&layout, &repository, &name, force)
            })?;
            println!("Removed {}", removed.display());
        }
    }
    Ok(())
}

/// What a worktree was added on, as a line of progress.
fn added_head(head: &sesame_workspace::v1::worktree::AddedHead) -> String {
    use sesame_workspace::v1::worktree::AddedHead;
    match head {
        AddedHead::ExistingBranch { name } => format!("Checked out branch {name}"),
        AddedHead::NewBranch {
            name,
            start,
            tracks: true,
        } => format!("Created branch {name}, tracking {start}"),
        AddedHead::NewBranch { name, start, .. } => format!("Created branch {name} at {start}"),
        AddedHead::Detached { commit } => format!("Checked out {commit}, on no branch"),
    }
}

/// One worktree as `sesame workspace worktree list` prints it: its name, or
/// its path when it is not in the repository's worktrees directory.
fn worktree_line(record: &sesame_workspace::v1::worktree::WorktreeRecord) -> String {
    let name = record
        .name
        .as_ref()
        .map_or_else(|| record.path.clone(), ToString::to_string);
    format!(
        "{name:<30} {:<7} {}{}{}",
        record.commit.as_deref().unwrap_or("-"),
        record.branch.as_deref().unwrap_or("(detached)"),
        if record.locked { " [locked]" } else { "" },
        if record.prunable {
            " [checkout missing]"
        } else {
            ""
        },
    )
}

fn link(layout: &Layout, profile: &TrustProfileName, path: Option<PathBuf>) -> anyhow::Result<()> {
    let path = resolve_workspace_path(path)?;
    write_link(layout, &path, profile)?;
    println!("Linked {} -> profile \"{profile}\"", path.display());
    Ok(())
}

fn unlink(layout: &Layout, path: Option<PathBuf>) -> anyhow::Result<()> {
    let path = resolve_workspace_path(path)?;
    let physical = sesame_workspace::v1::config::physical_path(&path)?;
    let removed = sesame_config::v1::edit::remove_workspace_link(layout, &physical)?;
    if removed {
        println!("Unlinked {}", path.display());
    } else {
        println!("No link found for {}", path.display());
    }
    Ok(())
}

/// The arguments of `sesame workspace shell`.
struct ShellRequest {
    profile: Option<ProfileSpecs>,
    inherited_profiles: Option<ProfileSpecs>,
    path: Option<PathBuf>,
    shell: Option<PathBuf>,
    prefix: Option<String>,
    command: Vec<String>,
}

/// The profiles of a workspace shell: `--profile`, else the workspace's
/// linked profile, else the enclosing session's `$SESAME_PROFILES`, else
/// the default profile.
fn shell_profiles(
    flag: Option<ProfileSpecs>,
    linked: Option<&str>,
    inherited: Option<ProfileSpecs>,
) -> anyhow::Result<ProfileSpecs> {
    if let Some(specs) = flag {
        return Ok(specs);
    }
    if let Some(linked) = linked {
        return ProfileSpecs::parse(linked)
            .with_context(|| format!("invalid linked profile '{linked}'"));
    }
    match inherited {
        Some(specs) => Ok(specs),
        None => ProfileSpecs::parse(sesame_types::v1::DEFAULT_PROFILE_NAME),
    }
}

/// The variables of a workspace's `.sesame.toml` files its shell is given,
/// and the names it is refused.
///
/// A `.sesame.toml` is a file of the workspace's repository, which its
/// user did not write, and the shell it names variables for holds the
/// profiles' secrets. A variable no secret may set
/// (`secret_env::is_protected_env_var`: the dynamic linker's, the shell's
/// startup, the search path, Open Sesame's own) is one the file may not
/// set either.
fn workspace_variables(
    env: &std::collections::BTreeMap<String, String>,
) -> (Vec<(&str, &str)>, Vec<&str>) {
    let (refused, set): (Vec<_>, Vec<_>) = env
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .partition(|(name, _)| sesame_types::v1::secret_env::is_protected_env_var(name));
    (set, refused.into_iter().map(|(name, _)| name).collect())
}

/// Run the workspace's shell, or `req.command`, with its profiles' secrets
/// in the environment. The session with the hub is left before the child
/// starts: the child holds nothing of it.
async fn run_shell(bus: &mut Bus, req: ShellRequest) -> anyhow::Result<ExitCode> {
    let process_layout = &bus.layout().clone();
    let path = resolve_workspace_path(req.path)?;
    let (config, layout) = load_layout(process_layout)?;
    let effective =
        sesame_workspace::v1::config::resolve_effective_config(&config, &layout, &path)?;

    let specs = shell_profiles(
        req.profile,
        effective.profile.as_deref(),
        req.inherited_profiles,
    )?;
    let secret_prefix = req.prefix.or(effective.secret_prefix);

    let (program, args, interactive) = match req.command.split_first() {
        None => {
            let shell = match req.shell {
                Some(shell) => shell,
                None => process_layout
                    .login_shell()
                    .ok_or_else(|| anyhow::anyhow!("$SHELL is not set; pass --shell <path>"))?
                    .to_path_buf(),
            };
            (shell.into_os_string(), &[][..], true)
        }
        Some((program, args)) => (program.into(), args, false),
    };

    let secrets =
        fetch_multi_profile_secrets(bus.joined().await?, &specs, secret_prefix.as_deref()).await?;
    bus.leave().await;

    let (set, refused) = workspace_variables(&effective.env);
    for name in refused {
        eprintln!(
            "{}: .sesame.toml sets protected variable '{name}', skipped",
            "warning".yellow().bold()
        );
    }
    let profiles = specs.to_string();
    let changes = set
        .into_iter()
        .map(|(key, value)| (std::ffi::OsStr::new(key), std::ffi::OsStr::new(value)))
        .chain([
            ("SESAME_PROFILES".as_ref(), profiles.as_ref()),
            ("SESAME_WORKSPACE".as_ref(), path.as_os_str()),
        ]);
    if interactive {
        println!(
            "Entering workspace shell (profiles: {specs}, {} secrets injected)",
            secrets.len()
        );
    }
    crate::v1::child::run_with_secrets(&program, args, Some(&path), changes, secrets).await
}

fn config_show(process_layout: &Layout, path: Option<PathBuf>) -> anyhow::Result<()> {
    let path = resolve_workspace_path(path)?;
    let (config, layout) = load_layout(process_layout)?;
    let effective =
        sesame_workspace::v1::config::resolve_effective_config(&config, &layout, &path)?;

    println!("Workspace:      {}", path.display());
    println!(
        "Profile:        {} (source: {})",
        effective.profile.as_deref().unwrap_or("(none)"),
        if effective.provenance.profile_source.is_empty() {
            "default"
        } else {
            effective.provenance.profile_source
        }
    );
    if let Some(ref prefix) = effective.secret_prefix {
        println!(
            "Secret prefix:  {prefix} (source: {})",
            effective.provenance.secret_prefix_source
        );
    }
    if !effective.env.is_empty() {
        println!("Environment:");
        for (k, v) in &effective.env {
            println!("  {k}={v}");
        }
    }
    if !effective.tags.is_empty() {
        println!("Tags:           {}", effective.tags.join(", "));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// normalize
// ---------------------------------------------------------------------------

fn normalize(process_layout: &Layout, apply: bool) -> anyhow::Result<()> {
    let (_, layout) = load_layout(process_layout)?;
    let report = sesame_workspace::v1::normalize::normalize(&layout, process_layout, apply)?;

    let verb = if apply { "Renamed" } else { "Would rename" };
    for r in &report.renames {
        println!("{verb} {} -> {}", r.from.display(), r.to.display());
    }
    let verb = if apply { "Rewrote" } else { "Would rewrite" };
    for w in &report.worktree_rewrites {
        println!(
            "{verb} {}: {} -> {}",
            w.file.display(),
            w.from.display(),
            w.to.display()
        );
    }
    for c in report
        .link_rewrites
        .iter()
        .chain(&report.launch_rewrites.writable)
    {
        println!(
            "{verb} {} {}: {} -> {}",
            c.file.display(),
            c.key,
            c.from,
            c.to
        );
    }
    for c in &report.launch_rewrites.read_only {
        eprintln!(
            "{} read-only {} {}: {} needs to become {}",
            "!".red(),
            c.file.display(),
            c.key,
            c.from,
            c.to
        );
    }
    for c in &report.collisions {
        eprintln!(
            "{} collision: {} (canonical name held by {})",
            "!".red(),
            c.path.display(),
            c.existing.display()
        );
    }
    for u in &report.unfixable {
        eprintln!("{} {}: {}", "!".red(), u.path.display(), u.reason);
    }
    if !report.skipped.is_empty() {
        eprintln!(
            "{} entries not followed (symlinks, unreadable content)",
            report.skipped.len()
        );
    }
    for failure in &report.failures {
        eprintln!("{} [{}] {failure}", "!".red(), failure.kind());
    }

    if !report.failures.is_empty() {
        anyhow::bail!(
            "normalization stopped with {} failures",
            report.failures.len()
        );
    }
    if !report.is_clean() {
        anyhow::bail!(
            "{} collisions, {} unfixable entries, and {} read-only config values \
             require manual resolution",
            report.collisions.len(),
            report.unfixable.len(),
            report.launch_rewrites.read_only.len()
        );
    }
    if !apply && !report.renames.is_empty() {
        println!(
            "\nRun with --apply to perform {} renames.",
            report.renames.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: OrgFlags = OrgFlags {
        setup: OrgSetup::Configured,
        force: false,
    };

    #[test]
    fn no_workspace_wins_over_raising_flags() {
        assert_eq!(OrgSetup::from_flags(true, true), OrgSetup::Skip);
        assert_eq!(OrgSetup::from_flags(false, true), OrgSetup::Always);
        assert_eq!(OrgSetup::from_flags(false, false), OrgSetup::Configured);
    }

    #[test]
    fn no_workspace_and_never_skip() {
        let flags = OrgFlags {
            setup: OrgSetup::Skip,
            ..NONE
        };
        for state in [OrgState::Absent, OrgState::Repository, OrgState::Directory] {
            assert_eq!(
                org_action(state, WorkspaceAutoMode::Always, flags),
                OrgAction::Skip
            );
            assert_eq!(
                org_action(state, WorkspaceAutoMode::Never, NONE),
                OrgAction::Skip
            );
        }
    }

    #[test]
    fn auto_mode_actions() {
        let mode = WorkspaceAutoMode::Auto;
        assert_eq!(
            org_action(OrgState::Absent, mode, NONE),
            OrgAction::Clone { required: false }
        );
        assert_eq!(
            org_action(OrgState::Repository, mode, NONE),
            OrgAction::ReportDrift
        );
        assert_eq!(org_action(OrgState::Directory, mode, NONE), OrgAction::Tip);
    }

    #[test]
    fn existing_directory_requires_force() {
        let init = OrgFlags {
            setup: OrgSetup::Always,
            ..NONE
        };
        assert_eq!(
            org_action(OrgState::Directory, WorkspaceAutoMode::Auto, init),
            OrgAction::RefuseInit
        );
        assert_eq!(
            org_action(
                OrgState::Directory,
                WorkspaceAutoMode::Auto,
                OrgFlags {
                    force: true,
                    ..init
                }
            ),
            OrgAction::InitAround
        );
        assert_eq!(
            org_action(OrgState::Directory, WorkspaceAutoMode::Always, NONE),
            OrgAction::RefuseInit
        );
    }

    #[test]
    fn explicit_setup_is_required() {
        let init = OrgFlags {
            setup: OrgSetup::Always,
            ..NONE
        };
        assert_eq!(
            org_action(OrgState::Absent, WorkspaceAutoMode::Auto, init),
            OrgAction::Clone { required: true }
        );
        assert_eq!(
            org_action(OrgState::Absent, WorkspaceAutoMode::Always, NONE),
            OrgAction::Clone { required: true }
        );
    }

    #[test]
    fn update_flag_updates_existing_repository() {
        let update = OrgFlags {
            setup: OrgSetup::Always,
            ..NONE
        };
        assert_eq!(
            org_action(OrgState::Repository, WorkspaceAutoMode::Auto, update),
            OrgAction::Update
        );
    }

    #[test]
    fn authentication_failure_hint_is_typed() {
        let auth = WorkspaceError::CloneFailed {
            kind: CloneFailureKind::Authentication,
            message: "x".into(),
        };
        let other = WorkspaceError::CloneFailed {
            kind: CloneFailureKind::Other,
            message: "401 auth".into(),
        };
        assert_eq!(
            clone_failure_hint(&auth),
            " (authentication required: a private or absent repository, or credentials \
             missing or refused; configure a git credential helper)"
        );
        assert_eq!(clone_failure_hint(&other), "");
        assert_eq!(
            clone_failure_hint(&WorkspaceError::GitError("403 auth".into())),
            ""
        );
    }

    #[test]
    fn shell_profiles_precedence() {
        let specs = |s: &str| ProfileSpecs::parse(s).unwrap();
        assert_eq!(
            shell_profiles(Some(specs("flag")), Some("linked"), Some(specs("env"))).unwrap(),
            specs("flag")
        );
        assert_eq!(
            shell_profiles(None, Some("linked"), Some(specs("env"))).unwrap(),
            specs("linked")
        );
        assert_eq!(
            shell_profiles(None, None, Some(specs("env"))).unwrap(),
            specs("env")
        );
        assert_eq!(
            shell_profiles(None, None, None).unwrap(),
            specs(sesame_types::v1::DEFAULT_PROFILE_NAME)
        );
        assert!(shell_profiles(None, Some("../bad"), None).is_err());
    }

    /// A repository's `.sesame.toml` sets its own variables and none that
    /// would direct the shell that holds the secrets: the dynamic linker's,
    /// the shell's startup, the search path, or Open Sesame's own.
    #[test]
    fn a_workspace_file_sets_no_variable_a_secret_may_not() {
        let env: std::collections::BTreeMap<String, String> = [
            ("RUST_LOG", "debug"),
            ("LD_PRELOAD", "./evil.so"),
            ("BASH_ENV", "./run"),
            ("PATH", "."),
            ("SESAME_PROFILES", "work"),
            ("sesame_workspace", "/elsewhere"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
        let (set, refused) = workspace_variables(&env);
        assert_eq!(set, [("RUST_LOG", "debug")]);
        assert_eq!(
            refused,
            [
                "BASH_ENV",
                "LD_PRELOAD",
                "PATH",
                "SESAME_PROFILES",
                "sesame_workspace"
            ]
        );
    }

    #[test]
    fn remote_filters_read_every_remote() {
        let remote = |name: &str, url: &str| sesame_workspace::v1::RemoteEntry {
            name: name.into(),
            url: Some(url.into()),
            push_url: None,
        };
        let origin = remote("origin", "https://github.com/Org/app");
        let fork = remote("fork", "https://github.com/Alice/app");
        let filter = |containing: Option<&str>, several| RemoteFilter {
            containing: containing.map(Into::into),
            several,
        };
        let both = [origin.clone(), fork];
        let one = [origin];
        assert!(!filter(None, false).is_active());
        assert!(filter(Some("github.com/alice/"), false).keeps(&both));
        assert!(!filter(Some("github.com/alice/"), false).keeps(&one));
        assert!(filter(None, true).keeps(&both));
        assert!(!filter(None, true).keeps(&one));
        assert!(!filter(Some("absent"), true).keeps(&both));
    }

    #[test]
    fn age_of_pre_epoch_timestamp_counts_from_epoch() {
        assert_eq!(age_secs(100, -5), 100);
        assert_eq!(age_secs(100, 40), 60);
        assert_eq!(age_secs(10, 40), 0);
    }
}
