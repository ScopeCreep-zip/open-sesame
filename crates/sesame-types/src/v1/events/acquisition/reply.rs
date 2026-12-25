//! Reply projections keep the frame available until every field succeeds.

use super::{Field, TryReserveError};
use crate::v1::{
    AppStanding, AuditReceipt, AuthCombineMode, AuthPolicy, ConfigApplication,
    ConfigConsumerStatus, ConfigStatus, Connections, Daemon, DaemonEnforcement, DaemonUptime,
    DefaultApp, EnforcementReport, EntryAction, ForgetResult, HelperReport, HintEntry,
    InputLayerInfo, LaunchApp, LaunchDenial, LaunchFailure, LaunchFault, LaunchOutcome,
    LaunchResult, LaunchUnconfirmed, LaunchedProcess, ProfileFailure, ProfileSummary,
    ReceiptResult, ResolvedApps, SecretDenialReason, SessionMeasured, TransitionExecution,
    TransitionFailure, TransitionResult, TransitionStatus, UnlockRejectedReason, UsageEntry,
    UsageResult, VaultInventory, VaultsObserved, Window,
};

inline!(
    ConfigStatus,
    crate::v1::ApplicationFailure,
    crate::v1::RestartField,
    Daemon,
    DaemonUptime,
    ForgetResult,
    SessionMeasured,
    crate::v1::EnrollmentFailure,
    crate::v1::ErrorClass,
    crate::v1::ExecError,
    crate::v1::FactorFailure,
    crate::v1::FileUriError,
    crate::v1::KeyringFailure,
    crate::v1::ManagerFailure,
    crate::v1::NameMatch,
    crate::v1::ReportFailure,
    crate::v1::StopFailure,
    u64
);

retained!(AuthCombineMode, TransitionExecution, TransitionStatus);

record!(
    AppStanding { app_id },
    AuthPolicy { required },
    Connections { sessions },
    ConfigConsumerStatus {
        observation,
        application
    },
    DefaultApp {
        entry_id,
        window_app_ids
    },
    EnforcementReport { enforcement },
    HintEntry { keys, app, title },
    InputLayerInfo { name },
    LaunchResult {
        entry_id,
        name,
        generic_name,
        comment,
        icon,
        actions,
        window_app_ids,
        name_matches
    },
    LaunchedProcess { unit, uris },
    ProfileSummary { name },
    TransitionExecution { intent },
    UsageEntry { entry_id },
    Window { app_id, title },
);

macro_rules! complete {
    ($($record:ident { $($field:ident),+ }),+ $(,)?) => {$(
        impl Field for $record {
            fn retain(&self) -> Result<Self, TryReserveError> {
                Ok(Self { $($field: Field::retain(&self.$field)?),+ })
            }
        }
    )+};
}

complete!(
    DaemonEnforcement {
        confinement,
        process
    },
    EntryAction { id, name },
    LaunchApp {
        name,
        entry_id,
        window_app_ids
    },
    ResolvedApps { roles, launches },
);

macro_rules! choices {
    ($($name:ident { $($variant:ident $(($value:ident))? $({ $($field:ident),+ })?),+ $(,)? }),+ $(,)?) => {$(
        impl Field for $name {
            fn retain(&self) -> Result<Self, TryReserveError> {
                Ok(match self {
                    $(Self::$variant $(($value))? $({ $($field),+ })? =>
                        Self::$variant $((Field::retain($value)?))? $({
                            $($field: Field::retain($field)?),+
                        })?,)+
                })
            }
        }
    )+};
}

choices!(
    AuthCombineMode { Any, All, Policy(policy) },
    ConfigApplication {
        Pending, Applying { revision, attempt }, Applied { revision },
        Rejected { revision, reason }, RestartRequired { revision, fields }
    },
    LaunchDenial {
        VaultsLocked { locked_profiles }, SecretNotFound { missing_count }, RateLimited,
        ProfileNotFound { profile }, LaunchProfileNotFound { profile, launch_profile },
        EntryNotFound, EntryAmbiguous { candidates }, ProtectedVariable { variable },
        NotShownIn { desktops }, TryExecMissing { program }, ActionNotFound { action },
        ExecInvalid { reason, terminal }, UriInvalid { uri, reason }, ProgramNotFound { program },
        ProgramNotExecutable { path }, TerminalUnavailable, ServiceManagerUnavailable { reason }
    },
    LaunchFailure { Denied(denial), Failed(reason), Unconfirmed(reason) },
    LaunchFault {
        AtCapacity, Configuration, Deadline, Storage, SpecTooLarge, SpecInvalid, SpecVersion,
        SpecRead, MissingProgram, Environment, ExecutionTable, Execution { path }, ReportSocket,
        ReportTooLarge, NotSent, Refused, SecretRead, SecretEncoding, Activation, WorkingDirectory,
        WrapperStop { unit, reason, application }
    },
    HelperReport {
        Storage, SpecTooLarge, SpecInvalid, SpecVersion, SpecRead, MissingProgram, Environment,
        ExecutionTable, Execution { path }, ReportTooLarge, ProgramNotFound { program },
        ProgramNotExecutable { path }
    },
    LaunchUnconfirmed {
        Unanswered, UnexpectedReply, Activation, ActivationTimeout,
        Stopped { unit, reason }, StopUnknown { unit, reason, stop }
    },
    LaunchOutcome {
        Launched { processes }, PartiallyLaunched { processes, failure },
        Activated { bus_name }, NotLaunched(failure)
    },
    ProfileFailure { Rejected, Uncertain(reason), Storage, Refused(failure) },
    ReceiptResult { Found { receipt }, Refused { failure } },
    SecretDenialReason {
        Locked, ProfileNotActive, AccessDenied, RateLimited, NotFound,
        VaultError(reason), PolicyUnavailable(reason)
    },
    TransitionFailure { Conflict, Unauthorized, InvalidIntent, PersistenceUnavailable },
    TransitionResult { Reported(status), Refused(failure), Uncertain(reason) },
    TransitionStatus { Unknown, Interrupted { intent, executor }, Executed(execution) },
    UnlockRejectedReason { AlreadyUnlocked },
    UsageResult { Entries(rows), InvalidProfile, Unavailable },
);

impl TryFrom<&LaunchFailure> for HelperReport {
    type Error = crate::v1::ReportFailure;

    fn try_from(wire: &LaunchFailure) -> Result<Self, Self::Error> {
        use crate::v1::ReportFailure;
        let text = |value: &String| value.retain().map_err(|_| ReportFailure::Storage);
        Ok(match wire {
            LaunchFailure::Denied(LaunchDenial::ProgramNotFound { program }) => {
                Self::ProgramNotFound {
                    program: text(program)?,
                }
            }
            LaunchFailure::Denied(LaunchDenial::ProgramNotExecutable { path }) => {
                Self::ProgramNotExecutable { path: text(path)? }
            }
            LaunchFailure::Failed(fault) => match fault {
                LaunchFault::Storage => Self::Storage,
                LaunchFault::SpecTooLarge => Self::SpecTooLarge,
                LaunchFault::SpecInvalid => Self::SpecInvalid,
                LaunchFault::SpecVersion => Self::SpecVersion,
                LaunchFault::SpecRead => Self::SpecRead,
                LaunchFault::MissingProgram => Self::MissingProgram,
                LaunchFault::Environment => Self::Environment,
                LaunchFault::ExecutionTable => Self::ExecutionTable,
                LaunchFault::Execution { path } => Self::Execution { path: text(path)? },
                LaunchFault::ReportTooLarge => Self::ReportTooLarge,
                LaunchFault::AtCapacity
                | LaunchFault::Configuration
                | LaunchFault::Deadline
                | LaunchFault::ReportSocket
                | LaunchFault::NotSent
                | LaunchFault::Refused
                | LaunchFault::SecretRead
                | LaunchFault::SecretEncoding
                | LaunchFault::Activation
                | LaunchFault::WorkingDirectory
                | LaunchFault::WrapperStop { .. } => {
                    return Err(ReportFailure::Malformed);
                }
            },
            LaunchFailure::Denied(_) | LaunchFailure::Unconfirmed(_) => {
                return Err(ReportFailure::Malformed);
            }
        })
    }
}

impl Field for AuditReceipt {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Self::try_from(self)
    }
}

#[test]
fn session_reservation_refusal_preserves_the_complete_report() {
    use crate::v1::{AuditConnections, CustodyHolder, REFUSE_VECTOR};
    let source = Connections {
        sessions: vec![SessionMeasured {
            daemon: Daemon::Secrets,
            age_ms: 8,
            admissions: 2,
        }],
        user_sessions: 1,
        audit: Some(AuditConnections {
            holder: CustodyHolder::Account,
            custody: None,
            witness: None,
        }),
    };
    let bytes = crate::v1::exact::encode(&source).unwrap();
    REFUSE_VECTOR.set(true);
    assert!(source.retain().is_err());
    assert_eq!(crate::v1::exact::encode(&source).unwrap(), bytes);
    let retained = source.retain().unwrap();
    assert_ne!(source.sessions.as_ptr(), retained.sessions.as_ptr());
    assert_eq!(source, retained);
}

impl Field for VaultInventory {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Self::try_from(self)
    }
}

impl TryFrom<&VaultInventory> for VaultInventory {
    type Error = TryReserveError;

    fn try_from(source: &VaultInventory) -> Result<Self, Self::Error> {
        Ok(match source {
            Self::Unavailable(reason) => Self::Unavailable(*reason),
            Self::Known(states) => Self::Known(states.retain()?),
        })
    }
}

#[test]
fn refused_inventory_preserves_the_admitted_names_and_flags() {
    use crate::v1::{REFUSE_VECTOR, exact};
    let bytes = b"\x00\x02\x01z\x00\x01a\x01";
    let source = exact::decode::<VaultInventory>(bytes).unwrap();
    REFUSE_VECTOR.set(true);
    assert!(source.retain().is_err());
    assert_eq!(source, exact::decode::<VaultInventory>(bytes).unwrap());
    let VaultInventory::Known(copy) = source.retain().unwrap() else {
        panic!("expected retained inventory")
    };
    let VaultInventory::Known(original) = &source else {
        panic!("expected inventory")
    };
    for ((name, _), (retained, _)) in original.iter().zip(copy.iter()) {
        assert_ne!(name.as_ptr(), retained.as_ptr());
    }
    drop(source);
    assert!(
        copy.iter()
            .map(|(name, flag)| (name.as_ref(), *flag))
            .eq([("a", true), ("z", false)])
    );
}

impl Field for VaultsObserved {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Ok(match self {
            Self::Unknown { reason } => Self::Unknown { reason: *reason },
            Self::Observed {
                observed_ms_ago,
                active_profiles,
                lock_state,
                unrenewed,
            } => Self::Observed {
                observed_ms_ago: *observed_ms_ago,
                active_profiles: Field::retain(active_profiles)?,
                lock_state: lock_state.retain()?,
                unrenewed: *unrenewed,
            },
        })
    }
}
