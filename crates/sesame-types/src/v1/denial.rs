use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};

use super::exact::identifier::{BusName, Identifier, ServiceUnit, Text, Variable};
use super::profile::TrustProfileName;

pub use sesame_product_identity::v1::MAX_UNIT_NAME_LENGTH;

/// Why an unlock request was rejected.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum UnlockRejectedReason {
    /// System is already unlocked. Distinct from wrong password.
    #[cbor(n = 0)]
    AlreadyUnlocked,
}

/// Why a secret operation was denied (typed denial, replaces ambiguous empty responses).
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SecretDenialReason {
    #[cbor(n = 0)]
    Locked,
    #[cbor(n = 1)]
    ProfileNotActive,
    #[cbor(n = 2)]
    AccessDenied,
    #[cbor(n = 3)]
    RateLimited,
    #[cbor(n = 4)]
    NotFound,
    #[cbor(n = 5)]
    VaultError(super::ErrorClass),
    /// No accepted, applicable authorization policy is available at admission.
    #[cbor(n = 6)]
    PolicyUnavailable(super::ErrorClass),
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    thiserror::Error,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum ExecError {
    #[error("the entry has no Exec")]
    #[cbor(n = 0)]
    Missing,
    #[error("the entry's file path is not UTF-8")]
    #[cbor(n = 1)]
    PathEncoding,
    #[error("the command is empty")]
    #[cbor(n = 2)]
    Empty,
    #[error("the command starts with a variable assignment")]
    #[cbor(n = 3)]
    Assignment,
    #[error("an argument holds a NUL character")]
    #[cbor(n = 4)]
    Nul,
    #[error("an unmatched double quote")]
    #[cbor(n = 5)]
    UnmatchedQuote,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    thiserror::Error,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum ManagerFailure {
    #[error("no session bus")]
    #[cbor(n = 0)]
    NoSession,
    #[error("no process information filesystem")]
    #[cbor(n = 1)]
    NoProcessInfo,
    #[error("user service manager connection failed")]
    #[cbor(n = 2)]
    Connection,
}

/// Why a launch was denied. Machine-readable so the WM can take action
/// (e.g. prompt for vault unlock when `VaultsLocked`).
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum LaunchDenial {
    /// One or more required vaults are locked. The WM can offer inline unlock.
    #[cbor(n = 0)]
    VaultsLocked {
        #[cbor(n = 0)]
        locked_profiles: Vec<TrustProfileName>,
    },
    /// Required secrets were not found (configuration error, not lock state).
    /// Count is opaque to avoid revealing which secrets exist.
    #[cbor(n = 1)]
    SecretNotFound {
        #[cbor(n = 0)]
        missing_count: u32,
    },
    /// Rate limiting on secret access.
    #[cbor(n = 2)]
    RateLimited,
    /// A trust profile referenced by a tag does not exist in config.
    #[cbor(n = 3)]
    ProfileNotFound {
        #[cbor(n = 0)]
        profile: TrustProfileName,
    },
    /// A launch profile referenced by a tag does not exist.
    #[cbor(n = 4)]
    LaunchProfileNotFound {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        launch_profile: Identifier,
    },
    /// Desktop entry not found in the launcher cache.
    #[cbor(n = 5)]
    EntryNotFound,
    /// The requested id matches no entry exactly and more than one entry
    /// loosely (case-insensitive id or last dot-separated segment).
    /// `candidates` lists the matching entry ids, sorted.
    #[cbor(n = 6)]
    EntryAmbiguous {
        #[cbor(n = 0)]
        candidates: Vec<Identifier>,
    },
    /// A launch profile secret maps to an environment variable no secret
    /// may set (`secret_env::is_protected_env_var`).
    #[cbor(n = 7)]
    ProtectedVariable {
        #[cbor(n = 0)]
        variable: Variable,
    },
    /// The entry's `OnlyShowIn`/`NotShowIn` excludes every desktop of
    /// `$XDG_CURRENT_DESKTOP` (`desktops`, in order).
    #[cbor(n = 8)]
    NotShownIn {
        #[cbor(n = 0)]
        desktops: Vec<Identifier>,
    },
    /// The entry's `TryExec` program is not installed.
    #[cbor(n = 9)]
    TryExecMissing {
        #[cbor(n = 0)]
        program: Text,
    },
    /// The entry names no desktop action `action`.
    #[cbor(n = 10)]
    ActionNotFound {
        #[cbor(n = 0)]
        action: Identifier,
    },
    /// The entry's `Exec` (or the action's) is not a valid command line.
    #[cbor(n = 11)]
    ExecInvalid {
        #[cbor(n = 0)]
        reason: ExecError,
        /// The terminal's entry, when it is the terminal's command line.
        #[cbor(n = 1)]
        terminal: Option<Identifier>,
    },
    /// A file to open is a `file:` URI that names no local path
    /// (`file_uri_to_path`); `reason` says why.
    #[cbor(n = 12)]
    UriInvalid {
        #[cbor(n = 0)]
        uri: Text,
        #[cbor(n = 1)]
        reason: super::FileUriError,
    },
    /// The program a command line runs is not in the executable search
    /// path (or, named by a path, does not exist).
    #[cbor(n = 13)]
    ProgramNotFound {
        #[cbor(n = 0)]
        program: Text,
    },
    /// The program a command line runs exists at `path` without
    /// permission to execute it.
    #[cbor(n = 14)]
    ProgramNotExecutable {
        #[cbor(n = 0)]
        path: Text,
    },
    /// The entry runs in a terminal (`Terminal=true`) and no terminal
    /// is installed.
    #[cbor(n = 15)]
    TerminalUnavailable,
    /// No user service manager starts applications in this session;
    /// `reason` says why (no session bus, or a manager refusing or
    /// predating transient application services).
    #[cbor(n = 16)]
    ServiceManagerUnavailable {
        #[cbor(n = 0)]
        reason: ManagerFailure,
    },
}

/// `items` with `separator` between them.
fn joined(
    f: &mut std::fmt::Formatter<'_>,
    items: impl IntoIterator<Item = impl std::fmt::Display>,
    separator: &str,
) -> std::fmt::Result {
    for (index, item) in items.into_iter().enumerate() {
        if index > 0 {
            f.write_str(separator)?;
        }
        write!(f, "{item}")?;
    }
    Ok(())
}

impl std::fmt::Display for LaunchDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VaultsLocked { locked_profiles } if locked_profiles.is_empty() => {
                f.write_str("vault locked")
            }
            Self::VaultsLocked { locked_profiles } => {
                f.write_str("vault locked: ")?;
                joined(f, locked_profiles, ", ")
            }
            Self::SecretNotFound { missing_count } => {
                write!(f, "{missing_count} required secret(s) not found")
            }
            Self::RateLimited => f.write_str("secret access rate limited"),
            Self::ProfileNotFound { profile } => write!(f, "profile '{profile}' not found"),
            Self::LaunchProfileNotFound {
                profile,
                launch_profile,
            } => write!(
                f,
                "launch profile '{launch_profile}' not found in '{profile}'"
            ),
            Self::EntryNotFound => f.write_str("application not found"),
            Self::EntryAmbiguous { candidates } => {
                f.write_str("ambiguous application: ")?;
                joined(f, candidates, ", ")
            }
            Self::ProtectedVariable { variable } => {
                write!(f, "a secret maps to protected variable {variable}")
            }
            Self::NotShownIn { desktops } => {
                f.write_str("application is not shown in this desktop (")?;
                joined(f, desktops, ":")?;
                f.write_str(")")
            }
            Self::TryExecMissing { program } => {
                write!(f, "application is not installed: {program} not found")
            }
            Self::ActionNotFound { action } => {
                write!(f, "application has no action '{action}'")
            }
            Self::ExecInvalid { reason, terminal } => {
                if let Some(id) = terminal {
                    write!(f, "terminal {id}: ")?;
                }
                write!(f, "invalid Exec: {reason}")
            }
            Self::UriInvalid { uri, reason } => write!(f, "cannot open '{uri}': {reason}"),
            Self::ProgramNotFound { program } => {
                write!(f, "program '{program}' not found")
            }
            Self::ProgramNotExecutable { path } => {
                write!(f, "program '{path}' is not executable")
            }
            Self::TerminalUnavailable => f.write_str("no terminal to run the application in"),
            Self::ServiceManagerUnavailable { reason } => {
                write!(
                    f,
                    "no user service manager to start the application: {reason}"
                )
            }
        }
    }
}

/// What the launcher observed after the helper's report connection closed.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum ProcessState {
    /// The process was present and neither dead nor a zombie.
    #[cbor(n = 0)]
    Running,
    /// The process ended; EOF alone cannot distinguish exit from a pre-exec kill.
    #[cbor(n = 1)]
    Ended,
    /// The PID was not visible, or its state could not be read.
    #[cbor(n = 2)]
    Unobserved,
}

/// One process a launch started: the process that was about to execute
/// the application's program and reported no failure.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct LaunchedProcess {
    /// The process's id as sesame-daemon-launcher sees it, read from the kernel;
    /// `None` for a process in a PID namespace it does not see (a
    /// sandboxed wrapper ran it).
    #[cbor(n = 0)]
    pub pid: Option<u32>,
    /// The transient systemd service the launch started. The process runs
    /// in it unless a wrapper ran the application elsewhere (a terminal
    /// handing the command to an instance already running).
    #[cbor(n = 1)]
    pub unit: ServiceUnit,
    /// The files or URIs this process was given.
    #[cbor(n = 2)]
    pub uris: Vec<Text>,
    /// The process observation when its report closed.
    #[cbor(n = 3)]
    pub state: ProcessState,
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    thiserror::Error,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum LaunchFault {
    #[error("launcher at capacity")]
    #[cbor(n = 0)]
    AtCapacity,
    #[error("launch configuration unavailable")]
    #[cbor(n = 1)]
    Configuration,
    #[error("launch deadline passed before execution")]
    #[cbor(n = 2)]
    Deadline,
    #[error("launch storage unavailable")]
    #[cbor(n = 3)]
    Storage,
    #[error("launch spec too large")]
    #[cbor(n = 4)]
    SpecTooLarge,
    #[error("invalid launch spec")]
    #[cbor(n = 5)]
    SpecInvalid,
    #[error("unsupported launch spec version")]
    #[cbor(n = 6)]
    SpecVersion,
    #[error("launch spec unreadable")]
    #[cbor(n = 7)]
    SpecRead,
    #[error("the launch spec has no program")]
    #[cbor(n = 8)]
    MissingProgram,
    #[error("invalid launch environment")]
    #[cbor(n = 9)]
    Environment,
    #[error("invalid or unavailable execution table")]
    #[cbor(n = 10)]
    ExecutionTable,
    #[error("{path} did not execute")]
    #[cbor(n = 11)]
    Execution {
        #[cbor(n = 0)]
        path: Text,
    },
    #[error("report socket unavailable")]
    #[cbor(n = 12)]
    ReportSocket,
    #[error("helper failure exceeds report limit")]
    #[cbor(n = 13)]
    ReportTooLarge,
    #[error("launch request not sent")]
    #[cbor(n = 14)]
    NotSent,
    #[error("launch refused")]
    #[cbor(n = 15)]
    Refused,
    #[error("required secret unavailable")]
    #[cbor(n = 16)]
    SecretRead,
    #[error("required secret is not UTF-8")]
    #[cbor(n = 17)]
    SecretEncoding,
    #[error("activation started nothing and the entry has no Exec")]
    #[cbor(n = 18)]
    Activation,
    #[error("working directory unavailable")]
    #[cbor(n = 19)]
    WorkingDirectory,
    #[error("{application}; wrapper unit {unit}: {reason}")]
    #[cbor(n = 20)]
    WrapperStop {
        #[cbor(n = 0)]
        unit: ServiceUnit,
        #[cbor(n = 1)]
        reason: StopFailure,
        #[cbor(n = 2)]
        application: HelperReport,
    },
}

/// The only failures a process helper can establish. It has no authority
/// to request a vault unlock or to report the state of a service unit.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum HelperReport {
    #[cbor(n = 0)]
    Storage,
    #[cbor(n = 1)]
    SpecTooLarge,
    #[cbor(n = 2)]
    SpecInvalid,
    #[cbor(n = 3)]
    SpecVersion,
    #[cbor(n = 4)]
    SpecRead,
    #[cbor(n = 5)]
    MissingProgram,
    #[cbor(n = 6)]
    Environment,
    #[cbor(n = 7)]
    ExecutionTable,
    #[cbor(n = 8)]
    Execution {
        #[cbor(n = 0)]
        path: Text,
    },
    #[cbor(n = 9)]
    ReportTooLarge,
    #[cbor(n = 10)]
    ProgramNotFound {
        #[cbor(n = 0)]
        program: Text,
    },
    #[cbor(n = 11)]
    ProgramNotExecutable {
        #[cbor(n = 0)]
        path: Text,
    },
}

impl super::exact::Payload for HelperReport {
    type Storage = Vec<u8>;
}

/// What a helper writes on its report socket, once and whole.
impl super::exact::driver::Contract for HelperReport {
    const BYTES: usize = 64 * 1024;
}

impl From<HelperReport> for LaunchFailure {
    fn from(report: HelperReport) -> Self {
        Self::Failed(match report {
            HelperReport::Storage => LaunchFault::Storage,
            HelperReport::SpecTooLarge => LaunchFault::SpecTooLarge,
            HelperReport::SpecInvalid => LaunchFault::SpecInvalid,
            HelperReport::SpecVersion => LaunchFault::SpecVersion,
            HelperReport::SpecRead => LaunchFault::SpecRead,
            HelperReport::MissingProgram => LaunchFault::MissingProgram,
            HelperReport::Environment => LaunchFault::Environment,
            HelperReport::ExecutionTable => LaunchFault::ExecutionTable,
            HelperReport::Execution { path } => LaunchFault::Execution { path },
            HelperReport::ReportTooLarge => LaunchFault::ReportTooLarge,
            HelperReport::ProgramNotFound { program } => {
                return Self::Denied(LaunchDenial::ProgramNotFound { program });
            }
            HelperReport::ProgramNotExecutable { path } => {
                return Self::Denied(LaunchDenial::ProgramNotExecutable { path });
            }
        })
    }
}

impl std::fmt::Display for HelperReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage => LaunchFault::Storage.fmt(f),
            Self::SpecTooLarge => LaunchFault::SpecTooLarge.fmt(f),
            Self::SpecInvalid => LaunchFault::SpecInvalid.fmt(f),
            Self::SpecVersion => LaunchFault::SpecVersion.fmt(f),
            Self::SpecRead => LaunchFault::SpecRead.fmt(f),
            Self::MissingProgram => LaunchFault::MissingProgram.fmt(f),
            Self::Environment => LaunchFault::Environment.fmt(f),
            Self::ExecutionTable => LaunchFault::ExecutionTable.fmt(f),
            Self::Execution { path } => write!(f, "{path} did not execute"),
            Self::ReportTooLarge => LaunchFault::ReportTooLarge.fmt(f),
            Self::ProgramNotFound { program } => write!(f, "program '{program}' not found"),
            Self::ProgramNotExecutable { path } => write!(f, "program '{path}' is not executable"),
        }
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    thiserror::Error,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum StopFailure {
    #[error("stop failed; the unit may still run")]
    #[cbor(n = 0)]
    Manager,
    #[error("stop timed out; the unit may still run")]
    #[cbor(n = 1)]
    Deadline,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    thiserror::Error,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum ReportFailure {
    #[error("no application report by the deadline")]
    #[cbor(n = 0)]
    Deadline,
    #[error("service start not confirmed")]
    #[cbor(n = 1)]
    Manager,
    #[error("report socket failed")]
    #[cbor(n = 2)]
    Socket,
    #[error("launch spec delivery not confirmed")]
    #[cbor(n = 3)]
    Send,
    #[error("wrapper service failed before an application report")]
    #[cbor(n = 4)]
    Wrapper,
    #[error("wrapper service result unavailable")]
    #[cbor(n = 5)]
    Observation,
    #[error("invalid helper failure report")]
    #[cbor(n = 6)]
    Malformed,
    #[error("helper report unreadable")]
    #[cbor(n = 7)]
    Read,
    #[error("helper report exceeds its size limit")]
    #[cbor(n = 8)]
    TooLarge,
    #[error("helper report storage unavailable")]
    #[cbor(n = 9)]
    Storage,
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    thiserror::Error,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum LaunchUnconfirmed {
    #[error("launcher gave no outcome")]
    #[cbor(n = 0)]
    Unanswered,
    #[error("unexpected launcher reply")]
    #[cbor(n = 1)]
    UnexpectedReply,
    #[error("D-Bus activation completion unknown")]
    #[cbor(n = 2)]
    Activation,
    #[error("D-Bus activation timed out")]
    #[cbor(n = 3)]
    ActivationTimeout,
    #[error("{reason}; unit {unit} is stopped")]
    #[cbor(n = 4)]
    Stopped {
        #[cbor(n = 0)]
        unit: ServiceUnit,
        #[cbor(n = 1)]
        reason: ReportFailure,
    },
    #[error("{reason}; unit {unit}: {stop}")]
    #[cbor(n = 5)]
    StopUnknown {
        #[cbor(n = 0)]
        unit: ServiceUnit,
        #[cbor(n = 1)]
        reason: ReportFailure,
        #[cbor(n = 2)]
        stop: StopFailure,
    },
}

/// Why a launch, or one start of an application's process within it, did
/// not produce what it was to: the one form of a launch's failure, in a
/// start's result and a launch's outcome.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum LaunchFailure {
    /// Refused for a reason the requester can act on (a locked vault, a
    /// program that is not installed or not this user's to execute): the
    /// application's program did not execute.
    #[cbor(n = 0)]
    Denied(LaunchDenial),
    /// A step failed before the application's program executed, or its
    /// execution failed.
    #[cbor(n = 1)]
    Failed(LaunchFault),
    /// Launching again may start the application a second time.
    #[cbor(n = 2)]
    Unconfirmed(LaunchUnconfirmed),
}

impl From<LaunchDenial> for LaunchFailure {
    fn from(denial: LaunchDenial) -> Self {
        Self::Denied(denial)
    }
}

impl From<LaunchFault> for LaunchFailure {
    fn from(fault: LaunchFault) -> Self {
        Self::Failed(fault)
    }
}

impl std::fmt::Display for LaunchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(denial) => denial.fmt(f),
            Self::Failed(reason) => reason.fmt(f),
            Self::Unconfirmed(reason) => reason.fmt(f),
        }
    }
}

/// The outcome of a `LaunchExecute` request.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum LaunchOutcome {
    /// Every invocation of the application's command line started a
    /// process: one each (an entry taking one file at a time runs once
    /// per file).
    #[cbor(n = 0)]
    Launched {
        #[cbor(n = 0)]
        processes: Vec<LaunchedProcess>,
    },
    /// Some invocations started (`processes`) before one did not, or was
    /// not confirmed to (`failure`); the invocations after it were not
    /// attempted. Launching the request again starts the started ones a
    /// second time.
    #[cbor(n = 1)]
    PartiallyLaunched {
        #[cbor(n = 0)]
        processes: Vec<LaunchedProcess>,
        #[cbor(n = 1)]
        failure: LaunchFailure,
    },
    /// The application accepted an activation over D-Bus on its well-known
    /// name `bus_name` (`DBusActivatable=true`). An activation carries no
    /// environment: neither `SESAME_PROFILE`, `SESAME_APP_ID` and
    /// `SESAME_SOCKET` nor anything else of the launch reaches the
    /// application, which may have been running already.
    #[cbor(n = 2)]
    Activated {
        #[cbor(n = 0)]
        bus_name: BusName,
    },
    /// No invocation was confirmed to start, and nothing was activated:
    /// the [`LaunchFailure`] says whether nothing started or whether that
    /// is unknown.
    #[cbor(n = 3)]
    NotLaunched(LaunchFailure),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::{self, driver};
    use crate::v1::{FileUriError, Reply, SecretChange};

    /// Admits what these cases encode and decode.
    struct Answer;
    impl driver::Contract for Answer {
        const BYTES: usize = 1024;
    }
    impl exact::Payload for LaunchFailure {
        type Storage = Vec<u8>;
    }
    impl driver::Carries<Reply> for Answer {}
    impl driver::Carries<LaunchFailure> for Answer {}
    impl driver::Carries<LaunchedProcess> for Answer {}
    impl driver::Carries<LaunchOutcome> for Answer {}
    impl driver::Carries<LaunchDenial> for Answer {}
    impl driver::Carries<SecretDenialReason> for Answer {}
    impl driver::Carries<UnlockRejectedReason> for Answer {}

    /// `[23, {0: [3, report]}]`: the report inside the launch's reply.
    fn answered(report: &[u8]) -> Vec<u8> {
        [b"\x82\x17\xa1\x00\x82\x03", report].concat()
    }

    fn accepted<P: exact::Decode>(bytes: &[u8]) -> bool
    where
        Answer: driver::Carries<P>,
    {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Answer>();
        let decoded = scope.decode(bytes, |_: &P| ());
        assert_eq!(scope.inspect::<P>(bytes).map(|_| ()), decoded);
        decoded.is_ok()
    }

    fn launch_vector(failure: impl Into<LaunchFailure>, report: &[u8]) {
        let failure = failure.into();
        let owner = driver::Governance::start();
        let scope = owner.scope::<Answer>();
        assert_eq!(
            exact::encode_bounded(&scope.within_transport(report.len()), &failure).unwrap(),
            report
        );
        assert!(matches!(
            exact::encode_bounded(&scope.within_transport(report.len() - 1), &failure),
            Err(exact::EncodeError::TooLarge)
        ));
        scope
            .decode(report, |decoded: &LaunchFailure| {
                assert_eq!(decoded, &failure);
            })
            .unwrap();
        scope
            .decode(&answered(report), |reply: &Reply| {
                let Reply::LaunchExecute {
                    outcome: LaunchOutcome::NotLaunched(decoded),
                } = reply
                else {
                    panic!("expected a launch answer")
                };
                assert_eq!(decoded, &failure);
            })
            .unwrap();
        for end in 0..report.len() {
            reject_launch(&report[..end]);
        }
        reject_launch(&[report, &[0]].concat());
    }

    fn reject_launch(report: &[u8]) {
        assert!(!accepted::<LaunchFailure>(report), "{report:02x?}");
        assert!(!accepted::<Reply>(&answered(report)), "{report:02x?}");
    }

    fn unit() -> ServiceUnit {
        ServiceUnit::new("a.service").unwrap()
    }

    #[test]
    fn denial_names_must_match_the_launch_domain() {
        for (name, bytes) in [
            ("PATH", b"\x82\x00\x82\x07\xa1\x00\x64PATH".as_slice()),
            (
                "XDG_ACTIVATION_TOKEN",
                b"\x82\x00\x82\x07\xa1\x00\x74XDG_ACTIVATION_TOKEN",
            ),
        ] {
            launch_vector(
                LaunchDenial::ProtectedVariable {
                    variable: Variable::new(name).unwrap(),
                },
                bytes,
            );
        }
        launch_vector(
            LaunchDenial::LaunchProfileNotFound {
                profile: TrustProfileName::try_from("a").unwrap(),
                launch_profile: Identifier::new("e\u{301}").unwrap(),
            },
            b"\x82\x00\x82\x04\xa2\x00\x61a\x01\x43e\xcc\x81",
        );
        for bytes in [
            // Profile names, an empty launch profile, one sent as a text.
            b"\x82\x00\x82\x03\xa1\x00\x61-".as_slice(),
            b"\x82\x00\x82\x04\xa2\x00\x61_\x01\x41x",
            b"\x82\x00\x82\x04\xa2\x00\x61a\x01\x40",
            b"\x82\x00\x82\x04\xa2\x00\x61a\x01\x61x",
            // Variables no key maps to.
            b"\x82\x00\x82\x07\xa1\x00\x64path",
            b"\x82\x00\x82\x07\xa1\x00\x68SESAME_=",
            b"\x82\x00\x82\x07\xa1\x00\x60",
            // A field no launch denial has, and one it lacks.
            b"\x82\x00\x82\x07\xa2\x00\x64PATH\x01\x00",
            b"\x82\x00\x82\x07\xa0",
        ] {
            reject_launch(bytes);
        }
    }

    #[test]
    fn activation_only_reports_well_known_bus_names() {
        let named = |name: &str| {
            let length = u8::try_from(name.len()).unwrap();
            [
                b"\x82\x17\xa1\x00\x82\x02\xa1\x00".as_slice(),
                &[0x60 | length],
                name.as_bytes(),
            ]
            .concat()
        };
        assert!(accepted::<Reply>(&named("a.b-c_1")));
        for name in ["a", ":1.2", "a..b", "a.1", "a.\u{e9}", ""] {
            assert!(!accepted::<Reply>(&named(name)), "{name:?}");
        }
    }

    #[test]
    fn an_outcome_states_every_process_it_started() {
        use crate::v1::exact::test_seams::wire_cases;

        let process = |pid, uris, state| LaunchedProcess {
            pid,
            unit: unit(),
            uris,
            state,
        };
        wire_cases(&[
            (
                &b"\x82\x00\xa1\x00\x81\xa4\x00\x07\x01\x69a.service\x02\x81\x41u\x03\x00"[..],
                LaunchOutcome::Launched {
                    processes: vec![process(Some(7), vec!["u".into()], ProcessState::Running)],
                },
            ),
            (
                b"\x82\x01\xa2\x00\x81\xa3\x01\x69a.service\x02\x80\x03\x02\
                  \x01\x82\x00\x82\x0d\xa1\x00\x41v",
                LaunchOutcome::PartiallyLaunched {
                    processes: vec![process(None, vec![], ProcessState::Unobserved)],
                    failure: LaunchDenial::ProgramNotFound {
                        program: "v".into(),
                    }
                    .into(),
                },
            ),
            (
                b"\x82\x02\xa1\x00\x63a.b",
                LaunchOutcome::Activated {
                    bus_name: BusName::new("a.b").unwrap(),
                },
            ),
            (
                b"\x82\x03\x82\x01\x00",
                LaunchOutcome::NotLaunched(LaunchFault::AtCapacity.into()),
            ),
        ]);
    }

    #[test]
    fn launch_denial_causes_have_closed_numbers() {
        for (code, reason) in [
            (0, ExecError::Missing),
            (1, ExecError::PathEncoding),
            (2, ExecError::Empty),
            (3, ExecError::Assignment),
            (4, ExecError::Nul),
            (5, ExecError::UnmatchedQuote),
        ] {
            launch_vector(
                LaunchDenial::ExecInvalid {
                    reason,
                    terminal: None,
                },
                &[0x82, 0, 0x82, 11, 0xa1, 0, code],
            );
        }
        launch_vector(
            LaunchDenial::ExecInvalid {
                reason: ExecError::Missing,
                terminal: Some(Identifier::new("t").unwrap()),
            },
            b"\x82\x00\x82\x0b\xa2\x00\x00\x01\x41t",
        );
        for (code, reason) in [
            (0, FileUriError::AnotherHost),
            (1, FileUriError::NoAbsolutePath),
            (2, FileUriError::MalformedEscape),
            (3, FileUriError::ForbiddenCharacter),
            (4, FileUriError::NotUtf8),
        ] {
            launch_vector(
                LaunchDenial::UriInvalid {
                    uri: "u".into(),
                    reason,
                },
                &[0x82, 0, 0x82, 12, 0xa2, 0, 0x41, b'u', 1, code],
            );
        }
        for (code, reason) in [
            (0, ManagerFailure::NoSession),
            (1, ManagerFailure::NoProcessInfo),
            (2, ManagerFailure::Connection),
        ] {
            launch_vector(
                LaunchDenial::ServiceManagerUnavailable { reason },
                &[0x82, 0, 0x82, 16, 0xa1, 0, code],
            );
        }
        for bytes in [
            b"\x82\x00\x82\x0b\xa1\x00\x06".as_slice(),
            b"\x82\x00\x82\x0c\xa2\x00\x41u\x01\x05",
            b"\x82\x00\x82\x10\xa1\x00\x03",
            b"\x82\x00\x82\x10\xa1\x00\x67private",
            b"\x82\x00\x11",
        ] {
            reject_launch(bytes);
        }
    }

    #[test]
    fn definite_failures_preserve_executable_bytes() {
        for (code, fault) in [
            (0, LaunchFault::AtCapacity),
            (1, LaunchFault::Configuration),
            (2, LaunchFault::Deadline),
            (3, LaunchFault::Storage),
            (4, LaunchFault::SpecTooLarge),
            (5, LaunchFault::SpecInvalid),
            (6, LaunchFault::SpecVersion),
            (7, LaunchFault::SpecRead),
            (8, LaunchFault::MissingProgram),
            (9, LaunchFault::Environment),
            (10, LaunchFault::ExecutionTable),
            (12, LaunchFault::ReportSocket),
            (13, LaunchFault::ReportTooLarge),
            (14, LaunchFault::NotSent),
            (15, LaunchFault::Refused),
            (16, LaunchFault::SecretRead),
            (17, LaunchFault::SecretEncoding),
            (18, LaunchFault::Activation),
            (19, LaunchFault::WorkingDirectory),
        ] {
            launch_vector(fault, &[0x82, 1, code]);
        }
        launch_vector(
            LaunchFault::Execution {
                path: "/e\u{301}".into(),
            },
            b"\x82\x01\x82\x0b\xa1\x00\x44/e\xcc\x81",
        );
        for bytes in [
            b"\x82\x01\x15".as_slice(),
            b"\x82\x01\x82\x0b\xa1\x00\x41\xff",
            b"\x82\x01\x67private",
            // A variant with a payload sent without one, and the reverse.
            b"\x82\x01\x0b",
            b"\x82\x01\x82\x00\xa0",
        ] {
            reject_launch(bytes);
        }
    }

    #[test]
    fn launch_units_require_a_concrete_service() {
        for name in ["u", ".service", "@a.service", "a@.service", "a.scope"] {
            let length = u8::try_from(name.len()).unwrap();
            let unit = [&[0x60 | length][..], name.as_bytes()].concat();
            for (before, after) in [
                (&b"\x82\x02\x82\x04\xa2\x00"[..], &b"\x01\x00"[..]),
                (b"\x82\x02\x82\x05\xa3\x00", b"\x01\x00\x02\x00"),
                (b"\x82\x01\x82\x14\xa3\x00", b"\x01\x00\x02\x00"),
            ] {
                reject_launch(&[before, &unit, after].concat());
            }
            assert!(!accepted::<LaunchedProcess>(
                &[&b"\xa3\x01"[..], &unit, b"\x02\x80\x03\x00"].concat()
            ));
        }
        assert!(accepted::<LaunchedProcess>(
            b"\xa3\x01\x69a.service\x02\x80\x03\x00"
        ));
        assert!(accepted::<LaunchedProcess>(
            b"\xa4\x00\x07\x01\x69a.service\x02\x81\x43e\xcc\x81\x03\x01"
        ));
    }

    #[test]
    fn cleanup_and_application_certainty_are_independent() {
        for (code, reason) in [
            (0, LaunchUnconfirmed::Unanswered),
            (1, LaunchUnconfirmed::UnexpectedReply),
            (2, LaunchUnconfirmed::Activation),
            (3, LaunchUnconfirmed::ActivationTimeout),
        ] {
            launch_vector(LaunchFailure::Unconfirmed(reason), &[0x82, 2, code]);
        }
        for (code, reason) in [
            (0, ReportFailure::Deadline),
            (1, ReportFailure::Manager),
            (2, ReportFailure::Socket),
            (3, ReportFailure::Send),
            (4, ReportFailure::Wrapper),
            (5, ReportFailure::Observation),
            (6, ReportFailure::Malformed),
            (7, ReportFailure::Read),
            (8, ReportFailure::TooLarge),
            (9, ReportFailure::Storage),
        ] {
            launch_vector(
                LaunchFailure::Unconfirmed(LaunchUnconfirmed::Stopped {
                    unit: unit(),
                    reason,
                }),
                &[&b"\x82\x02\x82\x04\xa2\x00\x69a.service\x01"[..], &[code]].concat(),
            );
        }
        for (code, stop) in [(0, StopFailure::Manager), (1, StopFailure::Deadline)] {
            launch_vector(
                LaunchFailure::Unconfirmed(LaunchUnconfirmed::StopUnknown {
                    unit: unit(),
                    reason: ReportFailure::Wrapper,
                    stop,
                }),
                &[
                    &b"\x82\x02\x82\x05\xa3\x00\x69a.service\x01\x04\x02"[..],
                    &[code],
                ]
                .concat(),
            );
            launch_vector(
                LaunchFault::WrapperStop {
                    unit: unit(),
                    reason: stop,
                    application: HelperReport::Execution { path: "/a".into() },
                },
                &[
                    &b"\x82\x01\x82\x14\xa3\x00\x69a.service\x01"[..],
                    &[code],
                    b"\x02\x82\x08\xa1\x00\x42/a",
                ]
                .concat(),
            );
        }
        for bytes in [
            b"\x82\x02\x06".as_slice(),
            b"\x82\x02\x82\x04\xa2\x00\x69a.service\x01\x0a",
            b"\x82\x02\x82\x05\xa3\x00\x69a.service\x01\x04\x02\x02",
            b"\x82\x01\x82\x14\xa2\x00\x69a.service\x01\x00",
            b"\x82\x02\x67private",
        ] {
            reject_launch(bytes);
        }
    }

    #[test]
    fn denials_accept_only_known_variants_and_closed_causes() {
        assert!(accepted::<UnlockRejectedReason>(&[0]));
        assert!(!accepted::<UnlockRejectedReason>(&[1]));
        assert!(accepted::<SecretDenialReason>(&[0x82, 6, 5]));
        for bytes in [b"\x82\x05\x15".as_slice(), b"\x82\x06\x67private", b"\x07"] {
            assert!(!accepted::<SecretDenialReason>(bytes));
        }
        assert!(accepted::<LaunchDenial>(&[15]));
        assert!(!accepted::<LaunchDenial>(&[17]));
        assert!(accepted::<LaunchOutcome>(&[0x82, 3, 0x82, 0, 5]));
        assert!(!accepted::<LaunchOutcome>(&[4]));
        launch_vector(LaunchDenial::EntryNotFound, &[0x82, 0, 5]);
        reject_launch(&[3]);
    }

    #[test]
    fn vault_denials_bind_wire_numbers_to_public_labels() {
        use crate::v1::ErrorClass;

        let owner = driver::Governance::start();
        let scope = owner.scope::<Answer>();
        for (number, class, label) in [
            (0, ErrorClass::Ipc, "ipc"),
            (1, ErrorClass::AuditCustody, "audit-custody"),
            (2, ErrorClass::InvalidRecord, "invalid-record"),
            (3, ErrorClass::Timeout, "timeout"),
            (4, ErrorClass::Configuration, "configuration"),
            (5, ErrorClass::PolicyUnavailable, "policy-unavailable"),
            (6, ErrorClass::Profile, "profile"),
            (7, ErrorClass::Secrets, "secrets"),
            (8, ErrorClass::Crypto, "crypto"),
            (9, ErrorClass::SecureMemory, "secure-memory"),
            (10, ErrorClass::GuardedAllocation, "guarded-allocation"),
            (11, ErrorClass::GuardedLength, "guarded-length"),
            (12, ErrorClass::Platform, "platform"),
            (13, ErrorClass::Extension, "extension"),
            (14, ErrorClass::PolicyLocked, "policy-locked"),
            (15, ErrorClass::CapabilityDenied, "capability-denied"),
            (16, ErrorClass::IsolationDenied, "isolation-denied"),
            (17, ErrorClass::Validation, "validation"),
            (18, ErrorClass::NotFound, "not-found"),
            (19, ErrorClass::Io, "io"),
            (20, ErrorClass::Other, "other"),
        ] {
            // [2, [1, [5, number]]]
            let bytes = [0x82, 2, 0x82, 1, 0x82, 5, number];
            scope
                .decode(&bytes, |reply: &Reply| {
                    let Reply::SecretDelete(SecretChange::Denied(SecretDenialReason::VaultError(
                        decoded,
                    ))) = reply
                    else {
                        panic!("expected a vault refusal")
                    };
                    assert_eq!(*decoded, class);
                    assert_eq!(decoded.to_string(), label);
                })
                .unwrap();
        }
        for invalid in [
            b"\x82\x02\x82\x01\x82\x05".as_slice(),
            b"\x82\x02\x82\x01\x82\x05\x15",
            b"\x82\x02\x82\x01\x82\x05\x13\x00",
            b"\x82\x02\x82\x01\x82\x05\x67private",
        ] {
            assert!(!accepted::<Reply>(invalid));
        }
    }

    #[test]
    fn launch_denials_name_what_was_refused() {
        let work = TrustProfileName::try_from("work").unwrap();
        let ops = TrustProfileName::try_from("ops").unwrap();
        let named = |name: &str| Identifier::new(name).unwrap();
        for (denial, text) in [
            (
                LaunchDenial::VaultsLocked {
                    locked_profiles: vec![work, ops],
                },
                "vault locked: work, ops",
            ),
            (
                LaunchDenial::VaultsLocked {
                    locked_profiles: vec![],
                },
                "vault locked",
            ),
            (
                LaunchDenial::EntryAmbiguous {
                    candidates: vec![named("a.b"), named("c.b")],
                },
                "ambiguous application: a.b, c.b",
            ),
            (
                LaunchDenial::NotShownIn {
                    desktops: vec![named("COSMIC"), named("KDE")],
                },
                "application is not shown in this desktop (COSMIC:KDE)",
            ),
            (
                LaunchDenial::ProtectedVariable {
                    variable: Variable::new("LD_PRELOAD").unwrap(),
                },
                "a secret maps to protected variable LD_PRELOAD",
            ),
        ] {
            assert_eq!(denial.to_string(), text);
        }
    }
}
