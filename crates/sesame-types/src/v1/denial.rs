use serde::{Deserialize, Serialize};

use super::profile::TrustProfileName;

pub use sesame_product_identity::v1::MAX_UNIT_NAME_LENGTH;

use super::exact::identifier::{ruled_field, service};

ruled_field!(bus, "a well-known D-Bus name", |name: &str| {
    name.len() <= 255
        && name.contains('.')
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().enumerate().all(|(index, byte)| {
                    byte.is_ascii_alphabetic()
                        || matches!(byte, b'_' | b'-')
                        || (index != 0 && byte.is_ascii_digit())
                })
        })
});

// This denial carries the normalized output of secret_env::env_var_name.
ruled_field!(protected, "a protected launch variable", |name: &str| {
    name.bytes()
        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        && crate::v1::secret_env::is_protected_env_var(name)
});

/// Why an unlock request was rejected.
/// Wire variant: 0 `AlreadyUnlocked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum UnlockRejectedReason {
    /// System is already unlocked. Distinct from wrong password.
    AlreadyUnlocked = 0,
}

/// Why a secret operation was denied (typed denial, replaces ambiguous empty responses).
/// Wire variants: 0 `Locked`, 1 `ProfileNotActive`, 2 `AccessDenied`, 3 `RateLimited`,
/// 4 `NotFound`, 5 `VaultError` (0 `class`), 6 `PolicyUnavailable` (0 `class`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SecretDenialReason {
    Locked = 0,
    ProfileNotActive = 1,
    AccessDenied = 2,
    RateLimited = 3,
    NotFound = 4,
    VaultError(super::ErrorClass) = 5,
    /// No accepted, applicable authorization policy is available at admission.
    PolicyUnavailable(super::ErrorClass) = 6,
}

/// Wire variants: 0 `Missing`, 1 `PathEncoding`, 2 `Empty`, 3 `Assignment`,
/// 4 `Nul`, 5 `UnmatchedQuote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
pub enum ExecError {
    #[error("the entry has no Exec")]
    Missing = 0,
    #[error("the entry's file path is not UTF-8")]
    PathEncoding = 1,
    #[error("the command is empty")]
    Empty = 2,
    #[error("the command starts with a variable assignment")]
    Assignment = 3,
    #[error("an argument holds a NUL character")]
    Nul = 4,
    #[error("an unmatched double quote")]
    UnmatchedQuote = 5,
}

/// Wire variants: 0 `NoSession`, 1 `NoProcessInfo`, 2 `Connection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
pub enum ManagerFailure {
    #[error("no session bus")]
    NoSession = 0,
    #[error("no process information filesystem")]
    NoProcessInfo = 1,
    #[error("user service manager connection failed")]
    Connection = 2,
}

/// Why a launch was denied. Machine-readable so the WM can take action
/// (e.g. prompt for vault unlock when `VaultsLocked`).
/// Wire variants: 0 `VaultsLocked` (0 `locked_profiles`), 1 `SecretNotFound` (0 `missing_count`),
/// 2 `RateLimited`, 3 `ProfileNotFound` (0 `profile`), 4 `LaunchProfileNotFound` (0 `profile`,
/// 1 `launch_profile`), 5 `EntryNotFound`, 6 `EntryAmbiguous` (0 `candidates`), 7 `ProtectedVariable`
/// (0 `variable`), 8 `NotShownIn` (0 `desktops`), 9 `TryExecMissing` (0 `program`),
/// 10 `ActionNotFound` (0 `action`), 11 `ExecInvalid` (0 `reason`, 1 `terminal` entry ID),
/// 12 `UriInvalid` (0 `uri` opaque UTF-8, 1 `reason`),
/// 13 `ProgramNotFound` (0 `program`), 14 `ProgramNotExecutable` (0 `path`),
/// 15 `TerminalUnavailable`, 16 `ServiceManagerUnavailable` (0 `reason`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LaunchDenial {
    /// One or more required vaults are locked. The WM can offer inline unlock.
    VaultsLocked {
        locked_profiles: Vec<TrustProfileName>,
    } = 0,
    /// Required secrets were not found (configuration error, not lock state).
    /// Count is opaque to avoid revealing which secrets exist.
    SecretNotFound { missing_count: u32 } = 1,
    /// Rate limiting on secret access.
    RateLimited = 2,
    /// A trust profile referenced by a tag does not exist in config.
    ProfileNotFound { profile: TrustProfileName } = 3,
    /// A launch profile referenced by a tag does not exist.
    LaunchProfileNotFound {
        profile: TrustProfileName,
        #[serde(with = "super::exact::identifier")]
        launch_profile: String,
    } = 4,
    /// Desktop entry not found in the launcher cache.
    EntryNotFound = 5,
    /// The requested id matches no entry exactly and more than one entry
    /// loosely (case-insensitive id or last dot-separated segment).
    /// `candidates` lists the matching entry ids, sorted.
    EntryAmbiguous {
        #[serde(with = "super::exact::identifier::list")]
        candidates: Vec<String>,
    } = 6,
    /// A launch profile secret maps to an environment variable no secret
    /// may set (`secret_env::is_protected_env_var`).
    ProtectedVariable {
        #[serde(with = "protected")]
        variable: String,
    } = 7,
    /// The entry's `OnlyShowIn`/`NotShowIn` excludes every desktop of
    /// `$XDG_CURRENT_DESKTOP` (`desktops`, in order).
    NotShownIn {
        #[serde(with = "super::exact::identifier::list")]
        desktops: Vec<String>,
    } = 8,
    /// The entry's `TryExec` program is not installed.
    TryExecMissing {
        #[serde(with = "super::exact::opaque")]
        program: String,
    } = 9,
    /// The entry names no desktop action `action`.
    ActionNotFound {
        #[serde(with = "super::exact::identifier")]
        action: String,
    } = 10,
    /// The entry's `Exec` (or the action's) is not a valid command line.
    ExecInvalid {
        reason: ExecError,
        #[serde(with = "super::exact::identifier::optional")]
        terminal: Option<String>,
    } = 11,
    /// A file to open is a `file:` URI that names no local path
    /// (`file_uri_to_path`); `reason` says why.
    UriInvalid {
        #[serde(with = "super::exact::opaque")]
        uri: String,
        reason: super::FileUriError,
    } = 12,
    /// The program a command line runs is not in the executable search
    /// path (or, named by a path, does not exist).
    ProgramNotFound {
        #[serde(with = "super::exact::opaque")]
        program: String,
    } = 13,
    /// The program a command line runs exists at `path` without
    /// permission to execute it.
    ProgramNotExecutable {
        #[serde(with = "super::exact::opaque")]
        path: String,
    } = 14,
    /// The entry runs in a terminal (`Terminal=true`) and no terminal
    /// is installed.
    TerminalUnavailable = 15,
    /// No user service manager starts applications in this session;
    /// `reason` says why (no session bus, or a manager refusing or
    /// predating transient application services).
    ServiceManagerUnavailable { reason: ManagerFailure } = 16,
}

impl std::fmt::Display for LaunchDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VaultsLocked { locked_profiles } if locked_profiles.is_empty() => {
                f.write_str("vault locked")
            }
            Self::VaultsLocked { locked_profiles } => {
                f.write_str("vault locked: ")?;
                for (i, profile) in locked_profiles.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{profile}")?;
                }
                Ok(())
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
                write!(f, "ambiguous application: {}", candidates.join(", "))
            }
            Self::ProtectedVariable { variable } => {
                write!(f, "a secret maps to protected variable {variable}")
            }
            Self::NotShownIn { desktops } => write!(
                f,
                "application is not shown in this desktop ({})",
                desktops.join(":")
            ),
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
/// Wire variants: 0 `Running`, 1 `Ended`, 2 `Unobserved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProcessState {
    /// The process was present and neither dead nor a zombie.
    Running = 0,
    /// The process ended; EOF alone cannot distinguish exit from a pre-exec kill.
    Ended = 1,
    /// The PID was not visible, or its state could not be read.
    Unobserved = 2,
}

/// One process a launch started: the process that was about to execute
/// the application's program and reported no failure.
/// Wire keys: 0 `pid`, 1 `unit` (systemd identifier), 2 `uris` (opaque UTF-8), 3 `state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchedProcess {
    /// The process's id as sesame-daemon-launcher sees it, read from the kernel;
    /// `None` for a process in a PID namespace it does not see (a
    /// sandboxed wrapper ran it).
    pub pid: Option<u32>,
    /// The transient systemd service the launch started. The process runs
    /// in it unless a wrapper ran the application elsewhere (a terminal
    /// handing the command to an instance already running).
    #[serde(with = "service")]
    pub unit: String,
    /// The files or URIs this process was given.
    #[serde(with = "super::exact::opaque::list")]
    pub uris: Vec<String>,
    /// The process observation when its report closed.
    pub state: ProcessState,
}

/// Wire variants: 0 `AtCapacity`, 1 `Configuration`, 2 `Deadline`, 3 `Storage`,
/// 4 `SpecTooLarge`, 5 `SpecInvalid`, 6 `SpecVersion`, 7 `SpecRead`, 8 `MissingProgram`,
/// 9 `Environment`, 10 `ExecutionTable`, 11 `Execution` (0 `path`, opaque UTF-8),
/// 12 `ReportSocket`, 13 `ReportTooLarge`, 14 `NotSent`, 15 `Refused`,
/// 16 `SecretRead`, 17 `SecretEncoding`, 18 `Activation`, 19 `WorkingDirectory`,
/// 20 `WrapperStop` (0 `unit`, systemd identifier, 1 `reason`, 2 `application`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LaunchFault {
    #[error("launcher at capacity")]
    AtCapacity = 0,
    #[error("launch configuration unavailable")]
    Configuration = 1,
    #[error("launch deadline passed before execution")]
    Deadline = 2,
    #[error("launch storage unavailable")]
    Storage = 3,
    #[error("launch spec too large")]
    SpecTooLarge = 4,
    #[error("invalid launch spec")]
    SpecInvalid = 5,
    #[error("unsupported launch spec version")]
    SpecVersion = 6,
    #[error("launch spec unreadable")]
    SpecRead = 7,
    #[error("the launch spec has no program")]
    MissingProgram = 8,
    #[error("invalid launch environment")]
    Environment = 9,
    #[error("invalid or unavailable execution table")]
    ExecutionTable = 10,
    #[error("{path} did not execute")]
    Execution {
        #[serde(with = "super::exact::opaque")]
        path: String,
    } = 11,
    #[error("report socket unavailable")]
    ReportSocket = 12,
    #[error("helper failure exceeds report limit")]
    ReportTooLarge = 13,
    #[error("launch request not sent")]
    NotSent = 14,
    #[error("launch refused")]
    Refused = 15,
    #[error("required secret unavailable")]
    SecretRead = 16,
    #[error("required secret is not UTF-8")]
    SecretEncoding = 17,
    #[error("activation started nothing and the entry has no Exec")]
    Activation = 18,
    #[error("working directory unavailable")]
    WorkingDirectory = 19,
    #[error("{application}; wrapper unit {unit}: {reason}")]
    WrapperStop {
        #[serde(with = "service")]
        unit: String,
        reason: StopFailure,
        application: HelperReport,
    } = 20,
}

/// The only failures a process helper can establish. It has no authority
/// to request a vault unlock or to report the state of a service unit.
/// Wire variants: 0 `Storage`, 1 `SpecTooLarge`, 2 `SpecInvalid`, 3 `SpecVersion`,
/// 4 `SpecRead`, 5 `MissingProgram`, 6 `Environment`, 7 `ExecutionTable`,
/// 8 `Execution` (0 `path`), 9 `ReportTooLarge`, 10 `ProgramNotFound` (0 `program`),
/// 11 `ProgramNotExecutable` (0 `path`). Paths and programs are opaque UTF-8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum HelperReport {
    Storage = 0,
    SpecTooLarge = 1,
    SpecInvalid = 2,
    SpecVersion = 3,
    SpecRead = 4,
    MissingProgram = 5,
    Environment = 6,
    ExecutionTable = 7,
    Execution {
        #[serde(with = "super::exact::opaque")]
        path: String,
    } = 8,
    ReportTooLarge = 9,
    ProgramNotFound {
        #[serde(with = "super::exact::opaque")]
        program: String,
    } = 10,
    ProgramNotExecutable {
        #[serde(with = "super::exact::opaque")]
        path: String,
    } = 11,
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

/// Wire variants: 0 `Manager`, 1 `Deadline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
pub enum StopFailure {
    #[error("stop failed; the unit may still run")]
    Manager = 0,
    #[error("stop timed out; the unit may still run")]
    Deadline = 1,
}

/// Wire variants: 0 `Deadline`, 1 `Manager`, 2 `Socket`, 3 `Send`, 4 `Wrapper`,
/// 5 `Observation`, 6 `Malformed`, 7 `Read`, 8 `TooLarge`, 9 `Storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
pub enum ReportFailure {
    #[error("no application report by the deadline")]
    Deadline = 0,
    #[error("service start not confirmed")]
    Manager = 1,
    #[error("report socket failed")]
    Socket = 2,
    #[error("launch spec delivery not confirmed")]
    Send = 3,
    #[error("wrapper service failed before an application report")]
    Wrapper = 4,
    #[error("wrapper service result unavailable")]
    Observation = 5,
    #[error("invalid helper failure report")]
    Malformed = 6,
    #[error("helper report unreadable")]
    Read = 7,
    #[error("helper report exceeds its size limit")]
    TooLarge = 8,
    #[error("helper report storage unavailable")]
    Storage = 9,
}

/// Wire variants: 0 `Unanswered`, 1 `UnexpectedReply`, 2 `Activation`,
/// 3 `ActivationTimeout`, 4 `Stopped` (0 `unit`, 1 `reason`),
/// 5 `StopUnknown` (0 `unit`, 1 `reason`, 2 `stop`). Units are systemd identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LaunchUnconfirmed {
    #[error("launcher gave no outcome")]
    Unanswered = 0,
    #[error("unexpected launcher reply")]
    UnexpectedReply = 1,
    #[error("D-Bus activation completion unknown")]
    Activation = 2,
    #[error("D-Bus activation timed out")]
    ActivationTimeout = 3,
    #[error("{reason}; unit {unit} is stopped")]
    Stopped {
        #[serde(with = "service")]
        unit: String,
        reason: ReportFailure,
    } = 4,
    #[error("{reason}; unit {unit}: {stop}")]
    StopUnknown {
        #[serde(with = "service")]
        unit: String,
        reason: ReportFailure,
        stop: StopFailure,
    } = 5,
}

/// Why a launch, or one start of an application's process within it, did
/// not produce what it was to: the one form of a launch's failure, in a
/// helper's report, a start's result and a launch's outcome.
/// Wire variants: 0 `Denied`, 1 `Failed`, 2 `Unconfirmed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LaunchFailure {
    /// Refused for a reason the requester can act on (a locked vault, a
    /// program that is not installed or not this user's to execute): the
    /// application's program did not execute.
    Denied(LaunchDenial) = 0,
    /// A step failed before the application's program executed, or its
    /// execution failed.
    Failed(LaunchFault) = 1,
    /// Launching again may start the application a second time.
    Unconfirmed(LaunchUnconfirmed) = 2,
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

impl super::exact::Payload for LaunchFailure {
    type Storage = Vec<u8>;
}

// Standalone helper report. The enclosing bus reply owns its own ceiling.
impl super::exact::driver::Contract for LaunchFailure {
    const BYTES: usize = 64 * 1024;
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
/// Wire variants: 0 `Launched` (0 `processes`), 1 `PartiallyLaunched` (0 `processes`,
/// 1 `failure`), 2 `Activated` (0 `bus_name` identifier), 3 `NotLaunched` (0 `failure`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LaunchOutcome {
    /// Every invocation of the application's command line started a
    /// process: one each (an entry taking one file at a time runs once
    /// per file).
    Launched { processes: Vec<LaunchedProcess> } = 0,
    /// Some invocations started (`processes`) before one did not, or was
    /// not confirmed to (`failure`); the invocations after it were not
    /// attempted. Launching the request again starts the started ones a
    /// second time.
    PartiallyLaunched {
        processes: Vec<LaunchedProcess>,
        failure: LaunchFailure,
    } = 1,
    /// The application accepted an activation over D-Bus on its well-known
    /// name `bus_name` (`DBusActivatable=true`). An activation carries no
    /// environment: neither `SESAME_PROFILE`, `SESAME_APP_ID` and
    /// `SESAME_SOCKET` nor anything else of the launch reaches the
    /// application, which may have been running already.
    Activated {
        #[serde(with = "bus")]
        bus_name: String,
    } = 2,
    /// No invocation was confirmed to start, and nothing was activated:
    /// the [`LaunchFailure`] says whether nothing started or whether that
    /// is unknown.
    NotLaunched(LaunchFailure) = 3,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{BorrowedReply, FileUriError, MessageStorage, Reply, exact};

    struct Answer;
    impl exact::driver::Contract for Answer {
        const BYTES: usize = 1024;
    }
    impl exact::driver::Carries<crate::v1::PublicMessage<'_, Reply>> for Answer {}

    fn launch_vector(failure: LaunchFailure, report: &[u8]) {
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<LaunchFailure>();
        assert_eq!(
            exact::encode_bounded(&scope.within_transport(report.len()), &failure).unwrap(),
            report
        );
        assert!(matches!(
            exact::encode_bounded(&scope.within_transport(report.len() - 1), &failure),
            Err(exact::EncodeError::TooLarge)
        ));
        assert_eq!(exact::decode::<LaunchFailure>(report).unwrap(), failure);
        let frame = [&[23, 3][..], report].concat();
        let reply = Reply::LaunchExecute {
            outcome: LaunchOutcome::NotLaunched(failure),
        };
        let MessageStorage::Public(payload) = reply.storage() else {
            panic!("launch failures contain only public fields")
        };
        let answer = owner.scope::<Answer>().within_transport(frame.len());
        assert_eq!(exact::encode_bounded(&answer, &payload).unwrap(), frame);
        let BorrowedReply::LaunchExecute { outcome } = BorrowedReply::inspect(&frame).unwrap()
        else {
            panic!("expected launch answer")
        };
        let Reply::LaunchExecute { outcome: expected } = &reply else {
            panic!("expected launch fixture")
        };
        assert_eq!(&outcome, expected);
        for end in 0..report.len() {
            reject_launch(&report[..end]);
        }
        reject_launch(&[report, &[0]].concat());
    }

    fn reject_launch(report: &[u8]) {
        assert!(
            exact::decode::<LaunchFailure>(report).is_err(),
            "{report:?}"
        );
        let frame = [&[23, 3][..], report].concat();
        assert!(BorrowedReply::inspect(&frame).is_err(), "{frame:?}");
    }

    #[test]
    fn denial_names_must_match_the_launch_domain() {
        for (name, bytes) in [
            ("PATH", b"\0\x07\x04PATH".as_slice()),
            ("XDG_ACTIVATION_TOKEN", b"\0\x07\x14XDG_ACTIVATION_TOKEN"),
            ("DESKTOP_STARTUP_ID", b"\0\x07\x12DESKTOP_STARTUP_ID"),
        ] {
            launch_vector(
                LaunchDenial::ProtectedVariable {
                    variable: name.into(),
                }
                .into(),
                bytes,
            );
        }
        launch_vector(
            LaunchDenial::LaunchProfileNotFound {
                profile: TrustProfileName::try_from("a").unwrap(),
                launch_profile: "e\u{301}".into(),
            }
            .into(),
            b"\0\x04\x01a\x03e\xcc\x81",
        );
        for bytes in [
            b"\0\x03\x01-".as_slice(),
            b"\0\x04\x01_\x01x",
            b"\0\x04\x01a\0",
            b"\0\x07\x04path",
            b"\0\x07\x03API",
            b"\0\x07\x08SESAME_=",
        ] {
            reject_launch(bytes);
        }
        let invalid = LaunchFailure::Denied(LaunchDenial::ProtectedVariable {
            variable: "SESAME_\n".into(),
        });
        assert!(matches!(
            exact::encode_bounded(
                &exact::driver::Governance::start().scope::<LaunchFailure>(),
                &invalid
            ),
            Err(exact::EncodeError::Codec(_))
        ));
    }

    #[test]
    fn activation_only_reports_well_known_bus_names() {
        for (name, length, allowed) in [
            ("a.b-c_1", &[7][..], true),
            ("a", &[1], false),
            (":1.2", &[4], false),
            ("a..b", &[4], false),
            ("a.1", &[3], false),
            ("a.é", &[4], false),
            (&format!("a.{}", "x".repeat(253)), &[255, 1], true),
            (&format!("a.{}", "x".repeat(254)), &[128, 2], false),
        ] {
            let frame = [&[23, 2][..], length, name.as_bytes()].concat();
            let reply = Reply::LaunchExecute {
                outcome: LaunchOutcome::Activated {
                    bus_name: name.into(),
                },
            };
            let MessageStorage::Public(payload) = reply.storage() else {
                panic!("expected public activation")
            };
            let owner = exact::driver::Governance::start();
            let encoded = exact::encode_bounded(
                &owner.scope::<Answer>().within_transport(frame.len()),
                &payload,
            );
            if allowed {
                assert_eq!(encoded.unwrap(), frame);
                assert!(BorrowedReply::inspect(&frame).is_ok());
            } else {
                assert!(matches!(encoded, Err(exact::EncodeError::Codec(_))));
                assert_eq!(
                    BorrowedReply::inspect(&frame).unwrap_err(),
                    exact::DecodeError::Malformed
                );
            }
        }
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
                }
                .into(),
                &[0, 11, code, 0],
            );
        }
        launch_vector(
            LaunchDenial::ExecInvalid {
                reason: ExecError::Missing,
                terminal: Some("t".into()),
            }
            .into(),
            &[0, 11, 0, 1, 1, b't'],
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
                }
                .into(),
                &[0, 12, 1, b'u', code],
            );
        }
        for (code, reason) in [
            (0, ManagerFailure::NoSession),
            (1, ManagerFailure::NoProcessInfo),
            (2, ManagerFailure::Connection),
        ] {
            launch_vector(
                LaunchDenial::ServiceManagerUnavailable { reason }.into(),
                &[0, 16, code],
            );
        }
        for bytes in [
            &[0, 11, 6, 0][..],
            &[0, 12, 1, b'u', 5],
            &[0, 16, 3],
            b"\0\x10\x07private",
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
            launch_vector(fault.into(), &[1, code]);
        }
        launch_vector(
            LaunchFault::Execution {
                path: "/e\u{301}".into(),
            }
            .into(),
            b"\x01\x0b\x04/e\xcc\x81",
        );
        for bytes in [&[1, 21][..], &[1, 11, 1, 255], b"\x01\x07private"] {
            reject_launch(bytes);
        }
    }

    #[test]
    fn launch_units_require_a_concrete_service_in_both_directions() {
        for (name, length, allowed) in [
            ("a.service", &[9][..], true),
            ("a\\x2db@1.service", &[16], true),
            (".service", &[8], false),
            ("@a.service", &[10], false),
            ("a@.service", &[10], false),
            ("a/b.service", &[11], false),
            ("a\nb.service", &[11], false),
            ("a.scope", &[7], false),
            (&format!("{}.service", "a".repeat(247)), &[255, 1], true),
            (&format!("{}.service", "a".repeat(248)), &[128, 2], false),
        ] {
            let bytes = [&[2, 4][..], length, name.as_bytes(), &[0]].concat();
            let failure = LaunchFailure::Unconfirmed(LaunchUnconfirmed::Stopped {
                unit: name.into(),
                reason: ReportFailure::Deadline,
            });
            if allowed {
                launch_vector(failure, &bytes);
            } else {
                reject_launch(&bytes);
                assert!(matches!(
                    exact::encode_bounded(
                        &exact::driver::Governance::start().scope::<LaunchFailure>(),
                        &failure
                    ),
                    Err(exact::EncodeError::Codec(_))
                ));
            }
        }
        for bytes in [
            b"\x01\x14\x01u\x00\x00".as_slice(),
            b"\x02\x05\x01u\x00\x00",
        ] {
            reject_launch(bytes);
        }
        assert_eq!(
            exact::decode::<LaunchedProcess>(b"\x00\x01u\x00\x00"),
            Err(exact::DecodeError::Malformed)
        );
    }

    #[test]
    fn cleanup_and_application_certainty_are_independent() {
        for (code, reason) in [
            (0, LaunchUnconfirmed::Unanswered),
            (1, LaunchUnconfirmed::UnexpectedReply),
            (2, LaunchUnconfirmed::Activation),
            (3, LaunchUnconfirmed::ActivationTimeout),
        ] {
            launch_vector(LaunchFailure::Unconfirmed(reason), &[2, code]);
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
                    unit: "a.service".into(),
                    reason,
                }),
                &[b"\x02\x04\x09a.service".as_slice(), &[code]].concat(),
            );
        }
        for (code, stop) in [(0, StopFailure::Manager), (1, StopFailure::Deadline)] {
            launch_vector(
                LaunchFailure::Unconfirmed(LaunchUnconfirmed::StopUnknown {
                    unit: "a.service".into(),
                    reason: ReportFailure::Wrapper,
                    stop,
                }),
                &[b"\x02\x05\x09a.service\x04".as_slice(), &[code]].concat(),
            );
            launch_vector(
                LaunchFault::WrapperStop {
                    unit: "a.service".into(),
                    reason: stop,
                    application: HelperReport::Execution { path: "/a".into() },
                }
                .into(),
                &[
                    b"\x01\x14\x09a.service".as_slice(),
                    &[code, 8, 2, b'/', b'a'],
                ]
                .concat(),
            );
        }
        for bytes in [
            &[2, 6][..],
            b"\x02\x04\x09a.service\x0a",
            b"\x02\x05\x09a.service\x04\x02",
            b"\x01\x14\x09a.service\x02",
            b"\x02\x07private",
        ] {
            reject_launch(bytes);
        }
    }

    #[test]
    fn denials_accept_only_known_variants_and_closed_causes() {
        use crate::v1::{ErrorClass, exact::decode};
        assert_eq!(decode(&[0]), Ok(UnlockRejectedReason::AlreadyUnlocked));
        assert!(decode::<UnlockRejectedReason>(&[1]).is_err());
        assert_eq!(
            decode(&[5, 17]),
            Ok(SecretDenialReason::VaultError(ErrorClass::Validation))
        );
        assert_eq!(
            decode(&[6, 5]),
            Ok(SecretDenialReason::PolicyUnavailable(
                ErrorClass::PolicyUnavailable
            ))
        );
        for bytes in [b"\x05\x15".as_slice(), b"\x06\x07private", b"\x07"] {
            assert!(decode::<SecretDenialReason>(bytes).is_err());
        }
        assert_eq!(decode(&[15]), Ok(LaunchDenial::TerminalUnavailable));
        assert!(decode::<LaunchDenial>(&[17]).is_err());
        assert_eq!(decode(&[2]), Ok(ProcessState::Unobserved));
        assert!(decode::<ProcessState>(&[3]).is_err());
        let denied = LaunchFailure::Denied(LaunchDenial::EntryNotFound);
        assert_eq!(decode::<LaunchFailure>(&[0, 5]).unwrap(), denied);
        assert!(decode::<LaunchFailure>(&[3]).is_err());
        assert_eq!(decode(&[3, 0, 5]), Ok(LaunchOutcome::NotLaunched(denied)));
        assert!(decode::<LaunchOutcome>(&[4]).is_err());
    }

    #[test]
    fn vault_denials_bind_wire_numbers_to_public_labels() {
        use crate::v1::ErrorClass;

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
            let bytes = [2, 0, 1, 5, number];
            let reply = Reply::SecretDelete {
                success: false,
                denial: Some(SecretDenialReason::VaultError(class)),
            };
            let MessageStorage::Public(payload) = reply.storage() else {
                panic!("a deletion refusal contains only public fields")
            };
            assert_eq!(exact::encode(&payload).unwrap(), bytes);
            let BorrowedReply::SecretDelete {
                success: false,
                denial: Some(SecretDenialReason::VaultError(decoded)),
            } = BorrowedReply::inspect(&bytes).unwrap()
            else {
                panic!("expected a vault refusal")
            };
            assert_eq!(decoded, class);
            assert_eq!(decoded.label(), label);
            assert_eq!(decoded.to_string(), label);
        }
        for invalid in [
            &[2, 0, 1, 5][..],
            &[2, 0, 1, 5, 21],
            &[2, 0, 1, 5, 19, 0],
            b"\x02\x00\x01\x05\x07private",
        ] {
            assert!(BorrowedReply::inspect(invalid).is_err());
        }
    }

    #[test]
    fn launch_denials_name_what_was_refused() {
        let work = TrustProfileName::try_from("work").unwrap();
        let ops = TrustProfileName::try_from("ops").unwrap();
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
                    candidates: vec!["a.b".into(), "c.b".into()],
                },
                "ambiguous application: a.b, c.b",
            ),
            (
                LaunchDenial::ProtectedVariable {
                    variable: "LD_PRELOAD".into(),
                },
                "a secret maps to protected variable LD_PRELOAD",
            ),
        ] {
            assert_eq!(denial.to_string(), text);
        }
    }
}
