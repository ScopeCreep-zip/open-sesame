use serde::{Deserialize, Serialize};

use crate::profile::TrustProfileName;

/// Why an unlock request was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockRejectedReason {
    /// System is already unlocked. Distinct from wrong password.
    AlreadyUnlocked,
}

/// Why a secret operation was denied (typed denial, replaces ambiguous empty responses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretDenialReason {
    Locked,
    ProfileNotActive,
    AccessDenied,
    RateLimited,
    NotFound,
    VaultError(String),
    /// No accepted, applicable authorization policy is available at admission.
    PolicyUnavailable(String),
}

/// Why a launch was denied. Machine-readable so the WM can take action
/// (e.g. prompt for vault unlock when `VaultsLocked`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchDenial {
    /// One or more required vaults are locked. The WM can offer inline unlock.
    VaultsLocked {
        locked_profiles: Vec<TrustProfileName>,
    },
    /// Required secrets were not found (configuration error, not lock state).
    /// Count is opaque to avoid revealing which secrets exist.
    SecretNotFound { missing_count: u32 },
    /// Rate limiting on secret access.
    RateLimited,
    /// A trust profile referenced by a tag does not exist in config.
    ProfileNotFound { profile: String },
    /// A launch profile referenced by a tag does not exist.
    LaunchProfileNotFound {
        profile: String,
        launch_profile: String,
    },
    /// Desktop entry not found in the launcher cache.
    EntryNotFound,
    /// The requested id matches no entry exactly and more than one entry
    /// loosely (case-insensitive id or last dot-separated segment).
    /// `candidates` lists the matching entry ids, sorted.
    EntryAmbiguous { candidates: Vec<String> },
    /// A launch profile secret maps to an environment variable no secret
    /// may set (`secret_env::is_protected_env_var`).
    ProtectedVariable { variable: String },
    /// The entry's `OnlyShowIn`/`NotShowIn` excludes every desktop of
    /// `$XDG_CURRENT_DESKTOP` (`desktops`, in order).
    NotShownIn { desktops: Vec<String> },
    /// The entry's `TryExec` program is not installed.
    TryExecMissing { program: String },
    /// The entry names no desktop action `action`.
    ActionNotFound { action: String },
    /// The entry's `Exec` (or the action's) is not a valid command line.
    ExecInvalid { reason: String },
    /// A file to open is a `file:` URI that names no local path
    /// (`file_uri_to_path`); `reason` says why.
    UriInvalid { uri: String, reason: String },
    /// The program a command line runs is not in the executable search
    /// path (or, named by a path, does not exist).
    ProgramNotFound { program: String },
    /// The program a command line runs exists at `path` without
    /// permission to execute it.
    ProgramNotExecutable { path: String },
    /// The entry runs in a terminal (`Terminal=true`) and no terminal
    /// is installed.
    TerminalUnavailable,
    /// No user service manager starts applications in this session;
    /// `reason` says why (no session bus, or a manager refusing or
    /// predating transient application services).
    ServiceManagerUnavailable { reason: String },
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
            Self::ExecInvalid { reason } => write!(f, "invalid Exec: {reason}"),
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

/// How long daemon-launcher takes at most to decide a launch: past it,
/// what has not been confirmed is reported as such
/// ([`LaunchFailure::Unconfirmed`]) and stopped.
pub const LAUNCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

/// How long daemon-launcher waits, past [`LAUNCH_DEADLINE`], for the
/// service manager to confirm it stopped the unit of a start it could not
/// confirm.
pub const LAUNCH_STOP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(4);

/// How long a requester waits for a launch's outcome: the launcher's
/// deadline, the time it takes to stop what it could not confirm, and
/// three seconds for the answer to cross the bus.
pub const LAUNCH_REPLY_TIMEOUT: std::time::Duration = LAUNCH_DEADLINE
    .saturating_add(LAUNCH_STOP_DEADLINE)
    .saturating_add(std::time::Duration::from_secs(3));

/// What the launcher observed after the helper's report connection closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessState {
    /// The process was present and neither dead nor a zombie.
    Running,
    /// The process ended; EOF alone cannot distinguish exit from a pre-exec kill.
    Ended,
    /// The PID was not visible, or its state could not be read.
    Unobserved,
}

/// One process a launch started: the process that was about to execute
/// the application's program and reported no failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchedProcess {
    /// The process's id as daemon-launcher sees it, read from the kernel;
    /// `None` for a process in a PID namespace it does not see (a
    /// sandboxed wrapper ran it).
    pub pid: Option<u32>,
    /// The transient systemd service the launch started. The process runs
    /// in it unless a wrapper ran the application elsewhere (a terminal
    /// handing the command to an instance already running).
    pub unit: String,
    /// The files or URIs this process was given.
    pub uris: Vec<String>,
    /// The process observation when its report closed.
    pub state: ProcessState,
}

/// Why a launch, or one start of an application's process within it, did
/// not produce what it was to: the one form of a launch's failure, in a
/// helper's report, a start's result and a launch's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchFailure {
    /// Refused for a reason the requester can act on (a locked vault, a
    /// program that is not installed or not this user's to execute): the
    /// application's program did not execute.
    Denied(LaunchDenial),
    /// A step failed before the application's program executed, or its
    /// execution did (a spawn error, an unreadable secret, configuration
    /// state); the text describes it.
    Failed(String),
    /// Whether the application's program executed is unknown; the text
    /// says what is known (an activation unanswered, a start that reported
    /// nothing and whether its unit's stop was confirmed). Launching again
    /// may start the application a second time.
    Unconfirmed(String),
}

impl std::fmt::Display for LaunchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(denial) => denial.fmt(f),
            Self::Failed(reason) | Self::Unconfirmed(reason) => f.write_str(reason),
        }
    }
}

/// The outcome of a `LaunchExecute` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchOutcome {
    /// Every invocation of the application's command line started a
    /// process: one each (an entry taking one file at a time runs once
    /// per file).
    Launched { processes: Vec<LaunchedProcess> },
    /// Some invocations started (`processes`) before one did not, or was
    /// not confirmed to (`failure`); the invocations after it were not
    /// attempted. Launching the request again starts the started ones a
    /// second time.
    PartiallyLaunched {
        processes: Vec<LaunchedProcess>,
        failure: LaunchFailure,
    },
    /// The application accepted an activation over D-Bus on its well-known
    /// name `bus_name` (`DBusActivatable=true`). An activation carries no
    /// environment: neither `SESAME_PROFILE`, `SESAME_APP_ID` and
    /// `SESAME_SOCKET` nor anything else of the launch reaches the
    /// application, which may have been running already.
    Activated { bus_name: String },
    /// No invocation was confirmed to start, and nothing was activated:
    /// the [`LaunchFailure`] says whether nothing started or whether that
    /// is unknown.
    NotLaunched(LaunchFailure),
}

#[cfg(test)]
mod tests {
    use super::*;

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
