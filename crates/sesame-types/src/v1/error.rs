const MAX_CAUSES: usize = 16;

/// Walk at most sixteen application, transport and OS errors. A cyclic native
/// cause must not block a handler. The private marker is the final visible node.
pub fn diagnostic_chain<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> impl Iterator<Item = &'a (dyn std::error::Error + 'static)> {
    std::iter::successors(Some(error), |&cause| cause.source()).take(MAX_CAUSES)
}

/// Render the public part of a bounded error chain without allocating intermediate strings.
pub struct Diagnostic<'a>(pub &'a (dyn std::error::Error + 'static));

impl std::fmt::Display for Diagnostic<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, cause) in diagnostic_chain(self.0).enumerate() {
            if cause.is::<PrivateCause>() {
                break;
            }
            if index != 0 {
                f.write_str(": ")?;
            }
            write!(f, "{cause}")?;
        }
        Ok(())
    }
}

/// The boundary between a public diagnostic and a cause for local inspection.
/// Generic error chains terminate here, including alternate and debug formatting.
#[derive(Clone)]
pub struct PrivateCause(Detail);

#[derive(Clone)]
enum Detail {
    Shared(std::sync::Arc<dyn std::error::Error + Send + Sync>),
    Reservation(std::collections::TryReserveError),
}

impl PrivateCause {
    fn detail(&self) -> &(dyn std::error::Error + 'static) {
        match &self.0 {
            Detail::Shared(error) => error.as_ref(),
            Detail::Reservation(error) => error,
        }
    }

    /// Inspect a known native type locally. Never render the returned error.
    #[must_use]
    pub fn inspect<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.detail().downcast_ref()
    }

    /// Inspect typed sources across disclosure boundaries for a local log.
    /// zbus exposes a shared I/O error as the source of a connection failure.
    #[must_use]
    pub fn errno(error: &(dyn std::error::Error + 'static)) -> Option<i32> {
        std::iter::successors(Some(error), |&cause| {
            if let Some(private) = cause.downcast_ref::<Self>() {
                Some(private.detail())
            } else {
                cause.source()
            }
        })
        .take(MAX_CAUSES)
        .find_map(|cause| {
            if let Some(shared) = cause.downcast_ref::<std::sync::Arc<std::io::Error>>() {
                shared.raw_os_error()
            } else {
                cause.downcast_ref::<std::io::Error>()?.raw_os_error()
            }
        })
    }

    pub fn new(cause: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(Detail::Shared(std::sync::Arc::from(cause.into())))
    }

    /// Decoder coordinates are safe to report without rendering the rejected document.
    #[must_use]
    pub fn position(&self) -> Option<(super::archive::Class, usize, usize)> {
        self.inspect::<super::archive::Error>()?.position()
    }

    /// Locate the first disclosure boundary. Never search through a private cause.
    #[must_use]
    pub fn decoder_position(
        error: &(dyn std::error::Error + 'static),
    ) -> Option<(super::archive::Class, usize, usize)> {
        diagnostic_chain(error).find_map(|cause| cause.downcast_ref::<Self>()?.position())
    }
}

impl From<super::archive::Error> for PrivateCause {
    fn from(error: super::archive::Error) -> Self {
        Self(Detail::Shared(std::sync::Arc::new(error)))
    }
}

impl From<std::collections::TryReserveError> for PrivateCause {
    fn from(error: std::collections::TryReserveError) -> Self {
        Self(Detail::Reservation(error))
    }
}

impl std::error::Error for PrivateCause {}

impl std::fmt::Display for PrivateCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("redacted cause")
    }
}

impl std::fmt::Debug for PrivateCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Configuration input diagnostics are public. A resource failure exposes
/// only its application class and keeps its originating error for inspection.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration error: {0}")]
    Input(String),
    #[error("configuration error: no configuration observation completed")]
    Pending,
    #[error("configuration error: configuration rejected")]
    Rejected,
    #[error("configuration error: configuration unreadable")]
    Unreadable,
    #[error("configuration error: accepted authorization policy has not been applied")]
    Unapplied,
    #[error("configuration error: {reason}")]
    Application {
        reason: super::ApplicationFailure,
        #[source]
        cause: Option<PrivateCause>,
    },
}

impl From<String> for ConfigError {
    fn from(message: String) -> Self {
        Self::Input(message)
    }
}

impl From<&str> for ConfigError {
    fn from(message: &str) -> Self {
        Self::Input(message.into())
    }
}

/// Error type for this crate and downstream consumers.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IPC error: {0}")]
    Ipc(String),

    /// Evidence of inconsistent durable history, including the failing position.
    #[error("audit history is inconsistent: {0}")]
    InvalidHistory(String),

    #[error("{operation}")]
    AuditCustody {
        operation: &'static str,
        #[source]
        cause: PrivateCause,
    },

    #[error("{detail}")]
    InvalidRecord {
        detail: &'static str,
        #[source]
        cause: PrivateCause,
    },

    /// An operation received no answer within its deadline.
    #[error("{operation} timed out after {}ms", after.as_millis())]
    Timeout {
        operation: String,
        after: std::time::Duration,
    },

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error("authorization policy unavailable")]
    PolicyUnavailable(#[source] PrivateCause),

    #[error("profile error: {0}")]
    Profile(String),

    #[error("secrets error: {0}")]
    Secrets(String),

    #[error("{operation}")]
    VaultIo {
        operation: &'static str,
        #[source]
        cause: PrivateCause,
    },

    #[error("crypto error: {0}")]
    Crypto(String),

    /// A secret was not taken into protected memory: the locked-memory
    /// limit has no room for it, or its mapping could not be made. The
    /// operation that needed it fails, and its process goes on.
    #[error("secure memory")]
    SecureMemory(#[from] sesame_memory::v1::ProtectedAllocError),

    #[error("guarded storage allocation failed")]
    GuardedAllocation(#[source] std::collections::TryReserveError),

    #[error("guarded storage length overflow")]
    GuardedLength,

    #[error("platform error: {0}")]
    Platform(String),

    #[error("extension error: {0}")]
    Extension(String),

    #[error("policy locked: {key} is controlled by {policy_source}")]
    PolicyLocked { key: String, policy_source: String },

    #[error("capability denied: {capability} not declared in extension manifest")]
    CapabilityDenied { capability: String },

    #[error("profile isolation: access to {resource} denied by isolation contract")]
    IsolationDenied { resource: String },

    #[error("validation error: {0}")]
    Validation(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("IO error")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Other(String),
}

/// Public failure categories. Wire variants: 0 `Ipc`, 1 `AuditCustody`, 2 `InvalidRecord`,
/// 3 `Timeout`, 4 `Configuration`, 5 `PolicyUnavailable`, 6 `Profile`, 7 `Secrets`, 8 `Crypto`,
/// 9 `SecureMemory`, 10 `GuardedAllocation`, 11 `GuardedLength`, 12 `Platform`, 13 `Extension`,
/// 14 `PolicyLocked`, 15 `CapabilityDenied`, 16 `IsolationDenied`, 17 `Validation`,
/// 18 `NotFound`, 19 `Io`, 20 `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum ErrorClass {
    Ipc = 0,
    AuditCustody = 1,
    InvalidRecord = 2,
    Timeout = 3,
    Configuration = 4,
    PolicyUnavailable = 5,
    Profile = 6,
    Secrets = 7,
    Crypto = 8,
    SecureMemory = 9,
    GuardedAllocation = 10,
    GuardedLength = 11,
    Platform = 12,
    Extension = 13,
    PolicyLocked = 14,
    CapabilityDenied = 15,
    IsolationDenied = 16,
    Validation = 17,
    NotFound = 18,
    Io = 19,
    Other = 20,
}

impl ErrorClass {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ipc => "ipc",
            Self::AuditCustody => "audit-custody",
            Self::InvalidRecord => "invalid-record",
            Self::Timeout => "timeout",
            Self::Configuration => "configuration",
            Self::PolicyUnavailable => "policy-unavailable",
            Self::Profile => "profile",
            Self::Secrets => "secrets",
            Self::Crypto => "crypto",
            Self::SecureMemory => "secure-memory",
            Self::GuardedAllocation => "guarded-allocation",
            Self::GuardedLength => "guarded-length",
            Self::Platform => "platform",
            Self::Extension => "extension",
            Self::PolicyLocked => "policy-locked",
            Self::CapabilityDenied => "capability-denied",
            Self::IsolationDenied => "isolation-denied",
            Self::Validation => "validation",
            Self::NotFound => "not-found",
            Self::Io => "io",
            Self::Other => "other",
        }
    }
}

impl std::fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

impl Error {
    /// Stable diagnostic label. Payloads and operating-system details stay local.
    #[must_use]
    pub const fn class(&self) -> &'static str {
        self.category().label()
    }

    /// Only the closed category can cross the bus.
    #[must_use]
    pub const fn category(&self) -> ErrorClass {
        match self {
            Self::Ipc(_) => ErrorClass::Ipc,
            Self::AuditCustody { .. } => ErrorClass::AuditCustody,
            Self::InvalidHistory(_) | Self::InvalidRecord { .. } => ErrorClass::InvalidRecord,
            Self::Timeout { .. } => ErrorClass::Timeout,
            Self::Config(_) => ErrorClass::Configuration,
            Self::PolicyUnavailable(_) => ErrorClass::PolicyUnavailable,
            Self::Profile(_) => ErrorClass::Profile,
            Self::Secrets(_) => ErrorClass::Secrets,
            Self::Crypto(_) => ErrorClass::Crypto,
            Self::SecureMemory(_) => ErrorClass::SecureMemory,
            Self::GuardedAllocation(_) => ErrorClass::GuardedAllocation,
            Self::GuardedLength => ErrorClass::GuardedLength,
            Self::Platform(_) => ErrorClass::Platform,
            Self::Extension(_) => ErrorClass::Extension,
            Self::PolicyLocked { .. } => ErrorClass::PolicyLocked,
            Self::CapabilityDenied { .. } => ErrorClass::CapabilityDenied,
            Self::IsolationDenied { .. } => ErrorClass::IsolationDenied,
            Self::Validation(_) => ErrorClass::Validation,
            Self::NotFound(_) => ErrorClass::NotFound,
            Self::Io(_) | Self::VaultIo { .. } => ErrorClass::Io,
            Self::Other(_) => ErrorClass::Other,
        }
    }

    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }

    /// Keep the operation public and the complete underlying failure local.
    pub fn audit_custody<E>(operation: &'static str) -> impl FnOnce(E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        move |cause| Self::AuditCustody {
            operation,
            cause: PrivateCause::new(cause),
        }
    }

    /// Keep reservation failures inline even when the audit store is out of memory.
    pub fn audit_storage(
        operation: &'static str,
    ) -> impl FnOnce(std::collections::TryReserveError) -> Self {
        move |cause| Self::AuditCustody {
            operation,
            cause: cause.into(),
        }
    }

    /// Local storage pressure provides no evidence about a key or vault.
    #[must_use]
    pub const fn is_memory_refusal(&self) -> bool {
        matches!(
            self,
            Self::SecureMemory(_)
                | Self::GuardedAllocation(_)
                | Self::GuardedLength
                | Self::AuditCustody {
                    cause: PrivateCause(Detail::Reservation(_)),
                    ..
                }
        )
    }
}

pub type Result<T> = std::result::Result<T, Error>;

// ============================================================================
// Secret Key Validation
// ============================================================================

/// Validate a secret key name.
///
/// Rejects keys that are empty, contain path traversal patterns, path
/// separators, or exceed 256 characters. Applied at both the CLI trust
/// boundary and in sesame-daemon-secrets as defense-in-depth.
///
/// # Errors
///
/// Returns `Error::Validation` if the key is empty, too long, contains
/// path traversal (`..`), or path separators (`/`, `\`).
pub fn validate_secret_key(key: &str) -> Result<()> {
    if key.is_empty() {
        return Err(Error::Validation("secret key must not be empty".into()));
    }
    if key.len() > 256 {
        return Err(Error::Validation(format!(
            "secret key exceeds 256 characters (got {})",
            key.len()
        )));
    }
    if key.contains("..") {
        return Err(Error::Validation(
            "secret key must not contain '..' (path traversal)".into(),
        ));
    }
    if key.contains('/') || key.contains('\\') {
        return Err(Error::Validation(
            "secret key must not contain path separators ('/' or '\\')".into(),
        ));
    }
    if key.contains('\0') {
        return Err(Error::Validation(
            "secret key must not contain null bytes".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Cycle;

    impl std::fmt::Display for Cycle {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("cycle")
        }
    }

    impl std::error::Error for Cycle {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self)
        }
    }

    #[test]
    fn audit_storage_refusal_is_inline_and_terminates_diagnostics() {
        use std::collections::TryReserveError;
        use std::error::Error as _;
        let failure = String::new().try_reserve(usize::MAX).unwrap_err();
        let error = Error::audit_storage("audit storage unavailable")(failure.clone());
        assert!(error.is_memory_refusal());
        let cause = error
            .source()
            .unwrap()
            .downcast_ref::<PrivateCause>()
            .unwrap();
        assert!(matches!(&cause.0, Detail::Reservation(_)));
        assert_eq!(cause.inspect::<TryReserveError>(), Some(&failure));
        assert_eq!(PrivateCause::errno(&error), None);
        assert!(cause.source().is_none());
        assert_eq!(Diagnostic(&error).to_string(), "audit storage unavailable");
    }

    #[test]
    fn generic_chain_walkers_cannot_reach_private_details() {
        use std::error::Error as _;
        let error =
            Error::PolicyUnavailable(PrivateCause::new(std::io::Error::other("private-marker")));
        let boundary = error.source().unwrap();
        assert!(boundary.is::<PrivateCause>());
        assert!(boundary.source().is_none());
        assert!(!format!("{error:#} {error:?} {boundary:#?}").contains("private-marker"));
        let nested = PrivateCause::new(PrivateCause::new(std::io::Error::from_raw_os_error(13)));
        assert_eq!(PrivateCause::errno(&nested), Some(13));
        assert_eq!(PrivateCause::errno(&PrivateCause::new(Cycle)), None);
    }

    #[test]
    fn inspection_stops_at_the_first_private_boundary_or_the_depth_limit() {
        assert_eq!(PrivateCause::errno(&Cycle), None);
        let io = std::sync::Arc::new(std::io::Error::from_raw_os_error(13));
        let policy = Error::PolicyUnavailable(PrivateCause::new(io));
        assert_eq!(PrivateCause::errno(&policy), Some(13));
        assert_eq!(
            Diagnostic(&policy).to_string(),
            "authorization policy unavailable"
        );
        assert_eq!(diagnostic_chain(&Cycle).take(17).count(), 16);
        assert_eq!(Diagnostic(&Cycle).to_string(), ["cycle"; 16].join(": "));
        let inner = super::super::archive::stored::<u32>(b"!", "invalid number").unwrap_err();
        assert_eq!(Diagnostic(&inner).to_string(), "invalid number");
        assert!(PrivateCause::decoder_position(&inner).is_some());
        let private = PrivateCause::new(inner);
        assert_eq!(diagnostic_chain(&private).count(), 1);
        assert_eq!(PrivateCause::decoder_position(&private), None);
    }
}
