//! Pluggable authentication backends for vault unlock.
//!
//! One `VaultAuthBackend` per factor, registered in `AuthDispatcher`. A
//! client unlocks a vault by walking the factors the secrets daemon reports it
//! still requires (`remaining_factors`), providing each through its
//! backend, and reading the secrets daemon's answer to each submission
//! (`FactorProgress`).
//!
//! Vault file locations come from `sesame_layout::v1::Layout::vault_file`;
//! files holding key material are written and destroyed through
//! `sesame_layout::v1::file` (owner-only). The vault metadata is read and
//! written through custody of the vault directory
//! (`sesame_platform_unix::v1::custody`) on Unix.

mod agent;
mod backend;
mod dispatcher;
mod keyring;
mod password;
mod progress;
pub mod salt;
mod ssh;
mod ssh_types;
#[cfg(test)]
mod test_support;
mod vault_meta;
mod wrapped_key;

pub use backend::{
    AuthInteraction, FactorContribution, HeldEnrollment, UnlockOutcome, VaultAuthBackend,
    combine_factor_pieces,
};
pub use dispatcher::AuthDispatcher;
pub use keyring::{KEYRING_SERVICE, PlatformKeyringBackend, keyring_credential};
pub use password::PasswordBackend;
pub use progress::{FactorProgress, ResponseError, remaining_factors};
pub use ssh::{
    AgentKey, SshAgentBackend, eligible_agent_keys, require_agent_key, same_fingerprint,
};
pub use ssh_types::{ENROLLMENT_VERSION, EnrollmentBlob, SshKeyType};
pub use vault_meta::{
    EnrolledFactor, MetadataPublication, RESET, VAULT_META_VERSION, VaultAlgorithms, VaultKeying,
    VaultMetadata,
};
pub use wrapped_key::{WRAPPED_KEY_VERSION, WrappedKey};

/// Errors from authentication backends.
///
/// Native causes stay local. Enrollment replies carry only the projection
/// from [`AuthError::enrollment_failure`].
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("backend not applicable: {0}")]
    BackendNotApplicable(String),
    #[error("enrollment not found for profile '{0}'")]
    NotEnrolled(String),
    /// A published vault without the salt its keys derive from: no factor
    /// opens it, and `sesame init` creates nothing over it.
    #[error(
        "vault '{0}' has no salt, so no factor opens it. Remediation: Restore the salt from a \
         backup, or destroy every vault: {reset}",
        reset = vault_meta::RESET
    )]
    SaltMissing(String),
    #[error("SSH agent unavailable: {0}")]
    AgentUnavailable(String),
    #[error("unsupported key type: {0}")]
    UnsupportedKeyType(String),
    #[error("key unwrap failed (wrong key or tampered blob)")]
    UnwrapFailed,
    #[error("enrollment blob invalid: {0}")]
    InvalidBlob(String),
    /// A vault file that is not an enrollment (the metadata, the salt) is
    /// corrupt, of another format version, or cannot be serialized; the
    /// message names the file.
    #[error("{0}")]
    InvalidVaultFile(String),
    #[error(transparent)]
    Metadata(#[from] vault_meta::MetadataError),
    #[error("vault metadata buffer unavailable")]
    MetadataBuffer(#[from] sesame_types::v1::OutputError),
    #[error("vault metadata reader resources unavailable")]
    MetadataResource(#[source] sesame_types::v1::exact::DecodeError),
    /// The enrollment is longer than its file may be, or its bytes had no
    /// storage. No file was changed.
    #[error("vault metadata not encoded")]
    MetadataEncoding(#[from] sesame_types::v1::exact::EncodeError),
    #[error("vault metadata processing stopped")]
    MetadataStopped(#[from] sesame_types::v1::exact::driver::Stopped),
    /// The platform keyring holds something other than a 32-byte KEK under
    /// a vault's credential; the message names the credential.
    #[error("{0}")]
    MalformedKek(String),
    #[error("SSH key {0} is not loaded in the agent (list loaded keys with `ssh-add -l`)")]
    KeyNotInAgent(String),
    #[error("SSH agent protocol error: {0}")]
    AgentProtocolError(String),
    #[error("the platform keyring holds no {0} (re-enroll with `sesame keyring enroll`)")]
    KeyringEntryMissing(String),
    #[error("platform keyring")]
    Keyring(#[from] sesame_types::v1::CredentialError),
    #[error("I/O error")]
    Io(#[from] std::io::Error),
    /// Publication state of a vault-file write. A published but non-durable
    /// write must not be retried as though the destination were unchanged.
    #[error(transparent)]
    Write(#[from] sesame_layout::v1::file::WriteError),
    #[error(transparent)]
    Layout(#[from] sesame_layout::v1::Error),
    #[error("system clock is before the Unix epoch: {0}")]
    Clock(std::time::SystemTimeError),
    /// A primitive of `sesame_crypto` failed (the OS random source, or an
    /// encryption that is not an unwrap).
    #[error(transparent)]
    Crypto(#[from] sesame_types::v1::Error),
}

impl AuthError {
    /// A failed metadata replacement can still have installed the new file.
    /// Revoking its factor in that case would invalidate the live enrollment.
    #[must_use]
    pub fn published(&self) -> bool {
        matches!(
            self,
            Self::Write(sesame_layout::v1::file::WriteError::PublishedNotDurable(_))
        )
    }

    /// Classify a failed backend unlock before any factor has been sent.
    /// Local storage or provider failures say nothing about the submitted key.
    #[must_use]
    pub fn keyring_failure(&self) -> sesame_types::v1::KeyringFailure {
        use sesame_types::v1::KeyringFailure;
        use sesame_types::v1::exact::driver::Stopped;
        match self {
            Self::Keyring(error) => error.keyring_failure(),
            Self::MetadataStopped(Stopped::Deadline) => KeyringFailure::TimedOut,
            Self::Io(_)
            | Self::Write(_)
            | Self::Layout(_)
            | Self::MetadataBuffer(_)
            | Self::MetadataResource(_)
            | Self::MetadataEncoding(_)
            | Self::MetadataStopped(Stopped::Refused)
            | Self::Crypto(_)
            | Self::Clock(_) => KeyringFailure::StorageUnavailable,
            Self::UnwrapFailed => KeyringFailure::FactorRefused,
            Self::AgentUnavailable(_) | Self::AgentProtocolError(_) => {
                KeyringFailure::StoreUnreachable
            }
            Self::Metadata(_)
            | Self::InvalidVaultFile(_)
            | Self::BackendNotApplicable(_)
            | Self::NotEnrolled(_)
            | Self::SaltMissing(_)
            | Self::UnsupportedKeyType(_)
            | Self::InvalidBlob(_)
            | Self::MalformedKek(_)
            | Self::KeyNotInAgent(_)
            | Self::KeyringEntryMissing(_) => KeyringFailure::Enrollment(self.enrollment_failure()),
        }
    }

    /// Public outcome of an enrollment read. Only a missing file establishes absence.
    #[must_use]
    pub fn enrollment_failure(&self) -> sesame_types::v1::EnrollmentFailure {
        use sesame_types::v1::EnrollmentFailure;
        match self {
            Self::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
                EnrollmentFailure::Missing
            }
            Self::InvalidVaultFile(_) | Self::Metadata(_) => EnrollmentFailure::Invalid,
            Self::BackendNotApplicable(_)
            | Self::NotEnrolled(_)
            | Self::SaltMissing(_)
            | Self::AgentUnavailable(_)
            | Self::UnsupportedKeyType(_)
            | Self::UnwrapFailed
            | Self::InvalidBlob(_)
            | Self::MetadataBuffer(_)
            | Self::MetadataResource(_)
            | Self::MetadataEncoding(_)
            | Self::MetadataStopped(_)
            | Self::MalformedKek(_)
            | Self::KeyNotInAgent(_)
            | Self::AgentProtocolError(_)
            | Self::KeyringEntryMissing(_)
            | Self::Keyring(_)
            | Self::Io(_)
            | Self::Write(_)
            | Self::Layout(_)
            | Self::Clock(_)
            | Self::Crypto(_) => EnrollmentFailure::Unreadable,
        }
    }

    /// What a failed decryption of a wrapped master key is: a wrong key
    /// or a tampered blob ([`AuthError::UnwrapFailed`]), unless the key was
    /// right and protected memory had no room for the master key
    /// ([`AuthError::Crypto`]). The second is no wrong key, and is never
    /// reported or counted as one.
    pub(crate) fn of_unwrap(error: sesame_types::v1::Error) -> Self {
        if error.is_memory_refusal() {
            Self::Crypto(error)
        } else {
            Self::UnwrapFailed
        }
    }

    /// This error of reading the file at `path`: a blob that does not
    /// parse is named by the file it was read from.
    pub(crate) fn in_file(self, path: &std::path::Path) -> Self {
        match self {
            Self::InvalidBlob(reason) => Self::InvalidBlob(format!("{}: {reason}", path.display())),
            other => other,
        }
    }
}

impl From<AuthError> for sesame_types::v1::Error {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Io(io) => Self::Io(io),
            AuthError::Write(write) => Self::Io(write.into()),
            AuthError::Layout(layout) => layout.into(),
            AuthError::Crypto(crypto) => crypto,
            other => Self::Secrets(other.to_string()),
        }
    }
}

#[cfg(test)]
mod publication_tests {
    use super::*;

    #[test]
    fn metadata_stops_preserve_the_cause_without_rejecting_the_factor() {
        use sesame_types::v1::exact::driver::Stopped;
        use sesame_types::v1::{EnrollmentFailure, KeyringFailure};
        use std::error::Error as _;

        for (reason, failure) in [
            (Stopped::Deadline, KeyringFailure::TimedOut),
            (Stopped::Refused, KeyringFailure::StorageUnavailable),
        ] {
            let error = AuthError::from(reason);
            assert_eq!(
                error.source().unwrap().downcast_ref::<Stopped>(),
                Some(&reason)
            );
            assert_eq!(error.keyring_failure(), failure);
            assert_eq!(error.enrollment_failure(), EnrollmentFailure::Unreadable);
        }
    }

    #[test]
    fn keyring_storage_and_provider_failures_are_distinct_from_refusal() {
        use sesame_types::v1::{
            CredentialError, Error, KeyringFailure, PrivateCause, ProtectedAllocError,
        };
        for error in [
            AuthError::from(CredentialError::Storage(ProtectedAllocError::Unsupported)),
            AuthError::of_unwrap(Error::SecureMemory(ProtectedAllocError::Unsupported)),
            AuthError::of_unwrap(Error::GuardedLength),
            AuthError::from(std::io::Error::from_raw_os_error(13)),
        ] {
            assert_eq!(error.keyring_failure(), KeyringFailure::StorageUnavailable);
        }
        for error in [
            CredentialError::Unavailable(PrivateCause::new("private-marker")),
            CredentialError::Platform(PrivateCause::new("private-marker")),
        ] {
            assert_eq!(
                AuthError::from(error).keyring_failure(),
                KeyringFailure::StoreUnreachable
            );
        }
        for error in [
            AuthError::UnwrapFailed,
            AuthError::from(CredentialError::Dismissed),
            AuthError::from(CredentialError::Locked(PrivateCause::new("private-marker"))),
        ] {
            assert_eq!(error.keyring_failure(), KeyringFailure::FactorRefused);
        }
        assert_eq!(
            AuthError::InvalidVaultFile("private-marker".into()).keyring_failure(),
            KeyringFailure::Enrollment(sesame_types::v1::EnrollmentFailure::Invalid)
        );
        for error in [
            AuthError::from(CredentialError::Ambiguous {
                id: keyring_credential(&test_support::test_profile()),
                count: 2,
            }),
            AuthError::NotEnrolled("private-marker".into()),
            AuthError::InvalidBlob("private-marker".into()),
            AuthError::MalformedKek("private-marker".into()),
            AuthError::KeyringEntryMissing("private-marker".into()),
        ] {
            assert_eq!(
                error.keyring_failure(),
                KeyringFailure::Enrollment(sesame_types::v1::EnrollmentFailure::Unreadable)
            );
        }
    }

    #[test]
    fn publication_state_survives_authentication_and_core_error_boundaries() {
        for published in [false, true] {
            let source = std::io::Error::other("directory sync failed");
            let write = if published {
                sesame_layout::v1::file::WriteError::PublishedNotDurable(source)
            } else {
                sesame_layout::v1::file::WriteError::NotPublished(source)
            };
            let auth = AuthError::from(write);
            assert_eq!(auth.published(), published);
            assert!(matches!(&auth, AuthError::Write(_)));
            let sesame_types::v1::Error::Io(io) = sesame_types::v1::Error::from(auth) else {
                panic!("write publication state lost");
            };
            let write = io
                .get_ref()
                .unwrap()
                .downcast_ref::<sesame_layout::v1::file::WriteError>()
                .unwrap();
            assert_eq!(
                matches!(
                    write,
                    sesame_layout::v1::file::WriteError::PublishedNotDurable(_)
                ),
                published,
            );
        }
    }
}
