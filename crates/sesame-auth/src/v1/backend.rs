//! Core trait and types for pluggable authentication backends.

use crate::v1::AuthError;
use crate::v1::vault_meta::VaultKeying;
use dcbor::TryClone;
use sesame_crypto::v1::{KeyContext, SecureBytes};
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{
    AuthFactorId, FactorMetadata, HkdfAlgorithm, SecretsRequest, SensitiveBytes, TrustProfileName,
    own_text,
};

/// What kind of user interaction a backend requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthInteraction {
    /// No interaction -- backend can unlock silently (an SSH agent holding a software key).
    None,
    /// Password/PIN entry required (keyboard input).
    PasswordEntry,
    /// Physical touch on hardware token required (FIDO2, PIV with touch policy).
    HardwareTouch,
}

/// Which piece of the unlock this backend is providing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorContribution {
    /// This backend provides a complete master key (unwrapped independently).
    /// Used in `Any` and `Policy` modes.
    CompleteMasterKey,
    /// This backend provides a factor piece for combined derivation.
    /// Used in `All` mode where the master key is HKDF'd from all pieces.
    FactorPiece,
}

/// The master key of an `All`-policy vault: the vault's `hkdf` derivation
/// (`KeyContext::CombinedMasterKey`) over every factor's piece,
/// concatenated in `AuthFactorId` order. Vault creation and unlock both
/// derive it here, so they cannot disagree.
///
/// # Errors
///
/// Refuses an unrepresentable transcript, an allocation failure, or a
/// protected-memory refusal for the derived key.
pub fn combine_factor_pieces<'a>(
    profile: &TrustProfileName,
    hkdf: HkdfAlgorithm,
    pieces: impl IntoIterator<Item = (AuthFactorId, &'a [u8])>,
) -> sesame_types::v1::Result<SecureBytes> {
    let combined = factor_transcript(pieces, Vec::try_reserve_exact)?;
    sesame_crypto::v1::derive_key(
        hkdf,
        &KeyContext::CombinedMasterKey(profile),
        combined.as_ref(),
    )
}

fn transcript_length(current: usize, additional: usize) -> sesame_types::v1::Result<usize> {
    current
        .checked_add(additional)
        .ok_or(sesame_types::v1::Error::GuardedLength)
}

fn factor_transcript<'a>(
    pieces: impl IntoIterator<Item = (AuthFactorId, &'a [u8])>,
    reserve: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), std::collections::TryReserveError>,
) -> sesame_types::v1::Result<sesame_types::v1::GuardedRecord> {
    use sesame_types::v1::Error::GuardedAllocation;
    let mut ordered = Vec::new();
    let mut length = 0usize;
    for (id, piece) in pieces {
        length = transcript_length(length, piece.len())?;
        ordered.try_reserve(1).map_err(GuardedAllocation)?;
        ordered.push((id, ordered.len(), piece));
    }
    // Preserve submission order for equal IDs without a sorting allocation.
    ordered.sort_unstable_by_key(|&(id, index, _)| (id, index));
    // A growing Vec would free earlier prefixes outside the wipe guard.
    let mut combined = zeroize::Zeroizing::new(Vec::new());
    reserve(&mut combined, length).map_err(GuardedAllocation)?;
    for (_, _, piece) in ordered {
        combined.extend_from_slice(piece);
    }
    Ok(combined.into())
}

/// Result of a successful backend unlock: the master key the backend
/// unwrapped, which the secrets daemon receives as one factor of the vault's
/// auth policy.
pub struct UnlockOutcome {
    /// The unwrapped 32-byte master key.
    pub master_key: SecureBytes,
    /// What the backend states of the unlock for the audit record, each fact
    /// under the backend's own key.
    pub audit_metadata: FactorMetadata,
    /// Which factor this outcome represents.
    pub factor_id: AuthFactorId,
}

/// What a backend states of its unlock for the audit record: each fact under
/// the backend's own key, a key stated twice keeping its last value.
///
/// # Errors
/// `Error::GuardedAllocation` when a fact has no storage: a local refusal,
/// which says nothing of the factor.
///
/// # Panics
/// When a backend declares a key that is no identifier.
pub(crate) fn audit_metadata<const N: usize>(
    facts: [(&'static str, &str); N],
) -> sesame_types::v1::Result<FactorMetadata> {
    use sesame_types::v1::Error::GuardedAllocation;
    let mut metadata = FactorMetadata::default();
    metadata.try_reserve(N).map_err(GuardedAllocation)?;
    for (key, value) in facts {
        let key = own_text(key).map_err(GuardedAllocation)?;
        let key = Identifier::new(key).expect("a backend's keys are identifiers");
        let value = Text::from(own_text(value).map_err(GuardedAllocation)?);
        metadata.insert(key, value).map_err(GuardedAllocation)?;
    }
    Ok(metadata)
}

impl UnlockOutcome {
    /// The `FactorSubmit` request carrying this outcome to the secrets daemon
    /// for `profile`. The master key moves into the request's protected
    /// allocation without a heap copy.
    ///
    /// # Errors
    /// Refuses unavailable profile storage before releasing key custody.
    pub fn into_factor_submit(
        self,
        profile: &TrustProfileName,
    ) -> Result<SecretsRequest, std::collections::TryReserveError> {
        let profile = profile.try_clone()?;
        let key_material = self
            .master_key
            .into_protected_alloc()
            .map_or_else(SensitiveBytes::empty, SensitiveBytes::from);
        Ok(SecretsRequest::FactorSubmit {
            factor_id: self.factor_id,
            key_material,
            profile,
            audit_metadata: self.audit_metadata,
        })
    }
}

/// A backend's enrollment as it stands before another replaces it: the
/// bytes of its file, whatever they hold, and the key the platform's store
/// keeps for it, where the backend has one.
pub struct HeldEnrollment {
    file: Vec<u8>,
    pub(crate) kek: Option<SensitiveBytes>,
}

impl HeldEnrollment {
    /// The enrollment whose file is at `path`, `None` where there is none.
    ///
    /// # Errors
    ///
    /// The file is there and is not read.
    pub fn of_file(path: &std::path::Path) -> Result<Option<Self>, AuthError> {
        match std::fs::read(path) {
            Ok(file) => Ok(Some(Self { file, kek: None })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AuthError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read enrollment {}: {e}", path.display()),
            ))),
        }
    }

    /// Put the file back at `path`.
    ///
    /// # Errors
    ///
    /// The `sesame_layout::v1::file::write` errors.
    pub fn write_file(&self, path: &std::path::Path) -> Result<(), AuthError> {
        Ok(sesame_layout::v1::file::write(
            path,
            &self.file,
            sesame_layout::v1::file::Mode::OwnerOnly,
        )?)
    }
}

/// A pluggable authentication backend for vault unlock.
#[async_trait::async_trait]
pub trait VaultAuthBackend: Send + Sync {
    /// Which auth factor this backend provides.
    fn factor_id(&self) -> AuthFactorId;

    /// Human-readable name for audit logs and overlay display.
    fn name(&self) -> &'static str;

    /// Short identifier for IPC messages and config.
    fn backend_id(&self) -> &'static str;

    /// Whether this backend has an enrollment for the profile.
    ///
    /// # Errors
    ///
    /// When the enrollment's presence cannot be determined.
    fn is_enrolled(&self, profile: &TrustProfileName, layout: &Layout) -> Result<bool, AuthError>;

    /// Whether this backend can currently perform an unlock: enrolled, and
    /// its external dependency (agent, entered password) is present. Must
    /// be fast (< 100ms).
    ///
    /// # Errors
    ///
    /// When the enrollment exists but cannot be read or parsed.
    async fn can_unlock(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
    ) -> Result<bool, AuthError>;

    /// What kind of user interaction this backend requires.
    fn requires_interaction(&self) -> AuthInteraction;

    /// Unwrap the master key of `profile`'s vault, deriving the KEK under
    /// the vault's `keying`.
    ///
    /// # Errors
    ///
    /// The backend's enrollment, derivation, and unwrap errors.
    async fn unlock(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
        keying: &VaultKeying,
    ) -> Result<UnlockOutcome, AuthError>;

    /// Enroll this backend for a profile: wrap `master_key` under a KEK
    /// derived with the vault's `keying`.
    ///
    /// `credential` names which of the backend's credentials to enroll
    /// (SSH agent: the key fingerprint, with or without `SHA256:`); a
    /// backend with one credential ignores it.
    ///
    /// An enrollment already there is replaced. One that fails can leave
    /// what it wrote: the caller takes [`held`](Self::held) first and puts
    /// it back, or revokes where there was none.
    ///
    /// # Errors
    ///
    /// The backend's credential, derivation, wrap, and write errors.
    async fn enroll(
        &self,
        profile: &TrustProfileName,
        master_key: &SecureBytes,
        layout: &Layout,
        keying: &VaultKeying,
        credential: Option<&str>,
    ) -> Result<(), AuthError>;

    /// This backend's enrollment as it stands, `None` where there is none:
    /// what [`restore`](Self::restore) puts back.
    ///
    /// # Errors
    ///
    /// The enrollment is there and cannot be read whole.
    async fn held(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
    ) -> Result<Option<HeldEnrollment>, AuthError>;

    /// Put `held` back in place of the enrollment there is now.
    ///
    /// # Errors
    ///
    /// The backend's write errors.
    async fn restore(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
        held: &HeldEnrollment,
    ) -> Result<(), AuthError>;

    /// Remove enrollment for this backend: the enrollment file is
    /// zero-filled and removed. Absent enrollment is not an error.
    async fn revoke(&self, profile: &TrustProfileName, layout: &Layout) -> Result<(), AuthError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::profile;

    #[test]
    fn outcome_becomes_the_factor_submission() {
        let outcome = UnlockOutcome {
            master_key: SecureBytes::try_new(vec![5; 32]).unwrap(),
            audit_metadata: audit_metadata([
                ("backend", "ssh-agent"),
                // A fingerprint's spelling is kept, whatever characters it has.
                ("ssh_fingerprint", "SHA256:e\u{301}"),
            ])
            .unwrap(),
            factor_id: AuthFactorId::SshAgent,
        };
        let name = profile("work");
        match outcome.into_factor_submit(&name).unwrap() {
            SecretsRequest::FactorSubmit {
                factor_id,
                key_material,
                profile: submitted,
                audit_metadata,
            } => {
                assert_eq!(factor_id, AuthFactorId::SshAgent);
                assert_eq!(key_material.as_bytes(), &[5; 32]);
                assert_eq!(submitted.as_ref(), "work");
                assert_ne!(submitted.as_ref().as_ptr(), name.as_ref().as_ptr());
                let stated = |key| audit_metadata.get(key).map(Text::as_str);
                assert_eq!(audit_metadata.len(), 2);
                assert_eq!(stated("backend"), Some("ssh-agent"));
                assert_eq!(stated("ssh_fingerprint"), Some("SHA256:e\u{301}"));
            }
            other => panic!("expected FactorSubmit, got {other:?}"),
        }
    }

    #[test]
    fn factor_storage_is_reserved_once_before_the_first_private_byte() {
        let pieces = [
            (AuthFactorId::SshAgent, b"last".as_slice()),
            (AuthFactorId::Password, b"private"),
            (AuthFactorId::Password, b"second"),
        ];
        let refused = factor_transcript(pieces, |buffer, size| {
            assert_eq!(buffer.as_slice(), b"");
            assert_eq!(size, 17);
            buffer.try_reserve_exact(usize::MAX)
        })
        .unwrap_err();
        let overflow = transcript_length(usize::MAX, 1).unwrap_err();
        assert!(matches!(overflow, sesame_types::v1::Error::GuardedLength));
        assert!(overflow.is_memory_refusal());
        assert!(matches!(
            refused,
            sesame_types::v1::Error::GuardedAllocation(_)
        ));
        assert!(refused.is_memory_refusal());
        assert!(
            std::error::Error::source(&refused)
                .unwrap()
                .is::<std::collections::TryReserveError>()
        );
        assert!(!format!("{refused:?}").contains("private"));
        let mut address = std::ptr::null();
        let record = factor_transcript(pieces, |buffer, size| {
            buffer.try_reserve_exact(size)?;
            address = buffer.as_ptr();
            Ok(())
        })
        .unwrap();
        assert_eq!(record.as_ref().as_ptr(), address);
        assert_eq!(
            record,
            sesame_types::v1::GuardedRecord::try_from(b"privatesecondlast".as_slice()).unwrap()
        );
    }

    #[test]
    fn combined_key_derives_the_pieces_in_factor_order() {
        let work = profile("work");
        let (password, ssh) = ([1u8; 32], [2u8; 32]);
        let mut ordered = [1; 64];
        ordered[32..].copy_from_slice(&ssh);
        for hkdf in [HkdfAlgorithm::Blake3, HkdfAlgorithm::HkdfSha256] {
            let combined = combine_factor_pieces(
                &work,
                hkdf,
                [
                    (AuthFactorId::SshAgent, ssh.as_slice()),
                    (AuthFactorId::Password, password.as_slice()),
                ],
            )
            .unwrap();
            let expected = sesame_crypto::v1::derive_key(
                hkdf,
                &KeyContext::CombinedMasterKey(&work),
                &ordered,
            )
            .unwrap();
            assert_eq!(combined.as_bytes(), expected.as_bytes());
        }
    }

    #[test]
    fn combined_key_ignores_submission_order_and_is_profile_and_algorithm_scoped() {
        let (a, b) = ([7u8; 32], [9u8; 32]);
        let combine = |name: &str, hkdf, pieces: &[(AuthFactorId, &[u8])]| {
            combine_factor_pieces(&profile(name), hkdf, pieces.iter().copied()).unwrap()
        };
        let forward = combine(
            "work",
            HkdfAlgorithm::Blake3,
            &[(AuthFactorId::Password, &a), (AuthFactorId::SshAgent, &b)],
        );
        let reverse = combine(
            "work",
            HkdfAlgorithm::Blake3,
            &[(AuthFactorId::SshAgent, &b), (AuthFactorId::Password, &a)],
        );
        assert_eq!(forward.as_bytes(), reverse.as_bytes());
        let other_profile = combine(
            "home",
            HkdfAlgorithm::Blake3,
            &[(AuthFactorId::Password, &a), (AuthFactorId::SshAgent, &b)],
        );
        assert_ne!(forward.as_bytes(), other_profile.as_bytes());
        let other_algorithm = combine(
            "work",
            HkdfAlgorithm::HkdfSha256,
            &[(AuthFactorId::Password, &a), (AuthFactorId::SshAgent, &b)],
        );
        assert_ne!(forward.as_bytes(), other_algorithm.as_bytes());
    }
}
