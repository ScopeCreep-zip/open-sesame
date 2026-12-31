//! SSH-agent authentication backend.
//!
//! Connects to the user's SSH agent (`Layout::ssh_agent_sockets`), signs
//! the vault's deterministic challenge with the enrolled key, derives a
//! KEK from the signature, and unwraps the AES-256-GCM wrapped master key
//! from the enrollment blob. Challenge and KEK derive under the vault's
//! `hkdf` (`KeyContext::SshChallenge`, `KeyContext::SshVaultKek`).

use crate::v1::AuthError;
use crate::v1::agent::{Agent, Identity};
use crate::v1::backend::{
    AuthInteraction, HeldEnrollment, UnlockOutcome, VaultAuthBackend, audit_metadata,
};
use crate::v1::ssh_types::{EnrollmentBlob, SshKeyType};
use crate::v1::vault_meta::VaultKeying;
use sesame_crypto::v1::{EncryptionKey, KeyContext, SecureBytes};
use sesame_layout::v1::{Layout, VaultFile};
use sesame_types::v1::AuthFactorId;
use sesame_types::v1::TrustProfileName;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Whether two SHA-256 key fingerprints name the same key; the `SHA256:`
/// prefix (as `ssh-add -l` prints it) is optional on either side.
#[must_use]
pub fn same_fingerprint(a: &str, b: &str) -> bool {
    fn bare(fingerprint: &str) -> &str {
        fingerprint.strip_prefix("SHA256:").unwrap_or(fingerprint)
    }
    bare(a) == bare(b)
}

/// An SSH agent key that can be enrolled: its signatures are
/// deterministic (`SshKeyType`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKey {
    /// `SHA256:` fingerprint.
    pub fingerprint: String,
    pub key_type: SshKeyType,
    /// The agent's comment for the key (often the key file); may be empty.
    pub comment: String,
}

impl AgentKey {
    /// `fingerprint (comment)`, or the fingerprint alone without a comment.
    #[must_use]
    pub fn label(&self) -> String {
        if self.comment.is_empty() {
            self.fingerprint.clone()
        } else {
            format!("{} ({})", self.fingerprint, self.comment)
        }
    }
}

/// The enrollable keys of the first reachable agent among
/// `Layout::ssh_agent_sockets`, in agent order.
///
/// # Errors
///
/// `AuthError::AgentUnavailable` when no agent is reachable, and
/// `AuthError::AgentProtocolError` when the agent fails to list its keys.
pub async fn eligible_agent_keys(layout: &Layout) -> Result<Vec<AgentKey>, AuthError> {
    with_agent(layout, |agent| {
        Ok(agent
            .identities()?
            .iter()
            .filter_map(|id| {
                SshKeyType::from_algorithm(&id.algorithm())
                    .ok()
                    .map(|key_type| AgentKey {
                        fingerprint: id.fingerprint(),
                        key_type,
                        comment: id.comment().to_owned(),
                    })
            })
            .collect())
    })
    .await
}

/// Run `session` with the first reachable agent, off the runtime: the
/// client is synchronous (Unix socket I/O). The one way this backend
/// reaches an agent.
///
/// # Errors
///
/// `AuthError::AgentUnavailable` when no agent is reachable, and the
/// session's own errors. A session that did not run to its end is
/// `AuthError::AgentProtocolError`: an agent was reached or not, unknown.
async fn with_agent<T: Send + 'static>(
    layout: &Layout,
    session: impl FnOnce(&mut Agent) -> Result<T, AuthError> + Send + 'static,
) -> Result<T, AuthError> {
    let candidates = layout.ssh_agent_sockets();
    tokio::task::spawn_blocking(move || session(&mut connect_agent(&candidates)?))
        .await
        .map_err(|e| AuthError::AgentProtocolError(format!("agent session interrupted: {e}")))?
}

/// The agent's key `wanted` names (`SHA256:` optional), and its type.
///
/// # Errors
///
/// `AuthError::KeyNotInAgent` when the agent does not hold it,
/// `AuthError::UnsupportedKeyType` when it cannot be enrolled, and
/// `AuthError::AgentProtocolError` when the agent fails to list its keys.
fn enrollable(agent: &mut Agent, wanted: &str) -> Result<(Identity, SshKeyType), AuthError> {
    let identity = agent
        .identities()?
        .into_iter()
        .find(|id| same_fingerprint(&id.fingerprint(), wanted))
        .ok_or_else(|| AuthError::KeyNotInAgent(wanted.to_owned()))?;
    let key_type = SshKeyType::from_algorithm(&identity.algorithm())?;
    Ok((identity, key_type))
}

/// Hold the agent to having the key `fingerprint` names and to its being
/// one that can be enrolled, before anything is written or asked for it.
///
/// # Errors
///
/// `AuthError::AgentUnavailable` when no agent is reachable,
/// `AuthError::KeyNotInAgent` when it does not hold the key,
/// `AuthError::UnsupportedKeyType` when the key cannot be enrolled, and
/// `AuthError::AgentProtocolError` when the agent fails to list its keys.
pub async fn require_agent_key(layout: &Layout, fingerprint: &str) -> Result<(), AuthError> {
    let wanted = fingerprint.to_owned();
    with_agent(layout, move |agent| enrollable(agent, &wanted).map(drop)).await
}

/// Connect to the first reachable agent among `candidates`
/// (`Layout::ssh_agent_sockets`, in discovery order).
///
/// # Errors
///
/// `AuthError::AgentUnavailable` naming every candidate and why it could
/// not be reached, or that no candidate input is set.
fn connect_agent(candidates: &[PathBuf]) -> Result<Agent, AuthError> {
    if candidates.is_empty() {
        return Err(AuthError::AgentUnavailable(
            "neither $SSH_AUTH_SOCK nor $HOME is set".into(),
        ));
    }
    let mut failures = Vec::with_capacity(candidates.len());
    for path in candidates {
        match Agent::connect(path) {
            Ok(client) => return Ok(client),
            Err(e) => failures.push(format!("{}: {e}", path.display())),
        }
    }
    Err(AuthError::AgentUnavailable(failures.join("; ")))
}

/// The challenge the agent signs for `profile`'s vault.
///
/// # Errors
///
/// `sesame_types::v1::Error::SecureMemory` when protected memory has no
/// room for it.
fn challenge(
    keying: &VaultKeying,
    profile: &TrustProfileName,
) -> sesame_types::v1::Result<SecureBytes> {
    sesame_crypto::v1::derive_key(
        keying.algorithms.hkdf,
        &KeyContext::SshChallenge(profile),
        &keying.salt,
    )
}

/// The enrollment KEK of `profile`'s vault, from the challenge signature.
fn kek(keying: &VaultKeying, profile: &TrustProfileName, signature: &[u8]) -> EncryptionKey {
    sesame_crypto::v1::derive_encryption_key(
        keying.algorithms.hkdf,
        &KeyContext::SshVaultKek(profile),
        signature,
    )
}

/// The agent key that signed, and the KEK derived from its signature.
struct SignedKek {
    fingerprint: String,
    key_type: SshKeyType,
    kek: EncryptionKey,
}

/// Sign `profile`'s challenge with the agent key `fingerprint` names
/// (`SHA256:` optional) and derive the enrollment KEK from the signature.
/// The signature is zeroized once the KEK exists.
async fn agent_kek(
    layout: &Layout,
    profile: &TrustProfileName,
    keying: &VaultKeying,
    fingerprint: &str,
) -> Result<SignedKek, AuthError> {
    let (profile, keying, wanted) = (profile.clone(), *keying, fingerprint.to_owned());
    with_agent(layout, move |agent| {
        let (identity, key_type) = enrollable(agent, &wanted)?;
        let challenge = challenge(&keying, &profile)?;
        let signature = Zeroizing::new(agent.sign(&identity, challenge.as_bytes())?);
        Ok(SignedKek {
            fingerprint: identity.fingerprint(),
            key_type,
            kek: kek(&keying, &profile, &signature),
        })
    })
    .await
}

/// SSH-agent backed vault authentication.
///
/// Connects to the user's SSH agent, signs a BLAKE3-derived challenge with
/// the enrolled key, derives a KEK from the deterministic signature,
/// and unwraps the master key from the enrollment blob.
pub struct SshAgentBackend;

impl SshAgentBackend {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Path to the enrollment blob for a profile.
    fn enrollment_path(layout: &Layout, profile: &TrustProfileName) -> Result<PathBuf, AuthError> {
        Ok(layout.vault_file(profile, VaultFile::SshEnrollment)?)
    }

    /// The enrollment blob, or `None` when the profile has no enrollment.
    ///
    /// # Errors
    ///
    /// The layout errors, an unreadable enrollment file, and
    /// `AuthError::InvalidBlob` for one that does not parse, each naming
    /// the file.
    pub fn read_enrollment(
        layout: &Layout,
        profile: &TrustProfileName,
    ) -> Result<Option<EnrollmentBlob>, AuthError> {
        let path = Self::enrollment_path(layout, profile)?;
        match std::fs::read(&path) {
            Ok(data) => EnrollmentBlob::deserialize(&data)
                .map(Some)
                .map_err(|e| e.in_file(&path)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AuthError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read SSH enrollment {}: {e}", path.display()),
            ))),
        }
    }
}

impl Default for SshAgentBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl VaultAuthBackend for SshAgentBackend {
    fn factor_id(&self) -> AuthFactorId {
        AuthFactorId::SshAgent
    }

    fn name(&self) -> &'static str {
        "SSH Agent"
    }

    fn backend_id(&self) -> &'static str {
        "ssh-agent"
    }

    fn is_enrolled(&self, profile: &TrustProfileName, layout: &Layout) -> Result<bool, AuthError> {
        Ok(sesame_layout::v1::file::exists(&Self::enrollment_path(
            layout, profile,
        )?)?)
    }

    async fn can_unlock(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
    ) -> Result<bool, AuthError> {
        let Some(blob) = Self::read_enrollment(layout, profile)? else {
            return Ok(false);
        };
        // No agent, or one without the key: this factor cannot unlock now.
        // An agent that answers and fails the protocol is an error.
        match require_agent_key(layout, &blob.key_fingerprint).await {
            Ok(()) => Ok(true),
            Err(AuthError::AgentUnavailable(_) | AuthError::KeyNotInAgent(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn requires_interaction(&self) -> AuthInteraction {
        AuthInteraction::None
    }

    async fn unlock(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
        keying: &VaultKeying,
    ) -> Result<UnlockOutcome, AuthError> {
        let blob = Self::read_enrollment(layout, profile)?
            .ok_or_else(|| AuthError::NotEnrolled(profile.to_string()))?;
        let signed = agent_kek(layout, profile, keying, &blob.key_fingerprint).await?;
        let master_key = signed
            .kek
            .decrypt(&blob.nonce, &blob.ciphertext)
            .map_err(AuthError::of_unwrap)?;
        Ok(UnlockOutcome {
            master_key,
            audit_metadata: audit_metadata([
                ("backend", self.backend_id()),
                ("ssh_fingerprint", blob.key_fingerprint.as_str()),
                ("key_type", blob.key_type.wire_name()),
            ])?,
            factor_id: AuthFactorId::SshAgent,
        })
    }

    async fn enroll(
        &self,
        profile: &TrustProfileName,
        master_key: &SecureBytes,
        layout: &Layout,
        keying: &VaultKeying,
        credential: Option<&str>,
    ) -> Result<(), AuthError> {
        let wanted = credential.ok_or_else(|| {
            AuthError::BackendNotApplicable(
                "SSH enrollment requires the key fingerprint to enroll".into(),
            )
        })?;
        let SignedKek {
            fingerprint,
            key_type,
            kek,
        } = agent_kek(layout, profile, keying, wanted).await?;
        let (nonce, ciphertext) = kek.seal(master_key.as_bytes())?;
        let blob = EnrollmentBlob {
            version: crate::v1::ENROLLMENT_VERSION,
            key_fingerprint: fingerprint.clone(),
            key_type,
            nonce,
            ciphertext,
        };

        // The blob holds the AES-256-GCM wrapped master key: owner-only.
        sesame_layout::v1::file::write(
            &Self::enrollment_path(layout, profile)?,
            &blob.serialize()?,
            sesame_layout::v1::file::Mode::OwnerOnly,
        )?;

        tracing::info!(
            profile = %profile,
            fingerprint = %fingerprint,
            key_type = %key_type.wire_name(),
            "SSH enrollment created"
        );

        Ok(())
    }

    async fn held(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
    ) -> Result<Option<HeldEnrollment>, AuthError> {
        HeldEnrollment::of_file(&Self::enrollment_path(layout, profile)?)
    }

    async fn restore(
        &self,
        profile: &TrustProfileName,
        layout: &Layout,
        held: &HeldEnrollment,
    ) -> Result<(), AuthError> {
        held.write_file(&Self::enrollment_path(layout, profile)?)
    }

    async fn revoke(&self, profile: &TrustProfileName, layout: &Layout) -> Result<(), AuthError> {
        // The fingerprint is for the revocation log only; an unreadable
        // enrollment is revoked and logged as such.
        let fingerprint = match Self::read_enrollment(layout, profile) {
            Ok(Some(blob)) => blob.key_fingerprint,
            Ok(None) => return Ok(()),
            Err(e) => {
                tracing::warn!(profile = %profile, error = %e, "revoking an unreadable SSH enrollment");
                "<unreadable>".into()
            }
        };
        if sesame_layout::v1::file::destroy(&Self::enrollment_path(layout, profile)?)? {
            tracing::info!(
                profile = %profile,
                fingerprint = %fingerprint,
                "SSH enrollment revoked"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::{layout, profile, test_profile};
    use sesame_types::v1::{HkdfAlgorithm, KdfAlgorithm};

    fn keying(salt: u8, hkdf: HkdfAlgorithm) -> VaultKeying {
        crate::v1::test_support::keying(salt, KdfAlgorithm::Argon2id, hkdf)
    }

    /// Write `contents` as the test profile's enrollment blob.
    fn write_enrollment(layout: &Layout, contents: &[u8]) -> PathBuf {
        let path = SshAgentBackend::enrollment_path(layout, &test_profile()).unwrap();
        sesame_layout::v1::file::write(&path, contents, sesame_layout::v1::file::Mode::OwnerOnly)
            .unwrap();
        path
    }

    #[test]
    fn is_enrolled_checks_file() {
        let (_root, layout) = layout();
        let backend = SshAgentBackend::new();
        let profile = test_profile();

        assert!(!backend.is_enrolled(&profile, &layout).unwrap());
        write_enrollment(&layout, b"blob");
        assert!(backend.is_enrolled(&profile, &layout).unwrap());
    }

    #[tokio::test]
    async fn can_unlock_false_when_not_enrolled() {
        let (_root, layout) = layout();
        let backend = SshAgentBackend::new();
        assert!(!backend.can_unlock(&test_profile(), &layout).await.unwrap());
    }

    #[tokio::test]
    async fn can_unlock_reports_a_damaged_enrollment() {
        let (_root, layout) = layout();
        write_enrollment(&layout, b"corrupt");
        let result = SshAgentBackend::new()
            .can_unlock(&test_profile(), &layout)
            .await;
        assert!(
            matches!(result, Err(AuthError::InvalidBlob(_))),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn unlock_fails_no_enrollment() {
        let (_root, layout) = layout();
        let result = SshAgentBackend::new()
            .unlock(&test_profile(), &layout, &keying(0, HkdfAlgorithm::Blake3))
            .await;
        assert!(matches!(result, Err(AuthError::NotEnrolled(_))));
    }

    #[tokio::test]
    async fn unlock_fails_invalid_blob() {
        let (_root, layout) = layout();
        let path = write_enrollment(&layout, b"corrupt");
        let result = SshAgentBackend::new()
            .unlock(&test_profile(), &layout, &keying(0, HkdfAlgorithm::Blake3))
            .await;
        assert!(
            matches!(&result, Err(AuthError::InvalidBlob(m)) if m.contains(&path.display().to_string())),
            "{:?}",
            result.err()
        );
    }

    #[test]
    fn unreachable_agents_are_named() {
        let (root, layout) = layout();
        let candidates = layout.ssh_agent_sockets();
        let Err(AuthError::AgentUnavailable(message)) = connect_agent(&candidates) else {
            panic!("expected AgentUnavailable");
        };
        for candidate in &candidates {
            assert!(
                message.contains(&candidate.display().to_string()),
                "{message}"
            );
        }
        drop(root);
        assert!(matches!(
            connect_agent(&[]),
            Err(AuthError::AgentUnavailable(m)) if m.contains("$SSH_AUTH_SOCK")
        ));
    }

    /// A key the agent does not hold is refused by name, from an agent that
    /// answers with no keys and from none at all.
    #[tokio::test]
    async fn a_key_the_agent_does_not_hold_is_refused() {
        use std::io::{Read, Write};
        let (_root, layout) = layout();
        let absent = require_agent_key(&layout, "SHA256:abc").await;
        assert!(
            matches!(absent, Err(AuthError::AgentUnavailable(_))),
            "{absent:?}"
        );
        let socket = layout.ssh_agent_sockets().remove(0);
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let agent = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client.read_exact(&mut [0; 5]).unwrap();
            // SSH_AGENT_IDENTITIES_ANSWER of no key.
            client.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0]).unwrap();
        });
        let missing = require_agent_key(&layout, "SHA256:abc").await;
        agent.join().unwrap();
        assert!(
            matches!(&missing, Err(AuthError::KeyNotInAgent(key)) if key == "SHA256:abc"),
            "{missing:?}"
        );
    }

    #[tokio::test]
    async fn revoke_removes_blob() {
        let (_root, layout) = layout();
        let blob_path = write_enrollment(&layout, b"blob");
        SshAgentBackend::new()
            .revoke(&test_profile(), &layout)
            .await
            .unwrap();
        assert!(!blob_path.exists());
    }

    #[tokio::test]
    async fn revoke_noop_when_no_blob() {
        let (_root, layout) = layout();
        SshAgentBackend::new()
            .revoke(&test_profile(), &layout)
            .await
            .unwrap();
    }

    #[test]
    fn fingerprints_match_with_or_without_prefix() {
        assert!(same_fingerprint("SHA256:abc", "abc"));
        assert!(same_fingerprint("abc", "SHA256:abc"));
        assert!(same_fingerprint("SHA256:abc", "SHA256:abc"));
        assert!(!same_fingerprint("SHA256:abc", "SHA256:abd"));
    }

    #[tokio::test]
    async fn enroll_requires_a_fingerprint() {
        let (_root, layout) = layout();
        let result = SshAgentBackend::new()
            .enroll(
                &test_profile(),
                &SecureBytes::try_new(vec![0; 32]).unwrap(),
                &layout,
                &keying(0, HkdfAlgorithm::Blake3),
                None,
            )
            .await;
        assert!(
            matches!(result, Err(AuthError::BackendNotApplicable(_))),
            "{result:?}"
        );
    }

    #[test]
    fn agent_key_label_includes_comment() {
        let key = AgentKey {
            fingerprint: "SHA256:abc".into(),
            key_type: SshKeyType::Ed25519,
            comment: String::new(),
        };
        assert_eq!(key.label(), "SHA256:abc");
        let commented = AgentKey {
            comment: "user@host".into(),
            ..key
        };
        assert_eq!(commented.label(), "SHA256:abc (user@host)");
    }

    #[test]
    fn identifies_as_the_non_interactive_agent_factor() {
        let backend = SshAgentBackend::new();
        assert_eq!(backend.requires_interaction(), AuthInteraction::None);
        assert_eq!(backend.backend_id(), "ssh-agent");
    }

    #[test]
    fn challenges_are_scoped_to_profile_salt_and_algorithm() {
        let (work, home) = (test_profile(), profile("home"));
        let challenge = |keying: &VaultKeying, profile: &TrustProfileName| {
            super::challenge(keying, profile).unwrap()
        };
        let base = challenge(&keying(0xAA, HkdfAlgorithm::Blake3), &work);
        assert_eq!(
            base.as_bytes(),
            challenge(&keying(0xAA, HkdfAlgorithm::Blake3), &work).as_bytes()
        );
        for other in [
            challenge(&keying(0xAA, HkdfAlgorithm::Blake3), &home),
            challenge(&keying(0xBB, HkdfAlgorithm::Blake3), &work),
            challenge(&keying(0xAA, HkdfAlgorithm::HkdfSha256), &work),
        ] {
            assert_ne!(base.as_bytes(), other.as_bytes());
        }
    }

    /// An enrollment wrapped under the KEK of one signature: written to
    /// disk, read back, and unwrapped by the KEK the same signature
    /// derives under the vault's algorithm, and by no other.
    #[test]
    fn enrollments_unwrap_only_under_the_same_signature_and_algorithm() {
        let (_root, layout) = layout();
        let profile = test_profile();
        let master_key = SecureBytes::try_from_slice(&[0x42; 32]).unwrap();
        for hkdf in [HkdfAlgorithm::Blake3, HkdfAlgorithm::HkdfSha256] {
            let vault = keying(0xBB, hkdf);
            let (nonce, ciphertext) = kek(&vault, &profile, &[0xAB; 64])
                .seal(master_key.as_bytes())
                .unwrap();
            let blob = EnrollmentBlob {
                version: crate::v1::ENROLLMENT_VERSION,
                key_fingerprint: "SHA256:test-round-trip".into(),
                key_type: SshKeyType::Ed25519,
                nonce,
                ciphertext,
            };
            write_enrollment(&layout, &blob.serialize().unwrap());
            let parsed = SshAgentBackend::read_enrollment(&layout, &profile)
                .unwrap()
                .unwrap();

            let unwrapped = kek(&vault, &profile, &[0xAB; 64])
                .decrypt(&parsed.nonce, &parsed.ciphertext)
                .unwrap();
            assert_eq!(unwrapped.as_bytes(), master_key.as_bytes());
            assert!(
                kek(&vault, &profile, &[0xAC; 64])
                    .decrypt(&parsed.nonce, &parsed.ciphertext)
                    .is_err()
            );
            let other = keying(
                0xBB,
                match hkdf {
                    HkdfAlgorithm::Blake3 => HkdfAlgorithm::HkdfSha256,
                    HkdfAlgorithm::HkdfSha256 => HkdfAlgorithm::Blake3,
                },
            );
            assert!(
                kek(&other, &profile, &[0xAB; 64])
                    .decrypt(&parsed.nonce, &parsed.ciphertext)
                    .is_err()
            );
        }
    }
}
