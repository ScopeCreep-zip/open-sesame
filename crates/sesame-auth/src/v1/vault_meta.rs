//! Vault metadata: enrolled factors, auth policy, and the vault's key
//! derivation algorithms.
//!
//! Stored as one binary record at
//! `Layout::vault_file(profile, VaultFile::Metadata)`. The file is read and
//! written through [`publication`]: on Unix, through custody of the vault
//! directory.

use crate::v1::AuthError;
use crate::v1::salt::SALT_LEN;
use dcbor::deranged::RangedU32;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, TryClone};
use sesame_layout::v1::{Layout, VaultFile};
#[cfg(unix)]
use sesame_platform_unix::v1::custody::TrustedDirectory;
use sesame_types::v1::exact::driver::{Carries, Contract, Scope};
use sesame_types::v1::exact::identifier::Text;
use sesame_types::v1::exact::{self, DecodeError};
use sesame_types::v1::{AuthCombineMode, AuthFactorId, CryptoConfig, HkdfAlgorithm, KdfAlgorithm};
use sesame_types::v1::{OutputError, PrivateCause};
use std::path::{Path, PathBuf};

mod publication;

/// The metadata format version this release reads and writes. A vault of
/// any other version is re-created by a factory reset.
pub const VAULT_META_VERSION: u32 = 4;

/// The command that destroys every vault and the installation with them:
/// what is left to a user whose vault nothing opens.
pub const RESET: &str = "sesame init --wipe-reset-destroy-all-data";

/// What a user does with a vault this release does not read.
const RECREATE: &str = "Remediation: Export its secrets with the release that wrote it, then \
                        re-create the vault:";

/// The one version a record of this release states, so a record of another
/// is refused where it is read and none can be built.
type Version = RangedU32<VAULT_META_VERSION, VAULT_META_VERSION>;

/// Persistent metadata for a vault: the record its file holds.
#[derive(Debug, Clone, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct VaultMetadata {
    #[cbor(n = 0)]
    version: Version,
    /// Which auth methods are enrolled.
    #[cbor(n = 1)]
    pub enrolled_factors: Vec<EnrolledFactor>,
    /// The unlock policy for this vault.
    #[cbor(n = 2)]
    pub auth_policy: AuthCombineMode,
    /// The algorithms the vault's keys derive under (`kdf`, `hkdf`).
    #[cbor(n = 3)]
    pub algorithms: VaultAlgorithms,
    /// Timestamp of vault creation (Unix epoch seconds).
    #[cbor(n = 4)]
    pub created_at: u64,
    /// Timestamp of last policy change.
    #[cbor(n = 5)]
    pub policy_changed_at: u64,
}

/// What every version of the record states: its number, at the key it keeps,
/// whatever else that version holds. Read first, so a record of another
/// version is refused as one and not as corrupt.
#[derive(CBORBoundedDecodable)]
#[cbor(open)]
struct Stated {
    #[cbor(n = 0)]
    version: u32,
}

/// Record of an enrolled authentication factor.
#[derive(Debug, Clone, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct EnrolledFactor {
    /// Which factor type.
    #[cbor(n = 0)]
    pub factor_id: AuthFactorId,
    /// Human-readable label (e.g., SSH key fingerprint, "master password"),
    /// in the spelling it was given.
    #[cbor(n = 1)]
    pub label: Text,
    /// When this factor was enrolled (Unix epoch seconds).
    #[cbor(n = 2)]
    pub enrolled_at: u64,
}

/// The algorithms a vault's keys derive under, fixed at its creation.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct VaultAlgorithms {
    /// The password KDF of the vault's password factor.
    #[cbor(n = 0)]
    pub kdf: KdfAlgorithm,
    /// The derivation of every key derived from key material: vault key,
    /// IPC key, entry key, SSH challenge and KEK, combined master key.
    #[cbor(n = 1)]
    pub hkdf: HkdfAlgorithm,
}

/// What a backend derives a vault's keys from: its salt and its
/// algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultKeying {
    pub salt: [u8; SALT_LEN],
    pub algorithms: VaultAlgorithms,
}

impl exact::Payload for VaultMetadata {
    type Storage = Vec<u8>;
}

impl Contract for VaultMetadata {
    const BYTES: usize = 1024 * 1024;
}

impl Carries<Stated> for VaultMetadata {}

/// A complete enrollment bound to its destination. Abandoning the prepared
/// bytes, including on deadline expiry, leaves the previous file untouched.
#[must_use]
pub struct MetadataPublication {
    path: PathBuf,
    bytes: Vec<u8>,
}

impl MetadataPublication {
    /// Replace the metadata atomically with owner-only permissions.
    ///
    /// # Errors
    /// Custody can refuse the directory or file. A failed write retains
    /// its publication state in [`AuthError::Write`].
    pub fn publish(self) -> Result<(), AuthError> {
        publication::write(&self.path, &self.bytes)
    }
}

/// The file is no record of any version, or not a whole one of this version.
#[derive(thiserror::Error)]
#[error(
    "vault metadata {path} is corrupt, or was written by a release before version {current}. \
     {RECREATE} {RESET}",
    current = VAULT_META_VERSION
)]
pub struct MetadataError {
    path: PathBuf,
    #[source]
    source: PrivateCause,
}

/// The refusal of the file at `path` as no record. Only what the bytes are
/// says anything of the enrollment: storage this process lacks does not.
fn refused(class: DecodeError, path: &Path) -> AuthError {
    match class {
        DecodeError::LocalResource => AuthError::MetadataResource(class),
        DecodeError::Malformed
        | DecodeError::Trailing
        | DecodeError::Unsupported
        | DecodeError::DepthLimit => AuthError::from(MetadataError {
            path: path.into(),
            source: PrivateCause::new(class),
        }),
    }
}

impl std::fmt::Debug for MetadataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// The current Unix epoch timestamp. Enrollment and policy times are audit
/// evidence, so a clock before the epoch is an error.
fn now_epoch() -> Result<u64, AuthError> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(AuthError::Clock)?
        .as_secs())
}

impl VaultMetadata {
    /// Metadata for a new vault enrolled with `factors` (each with its
    /// label), all stamped with the creation time, deriving its keys with
    /// the algorithms `crypto` selects.
    ///
    /// # Errors
    ///
    /// `AuthError::Clock` when the system clock is before the Unix epoch.
    pub fn new(
        factors: Vec<(AuthFactorId, String)>,
        auth_policy: AuthCombineMode,
        crypto: &CryptoConfig,
    ) -> Result<Self, AuthError> {
        let now = now_epoch()?;
        let mut enrolled_factors = Vec::new();
        enrolled_factors
            .try_reserve_exact(factors.len())
            .map_err(OutputError::from)?;
        enrolled_factors.extend(
            factors
                .into_iter()
                .map(|(factor_id, label)| EnrolledFactor {
                    factor_id,
                    label: label.into(),
                    enrolled_at: now,
                }),
        );
        Ok(Self {
            version: Version::new_static::<VAULT_META_VERSION>(),
            enrolled_factors,
            auth_policy,
            algorithms: VaultAlgorithms {
                kdf: crypto.kdf,
                hkdf: crypto.hkdf,
            },
            created_at: now,
            policy_changed_at: now,
        })
    }

    /// Path to the metadata file for a profile.
    ///
    /// # Errors
    ///
    /// The layout errors.
    pub fn path(
        layout: &Layout,
        profile: &sesame_types::v1::TrustProfileName,
    ) -> Result<PathBuf, AuthError> {
        Ok(layout.vault_file(profile, VaultFile::Metadata)?)
    }

    /// Read metadata from disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the file does not exist, is unreadable,
    /// unparseable, or is not [`VAULT_META_VERSION`]; on Unix, also when
    /// custody refuses the vault directory or the file (a symbolic link,
    /// a second hard link, another owner or mode), and when `deadline`
    /// completes first.
    pub async fn load(
        scope: &Scope<'_, Self>,
        layout: &Layout,
        profile: &sesame_types::v1::TrustProfileName,
        deadline: impl Future<Output = ()>,
    ) -> Result<Self, AuthError> {
        let path = Self::path(layout, profile)?;
        let data = publication::read(scope, &path)?;
        Self::decode_async(scope, &data, &path, deadline).await
    }

    /// The vault directory held in custody: opened component by component
    /// without following a link, this user's alone. A caller that reads a
    /// vault's metadata more than once and must know each read is of the
    /// same directory holds this and reads through
    /// [`load_at`](Self::load_at).
    ///
    /// # Errors
    ///
    /// The layout errors, `AuthError::Io` of kind `NotFound` when the
    /// directory does not exist, and custody's refusals of it.
    #[cfg(unix)]
    pub fn directory(layout: &Layout) -> Result<TrustedDirectory, AuthError> {
        publication::open(&layout.vaults_dir()?)
    }

    /// Read `profile`'s metadata from the vault directory a caller already
    /// holds in custody: the read is relative to that descriptor, so it
    /// sees the directory the caller's other operations see.
    ///
    /// # Errors
    ///
    /// The custody refusals of the file, `AuthError::Io` of kind
    /// `NotFound` when it does not exist, and the decoding errors of
    /// [`load`](Self::load).
    #[cfg(unix)]
    pub async fn load_at(
        scope: &Scope<'_, Self>,
        directory: &TrustedDirectory,
        profile: &sesame_types::v1::TrustProfileName,
        deadline: impl Future<Output = ()>,
    ) -> Result<Self, AuthError> {
        let name = VaultFile::Metadata.file_name(profile);
        let data = publication::read_in(scope, directory, &name)?;
        Self::decode_async(scope, &data, &directory.path().join(name), deadline).await
    }

    /// The metadata `data`, read from `path`, holds.
    async fn decode_async(
        scope: &Scope<'_, Self>,
        data: &[u8],
        path: &Path,
        deadline: impl Future<Output = ()>,
    ) -> Result<Self, AuthError> {
        let mut deadline = std::pin::pin!(deadline);
        let version = scope
            .hold_async::<Stated>(data, deadline.as_mut())
            .await?
            .map_err(|class| refused(class, path))?
            .version;
        if version != VAULT_META_VERSION {
            return Err(AuthError::InvalidVaultFile(format!(
                "vault metadata {} is version {version}; this release reads version \
                 {VAULT_META_VERSION}. {RECREATE} {RESET}",
                path.display()
            )));
        }
        scope
            .hold_async::<Self>(data, deadline)
            .await?
            .map_err(|class| refused(class, path))?
            .try_clone()
            .map_err(OutputError::from)
            .map_err(AuthError::MetadataBuffer)
    }

    /// Encode the complete metadata before changing any enrollment files.
    ///
    /// # Errors
    ///
    /// Returns layout, allocation, size or encoding failures, and expiry when
    /// `deadline` completes first.
    pub async fn prepare(
        &self,
        scope: &Scope<'_, Self>,
        layout: &Layout,
        profile: &sesame_types::v1::TrustProfileName,
        deadline: impl Future<Output = ()>,
    ) -> Result<MetadataPublication, AuthError> {
        let path = Self::path(layout, profile)?;
        let bytes = exact::encode_bounded_async(scope, self, deadline).await??;
        Ok(MetadataPublication { path, bytes })
    }

    /// The keying of this vault with `salt`.
    #[must_use]
    pub fn keying(&self, salt: [u8; SALT_LEN]) -> VaultKeying {
        VaultKeying {
            salt,
            algorithms: self.algorithms,
        }
    }

    /// `profile`'s metadata and the keying its factors derive under (its
    /// salt and algorithms).
    ///
    /// # Errors
    ///
    /// The [`load`](Self::load) and [`crate::v1::salt::require`] errors.
    pub async fn load_keying(
        scope: &Scope<'_, Self>,
        layout: &Layout,
        profile: &sesame_types::v1::TrustProfileName,
        deadline: impl Future<Output = ()>,
    ) -> Result<(Self, VaultKeying), AuthError> {
        let meta = Self::load(scope, layout, profile, deadline).await?;
        let keying = meta.keying(crate::v1::salt::require(layout, profile)?);
        Ok((meta, keying))
    }

    /// Check whether a specific factor is enrolled.
    #[must_use]
    pub fn has_factor(&self, factor: AuthFactorId) -> bool {
        self.enrolled_factors.iter().any(|f| f.factor_id == factor)
    }

    /// Record that `factor_id` is enrolled now, under `label`. A factor
    /// enrolled again takes the place of its record: a vault has one
    /// enrollment of each factor, and its record names the one there is.
    ///
    /// # Errors
    ///
    /// `AuthError::Clock` when the system clock is before the Unix epoch.
    pub fn record_factor(
        &mut self,
        factor_id: AuthFactorId,
        label: String,
    ) -> Result<(), AuthError> {
        let factor = EnrolledFactor {
            factor_id,
            label: label.into(),
            enrolled_at: now_epoch()?,
        };
        if let Some(recorded) = self
            .enrolled_factors
            .iter_mut()
            .find(|recorded| recorded.factor_id == factor_id)
        {
            *recorded = factor;
            return Ok(());
        }
        self.enrolled_factors
            .try_reserve(1)
            .map_err(OutputError::from)?;
        self.enrolled_factors.push(factor);
        Ok(())
    }

    /// Remove an enrolled factor by ID.
    pub fn remove_factor(&mut self, factor_id: AuthFactorId) {
        self.enrolled_factors.retain(|f| f.factor_id != factor_id);
    }

    /// What kind of contribution each factor makes under this vault's policy.
    #[must_use]
    pub fn contribution_type(&self) -> crate::v1::FactorContribution {
        match self.auth_policy {
            AuthCombineMode::All => crate::v1::FactorContribution::FactorPiece,
            AuthCombineMode::Any | AuthCombineMode::Policy(_) => {
                crate::v1::FactorContribution::CompleteMasterKey
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::{keying, layout, password_vault, test_profile};
    use sesame_types::v1::TrustProfileName;
    use sesame_types::v1::exact::driver::Governance;
    use sesame_types::v1::exact::test_seams::finished;
    use std::future::pending;

    type Grant<'a> = Scope<'a, VaultMetadata>;

    fn load(
        scope: &Grant<'_>,
        layout: &Layout,
        profile: &TrustProfileName,
    ) -> Result<VaultMetadata, AuthError> {
        finished(VaultMetadata::load(scope, layout, profile, pending()))
    }

    fn decode(scope: &Grant<'_>, data: &[u8], path: &Path) -> Result<VaultMetadata, AuthError> {
        finished(VaultMetadata::decode_async(scope, data, path, pending()))
    }

    fn prepared(
        vault: &VaultMetadata,
        scope: &Grant<'_>,
        layout: &Layout,
        profile: &TrustProfileName,
    ) -> Result<MetadataPublication, AuthError> {
        finished(vault.prepare(scope, layout, profile, pending()))
    }

    fn publish(vault: &VaultMetadata, layout: &Layout, profile: &TrustProfileName) {
        prepared(vault, &Governance::start().scope(), layout, profile)
            .and_then(MetadataPublication::publish)
            .unwrap();
    }

    /// Nothing enrolled, under `policy` and `algorithms`:
    /// `{0: 4, 1: [], 2: policy, 3: algorithms, 4: 0, 5: 0}`.
    fn record(policy: &[u8], algorithms: &[u8]) -> Vec<u8> {
        [
            b"\xa6\x00\x04\x01\x80\x02",
            policy,
            b"\x03",
            algorithms,
            b"\x04\x00\x05\x00",
        ]
        .concat()
    }

    /// Argon2id and BLAKE3.
    const DEFAULTS: &[u8] = b"\xa2\x00\x00\x01\x00";

    #[test]
    fn a_record_is_kept_whole_and_apart_from_the_bytes_it_was_read_from() {
        // `{0: 4, 1: [{0: 0, 1: h'e' + U+0301, 2: 1}, {0: 1, 1: h'ssh', 2: 2}],
        // 2: [2, {0: [0], 1: 1}], 3: {0: 0, 1: 0}, 4: 1, 5: 2}`.
        let data = b"\xa6\x00\x04\
                     \x01\x82\xa3\x00\x00\x01\x43e\xcc\x81\x02\x01\xa3\x00\x01\x01\x43ssh\x02\x02\
                     \x02\x82\x02\xa2\x00\x81\x00\x01\x01\
                     \x03\xa2\x00\x00\x01\x00\x04\x01\x05\x02";
        let owner = Governance::start();
        let scope = owner.scope();
        let metadata = scope
            .decode(data, |lent: &VaultMetadata| {
                let metadata = lent.try_clone().unwrap();
                assert_eq!(&metadata, lent);
                for (source, copy) in lent.enrolled_factors.iter().zip(&metadata.enrolled_factors) {
                    assert_ne!(source.label.as_str().as_ptr(), copy.label.as_str().as_ptr());
                }
                let (AuthCombineMode::Policy(source), AuthCombineMode::Policy(copy)) =
                    (&lent.auth_policy, &metadata.auth_policy)
                else {
                    panic!("lost factor policy");
                };
                assert_ne!(source.required.as_ptr(), copy.required.as_ptr());
                metadata
            })
            .unwrap();
        // The label keeps its decomposed spelling, and the record its bytes.
        assert_eq!(metadata.enrolled_factors[0].label.as_bytes(), b"e\xcc\x81");
        assert_eq!(exact::encode_bounded(&scope, &metadata).unwrap(), data);
        assert_eq!(decode(&scope, data, Path::new("vault")).unwrap(), metadata);
    }

    #[test]
    fn load_fails_when_no_file() {
        let (_root, layout) = layout();
        assert!(load(&Governance::start().scope(), &layout, &test_profile()).is_err());
    }

    #[test]
    fn the_metadata_limit_is_the_whole_records_and_a_refusal_keeps_the_last_publication() {
        let (_root, layout) = layout();
        let owner = Governance::start();
        let scope = owner.scope();
        let profile = test_profile();
        let mut vault = password_vault(&CryptoConfig::default());
        vault.enrolled_factors[0].label = Text::default();
        publish(&vault, &layout, &profile);
        let path = VaultMetadata::path(&layout, &profile).unwrap();
        let overhead = std::fs::read(&path).unwrap().len();
        // The empty label's head is one byte, and one of this length's five.
        let mut label = "x".repeat(scope.bytes() - overhead - 4);
        vault.enrolled_factors[0].label = label.clone().into();
        let replacement = prepared(&vault, &scope, &layout, &profile).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), overhead);
        replacement.publish().unwrap();
        let stored = std::fs::read(&path).unwrap();
        assert_eq!(stored.len(), scope.bytes());
        assert_eq!(load(&scope, &layout, &profile).unwrap(), vault);
        let narrow = scope.within_transport(stored.len() - 1);
        assert!(load(&narrow, &layout, &profile).is_err());
        // Past its deadline nothing is prepared or read.
        let expired = || std::future::ready(());
        assert!(matches!(
            finished(vault.prepare(&scope, &layout, &profile, expired())),
            Err(AuthError::MetadataStopped(_))
        ));
        assert!(matches!(
            finished(VaultMetadata::load(&scope, &layout, &profile, expired())),
            Err(AuthError::MetadataStopped(_))
        ));
        label.push('x');
        vault.enrolled_factors[0].label = label.into();
        assert!(matches!(
            prepared(&vault, &scope, &layout, &profile),
            Err(AuthError::MetadataEncoding(exact::EncodeError::TooLarge))
        ));
        assert_eq!(std::fs::read(path).unwrap(), stored);
    }

    #[test]
    fn a_vault_derives_under_the_algorithms_it_was_published_with() {
        let (_root, layout) = layout();
        let profile = test_profile();
        let crypto = CryptoConfig {
            kdf: KdfAlgorithm::Pbkdf2Sha256,
            hkdf: HkdfAlgorithm::HkdfSha256,
            ..CryptoConfig::default()
        };
        publish(&password_vault(&crypto), &layout, &profile);
        let loaded = load(&Governance::start().scope(), &layout, &profile).unwrap();

        assert_eq!(loaded.enrolled_factors.len(), 1);
        assert_eq!(loaded.enrolled_factors[0].factor_id, AuthFactorId::Password);
        assert_eq!(loaded.auth_policy, AuthCombineMode::Any);
        assert_eq!(
            loaded.keying([3; SALT_LEN]),
            keying(3, KdfAlgorithm::Pbkdf2Sha256, HkdfAlgorithm::HkdfSha256)
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_saved_file_and_its_directory_are_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let (_root, layout) = layout();
        let profile = test_profile();
        publish(&password_vault(&CryptoConfig::default()), &layout, &profile);
        let path = VaultMetadata::path(&layout, &profile).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn metadata_loads_from_a_directory_held_in_custody() {
        use sesame_platform_unix::v1::custody::CustodyPolicy;
        let (_root, layout) = layout();
        let profile = test_profile();
        let saved = password_vault(&CryptoConfig::default());
        publish(&saved, &layout, &profile);
        let directory =
            TrustedDirectory::open(&layout.vaults_dir().unwrap(), CustodyPolicy::user_private())
                .unwrap();
        let owner = Governance::start();
        let scope = owner.scope();
        let load_at = |scope: &Grant<'_>, profile: &TrustProfileName| {
            finished(VaultMetadata::load_at(
                scope,
                &directory,
                profile,
                pending(),
            ))
        };
        assert_eq!(load_at(&scope, &profile).unwrap(), saved);
        assert!(load_at(&scope.within_transport(0), &profile).is_err());
        let absent = load_at(&scope, &crate::v1::test_support::profile("other"));
        assert!(
            matches!(&absent, Err(AuthError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound),
            "{absent:?}"
        );
    }

    #[test]
    fn other_versions_are_refused_with_the_reset_command() {
        let (_root, layout) = layout();
        // A record of another version holds what this release does not know:
        // here a map under key 1 and a text under key 9.
        for (version, stated) in [(1, &b"\x01"[..]), (3, b"\x03"), (999, b"\x19\x03\xe7")] {
            let data = [b"\xa3\x00", stated, b"\x01\xa1\x61a\xf5\x09\x67private"].concat();
            sesame_layout::v1::file::write(
                &VaultMetadata::path(&layout, &test_profile()).unwrap(),
                &data,
                sesame_layout::v1::file::Mode::OwnerOnly,
            )
            .unwrap();
            let err = load(&Governance::start().scope(), &layout, &test_profile()).unwrap_err();
            assert!(matches!(err, AuthError::InvalidVaultFile(_)), "{err:?}");
            assert!(!format!("{err:?}").contains("private"));
            let err = err.to_string();
            assert!(err.contains(&format!("version {version};")), "{err}");
            assert!(err.contains("--wipe-reset-destroy-all-data"), "{err}");
            assert!(!err.contains("enrollment blob"), "{err}");
        }
    }

    #[test]
    fn only_one_complete_enrollment_of_this_version_is_accepted() {
        let path = Path::new("metadata");
        let owner = Governance::start();
        let scope = owner.scope();
        let valid = record(b"\x00", DEFAULTS);
        let metadata = decode(&scope, &valid, path).unwrap();
        assert_eq!(metadata.auth_policy, AuthCombineMode::Any);
        // The record as `count` fields: `before` its own, `after` them.
        let fields = |count: u8, before: &[u8], after: &[u8]| {
            [&[0xa0 | count], before, &valid[1..], after].concat()
        };
        for (invalid, class) in [
            (b"\x80".to_vec(), DecodeError::Malformed),
            ([&valid[..], b"\xa0"].concat(), DecodeError::Trailing),
            (valid[..valid.len() - 1].to_vec(), DecodeError::Malformed),
            // No version, one stated twice, and a seventh field.
            ([b"\xa5", &valid[3..]].concat(), DecodeError::Malformed),
            (fields(7, b"\x00\x04", b""), DecodeError::Malformed),
            (fields(7, b"", b"\x06\x67private"), DecodeError::Malformed),
            // A policy no number names, and one stated by its name.
            (record(b"\x03", DEFAULTS), DecodeError::Malformed),
            (record(b"\x67private", DEFAULTS), DecodeError::Malformed),
            // One algorithm, one that no number names, and one by its name.
            (record(b"\x00", b"\xa1\x00\x00"), DecodeError::Malformed),
            (
                record(b"\x00", b"\xa2\x00\x02\x01\x00"),
                DecodeError::Malformed,
            ),
            (
                record(b"\x00", b"\xa2\x00\x68argon2id\x01\x00"),
                DecodeError::Malformed,
            ),
            // A factor with a fourth field.
            (
                [
                    b"\xa6\x00\x04\x01\x81\xa4\x00\x00\x01\x47private\x02\x00\x03\xf5",
                    &valid[5..],
                ]
                .concat(),
                DecodeError::Malformed,
            ),
            // The text form of version 3.
            (
                br#"{"version":3,"enrolled_factors":[],"private":true}"#.to_vec(),
                DecodeError::Malformed,
            ),
        ] {
            let error = decode(&scope, &invalid, path).unwrap_err();
            assert_eq!(
                error.to_string(),
                "vault metadata metadata is corrupt, or was written by a release before version 4. \
                 Remediation: Export its secrets with the release that wrote it, then re-create \
                 the vault: sesame init --wipe-reset-destroy-all-data",
                "{invalid:02x?}"
            );
            assert_eq!(
                PrivateCause::decode_class(&error),
                Some(class),
                "{invalid:02x?}"
            );
            assert_eq!(
                error.enrollment_failure(),
                sesame_types::v1::EnrollmentFailure::Invalid
            );
            assert!(!format!("{error:?}").contains("private"));
        }
    }

    #[test]
    fn a_refused_read_does_not_classify_the_enrollment_as_corrupt() {
        use sesame_types::v1::{EnrollmentFailure, KeyringFailure};
        use std::error::Error as _;

        let error = refused(DecodeError::LocalResource, Path::new("vault"));
        assert_eq!(error.enrollment_failure(), EnrollmentFailure::Unreadable);
        assert_eq!(error.keyring_failure(), KeyringFailure::StorageUnavailable);
        assert_eq!(
            error.source().unwrap().downcast_ref::<DecodeError>(),
            Some(&DecodeError::LocalResource)
        );
        let error = AuthError::from(exact::EncodeError::TooLarge);
        assert_eq!(error.enrollment_failure(), EnrollmentFailure::Unreadable);
        assert_eq!(error.keyring_failure(), KeyringFailure::StorageUnavailable);
    }

    #[test]
    fn new_stamps_every_factor_with_the_creation_time() {
        let factors = vec![
            (AuthFactorId::Password, "master password".to_string()),
            (AuthFactorId::SshAgent, "SHA256:abc".to_string()),
        ];
        let meta =
            VaultMetadata::new(factors, AuthCombineMode::All, &CryptoConfig::default()).unwrap();
        assert_eq!(meta.enrolled_factors.len(), 2);
        assert!(
            meta.enrolled_factors
                .iter()
                .all(|f| f.enrolled_at == meta.created_at)
        );
        assert_eq!(meta.enrolled_factors[1].label.as_str(), "SHA256:abc");
        assert_eq!(meta.auth_policy, AuthCombineMode::All);
        assert_eq!(
            meta.algorithms,
            VaultAlgorithms {
                kdf: KdfAlgorithm::Argon2id,
                hkdf: HkdfAlgorithm::Blake3,
            }
        );
    }

    #[test]
    fn keying_loads_with_the_metadata_and_requires_a_salt() {
        let (_root, layout) = layout();
        let profile = test_profile();
        publish(&password_vault(&CryptoConfig::default()), &layout, &profile);
        let owner = Governance::start();
        let scope = owner.scope();
        let load_keying = || {
            finished(VaultMetadata::load_keying(
                &scope,
                &layout,
                &profile,
                pending(),
            ))
        };
        // A vault that lost its salt is not one `sesame init` creates.
        let lost = load_keying().unwrap_err();
        assert!(matches!(lost, AuthError::SaltMissing(_)));
        assert!(lost.to_string().contains(RESET), "{lost}");
        let salt = crate::v1::salt::create(&layout, &profile).unwrap();
        let (meta, keying) = load_keying().unwrap();
        assert_eq!(keying, meta.keying(salt));
    }

    #[test]
    fn has_factor_works() {
        let meta = password_vault(&CryptoConfig::default());
        assert!(meta.has_factor(AuthFactorId::Password));
        assert!(!meta.has_factor(AuthFactorId::SshAgent));
    }

    #[test]
    fn a_factor_enrolled_again_is_recorded_as_the_enrollment_there_is() {
        let mut meta = password_vault(&CryptoConfig::default());
        for label in ["SHA256:first", "SHA256:second"] {
            meta.record_factor(AuthFactorId::SshAgent, label.into())
                .unwrap();
            assert_eq!(meta.enrolled_factors.len(), 2);
            assert_eq!(meta.enrolled_factors[1].label.as_str(), label);
        }
        assert_eq!(meta.enrolled_factors[0].factor_id, AuthFactorId::Password);
    }

    #[test]
    fn remove_factor_works() {
        let mut meta = password_vault(&CryptoConfig::default());
        meta.record_factor(AuthFactorId::SshAgent, "ssh".into())
            .unwrap();
        assert_eq!(meta.enrolled_factors.len(), 2);

        meta.remove_factor(AuthFactorId::SshAgent);
        assert_eq!(meta.enrolled_factors.len(), 1);
        assert!(!meta.has_factor(AuthFactorId::SshAgent));
    }

    #[test]
    fn a_factor_policy_is_published_and_read_back() {
        let meta = VaultMetadata::new(
            vec![],
            AuthCombineMode::Policy(sesame_types::v1::AuthPolicy {
                required: vec![AuthFactorId::Password],
                additional_required: 1,
            }),
            &CryptoConfig::default(),
        )
        .unwrap();

        let (_root, layout) = layout();
        publish(&meta, &layout, &test_profile());
        assert_eq!(
            load(&Governance::start().scope(), &layout, &test_profile()).unwrap(),
            meta
        );
    }
}
