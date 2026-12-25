//! Vault metadata: enrolled factors, auth policy, and the vault's key
//! derivation algorithms.
//!
//! Stored as JSON at `Layout::vault_file(profile, VaultFile::Metadata)`.
//! JSON is used (not TOML) to distinguish machine-managed metadata from
//! user-editable configuration. The file is read and written through
//! [`publication`]: on Unix, through custody of the vault directory.

use crate::v1::AuthError;
use crate::v1::salt::SALT_LEN;
use serde::{Deserialize, Serialize};
use sesame_layout::v1::{Layout, VaultFile};
#[cfg(unix)]
use sesame_platform_unix::v1::custody::TrustedDirectory;
use sesame_types::v1::exact::driver::{Contract, Scope};
use sesame_types::v1::{AuthCombineMode, AuthFactorId, CryptoConfig, HkdfAlgorithm, KdfAlgorithm};
use sesame_types::v1::{OutputError, archive, own_text};
use std::collections::TryReserveError;
use std::path::{Path, PathBuf};

mod publication;

/// The metadata format version this release reads and writes. A vault of
/// any other version is re-created by a factory reset.
pub const VAULT_META_VERSION: u32 = 3;

/// Persistent metadata for a vault.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultMetadata {
    /// Which auth methods are enrolled.
    pub enrolled_factors: Vec<EnrolledFactor>,
    /// The unlock policy for this vault.
    pub auth_policy: AuthCombineMode,
    /// The algorithms the vault's keys derive under (`kdf`, `hkdf`).
    pub algorithms: VaultAlgorithms,
    /// Timestamp of vault creation (Unix epoch seconds).
    pub created_at: u64,
    /// Timestamp of last policy change.
    pub policy_changed_at: u64,
}

/// Record of an enrolled authentication factor.
/// Wire keys: 0 `factor_id`, 1 `label` (opaque UTF-8), 2 `enrolled_at`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledFactor {
    /// Which factor type.
    pub factor_id: AuthFactorId,
    /// Human-readable label (e.g., SSH key fingerprint, "master password").
    #[serde(with = "sesame_types::v1::exact::opaque")]
    pub label: String,
    /// When this factor was enrolled (Unix epoch seconds).
    pub enrolled_at: u64,
}

/// The algorithms a vault's keys derive under, fixed at its creation.
/// Wire keys: 0 `kdf`, 1 `hkdf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAlgorithms {
    /// The password KDF of the vault's password factor.
    pub kdf: KdfAlgorithm,
    /// The derivation of every key derived from key material: vault key,
    /// IPC key, entry key, SSH challenge and KEK, combined master key.
    pub hkdf: HkdfAlgorithm,
}

/// What a backend derives a vault's keys from: its salt and its
/// algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultKeying {
    pub salt: [u8; SALT_LEN],
    pub algorithms: VaultAlgorithms,
}

/// Only the file carries a version. The writer always emits this release's
/// version, independent of changes to an enrollment.
/// Wire keys: 0 `version`, 1 `enrolled_factors`, 2 `auth_policy`, 3 `kdf`,
/// 4 `hkdf`, 5 `created_at`, 6 `policy_changed_at`.
#[derive(Serialize)]
struct Document<'a> {
    version: u32,
    #[serde(flatten)]
    body: Fields<&'a [EnrolledFactor], &'a AuthCombineMode>,
}

impl sesame_types::v1::exact::Payload for Document<'_> {
    type Storage = Vec<u8>;
}

// The public owner binds the borrowed writer and owned versioned reader
// to the same file contract without exposing either private representation.
impl Contract for VaultMetadata {
    const BYTES: usize = 1024 * 1024;
}

impl archive::Record for Document<'_> {
    type Limits = VaultMetadata;
}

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

/// The file stores both algorithms at the top level. The writer borrows
/// the variable-sized fields; the reader lends them for independent retention.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields<F, P> {
    enrolled_factors: F,
    auth_policy: P,
    kdf: KdfAlgorithm,
    hkdf: HkdfAlgorithm,
    created_at: u64,
    policy_changed_at: u64,
}

impl<'a> From<&'a VaultMetadata> for Fields<&'a [EnrolledFactor], &'a AuthCombineMode> {
    fn from(value: &'a VaultMetadata) -> Self {
        Self {
            enrolled_factors: &value.enrolled_factors,
            auth_policy: &value.auth_policy,
            kdf: value.algorithms.kdf,
            hkdf: value.algorithms.hkdf,
            created_at: value.created_at,
            policy_changed_at: value.policy_changed_at,
        }
    }
}

/// Only this owned projection admits the version-selected metadata body.
#[derive(Deserialize)]
#[serde(transparent)]
struct Wire {
    body: Fields<Vec<EnrolledFactor>, AuthCombineMode>,
}

impl sesame_types::v1::exact::Payload for Wire {
    type Storage = Vec<u8>;
}

impl archive::Record for Wire {
    type Limits = VaultMetadata;
}

impl TryFrom<&Wire> for VaultMetadata {
    type Error = TryReserveError;

    fn try_from(fields: &Wire) -> Result<Self, Self::Error> {
        Self::retain(fields, own_text)
    }
}

impl VaultMetadata {
    fn retain(
        wire: &Wire,
        mut label: impl FnMut(&str) -> Result<String, TryReserveError>,
    ) -> Result<Self, TryReserveError> {
        let fields = &wire.body;
        let mut enrolled_factors = Vec::new();
        enrolled_factors.try_reserve_exact(fields.enrolled_factors.len())?;
        for factor in &fields.enrolled_factors {
            enrolled_factors.push(EnrolledFactor {
                label: label(&factor.label)?,
                ..*factor
            });
        }
        Ok(Self {
            enrolled_factors,
            auth_policy: AuthCombineMode::try_from(&fields.auth_policy)?,
            algorithms: VaultAlgorithms {
                kdf: fields.kdf,
                hkdf: fields.hkdf,
            },
            created_at: fields.created_at,
            policy_changed_at: fields.policy_changed_at,
        })
    }
}

#[derive(thiserror::Error)]
#[error("corrupt vault metadata {path}")]
pub struct MetadataError {
    path: PathBuf,
    #[source]
    source: sesame_types::v1::PrivateCause,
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
                    label,
                    enrolled_at: now,
                }),
        );
        Ok(Self {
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
    /// a second hard link, another owner or mode).
    pub fn load(
        scope: &Scope<'_, Self>,
        layout: &Layout,
        profile: &sesame_types::v1::TrustProfileName,
    ) -> Result<Self, AuthError> {
        let path = Self::path(layout, profile)?;
        Self::decode(scope, &publication::read(scope, &path)?, &path)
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
    pub fn load_at(
        scope: &Scope<'_, Self>,
        directory: &TrustedDirectory,
        profile: &sesame_types::v1::TrustProfileName,
    ) -> Result<Self, AuthError> {
        let name = VaultFile::Metadata.file_name(profile);
        let data = publication::read_in(scope, directory, &name)?;
        Self::decode(scope, &data, &directory.path().join(name))
    }

    /// The metadata `data`, read from `path`, holds.
    fn decode(scope: &Scope<'_, Self>, data: &[u8], path: &Path) -> Result<Self, AuthError> {
        use sesame_types::v1::exact::DecodeError;
        let classify = |source: archive::Error| match source.codec_class() {
            DecodeError::LocalResource => AuthError::MetadataResource(source),
            DecodeError::Malformed
            | DecodeError::Trailing
            | DecodeError::Unsupported
            | DecodeError::DepthLimit => AuthError::from(MetadataError {
                path: path.into(),
                source: source.into(),
            }),
        };
        match archive::versioned::<Wire, VAULT_META_VERSION>(scope, data).map_err(classify)? {
            Ok(fields) => Self::try_from(&fields)
                .map_err(OutputError::from)
                .map_err(AuthError::MetadataBuffer),
            Err(version) => Err(AuthError::InvalidVaultFile(format!(
                "vault metadata {} is version {version}; this release reads version \
                 {VAULT_META_VERSION}. Re-create the vault: sesame init --wipe-reset-destroy-all-data",
                path.display()
            ))),
        }
    }

    /// Encode the complete metadata before changing any enrollment files.
    ///
    /// # Errors
    ///
    /// Returns layout, allocation, size or serialization failures.
    pub fn prepare(
        &self,
        scope: &Scope<'_, Self>,
        layout: &Layout,
        profile: &sesame_types::v1::TrustProfileName,
    ) -> Result<MetadataPublication, AuthError> {
        let path = Self::path(layout, profile)?;
        let document = Document {
            version: VAULT_META_VERSION,
            body: Fields::from(self),
        };
        let bytes = archive::encode_pretty(scope, &document).map_err(|error| match error {
            archive::PublicError::Output(cause) => AuthError::MetadataBuffer(cause),
            archive::PublicError::Invalid(source) => AuthError::Metadata(MetadataError {
                path: path.clone(),
                source,
            }),
        })?;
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
    pub fn load_keying(
        scope: &Scope<'_, Self>,
        layout: &Layout,
        profile: &sesame_types::v1::TrustProfileName,
    ) -> Result<(Self, VaultKeying), AuthError> {
        let meta = Self::load(scope, layout, profile)?;
        let keying = meta.keying(crate::v1::salt::require(layout, profile)?);
        Ok((meta, keying))
    }

    /// Check whether a specific factor is enrolled.
    #[must_use]
    pub fn has_factor(&self, factor: AuthFactorId) -> bool {
        self.enrolled_factors.iter().any(|f| f.factor_id == factor)
    }

    /// Add an enrolled factor. Does nothing if already enrolled with the same ID.
    ///
    /// # Errors
    ///
    /// `AuthError::Clock` when the system clock is before the Unix epoch.
    pub fn add_factor(&mut self, factor_id: AuthFactorId, label: String) -> Result<(), AuthError> {
        if self.has_factor(factor_id) {
            return Ok(());
        }
        let enrolled_at = now_epoch()?;
        self.enrolled_factors
            .try_reserve(1)
            .map_err(OutputError::from)?;
        self.enrolled_factors.push(EnrolledFactor {
            factor_id,
            label,
            enrolled_at,
        });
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
    use sesame_types::v1::exact::driver::Governance;

    fn write_metadata(layout: &Layout, json: &str) {
        sesame_layout::v1::file::write(
            &VaultMetadata::path(layout, &test_profile()).unwrap(),
            json.as_bytes(),
            sesame_layout::v1::file::Mode::OwnerOnly,
        )
        .unwrap();
    }

    #[test]
    fn policy_and_labels_survive_wire_release_after_a_refused_second_label() {
        let data = br#"{"version":3,"enrolled_factors":[
            {"factor_id":"Password","label":"e\u0301","enrolled_at":1},
            {"factor_id":"SshAgent","label":"ssh","enrolled_at":2}],
            "auth_policy":{"Policy":{"required":["Password"],"additional_required":1}},
            "created_at":1,"policy_changed_at":2,"kdf":"Argon2id","hkdf":"Blake3"}"#;
        let owner = Governance::start();
        let scope = owner.scope();
        let wire = archive::versioned::<Wire, VAULT_META_VERSION>(&scope, data)
            .unwrap()
            .unwrap();
        let refused = VaultMetadata::retain(&wire, |name| {
            if name == "ssh" {
                String::new().try_reserve(usize::MAX)?;
            }
            own_text(name)
        });
        assert!(refused.is_err());
        let metadata = VaultMetadata::try_from(&wire).unwrap();
        for (source, copy) in wire
            .body
            .enrolled_factors
            .iter()
            .zip(&metadata.enrolled_factors)
        {
            assert_eq!(source, copy);
            assert_ne!(source.label.as_ptr(), copy.label.as_ptr());
        }
        let (AuthCombineMode::Policy(source), AuthCombineMode::Policy(copy)) =
            (&wire.body.auth_policy, &metadata.auth_policy)
        else {
            panic!("lost factor policy");
        };
        assert_ne!(source.required.as_ptr(), copy.required.as_ptr());
        drop(wire);
        assert_eq!(copy.required, [AuthFactorId::Password]);
        assert_eq!(metadata.enrolled_factors[0].label.as_bytes(), b"e\xcc\x81");
        assert_eq!(
            metadata,
            VaultMetadata::decode(&scope, data, Path::new("vault")).unwrap()
        );
    }

    #[test]
    fn load_fails_when_no_file() {
        let (_root, layout) = layout();
        let result = VaultMetadata::load(&Governance::start().scope(), &layout, &test_profile());
        assert!(result.is_err());
    }

    #[test]
    fn metadata_limit_includes_escaping_and_preserves_the_last_publication() {
        let (_root, layout) = layout();
        let owner = Governance::start();
        let scope = owner.scope();
        let profile = test_profile();
        let mut vault = password_vault(&CryptoConfig::default());
        vault.enrolled_factors[0].label.clear();
        vault
            .prepare(&scope, &layout, &profile)
            .unwrap()
            .publish()
            .unwrap();
        let path = VaultMetadata::path(&layout, &profile).unwrap();
        let overhead = std::fs::read(&path).unwrap().len();
        vault.enrolled_factors[0].label = "x".repeat(scope.bytes() - overhead - 2);
        vault.enrolled_factors[0].label.push('"');
        let prepared = vault.prepare(&scope, &layout, &profile).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), overhead);
        prepared.publish().unwrap();
        let stored = std::fs::read(&path).unwrap();
        assert_eq!(stored.len(), scope.bytes());
        assert_eq!(
            VaultMetadata::load(&scope, &layout, &profile).unwrap(),
            vault
        );
        assert!(
            VaultMetadata::load(&scope.within_transport(stored.len() - 1), &layout, &profile)
                .is_err()
        );
        vault.enrolled_factors[0].label.push('x');
        assert!(matches!(
            vault.prepare(&scope, &layout, &profile),
            Err(AuthError::MetadataBuffer(
                sesame_types::v1::OutputError::TooLarge
            ))
        ));
        assert_eq!(std::fs::read(path).unwrap(), stored);
    }

    #[test]
    fn save_and_load_round_trip_the_algorithms() {
        let (_root, layout) = layout();
        let profile = test_profile();
        let crypto = CryptoConfig {
            kdf: KdfAlgorithm::Pbkdf2Sha256,
            hkdf: HkdfAlgorithm::HkdfSha256,
            ..CryptoConfig::default()
        };
        password_vault(&crypto)
            .prepare(&Governance::start().scope(), &layout, &profile)
            .and_then(MetadataPublication::publish)
            .unwrap();
        let loaded = VaultMetadata::load(&Governance::start().scope(), &layout, &profile).unwrap();

        let stored = std::fs::read(VaultMetadata::path(&layout, &profile).unwrap()).unwrap();
        let document: serde_json::Value = archive::decode(&stored).unwrap();
        assert_eq!(document["version"], VAULT_META_VERSION);
        assert_eq!(document.as_object().unwrap().len(), 7);
        assert!(document.get("kdf").is_some());
        assert!(document.get("hkdf").is_some());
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
        password_vault(&CryptoConfig::default())
            .prepare(&Governance::start().scope(), &layout, &profile)
            .and_then(MetadataPublication::publish)
            .unwrap();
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
        saved
            .prepare(&Governance::start().scope(), &layout, &profile)
            .and_then(MetadataPublication::publish)
            .unwrap();
        let directory =
            TrustedDirectory::open(&layout.vaults_dir().unwrap(), CustodyPolicy::user_private())
                .unwrap();
        let owner = Governance::start();
        let scope = owner.scope();
        assert_eq!(
            VaultMetadata::load_at(&scope, &directory, &profile).unwrap(),
            saved
        );
        assert!(VaultMetadata::load_at(&scope.within_transport(0), &directory, &profile).is_err());
        let absent = VaultMetadata::load_at(
            &scope,
            &directory,
            &crate::v1::test_support::profile("other"),
        );
        assert!(
            matches!(&absent, Err(AuthError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound),
            "{absent:?}"
        );
    }

    #[test]
    fn other_versions_are_refused_with_the_reset_command() {
        let (_root, layout) = layout();
        for version in [1, 2, 999] {
            write_metadata(
                &layout,
                &format!(
                    r#"{{"version":{version},"init_mode":"password","enrolled_factors":[],"auth_policy":"any","created_at":0,"policy_changed_at":0}}"#
                ),
            );
            let err = VaultMetadata::load(&Governance::start().scope(), &layout, &test_profile())
                .unwrap_err();
            assert!(matches!(err, AuthError::InvalidVaultFile(_)), "{err:?}");
            let err = err.to_string();
            assert!(err.contains(&format!("version {version}")), "{err}");
            assert!(err.contains("--wipe-reset-destroy-all-data"), "{err}");
            assert!(!err.contains("enrollment blob"), "{err}");
        }
    }

    #[test]
    fn metadata_without_algorithms_is_corrupt() {
        let (_root, layout) = layout();
        write_metadata(
            &layout,
            r#"{"version":3,"enrolled_factors":[],"auth_policy":"Any","created_at":0,"policy_changed_at":0}"#,
        );
        let err = VaultMetadata::load(&Governance::start().scope(), &layout, &test_profile())
            .unwrap_err()
            .to_string();
        assert!(err.contains("corrupt vault metadata"), "{err}");
    }

    #[test]
    fn only_one_complete_unambiguous_enrollment_is_accepted() {
        let path = Path::new("metadata");
        let fields = r#""enrolled_factors":[],"auth_policy":"Any","created_at":0,"policy_changed_at":0,"kdf":"Argon2id","hkdf":"Blake3""#;
        let valid = format!(r#"{{{fields},"version":3}}"#);
        let owner = Governance::start();
        let scope = owner.scope();
        let metadata = VaultMetadata::decode(&scope, valid.as_bytes(), path).unwrap();
        assert_eq!(metadata.auth_policy, AuthCombineMode::Any);
        let incompatible = br#"{"private-field":false,"auth_policy":{},"version":999}"#;
        let error = VaultMetadata::decode(&scope, incompatible, path).unwrap_err();
        assert!(error.to_string().contains("version 999"));
        assert!(!format!("{error:?}").contains("private"));
        for invalid in [
            "[]".into(),
            format!("{valid} {{}}"),
            format!("{{{fields}}}"),
            format!(r#"{{"version":1,{fields},"version":3}}"#),
            r#"{"version":999,"vers\u0069on":3}"#.into(),
            r#"{"version":999,"private":!}"#.into(),
            format!(r#"{{"version":3,{fields},"k\u0064f":"Argon2id"}}"#),
            format!(r#"{{"version":3,{fields},"kdf":"Argon2id"}}"#),
            format!(r#"{{"version":3,{fields},"hkdf":"Blake3"}}"#),
            format!(r#"{{"version":3,{fields},"created_at":1}}"#),
            format!(r#"{{"version":3,{fields},"auth_policy":"All"}}"#),
            format!(r#"{{"private-field":null,{fields},"version":3}}"#),
            valid.replace(
                "[]",
                r#"[{"factor_id":"Password","label":"private","enrolled_at":0,"extra":true}]"#,
            ),
            format!(r#"{{"version":3,{fields},"private-field":true}}"#),
            valid.replace("Argon2id", "private-algorithm"),
            valid.replace("Argon2id", "argon2id"),
            valid.replace("Blake3", "blake3"),
            valid.replace("Any", "any"),
            valid.replace("Any", "private-policy"),
        ] {
            let error = VaultMetadata::decode(&scope, invalid.as_bytes(), path).unwrap_err();
            assert_eq!(error.to_string(), "corrupt vault metadata metadata");
            assert!(
                std::error::Error::source(&error)
                    .unwrap()
                    .downcast_ref::<sesame_types::v1::PrivateCause>()
                    .unwrap()
                    .inspect::<archive::Error>()
                    .is_some()
            );
            assert!(!format!("{error:?}").contains("private"));
        }
    }

    #[test]
    fn a_refused_read_does_not_classify_the_enrollment_as_corrupt() {
        use sesame_types::v1::{EnrollmentFailure, KeyringFailure};
        use std::error::Error as _;

        let owner = Governance::start();
        let scope = owner.scope::<VaultMetadata>();
        let path = Path::new("vault");
        let data = br#"{"version":999}"#;
        let error =
            VaultMetadata::decode(&scope.within_transport(data.len() - 1), data, path).unwrap_err();
        assert_eq!(error.enrollment_failure(), EnrollmentFailure::Unreadable);
        assert_eq!(error.keyring_failure(), KeyringFailure::StorageUnavailable);
        let cause = error
            .source()
            .unwrap()
            .downcast_ref::<archive::Error>()
            .unwrap();
        assert_eq!(
            cause.codec_class(),
            sesame_types::v1::exact::DecodeError::LocalResource
        );
        assert_eq!(cause.position(), None);
        assert!(matches!(
            VaultMetadata::decode(&scope.within_transport(data.len()), data, path),
            Err(AuthError::InvalidVaultFile(_))
        ));
    }

    #[test]
    fn corruption_preserves_the_decoder_error_and_its_position() {
        for (data, class, line) in [
            (
                b"{\n\"version\":3,\n\"private\":true\n}".as_slice(),
                archive::Class::Data,
                4,
            ),
            (
                b"{\n\"version\":3,\n\"private\":!}",
                archive::Class::Syntax,
                3,
            ),
            (
                b"{\n\"version\":999,\n\"private\":true} {}",
                archive::Class::Syntax,
                3,
            ),
        ] {
            let error =
                VaultMetadata::decode(&Governance::start().scope(), data, Path::new("vault"))
                    .unwrap_err();
            let (found, row, column) =
                sesame_types::v1::PrivateCause::decoder_position(&error).unwrap();
            assert_eq!((found, row), (class, line));
            assert!(column > 0);
            assert_eq!(error.to_string(), "corrupt vault metadata vault");
            assert!(!format!("{error:?}").contains("private"));
        }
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
        assert_eq!(meta.enrolled_factors[1].label, "SHA256:abc");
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
        password_vault(&CryptoConfig::default())
            .prepare(&Governance::start().scope(), &layout, &profile)
            .and_then(MetadataPublication::publish)
            .unwrap();
        assert!(matches!(
            VaultMetadata::load_keying(&Governance::start().scope(), &layout, &profile),
            Err(AuthError::NotInitialized(_))
        ));
        let salt = crate::v1::salt::create(&layout, &profile).unwrap();
        let (meta, keying) =
            VaultMetadata::load_keying(&Governance::start().scope(), &layout, &profile).unwrap();
        assert_eq!(keying, meta.keying(salt));
    }

    #[test]
    fn has_factor_works() {
        let meta = password_vault(&CryptoConfig::default());
        assert!(meta.has_factor(AuthFactorId::Password));
        assert!(!meta.has_factor(AuthFactorId::SshAgent));
    }

    #[test]
    fn add_factor_idempotent() {
        let mut meta = password_vault(&CryptoConfig::default());

        meta.add_factor(AuthFactorId::Password, "duplicate".into())
            .unwrap();
        assert_eq!(meta.enrolled_factors.len(), 1);

        meta.add_factor(AuthFactorId::SshAgent, "SHA256:abc".into())
            .unwrap();
        assert_eq!(meta.enrolled_factors.len(), 2);
    }

    #[test]
    fn remove_factor_works() {
        let mut meta = password_vault(&CryptoConfig::default());
        meta.add_factor(AuthFactorId::SshAgent, "ssh".into())
            .unwrap();
        assert_eq!(meta.enrolled_factors.len(), 2);

        meta.remove_factor(AuthFactorId::SshAgent);
        assert_eq!(meta.enrolled_factors.len(), 1);
        assert!(!meta.has_factor(AuthFactorId::SshAgent));
    }

    #[test]
    fn policy_mode_serializes_correctly() {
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
        meta.prepare(&Governance::start().scope(), &layout, &test_profile())
            .and_then(MetadataPublication::publish)
            .unwrap();
        assert_eq!(
            VaultMetadata::load(&Governance::start().scope(), &layout, &test_profile()).unwrap(),
            meta
        );
    }
}
