//! The enrollment a factor is admitted under, held for as long as what
//! it admitted is retained.
//!
//! A vault's metadata says which factors are enrolled and what policy
//! they satisfy. Between the read that admits a factor and the moment its
//! key is installed, native work runs (a database is opened, pieces are
//! combined), and the metadata file can be replaced meanwhile. An
//! [`Admission`] keeps what was read and, on Unix, the vault directory it
//! was read from; authority is published only through
//! [`Admission::publish`], which reads the metadata again under the
//! directory's lock and refuses when the directory or the metadata is not
//! the one admitted.

use sesame_auth::v1::VaultMetadata;
use sesame_layout::v1::Layout;
use sesame_types::v1::{Error, Result, TrustProfileName};

use crate::v1::vault::VaultState;

#[cfg(unix)]
use sesame_platform_unix::v1::custody::TrustedDirectory;

/// A vault's enrollment as one request read it.
pub(crate) struct Admission {
    pub(crate) metadata: VaultMetadata,
    /// The vault directory the metadata was read from, held open.
    #[cfg(unix)]
    directory: TrustedDirectory,
}

/// The device and inode of the directory `directory` holds.
#[cfg(unix)]
fn identity(directory: &TrustedDirectory) -> Result<(u64, u64)> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let descriptor = directory.as_fd().try_clone_to_owned()?;
    let stat = std::fs::File::from(descriptor).metadata()?;
    Ok((stat.dev(), stat.ino()))
}

impl Admission {
    /// `profile`'s enrollment as it is now.
    ///
    /// # Errors
    ///
    /// The metadata's own errors (`sesame_auth::v1::VaultMetadata::load`):
    /// absent, unreadable, corrupt, another version, refused by custody.
    pub(crate) fn open(layout: &Layout, profile: &TrustProfileName) -> Result<Self> {
        #[cfg(unix)]
        {
            let directory = VaultMetadata::directory(layout)?;
            let metadata = VaultMetadata::load_at(&directory, profile)?;
            Ok(Self {
                metadata,
                directory,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                metadata: VaultMetadata::load(layout, profile)?,
            })
        }
    }

    /// Run `publish` if `profile`'s enrollment is still the one admitted,
    /// with the check and `publish` under one hold of the vault
    /// directory's lock: the directory at the layout's path is the one
    /// held, and the metadata read from it now equals the metadata
    /// admitted.
    ///
    /// # Errors
    ///
    /// The directory replaced, the metadata changed, and the errors of
    /// reading either. `publish` has not run.
    pub(crate) fn publish<T>(
        &self,
        layout: &Layout,
        profile: &TrustProfileName,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        #[cfg(unix)]
        {
            // Held to the end of this block: `publish` runs under it.
            let _lock = self
                .directory
                .lock_exclusive()
                .map_err(|error| Error::Io(std::io::Error::other(error)))?;
            let live = VaultMetadata::directory(layout)?;
            if identity(&live)? != identity(&self.directory)? {
                return Err(Error::Secrets(format!(
                    "the vault directory {} is not the directory profile '{profile}' was \
                     admitted from: it was replaced while the unlock was in progress; \
                     submit the factors again",
                    self.directory.path().display()
                )));
            }
            let current = VaultMetadata::load_at(&self.directory, profile)?;
            if current != self.metadata {
                return Err(changed(profile));
            }
            Ok(publish())
        }
        #[cfg(not(unix))]
        {
            if VaultMetadata::load(layout, profile)? != self.metadata {
                return Err(changed(profile));
            }
            Ok(publish())
        }
    }
}

/// The enrollment is not the one admitted.
fn changed(profile: &TrustProfileName) -> Error {
    Error::Secrets(format!(
        "the enrollment of profile '{profile}' changed while the unlock was in progress; \
         submit the factors again"
    ))
}

/// Discard `profile`'s partial unlock when it was admitted under another
/// enrollment than `current`, or under a vault directory since replaced.
/// Factors retained under one enrollment satisfy no other, whatever ids
/// the two share.
///
/// # Errors
///
/// The [`Admission::publish`] errors of a partial unlock whose metadata
/// equals `current`: it is discarded, and the error says why.
pub(super) fn discard_stale(
    state: &mut VaultState,
    profile: &TrustProfileName,
    current: &VaultMetadata,
) -> Result<()> {
    let Some(partial) = state.partial_unlocks.get(profile) else {
        return Ok(());
    };
    if partial.custody.metadata != *current {
        state.partial_unlocks.remove(profile);
        tracing::info!(%profile, "factors received under a changed enrollment discarded");
        return Ok(());
    }
    let held = partial.custody.publish(&state.layout, profile, || ());
    if held.is_err() {
        state.partial_unlocks.remove(profile);
    }
    held
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::v1::unlock::test_support::{admitted, two_factor};
    use sesame_types::v1::{AuthCombineMode, AuthFactorId};

    fn layout() -> (sesame_platform_unix::v1::test_seams::CustodyRoot, Layout) {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        (root, layout)
    }

    #[test]
    fn an_unchanged_enrollment_publishes() {
        let (_root, layout) = layout();
        let (profile, admission) = admitted(&layout, "work", &two_factor(AuthCombineMode::Any));
        assert_eq!(admission.publish(&layout, &profile, || 7).unwrap(), 7);
    }

    #[test]
    fn a_revoked_factor_a_changed_policy_and_a_changed_label_each_refuse_publication() {
        let changes: [fn(&mut VaultMetadata); 3] = [
            |metadata| metadata.remove_factor(AuthFactorId::Password),
            |metadata| metadata.auth_policy = AuthCombineMode::All,
            |metadata| metadata.enrolled_factors[1].label = "SHA256:replacement".into(),
        ];
        for change in changes {
            let (_root, layout) = layout();
            let enrolled = two_factor(AuthCombineMode::Any);
            let (profile, admission) = admitted(&layout, "work", &enrolled);
            let mut replacement = enrolled;
            change(&mut replacement);
            replacement.save(&layout, &profile).unwrap();
            let error = admission
                .publish(&layout, &profile, || {
                    panic!("a changed enrollment published")
                })
                .unwrap_err();
            assert!(error.to_string().contains("changed"), "{error}");
        }
    }

    #[test]
    fn metadata_that_is_absent_or_corrupt_refuses_publication() {
        let (_root, layout) = layout();
        let (profile, admission) = admitted(&layout, "work", &two_factor(AuthCombineMode::Any));
        let path = VaultMetadata::path(&layout, &profile).unwrap();
        std::fs::write(&path, b"damaged metadata").unwrap();
        let error = admission.publish(&layout, &profile, || ()).unwrap_err();
        assert!(
            error.to_string().contains("corrupt vault metadata"),
            "{error}"
        );
        std::fs::remove_file(&path).unwrap();
        let error = admission.publish(&layout, &profile, || ()).unwrap_err();
        assert!(
            matches!(&error, Error::Io(source) if source.kind() == std::io::ErrorKind::NotFound),
            "{error}"
        );
    }

    #[test]
    fn the_same_metadata_in_a_replaced_directory_refuses_publication() {
        let (_root, layout) = layout();
        let enrolled = two_factor(AuthCombineMode::Any);
        let (profile, admission) = admitted(&layout, "work", &enrolled);
        let vaults = layout.vaults_dir().unwrap();
        std::fs::rename(&vaults, vaults.with_file_name("retained")).unwrap();
        enrolled.save(&layout, &profile).unwrap();
        assert_eq!(VaultMetadata::load(&layout, &profile).unwrap(), enrolled);
        let mut published = false;
        let error = admission
            .publish(&layout, &profile, || published = true)
            .unwrap_err();
        assert!(error.to_string().contains("was replaced"), "{error}");
        assert!(!published);
    }
}
