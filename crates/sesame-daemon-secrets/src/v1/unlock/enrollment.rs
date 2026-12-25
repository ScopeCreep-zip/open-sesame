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

use sesame_auth::v1::{AuthError, VaultMetadata};
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::driver::Scope;
use sesame_types::v1::{EnrollmentFailure, PrivateCause, TrustProfileName};

use crate::v1::vault::VaultState;

#[cfg(unix)]
use sesame_platform_unix::v1::custody::TrustedDirectory;

#[derive(Debug, thiserror::Error)]
pub(super) enum Failure {
    #[error("vault enrollment is not read")]
    Read(#[from] AuthError),
    #[error("vault enrollment changed")]
    Changed,
    #[cfg(unix)]
    #[error("vault directory was replaced")]
    Replaced,
    #[cfg(unix)]
    #[error("vault directory identity unavailable")]
    Identity(#[from] std::io::Error),
    #[cfg(unix)]
    #[error("vault directory lock unavailable")]
    Lock(#[source] sesame_platform_unix::v1::custody::CustodyError),
}

impl Failure {
    pub(super) fn report(self) -> EnrollmentFailure {
        let reason = self.reason();
        if let Some((class, line, column)) = PrivateCause::decoder_position(&self) {
            tracing::error!(?class, line, column, "vault metadata decoding failed");
        } else {
            tracing::warn!(class = ?reason, errno = PrivateCause::errno(&self), "vault enrollment unavailable");
        }
        reason
    }

    fn reason(&self) -> EnrollmentFailure {
        match self {
            Self::Read(error) => error.enrollment_failure(),
            Self::Changed => EnrollmentFailure::Changed,
            #[cfg(unix)]
            Self::Replaced | Self::Identity(_) | Self::Lock(_) => EnrollmentFailure::Unconfirmed,
        }
    }
}

/// A vault's enrollment as one request read it.
pub(crate) struct Admission {
    pub(super) metadata: VaultMetadata,
    /// The vault directory the metadata was read from, held open.
    #[cfg(unix)]
    directory: TrustedDirectory,
}

/// The device and inode of the directory `directory` holds.
#[cfg(unix)]
fn identity(directory: &TrustedDirectory) -> std::io::Result<(u64, u64)> {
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
    pub(super) fn open(
        scope: &Scope<'_, VaultMetadata>,
        layout: &Layout,
        profile: &TrustProfileName,
    ) -> Result<Self, Failure> {
        #[cfg(unix)]
        {
            let directory = VaultMetadata::directory(layout)?;
            let metadata = VaultMetadata::load_at(scope, &directory, profile)?;
            Ok(Self {
                metadata,
                directory,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                metadata: VaultMetadata::load(scope, layout, profile)?,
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
    pub(super) async fn publish<T>(
        &self,
        scope: &Scope<'_, VaultMetadata>,
        layout: &Layout,
        profile: &TrustProfileName,
        deadline: impl Future<Output = ()>,
        publish: impl FnOnce() -> T,
    ) -> Result<T, Failure> {
        #[cfg(unix)]
        let _lock = self.directory.lock_exclusive().map_err(Failure::Lock)?;
        let current = scope
            .run(deadline, |turn| {
                #[cfg(unix)]
                {
                    VaultMetadata::load_at(turn, &self.directory, profile)
                }
                #[cfg(not(unix))]
                {
                    VaultMetadata::load(turn, layout, profile)
                }
            })
            .await
            .map_err(AuthError::from)??;
        // Recheck the directory after the last possible suspension. No
        // codec deadline can discard the result of an installed key.
        #[cfg(unix)]
        if identity(&VaultMetadata::directory(layout)?)? != identity(&self.directory)? {
            return Err(Failure::Replaced);
        }
        self.confirm(&current, publish)
    }

    fn confirm<T>(
        &self,
        current: &VaultMetadata,
        publish: impl FnOnce() -> T,
    ) -> Result<T, Failure> {
        if *current != self.metadata {
            return Err(Failure::Changed);
        }
        Ok(publish())
    }
}

/// Read the enrollment and discard any partial unlock admitted under
/// different metadata or a directory since replaced.
/// Factors retained under one enrollment satisfy no other, whatever ids
/// the two share.
///
/// # Errors
///
/// A failed read or [`Admission::publish`] recheck discards the partial unlock.
pub(super) async fn admit(
    state: &mut VaultState,
    profile: &TrustProfileName,
) -> Result<Admission, Failure> {
    let deadline = tokio::time::Instant::now() + sesame_types::v1::FACTOR_REPLY_TIMEOUT;
    let scope = state.owner.scope::<VaultMetadata>();
    let current = scope
        .run(tokio::time::sleep_until(deadline), |turn| {
            Admission::open(turn, &state.layout, profile)
        })
        .await
        .map_err(|stop| Failure::Read(stop.into()))
        .and_then(std::convert::identity)
        .inspect_err(|_| {
            state.partial_unlocks.remove(profile);
        })?;
    let Some(partial) = state.partial_unlocks.get(profile) else {
        return Ok(current);
    };
    if partial.custody.metadata != current.metadata {
        state.partial_unlocks.remove(profile);
        tracing::info!(%profile, "factors received under a changed enrollment discarded");
        return Ok(current);
    }
    let held = partial
        .custody
        .publish(
            &scope,
            &state.layout,
            profile,
            tokio::time::sleep_until(deadline),
            || (),
        )
        .await;
    if held.is_err() {
        state.partial_unlocks.remove(profile);
    }
    held.map(|()| current)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::v1::unlock::test_support::{admitted, publish, two_factor};
    use sesame_types::v1::exact::driver::{Governance, Stopped};
    use sesame_types::v1::{AuthCombineMode, AuthFactorId};
    use std::future::{pending, ready};

    fn layout() -> (sesame_platform_unix::v1::test_seams::CustodyRoot, Layout) {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        (root, layout)
    }

    #[tokio::test]
    async fn an_unchanged_enrollment_publishes_only_before_expiry() {
        let (_root, layout) = layout();
        let (profile, admission) = admitted(&layout, "work", &two_factor(AuthCombineMode::Any));
        let owner = Governance::start();
        let scope = owner.scope();
        let result = admission
            .publish(&scope, &layout, &profile, ready(()), || {
                panic!("expired enrollment installed a key")
            })
            .await;
        assert!(matches!(
            result,
            Err(Failure::Read(AuthError::MetadataStopped(Stopped::Deadline)))
        ));
        assert_eq!(owner.active(), 0);
        assert_eq!(
            admission
                .publish(&scope, &layout, &profile, pending(), || 7)
                .await
                .unwrap(),
            7
        );
        assert_eq!(owner.active(), 0);
    }

    #[tokio::test]
    async fn a_revoked_factor_a_changed_policy_and_a_changed_label_each_refuse_publication() {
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
            publish(&layout, &profile, &replacement);
            let error = admission
                .publish(
                    &Governance::start().scope(),
                    &layout,
                    &profile,
                    pending(),
                    || panic!("a changed enrollment published"),
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("changed"), "{error}");
        }
    }

    #[test]
    fn metadata_that_is_absent_or_corrupt_refuses_publication() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let owner = Governance::start();
        let scope = owner.scope();
        let (_root, layout) = layout();
        let (profile, admission) = admitted(&layout, "work", &two_factor(AuthCombineMode::Any));
        let path = VaultMetadata::path(&layout, &profile).unwrap();
        std::fs::write(&path, b"damaged metadata").unwrap();
        let (error, silent) = sesame_logging::v1::capture_log(tracing::Level::TRACE, || {
            let error = runtime
                .block_on(admission.publish(&scope, &layout, &profile, pending(), || ()))
                .unwrap_err();
            assert_eq!(error.reason(), EnrollmentFailure::Invalid);
            error
        });
        assert_eq!(silent, "");
        assert!(matches!(error, Failure::Read(AuthError::Metadata(_))));
        assert!(!error.to_string().contains("metadata"));
        let (reason, log) =
            sesame_logging::v1::capture_log(tracing::Level::WARN, || error.report());
        assert_eq!(reason, EnrollmentFailure::Invalid);
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("class=Syntax"));
        assert!(log.contains("line=1 column=1"));
        assert!(!log.contains("damaged metadata"));
        std::fs::remove_file(&path).unwrap();
        let error = runtime
            .block_on(admission.publish(&scope, &layout, &profile, pending(), || ()))
            .unwrap_err();
        assert!(
            matches!(&error, Failure::Read(AuthError::Io(source)) if source.kind() == std::io::ErrorKind::NotFound),
            "{error}"
        );
    }

    #[tokio::test]
    async fn the_same_metadata_in_a_replaced_directory_refuses_publication() {
        let (_root, layout) = layout();
        let enrolled = two_factor(AuthCombineMode::Any);
        let (profile, admission) = admitted(&layout, "work", &enrolled);
        let vaults = layout.vaults_dir().unwrap();
        std::fs::rename(&vaults, vaults.with_file_name("retained")).unwrap();
        publish(&layout, &profile, &enrolled);
        let owner = Governance::start();
        let scope = owner.scope();
        assert_eq!(
            VaultMetadata::load(&scope, &layout, &profile).unwrap(),
            enrolled
        );
        let mut published = false;
        let error = admission
            .publish(&scope, &layout, &profile, pending(), || published = true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("was replaced"), "{error}");
        assert!(!published);
    }
}
