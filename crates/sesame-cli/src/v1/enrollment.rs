//! Factor enrollment and revocation, the one implementation every factor
//! command (`sesame ssh`, `sesame keyring`) runs.
//!
//! An enrollment is a transaction: the master key is derived from the
//! vault password, the backend enrolls, the new enrollment is proven by
//! unlocking with it and comparing the key it yields, and only then is the
//! factor recorded in the vault metadata. A failure before that puts back
//! the enrollment it replaced, or removes what it wrote where there was
//! none. Keep the factor if the replacement is live or its outcome is
//! unknown.
//!
//! A revocation removes the factor from the metadata and the backend's
//! enrollment together, whichever of the two exists, and never leaves a
//! vault without a factor.

use anyhow::Context;
use sesame_auth::v1::{HeldEnrollment, MetadataPublication, VaultAuthBackend, VaultMetadata};
use sesame_layout::v1::Layout;
use sesame_types::v1::TrustProfileName;
use sesame_types::v1::exact::driver::Governance;

const METADATA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) async fn load(
    owner: &Governance,
    layout: &Layout,
    profile: &TrustProfileName,
) -> Result<VaultMetadata, sesame_auth::v1::AuthError> {
    let deadline = tokio::time::sleep(METADATA_TIMEOUT);
    VaultMetadata::load(&owner.scope(), layout, profile, deadline).await
}

pub(crate) async fn load_keying(
    owner: &Governance,
    layout: &Layout,
    profile: &TrustProfileName,
) -> Result<(VaultMetadata, sesame_auth::v1::VaultKeying), sesame_auth::v1::AuthError> {
    let deadline = tokio::time::sleep(METADATA_TIMEOUT);
    VaultMetadata::load_keying(&owner.scope(), layout, profile, deadline).await
}

/// Once submitted, replacement can finish even if the caller is cancelled.
/// A lost worker result cannot establish that the old file is still live.
pub(crate) async fn publish(publication: MetadataPublication) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || publication.publish())
        .await
        .context("vault metadata publication outcome unknown")??;
    Ok(())
}

/// Finish admission before changing a factor. The deadline applies only
/// to preparing bytes; a completed file replacement cannot time out here.
pub(crate) async fn prepare(
    owner: &Governance,
    layout: &Layout,
    profile: &TrustProfileName,
    metadata: &VaultMetadata,
) -> anyhow::Result<MetadataPublication> {
    let deadline = tokio::time::sleep(METADATA_TIMEOUT);
    let scope = owner.scope();
    Ok(metadata.prepare(&scope, layout, profile, deadline).await?)
}

/// Enroll `backend` for `profile`'s vault, with `credential` naming which
/// of its credentials, recorded under `label`.
///
/// # Errors
///
/// The vault cannot be read or its password does not open it, the backend
/// fails to enroll, the new enrollment does not yield the vault's master
/// key, or the metadata cannot be written.
pub(crate) async fn enroll(
    bus: &super::Bus,
    profile: &TrustProfileName,
    backend: &dyn VaultAuthBackend,
    credential: Option<&str>,
    label: String,
) -> anyhow::Result<()> {
    let layout = bus.layout();
    let (mut meta, keying) = load_keying(bus.owner(), layout, profile).await?;
    let factor = backend.factor_id();
    println!(
        "Enrolling {} for vault '{profile}' requires the vault password to derive its master key.",
        backend.name()
    );
    let password = crate::v1::prompt::password(&format!("Password for vault '{profile}'"))?;
    let master = sesame_auth::v1::PasswordBackend::new()
        .with_password(password)
        .unlock(profile, layout, &keying)
        .await
        .with_context(|| format!("failed to derive the master key of '{profile}'"))?;

    meta.record_factor(factor, label)?;
    let publication = prepare(bus.owner(), layout, profile, &meta).await?;
    // The vault's policy can require the enrollment this one replaces.
    let held = backend
        .held(profile, layout)
        .await
        .with_context(|| format!("the {} enrollment there is not read", backend.name()))?;

    let verified: anyhow::Result<()> = async {
        backend
            .enroll(profile, &master.master_key, layout, &keying, credential)
            .await
            .with_context(|| format!("{} enrollment of '{profile}' failed", backend.name()))?;
        let proof = backend
            .unlock(profile, layout, &keying)
            .await
            .context("the new enrollment does not unlock the vault")?;
        anyhow::ensure!(
            proof.master_key.as_bytes() == master.master_key.as_bytes(),
            "the new enrollment unlocks a key other than the vault's master key"
        );
        Ok(())
    }
    .await;
    let failure = match verified {
        Err(error) => error,
        Ok(()) => match publish(publication).await {
            Ok(()) => return Ok(()),
            Err(error) if can_rollback(&error) => error,
            Err(error) => return Err(error.context("keeping the new factor pending verification")),
        },
    };
    Err(match undo(profile, layout, backend, held.as_ref()).await {
        Ok(()) => failure.context(format!(
            "{} enrollment of '{profile}' rolled back",
            backend.name()
        )),
        Err(rollback) => failure.context(format!(
            "{} enrollment of '{profile}' failed and could not be rolled back: {rollback}",
            backend.name()
        )),
    })
}

/// Undo an enrollment that failed: the one it replaced, `held`, is put
/// back, and where it replaced none, what it wrote is removed.
async fn undo(
    profile: &TrustProfileName,
    layout: &Layout,
    backend: &dyn VaultAuthBackend,
    held: Option<&HeldEnrollment>,
) -> Result<(), sesame_auth::v1::AuthError> {
    match held {
        Some(held) => backend.restore(profile, layout, held).await,
        None => backend.revoke(profile, layout).await,
    }
}

fn can_rollback(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<sesame_auth::v1::AuthError>()
        .is_some_and(|cause| !cause.published())
}

/// Revoke `backend`'s factor of `profile`'s vault: whether there was
/// anything to revoke (an enrollment, a metadata record, or both).
///
/// # Errors
///
/// The metadata cannot be read or written, the factor is the vault's
/// only one, or the backend fails to revoke.
pub(crate) async fn revoke(
    bus: &super::Bus,
    profile: &TrustProfileName,
    backend: &dyn VaultAuthBackend,
) -> anyhow::Result<bool> {
    let layout = bus.layout();
    let factor = backend.factor_id();
    let mut meta = load(bus.owner(), layout, profile)
        .await
        .with_context(|| format!("vault metadata of '{profile}'"))?;
    let recorded = meta.has_factor(factor);
    let enrolled = backend.is_enrolled(profile, layout)?;
    if !recorded && !enrolled {
        return Ok(false);
    }
    meta.remove_factor(factor);
    anyhow::ensure!(
        !meta.enrolled_factors.is_empty(),
        "{} is the only factor of vault '{profile}'; revoking it would make the vault \
         impossible to open",
        backend.name()
    );
    let publication = prepare(bus.owner(), layout, profile, &meta).await?;
    backend.revoke(profile, layout).await?;
    publish(publication).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_auth::v1::AuthError;
    use sesame_layout::v1::file::WriteError;

    /// A failed enrollment that replaced one leaves the vault opened by the
    /// one it replaced, and a first one that failed leaves none.
    #[tokio::test]
    async fn an_undone_enrollment_leaves_the_one_it_replaced() {
        use sesame_auth::v1::{PasswordBackend, salt};
        use sesame_crypto::v1::{SecureBytes, SecureVec};
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        let profile = TrustProfileName::try_from("work").unwrap();
        let metadata = VaultMetadata::new(
            vec![],
            sesame_types::v1::AuthCombineMode::All,
            &sesame_types::v1::CryptoConfig::default(),
        )
        .unwrap();
        let keying = metadata.keying(salt::create(&layout, &profile).unwrap());
        let master = SecureBytes::try_from_slice(&[7; 32]).unwrap();
        let backend = |password: char| {
            let mut typed = SecureVec::try_for_password().unwrap();
            typed.push_char(password).unwrap();
            PasswordBackend::new().with_password(typed)
        };
        let (first, second) = (backend('a'), backend('b'));
        for (backend, replaces) in [(&first, false), (&second, true)] {
            let held = backend.held(&profile, &layout).await.unwrap();
            assert_eq!(held.is_some(), replaces);
            backend
                .enroll(&profile, &master, &layout, &keying, None)
                .await
                .unwrap();
            undo(&profile, &layout, backend, held.as_ref())
                .await
                .unwrap();
            if replaces {
                let opened = first.unlock(&profile, &layout, &keying).await.unwrap();
                assert_eq!(opened.master_key.as_bytes(), master.as_bytes());
            } else {
                assert!(!first.is_enrolled(&profile, &layout).unwrap());
                first
                    .enroll(&profile, &master, &layout, &keying, None)
                    .await
                    .unwrap();
            }
        }
    }

    #[test]
    fn rollback_requires_definite_nonpublication() {
        let io = || std::io::Error::from_raw_os_error(13);
        assert!(can_rollback(&AuthError::Io(io()).into()));
        assert!(can_rollback(
            &AuthError::from(WriteError::NotPublished(io())).into()
        ));
        assert!(!can_rollback(
            &AuthError::from(WriteError::PublishedNotDurable(io())).into()
        ));
        assert!(!can_rollback(&anyhow::anyhow!("worker result lost")));
    }
}
