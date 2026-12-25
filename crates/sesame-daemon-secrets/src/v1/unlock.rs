//! Unlocking and locking a vault.
//!
//! Every unlock is a sequence of `FactorSubmit` requests. A client unwraps
//! the master key with a `sesame-auth` backend (password, SSH agent) and
//! submits it as one factor; this module holds the factors received to the
//! vault's policy (`Any`, `All`, `Policy`), binds them to the enrollment
//! that admitted them, verifies the resulting key against the vault
//! database, and only then installs it.

mod enrollment;
mod factor;
mod lock;
mod policy;
mod query;
pub(crate) mod regulation;

pub(crate) use enrollment::Admission;
pub(crate) use factor::handle_factor_submit;
pub(crate) use lock::handle_lock_request;
pub(crate) use query::vault_auth_requirements;
pub(crate) use regulation::Regulator;

#[cfg(test)]
pub(crate) mod test_support {
    use super::Admission;
    use crate::v1::test_support::profile;
    use sesame_auth::v1::VaultMetadata;
    use sesame_layout::v1::Layout;
    use sesame_types::v1::{AuthCombineMode, AuthFactorId, CryptoConfig, TrustProfileName};
    use std::sync::Arc;

    /// Metadata of a vault enrolled with a password and an SSH agent key
    /// under `policy`.
    pub(crate) fn two_factor(policy: AuthCombineMode) -> VaultMetadata {
        VaultMetadata::new(
            vec![
                (AuthFactorId::Password, "master password".into()),
                (AuthFactorId::SshAgent, "SHA256:abc".into()),
            ],
            policy,
            &CryptoConfig::default(),
        )
        .unwrap()
    }

    pub(crate) fn publish(layout: &Layout, profile: &TrustProfileName, metadata: &VaultMetadata) {
        let owner = sesame_types::v1::exact::driver::Governance::start();
        metadata
            .prepare(&owner.scope(), layout, profile)
            .unwrap()
            .publish()
            .unwrap();
    }

    /// `metadata` saved as `name`'s under `layout`, admitted.
    pub(crate) fn admitted(
        layout: &Layout,
        name: &str,
        metadata: &VaultMetadata,
    ) -> (TrustProfileName, Arc<Admission>) {
        let profile = profile(name);
        publish(layout, &profile, metadata);
        let owner = sesame_types::v1::exact::driver::Governance::start();
        let admission = Arc::new(Admission::open(&owner.scope(), layout, &profile).unwrap());
        (profile, admission)
    }
}
