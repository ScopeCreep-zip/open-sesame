//! The secrets broker daemon.
//!
//! Keeps one encrypted vault per trust profile and serves the requests the
//! hub carries to it (`sesame_types::v1::SecretsRequest`): a vault is
//! unlocked by factors submitted under its own auth policy, a profile is
//! made available by a transition the hub admits, and secrets are read
//! and written through the gates of [`crud`].
//!
//! # Startup sequence
//!
//! 1. Parse the command line, start logging, load the configuration.
//! 2. Open the record of profile transitions ([`persistence`]).
//! 3. Confine the process while it has one thread
//!    (`sesame_daemon::v1::confine`).
//! 4. Start the async runtime and join the bus.
//! 5. Serve: every vault starts locked.
//!
//! # Key hierarchy (ADR-SEC-002)
//!
//! ```text
//! random master key, wrapped per factor (password: KEK under the vault's kdf;
//!   SSH agent: KEK from the challenge signature)
//!   → client unwraps → FactorSubmit → policy satisfied → derive_key(vault hkdf) → vault key
//! ```
//!
//! No password and no wrapped key reaches this daemon: a client unwraps
//! the master key and submits it as one factor.

mod acl;
mod crud;
mod dispatch;
mod lifecycle;
mod persistence;
mod rate_limit;
mod runtime;
#[cfg(all(test, unix))]
mod serve_tests;
mod unlock;
mod vault;

pub(crate) use runtime::main;

/// Fixtures shared by the crate's tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::vault::{MasterKey, VaultState};
    use sesame_crypto::v1::SecureBytes;
    use sesame_layout::v1::Layout;
    use sesame_types::v1::{HkdfAlgorithm, TrustProfileName};
    use std::path::Path;
    use std::time::Duration;

    pub(crate) fn transition_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + sesame_types::v1::TRANSITION_REPLY_TIMEOUT
    }

    /// The profile named `name`.
    pub(crate) fn profile(name: &str) -> TrustProfileName {
        TrustProfileName::try_from(name).unwrap()
    }

    /// A master key whose bytes are `key`, deriving under BLAKE3.
    pub(crate) fn master_key(key: Vec<u8>) -> MasterKey {
        MasterKey {
            key: SecureBytes::try_new(key).expect("the limit has room for a test's keys"),
            hkdf: HkdfAlgorithm::Blake3,
        }
    }

    /// A deterministic test master key.
    pub(crate) fn test_master_key() -> MasterKey {
        master_key(
            (0..32u8)
                .map(|i| i.wrapping_mul(13).wrapping_add(7))
                .collect(),
        )
    }

    /// A `VaultState` under `root` with no vault unlocked.
    pub(crate) fn empty_vault_state(root: &Path) -> VaultState {
        VaultState::new(
            Layout::under(root),
            Duration::from_mins(1),
            std::sync::Arc::new(sesame_types::v1::exact::driver::Governance::start()),
        )
    }

    /// A `VaultState` under `root` with `names` unlocked under the test
    /// key and none active.
    pub(crate) fn unlocked(root: &Path, names: &[&str]) -> VaultState {
        let mut state = empty_vault_state(root);
        for name in names {
            state.master_keys.insert(profile(name), test_master_key());
        }
        state
    }
}
