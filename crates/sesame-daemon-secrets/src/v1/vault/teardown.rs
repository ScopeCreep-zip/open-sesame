//! Teardown retains native owners until joining and preserves simultaneous causes.

use sesame_types::v1::{Error, Result, TrustProfileName};
use std::error::Error as StdError;
use std::fmt::{Display, Formatter, Result as FormatResult};
use std::io::Error as IoError;

use super::VaultState;

pub(super) async fn close(vault: &super::JitDelivery<super::SqlCipherStore>) -> Result<()> {
    let result = vault.store().shutdown().await;
    vault.flush().await;
    result
}

impl VaultState {
    pub(crate) async fn close_vault(&mut self, profile: &TrustProfileName) -> Result<()> {
        self.active_profiles.remove(profile);
        let Some(vault) = self.vaults.get(profile) else {
            return Ok(());
        };
        // Cancellation leaves the connection, cache and retained worker evidence
        // in service custody. Removal follows checked joining and cache wiping.
        let result = close(vault).await;
        self.vaults.remove(profile);
        result
    }
}

#[derive(Debug)]
struct TeardownFailures {
    primary: Error,
    secondary: Error,
}

impl Display for TeardownFailures {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FormatResult {
        write!(
            formatter,
            "{}; additional teardown failure: {}",
            self.primary, self.secondary
        )
    }
}

impl StdError for TeardownFailures {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.primary)
    }
}

pub(super) fn combine(primary: Result<()>, secondary: Result<()>) -> Result<()> {
    match (primary, secondary) {
        (Ok(()), result) | (result, Ok(())) => result,
        (Err(primary), Err(secondary)) => Err(Error::Io(IoError::other(TeardownFailures {
            primary,
            secondary,
        }))),
    }
}
