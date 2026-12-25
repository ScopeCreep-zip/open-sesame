//! Requested account targets and resource scopes.

use serde::{Deserialize, Serialize};
use sesame_types::v1::exact::identifier::account;

/// A local account lookup name, not an authenticated principal or a path component.
/// Native account resolution and authorization remain helper responsibilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountName(#[serde(with = "account")] String);

impl TryFrom<&Self> for AccountName {
    type Error = std::collections::TryReserveError;

    fn try_from(name: &Self) -> Result<Self, Self::Error> {
        sesame_types::v1::own_text(name.as_str()).map(Self)
    }
}

#[cfg(test)]
const _: fn(String) -> AccountName = AccountName;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("account lookup name must be 1..=255 UTF-8 bytes without control characters")]
pub struct AccountNameError;

impl AccountName {
    /// Construct an account lookup name.
    ///
    /// # Errors
    /// Rejects empty names, names over 255 bytes and control characters.
    pub fn new(name: impl Into<String>) -> Result<Self, AccountNameError> {
        let name = name.into();
        account::admit(&name).map_err(|_| AccountNameError)?;
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AccountName {
    type Error = AccountNameError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

impl From<AccountName> for String {
    fn from(name: AccountName) -> Self {
        name.0
    }
}

impl std::fmt::Display for AccountName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Resource scope established from native evidence before policy evaluation.
/// Decoding this value does not establish ownership or caller identity.
/// Wire variants: 0 `MachineStorage`, 1 `AccountSubtree` (0 `account`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum EffectScope {
    MachineStorage = 0,
    AccountSubtree { account: AccountName } = 1,
}

/// Wire variants: 0 `AuthenticatedAccount`, 1 `Named` (account lookup key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AccountTarget {
    /// Resolved from authenticated native credentials by the helper.
    AuthenticatedAccount = 0,
    /// Explicit selection; the helper must authorize and resolve this account.
    Named(AccountName) = 1,
}
