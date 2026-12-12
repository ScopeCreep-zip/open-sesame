//! Requested account targets and resource scopes.

use serde::{Deserialize, Serialize};

/// A local account lookup name, not an authenticated principal or a path component.
/// Native account resolution and authorization remain helper responsibilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AccountName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("account lookup name must be nonempty and contain no NUL or control characters")]
pub struct AccountNameError;

impl AccountName {
    /// Construct an account lookup name.
    ///
    /// # Errors
    /// Rejects an empty name or any control character, including NUL.
    pub fn new(name: impl Into<String>) -> Result<Self, AccountNameError> {
        let name = name.into();
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(AccountNameError);
        }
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EffectScope {
    MachineStorage,
    AccountSubtree { account: AccountName },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountTarget {
    /// Resolved from authenticated native credentials by the helper.
    AuthenticatedAccount,
    /// Explicit selection; the helper must authorize and resolve this account.
    Named(AccountName),
}
