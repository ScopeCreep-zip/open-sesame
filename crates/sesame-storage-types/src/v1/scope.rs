//! Requested account targets and resource scopes.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Verbatim};
use sesame_types::v1::exact::identifier::Lookup;

/// A local account lookup name, not an authenticated principal or a path component.
/// Native account resolution and authorization remain helper responsibilities.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct AccountName(Verbatim<String, Lookup<255>>);

#[cfg(test)]
const _: fn(Verbatim<String, Lookup<255>>) -> AccountName = AccountName;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("account lookup name must be 1..=255 UTF-8 bytes without control characters")]
pub struct AccountNameError;

impl AccountName {
    /// Construct an account lookup name.
    ///
    /// # Errors
    /// Rejects empty names, names over 255 bytes and control characters.
    pub fn new(name: impl Into<String>) -> Result<Self, AccountNameError> {
        Verbatim::new(name).map(Self).map_err(|_| AccountNameError)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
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
        name.0.into_inner()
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
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum EffectScope {
    #[cbor(n = 0)]
    MachineStorage,
    #[cbor(n = 1)]
    AccountSubtree {
        #[cbor(n = 0)]
        account: AccountName,
    },
}

/// Wire variants: 0 `AuthenticatedAccount`, 1 `Named` (account lookup key).
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AccountTarget {
    /// Resolved from authenticated native credentials by the helper.
    #[cbor(n = 0)]
    AuthenticatedAccount,
    /// Explicit selection; the helper must authorize and resolve this account.
    #[cbor(n = 1)]
    Named(AccountName),
}
