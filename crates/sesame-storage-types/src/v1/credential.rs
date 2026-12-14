//! Protected credential references; secret values never belong in enrollment.

use super::identity::ResourceUuid;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialReference {
    /// Native keychain item lookup, with access policy established elsewhere.
    SystemKeychain { service: String, account: String },
    /// Opaque custody-relative key identifier, not an arbitrary path to open.
    ManagedKey { key_id: ResourceUuid },
    /// Token metadata in the bound LUKS header, not the token's secret contents.
    LuksToken {
        luks_uuid: ResourceUuid,
        token_id: u32,
    },
    /// No unattended credential is retained by the product.
    SuppliedAtUnlock,
}
