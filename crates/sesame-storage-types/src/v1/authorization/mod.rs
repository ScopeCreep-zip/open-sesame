//! Opaque credentials, not helper-validated grants.
pub mod effects;
pub mod external_form;
pub mod principal;
pub use external_form::AuthorizationExternalFormBytes;

pub use external_form::AUTHORIZATION_EXTERNAL_FORM_LENGTH;

use serde::{Deserialize, Serialize};
use sesame_types::v1::AuthorizationInteraction;

/// What a request brings to authorize the operation it asks for: an
/// Authorization Services external form (macOS: the requester acquired the
/// right and externalized it), and whether the platform's authority may
/// interact with the user to decide (Linux: polkit's authentication
/// dialog). Each platform's authorizer reads the part that is its own and
/// refuses the other.
/// Wire keys: 0 proof, 1 interaction.
#[derive(Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationEvidence {
    /// The externalized authorization, when the requester holds one.
    pub proof: Option<AuthorizationExternalFormBytes>,
    /// Whether the platform's authority may ask the user.
    pub interaction: AuthorizationInteraction,
}

impl std::fmt::Debug for AuthorizationEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorizationEvidence([REDACTED])")
    }
}
