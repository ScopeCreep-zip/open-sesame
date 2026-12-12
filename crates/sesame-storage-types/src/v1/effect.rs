//! Reviewable effects and their resource scopes; not native instructions.

use serde::{Deserialize, Serialize};

pub use super::plan::StorageEffect;
use super::scope::EffectScope;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedEffect {
    pub effect: StorageEffect,
    pub scope: EffectScope,
}
