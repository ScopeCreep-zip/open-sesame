//! Reviewable effects and their resource scopes; not native instructions.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

pub use super::plan::StorageEffect;
use super::scope::EffectScope;

#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ScopedEffect {
    #[cbor(n = 0)]
    pub effect: StorageEffect,
    #[cbor(n = 1)]
    pub scope: EffectScope,
}
