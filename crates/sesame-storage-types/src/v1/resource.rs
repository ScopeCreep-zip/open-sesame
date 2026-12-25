//! Action-produced and already-observed resource references.
use serde::{Deserialize, Serialize};

use super::identity::StorageIdentity;
use super::ids::ActionId;

/// A dependency on a persisted producer or an observed existing resource.
/// Resolving a producer is a durable publication obligation of the helper.
/// Wire variants: 0 created (0 action), 1 bound (0 identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ResourceRef<I = StorageIdentity> {
    CreatedBy { action_id: ActionId } = 0,
    Bound { identity: I } = 1,
}
