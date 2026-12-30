//! Action-produced and already-observed resource references.
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

use super::identity::StorageIdentity;
use super::ids::ActionId;

/// A dependency on a persisted producer or an observed existing resource.
/// Resolving a producer is a durable publication obligation of the helper.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ResourceRef<I = StorageIdentity> {
    #[cbor(n = 0)]
    CreatedBy {
        #[cbor(n = 0)]
        action_id: ActionId,
    },
    #[cbor(n = 1)]
    Bound {
        #[cbor(n = 0)]
        identity: I,
    },
}
