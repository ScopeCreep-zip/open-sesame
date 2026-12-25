//! Fixed-size signature projection with bounded deserialization.

use serde::Serializer;
use serde::ser::SerializeTuple;

pub(super) use crate::v1::exact::fixed::tuple as deserialize;

pub(super) fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
    let mut tuple = serializer.serialize_tuple(64)?;
    for byte in bytes {
        tuple.serialize_element(byte)?;
    }
    tuple.end()
}
