//! Map keys and sequence members must be new before their payload is accepted.

use super::{Decode, Encode};

pub(super) fn require_new<T, E: serde::de::Error>(slot: Option<T>) -> Result<T, E> {
    slot.ok_or_else(|| E::custom("duplicate key or member"))
}

/// Inline membership storage. Insertion returns true only for a new member.
pub trait Members: Default {
    type Item;

    fn insert(&mut self, item: Self::Item) -> bool;
    fn members(&self) -> impl Iterator<Item = Self::Item> + '_;
}

/// A sequence of distinct members, independent of the local storage layout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Distinct<M>(pub M);

impl<M: Members<Item: Encode>> serde::Serialize for Distinct<M> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut sequence = serializer.serialize_seq(Some(self.0.members().count()))?;
        for item in self.0.members() {
            sequence.serialize_element(&item)?;
        }
        sequence.end()
    }
}

impl<'de, M: Members<Item: Decode<'de>>> serde::Deserialize<'de> for Distinct<M> {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Sequence<M>(std::marker::PhantomData<M>);

        impl<M: Members> super::sequence::Admission for Sequence<M> {
            type Item = M::Item;
            type Output = Distinct<M>;
            const EXPECTED: &'static str = "a sequence of distinct members";

            fn accept<E: serde::de::Error>(
                &self,
                set: &mut Distinct<M>,
                item: M::Item,
            ) -> Result<(), E> {
                require_new(set.0.insert(item).then_some(()))
            }
        }
        decoder.deserialize_seq(super::sequence::Collect(Sequence::<M>(
            std::marker::PhantomData,
        )))
    }
}
