//! Incremental sequence admission. A declared count never authorizes storage.

use super::{Decode, Encode, acquire};
use serde::de::{Error, SeqAccess, Visitor};
use std::marker::PhantomData;

pub(super) trait Admission {
    type Item;
    type Output: Default;
    const EXPECTED: &'static str;

    fn accept<E: Error>(&self, output: &mut Self::Output, item: Self::Item) -> Result<(), E>;
}

pub(super) struct Collect<A>(pub(super) A);

impl<'de, A: Admission<Item: Decode<'de>>> Visitor<'de> for Collect<A> {
    type Value = A::Output;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(A::EXPECTED)
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut input: S) -> Result<Self::Value, S::Error> {
        let mut output = A::Output::default();
        while let Some(item) = input.next_element()? {
            self.0.accept::<S::Error>(&mut output, item)?;
        }
        Ok(output)
    }
}

impl<T> Admission for fn(T) -> String {
    type Item = T;
    type Output = Vec<String>;
    const EXPECTED: &'static str = "a sequence of UTF-8 fields";

    fn accept<E: Error>(&self, output: &mut Vec<String>, item: T) -> Result<(), E> {
        acquire::<_, _, E>(|| output.try_reserve(1))?;
        output.push(self(item));
        Ok(())
    }
}

struct Increasing<T>(PhantomData<T>);

impl<T: Ord> Admission for Increasing<T> {
    type Item = T;
    type Output = Vec<T>;
    const EXPECTED: &'static str = "strictly increasing members";

    fn accept<E: Error>(&self, output: &mut Vec<T>, item: T) -> Result<(), E> {
        if output.last().is_some_and(|previous| previous >= &item) {
            return Err(E::custom("member order violation"));
        }
        if output.len() == output.capacity() {
            acquire::<_, _, E>(|| output.try_reserve(1))?;
        }
        output.push(item);
        Ok(())
    }
}

pub(in crate::v1) fn increasing<'de, T: Ord + Decode<'de>, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Vec<T>, D::Error> {
    decoder.deserialize_seq(Collect(Increasing::<T>(PhantomData)))
}

/// A bounded inline field supplies its own ordering and capacity checks.
pub trait Inline: Default {
    type Item;
    fn values(&self) -> &[Self::Item];
    fn push(&mut self, item: Self::Item) -> bool;
}

struct Checked<T>(PhantomData<T>);

impl<T: Inline> Admission for Checked<T> {
    type Item = T::Item;
    type Output = T;
    const EXPECTED: &'static str = "a bounded sequence";

    fn accept<E: Error>(&self, output: &mut T, item: T::Item) -> Result<(), E> {
        output
            .push(item)
            .then_some(())
            .ok_or_else(|| E::custom("invalid sequence member"))
    }
}

/// # Errors
/// Refuses the first invalid member, including an excess item.
pub fn deserialize<'de, T: Inline<Item: Decode<'de>>, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<T, D::Error> {
    decoder.deserialize_seq(Collect(Checked::<T>(PhantomData)))
}

/// # Errors
/// Propagates destination and element encoding failures.
pub fn serialize<T: Inline<Item: Encode>, S: serde::Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(value.values(), serializer)
}
