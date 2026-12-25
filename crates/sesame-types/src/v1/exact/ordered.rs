//! Stock-std storage for distinct maps. Wire order belongs to the codec.

use super::{Decode, Encode};
use std::borrow::Borrow;
use std::collections::TryReserveError;

/// Keys stay immutable while stored. A reserved insertion cannot require
/// another allocation unless an intervening insertion consumes its slot.
#[derive(PartialEq, Eq)]
pub struct Ordered<K, V> {
    rows: Vec<Attribute<K, V>>,
}

impl<K, V> std::fmt::Debug for Ordered<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ordered")
            .field("len", &self.rows.len())
            .finish_non_exhaustive()
    }
}

#[derive(PartialEq, Eq)]
struct Attribute<K, V> {
    key: K,
    value: V,
}

impl<K, V> Default for Ordered<K, V> {
    fn default() -> Self {
        Self { rows: Vec::new() }
    }
}

impl<K, V> Ordered<K, V> {
    /// Number of rows that fit without growing the allocation.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.rows.capacity()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&K, &V)> {
        self.rows.iter().map(|row| (&row.key, &row.value))
    }

    pub(in crate::v1) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.rows.iter_mut().map(|row| &mut row.value)
    }

    // Field retention preserves the key and therefore the existing sort order.
    pub(in crate::v1) fn try_copy(
        &self,
        key: impl Fn(&K) -> Result<K, TryReserveError>,
        value: impl Fn(&V) -> Result<V, TryReserveError>,
    ) -> Result<Self, TryReserveError> {
        let mut rows = crate::v1::reserved(self.rows.len())?;
        for row in &self.rows {
            rows.push(Attribute {
                key: key(&row.key)?,
                value: value(&row.value)?,
            });
        }
        Ok(Self { rows })
    }

    pub fn retain_mut(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        self.rows.retain_mut(|row| keep(&row.key, &mut row.value));
    }

    /// # Errors
    /// The requested number of additional rows does not fit.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.rows.try_reserve(additional)
    }
}

impl<K: Ord, V> Ordered<K, V> {
    pub(in crate::v1) fn from_distinct(
        entries: impl ExactSizeIterator<Item = (K, V)>,
    ) -> Result<Self, TryReserveError> {
        let mut rows = crate::v1::reserved(entries.len())?;
        for (key, value) in entries {
            rows.push(Attribute { key, value });
        }
        rows.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        Ok(Self { rows })
    }

    fn index<Q: Ord + ?Sized>(&self, key: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
    {
        self.rows.binary_search_by(|row| row.key.borrow().cmp(key))
    }

    pub fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        Some(&self.rows[self.index(key).ok()?].value)
    }

    pub fn get_mut<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let index = self.index(key).ok()?;
        Some(&mut self.rows[index].value)
    }

    pub fn remove<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let index = self.index(key).ok()?;
        Some(self.rows.remove(index).value)
    }

    /// Replace a local value or reserve one new row. Wire duplicates
    /// are rejected separately before their values are read.
    ///
    /// # Errors
    /// On allocation failure the original map remains unchanged.
    pub fn set(&mut self, key: K, value: V) -> Result<(), TryReserveError> {
        match self.index(&key) {
            Ok(index) => self.rows[index].value = value,
            Err(index) => {
                self.try_reserve(1)?;
                self.rows.insert(index, Attribute { key, value });
            }
        }
        Ok(())
    }
}

impl<K: Encode, V: Encode> serde::Serialize for Ordered<K, V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.iter())
    }
}

impl<'de, K: Ord + std::hash::Hash + Decode<'de>, V: Decode<'de>> serde::Deserialize<'de>
    for Ordered<K, V>
{
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let entries = super::distinct_pairs(decoder)?;
        super::acquire(|| Self::from_distinct(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::Ordered;
    use crate::v1::{archive, exact};

    #[test]
    fn diagnostics_never_format_keys_or_values() {
        let mut map = Ordered::default();
        map.set("private key", "private value").unwrap();
        assert_eq!(format!("{map:?}"), "Ordered { len: 1, .. }");
        assert!(!format!("{map:#?}").contains("private"));
    }

    #[test]
    fn duplicate_input_is_refused_but_local_replacement_keeps_one_slot() {
        type Map = Ordered<u8, u8>;
        let mut map = exact::decode::<Map>(&[2, 2, 3, 1, 4]).unwrap();
        assert_eq!(map, archive::decode::<Map>(br#"{"1":4,"2":3}"#).unwrap());
        assert_eq!(
            exact::decode::<Map>(&[2, 1, 2, 1, 3]),
            Err(exact::DecodeError::Malformed)
        );
        assert!(map.try_reserve(usize::MAX).is_err());
        assert_eq!(map.get(&1), Some(&4));
        map.set(2, 5).unwrap();
        map.set(0, 6).unwrap();
        assert!(map.iter().eq([(&0, &6), (&1, &4), (&2, &5)]));
        assert_eq!(map.remove(&3), None);
        assert_eq!(map.remove(&1), Some(4));
        map.retain_mut(|key, value| {
            *value += 1;
            *key == 2
        });
        assert!(map.iter().eq([(&2, &6)]));
    }
}
