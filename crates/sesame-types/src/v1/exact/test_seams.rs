//! Independent binary fixtures for closed enums with contiguous one-byte tags.

use super::{DecodeOwned, decode};
use crate::v1::archive;
use std::fmt::Debug;

#[cfg(test)]
mod bus;
#[cfg(test)]
mod codes;

/// Check literal representations independently of the encoder. Serde assigns
/// variant indices by declaration order even when Rust discriminants are explicit.
///
/// # Panics
/// Panics on an empty or misnumbered table, a mismatched value, or acceptance of
/// a truncated, extended or unknown representation.
#[track_caller]
pub fn wire_cases<T: DecodeOwned + Debug + Eq>(cases: &[(&[u8], T)]) {
    inspect_cases(cases, |decoded: T, expected| assert_eq!(&decoded, expected));
}

/// Inspect decoded variants without requiring diagnostic or equality access
/// to protected fields. Fixture bytes must contain only synthetic data.
///
/// # Panics
/// Panics on malformed tables, decode failure, failed inspection or acceptance
/// of incomplete, extended or unknown input.
#[track_caller]
pub fn inspect_cases<T: DecodeOwned, E>(cases: &[(&[u8], E)], inspect: impl Fn(T, &E)) {
    check_cases(
        cases,
        |bytes| decode::<T>(bytes),
        |bytes| archive::decode::<T>(bytes),
        inspect,
    );
}

// A borrowed view is inspected inside the decoder callback. Only its
// public variant label leaves that borrow, including for negative controls.
#[track_caller]
fn check_cases<T, E, BinaryError, JsonError>(
    cases: &[(&[u8], E)],
    binary: impl Fn(&[u8]) -> Result<T, BinaryError>,
    json: impl Fn(&[u8]) -> Result<T, JsonError>,
    inspect: impl Fn(T, &E),
) {
    assert!(!cases.is_empty(), "missing wire cases");
    for (index, (bytes, expected)) in cases.iter().enumerate() {
        assert_eq!(bytes.first().copied().map(usize::from), Some(index));
        let Ok(value) = binary(bytes) else {
            panic!("literal wire case {index} refused");
        };
        inspect(value, expected);
        for end in 0..bytes.len() {
            assert!(binary(&bytes[..end]).is_err(), "case {index} at {end}");
        }
        let mut extended = bytes.to_vec();
        extended.push(0);
        assert!(binary(&extended).is_err(), "case {index} accepted a suffix");
    }
    let unknown = u8::try_from(cases.len()).unwrap();
    for bytes in [&[unknown][..], &[255, 1]] {
        assert!(binary(bytes).is_err(), "{bytes:?}");
    }
    assert!(json(br#""Unrecognized""#).is_err());
}

/// Check the Rust discriminants of a fieldless enum alongside its wire tags.
///
/// # Panics
/// Panics on a discriminant mismatch or any failure of [`wire_cases`].
#[track_caller]
pub fn unit_cases<T: DecodeOwned + Debug + Eq + Clone>(
    cases: &[(&[u8], T)],
    discriminant: impl Fn(T) -> u8,
) {
    for (bytes, expected) in cases {
        assert_eq!(*bytes, [discriminant(expected.clone())]);
    }
    wire_cases(cases);
}
