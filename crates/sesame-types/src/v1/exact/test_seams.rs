//! Checks of a wire type against bytes written by hand, never by its encoder.

use super::{Decode, Encode};
use dcbor::bounded::{
    Ceilings,
    governance::{Governor, Serialization},
};
use std::fmt::Debug;

#[cfg(test)]
mod bus;
#[cfg(test)]
mod codes;

fn codec() -> Serialization {
    Governor::new(Ceilings::UNLIMITED).serialization(Ceilings::UNLIMITED)
}

/// The output of a stepped codec call and how many polls it took, without a
/// runtime: a call that is not waiting for storage wakes itself.
///
/// # Panics
/// Never: the range of polls has no end.
pub fn polled<T>(future: impl Future<Output = T>) -> (usize, T) {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    for polls in 1.. {
        if let std::task::Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return (polls, output);
        }
    }
    unreachable!("the range of polls has no end")
}

/// The output of a stepped codec call ([`polled`]).
pub fn finished<T>(future: impl Future<Output = T>) -> T {
    polled(future).1
}

/// `value` is encoded as `wire`, and only the whole of `wire` decodes to it.
///
/// # Panics
/// Panics when either direction differs, or [`complete`] does.
#[track_caller]
pub fn vector<T: Encode + Decode + Debug + PartialEq>(value: &T, wire: &[u8]) {
    assert_eq!(codec().encode(value).unwrap().as_ref(), wire, "{value:?}");
    complete(wire, |decoded: &T| assert_eq!(decoded, value));
}

/// `wire` decodes to a value `check` accepts, inspection admits it, and
/// neither admits any part of it or a byte more. The value is lent, so a
/// protected field needs no diagnostic access. Fixtures hold synthetic data.
///
/// # Panics
/// Panics when `wire` is refused, `check` panics, or a truncated or extended
/// input is accepted.
#[track_caller]
pub fn complete<T: Decode>(wire: &[u8], check: impl FnOnce(&T)) {
    let mut codec = codec();
    let Ok(decoded) = codec.decode::<T>(wire) else {
        panic!("a literal is refused: {wire:02x?}");
    };
    check(decoded.value());
    assert!(codec.inspect::<T>(wire).is_ok(), "{wire:02x?}");
    for end in 0..wire.len() {
        refuses::<T>(&wire[..end]);
    }
    refuses::<T>(&[wire, &[0]].concat());
}

/// Decoding and inspection both refuse `wire` as a `T`.
///
/// # Panics
/// Panics when either accepts it.
#[track_caller]
pub fn refuses<T: Decode>(wire: &[u8]) {
    let mut codec = codec();
    assert!(codec.decode::<T>(wire).is_err(), "decoded {wire:02x?}");
    assert!(codec.inspect::<T>(wire).is_err(), "inspected {wire:02x?}");
}

/// The major type of a byte string, for [`string`].
pub const BYTES: u8 = 0x40;
/// The major type of a text, for [`string`].
pub const TEXT: u8 = 0x60;

/// A string of major type `major` ([`BYTES`] or [`TEXT`]) as it is encoded:
/// its head, then `content`.
///
/// # Panics
/// Panics for content of 65,536 bytes or more, which no fixture holds.
#[must_use]
pub fn string(major: u8, content: &[u8]) -> Vec<u8> {
    let mut wire = match u8::try_from(content.len()) {
        Ok(length @ 0..24) => vec![major | length],
        Ok(length) => vec![major | 0x18, length],
        Err(_) => {
            let length = u16::try_from(content.len()).expect("a fixture's string is short");
            let [high, low] = length.to_be_bytes();
            vec![major | 0x19, high, low]
        }
    };
    wire.extend_from_slice(content);
    wire
}

/// An unsigned integer as it is encoded: what a variant's number is.
fn number(number: usize) -> Vec<u8> {
    let number = u8::try_from(number).expect("a variant number fits a byte");
    if number < 24 {
        vec![number]
    } else {
        vec![0x18, number]
    }
}

/// A closed enum: one literal per variant, in the order of their numbers from
/// 0, and the number after the last refused with and without a payload.
///
/// # Panics
/// Panics on an empty or misnumbered table, or a failure of [`vector`].
#[track_caller]
pub fn wire_cases<T: Encode + Decode + Debug + PartialEq>(cases: &[(&[u8], T)]) {
    for (wire, value) in cases {
        vector(value, wire);
    }
    numbered::<T>(cases.iter().map(|(wire, _)| *wire));
}

/// As [`wire_cases`], for a type whose fields permit neither comparison nor a
/// diagnostic: `inspect` checks each lent value against its expectation, and
/// the value is encoded as the literal it was read from.
///
/// # Panics
/// Panics on an empty or misnumbered table, or a failure of [`complete`] or
/// `inspect`.
#[track_caller]
pub fn inspect_cases<T: Encode + Decode, E>(cases: &[(&[u8], E)], inspect: impl Fn(&T, &E)) {
    for (wire, expected) in cases {
        complete(wire, |decoded: &T| {
            inspect(decoded, expected);
            assert_eq!(codec().encode(decoded).unwrap().as_ref(), *wire);
        });
    }
    numbered::<T>(cases.iter().map(|(wire, _)| *wire));
}

#[track_caller]
fn numbered<'a, T: Decode>(wires: impl ExactSizeIterator<Item = &'a [u8]>) {
    let next = wires.len();
    assert_ne!(next, 0, "missing wire cases");
    for (index, wire) in wires.enumerate() {
        // A variant with a payload is an array of its number and the payload.
        let own = wire.strip_prefix(&[0x82]).unwrap_or(wire);
        assert!(own.starts_with(&number(index)), "case {index}: {wire:02x?}");
    }
    let next = number(next);
    refuses::<T>(&next);
    for payload in [0xa0, 0x00] {
        refuses::<T>(&[&[0x82], &next[..], &[payload]].concat());
    }
}
