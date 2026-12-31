//! Nonempty opaque identifiers and native paths, carried as byte strings.
//! Native acceptance is a separate decision.

use dcbor::{
    ByteString, CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, State, Step,
    ValueRule, Verbatim,
};
use std::fmt;
use std::path::{Path, PathBuf};

/// 1 to `MAX` bytes of any value: a [`Verbatim`] byte string's rule.
pub enum Opaque<const MAX: usize> {}

impl<const MAX: usize> ValueRule for Opaque<MAX> {
    const RULE: Rule = Rule::new(&[State::ending(&[Step::bytes(0, u8::MAX, 0)])]).length(1, MAX);
}

/// A public byte string with a contract-specific inclusive maximum.
/// Secret fields require their own guarded destination.
#[derive(Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct IdentifierBytes<const MAX: usize>(Verbatim<ByteString, Opaque<MAX>>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid identifier byte count")]
pub struct InvalidLength;

impl<const MAX: usize> TryFrom<Vec<u8>> for IdentifierBytes<MAX> {
    type Error = InvalidLength;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Verbatim::new(bytes).map(Self).map_err(|_| InvalidLength)
    }
}

impl<const MAX: usize> AsRef<[u8]> for IdentifierBytes<MAX> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl<const MAX: usize> fmt::Debug for IdentifierBytes<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentifierBytes")
            .field("length", &self.as_ref().len())
            .finish()
    }
}

/// What a native path is held in. Unix preserves every byte. Other targets
/// refuse spellings outside UTF-8. The wire form is one byte string on both.
#[cfg(unix)]
type Spelling = ByteString;
#[cfg(not(unix))]
type Spelling = String;

/// The symbols `first` to `last` of a [`NativePath`], both ASCII, leading to
/// the state `next`: bytes on Unix, code points elsewhere.
///
/// # Panics
/// When `last` is not ASCII: a rule is a constant, so it does not compile.
#[must_use]
pub const fn path_symbols(first: u8, last: u8, next: u16) -> Step {
    assert!(last.is_ascii(), "a bounded range of a path is ASCII");
    #[cfg(unix)]
    return Step::bytes(first, last, next);
    #[cfg(not(unix))]
    return Step::chars(first as char, last as char, next);
}

/// Every symbol of a [`NativePath`] from the ASCII `first` on.
///
/// # Panics
/// When `first` is not ASCII: a rule is a constant, so it does not compile.
#[must_use]
pub const fn path_symbols_from(first: u8, next: u16) -> Step {
    assert!(first.is_ascii(), "a range of a path begins in ASCII");
    #[cfg(unix)]
    return Step::bytes(first, u8::MAX, next);
    #[cfg(not(unix))]
    return Step::chars(first as char, char::MAX, next);
}

/// Any path a system call accepts: not empty, and no NUL. The enclosing
/// record bounds its length.
pub enum AnyPath {}

impl ValueRule for AnyPath {
    const RULE: Rule =
        Rule::new(&[State::ending(&[path_symbols_from(1, 0)])]).length(1, usize::MAX);
}

/// A native path in its exact spelling, under the rule `R` over its bytes.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct NativePath<R: ValueRule = AnyPath>(Verbatim<Spelling, R>);

impl<R: ValueRule> NativePath<R> {
    /// The path `path` spells, moved and never copied.
    ///
    /// # Errors
    /// Refuses what `R` does not admit, and off Unix a path that is not UTF-8.
    pub fn new(path: impl Into<PathBuf>) -> dcbor::Result<Self> {
        let path = path.into().into_os_string();
        #[cfg(unix)]
        let spelling = std::os::unix::ffi::OsStringExt::into_vec(path);
        #[cfg(not(unix))]
        let spelling = path.into_string().map_err(|_| dcbor::Error::WrongType)?;
        Verbatim::new(spelling).map(Self)
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        #[cfg(unix)]
        let spelling: &std::ffi::OsStr =
            std::os::unix::ffi::OsStrExt::from_bytes(self.0.as_bytes());
        #[cfg(not(unix))]
        let spelling = self.0.as_str();
        Path::new(spelling)
    }
}

impl<R: ValueRule> std::ops::Deref for NativePath<R> {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.as_path()
    }
}

impl<R: ValueRule> Clone for NativePath<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<R: ValueRule> PartialEq for NativePath<R> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<R: ValueRule> Eq for NativePath<R> {}

impl<R: ValueRule> fmt::Debug for NativePath<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_path().fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcbor::TryClone;
    use dcbor::bounded::{
        Ceilings,
        governance::{Decoded, Governor},
    };

    #[test]
    fn a_native_path_has_one_byte_representation() {
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        for wire in [
            b"\x42/a".as_slice(),
            b"\x44/e\xcc\x81",
            #[cfg(unix)]
            b"\x42/\xff",
        ] {
            let decoded = scope.decode::<NativePath>(wire).unwrap();
            let path = decoded.value();
            assert_eq!(path.as_os_str().as_encoded_bytes(), &wire[1..]);
            assert_eq!(&NativePath::new(path.as_path()).unwrap(), path);
            assert_eq!(scope.encode(path).unwrap().as_ref(), wire);
            let retained = path.try_clone().unwrap();
            assert_eq!(&retained, path);
            assert_ne!(
                retained.as_os_str().as_encoded_bytes().as_ptr(),
                path.as_os_str().as_encoded_bytes().as_ptr()
            );
        }
        // Empty, an embedded NUL, a text, an array and null.
        for invalid in [
            b"\x40".as_slice(),
            b"\x43/\0a",
            b"\x62/a",
            b"\x82\x18\x2f\x18\x61",
            b"\xf6",
            #[cfg(not(unix))]
            b"\x42/\xff",
        ] {
            assert!(scope.decode::<NativePath>(invalid).is_err());
        }
        assert!(NativePath::<AnyPath>::new("").is_err());
        assert!(NativePath::<AnyPath>::new("/\0a").is_err());
    }

    #[test]
    fn identifier_bounds_apply_to_construction_and_decoding() {
        type Id = IdentifierBytes<17>;
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        for count in [0_u8, 1, 16, 17, 18] {
            let bytes = vec![255; usize::from(count)];
            let mut wire = vec![0x40 | count];
            wire.extend_from_slice(&bytes);
            let built = Id::try_from(bytes);
            assert_eq!(built.is_ok(), matches!(count, 1..=17));
            let decoded = scope.decode::<Id>(&wire);
            assert_eq!(
                decoded.as_ref().ok().map(Decoded::value),
                built.as_ref().ok()
            );
            if let Ok(value) = built {
                let retained = value.try_clone().unwrap();
                assert_ne!(retained.as_ref().as_ptr(), value.as_ref().as_ptr());
                assert_eq!(scope.encode(&value).unwrap().as_ref(), wire);
                assert!(!format!("{value:?}").contains("255"));
                drop(value);
                assert_eq!(retained.as_ref(), &wire[1..]);
            }
        }
        // A text, an array of integers, a truncated string and a suffix.
        for invalid in [b"\x61a".as_slice(), b"\x81\x01", b"\x42\x01", b"\x41\x01\0"] {
            assert!(scope.decode::<Id>(invalid).is_err());
        }
    }
}
