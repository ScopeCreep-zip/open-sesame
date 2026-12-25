//! The launch document borrows every string from the guarded frame. The
//! kernel consumes bytes: UTF-8 validation must never normalize a path,
//! argument, variable name or value.

use serde::{Deserialize, Serialize};
use sesame_types::v1::exact;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Text<'a>(pub(super) &'a str);

impl std::fmt::Debug for Text<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Text([REDACTED])")
    }
}

impl Serialize for Text<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0.as_bytes())
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for Text<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let bytes = <&[u8]>::deserialize(decoder)?;
        std::str::from_utf8(bytes)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("invalid launch field"))
    }
}

impl AsRef<std::ffi::OsStr> for Text<'_> {
    fn as_ref(&self) -> &std::ffi::OsStr {
        std::ffi::OsStr::new(self.0)
    }
}

/// Wire keys: 0 name (opaque bytes), 1 value (opaque bytes).
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Variable<'a> {
    #[serde(borrow)]
    pub(super) name: Text<'a>,
    #[serde(borrow)]
    pub(super) value: Text<'a>,
}

impl std::fmt::Debug for Variable<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Variable([REDACTED])")
    }
}

impl<'a> From<(&'a str, &'a str)> for Variable<'a> {
    fn from((name, value): (&'a str, &'a str)) -> Self {
        Self {
            name: Text(name),
            value: Text(value),
        }
    }
}

/// Wire keys: 0 argv (opaque bytes), 1 set (ordered entries, checked for
/// duplicates by `Environment`), 2 application, 3 `working_dir` (opaque bytes).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Spec<'a> {
    #[serde(borrow)]
    pub(super) argv: Vec<Text<'a>>,
    #[serde(borrow)]
    pub(super) set: Vec<Variable<'a>>,
    pub(super) application: bool,
    #[serde(borrow)]
    pub(super) working_dir: Option<Text<'a>>,
}

impl exact::Payload for Spec<'_> {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl std::fmt::Debug for Spec<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spec")
            .field("argc", &self.argv.len())
            .field("variables", &self.set.len())
            .field("application", &self.application)
            .field("working_dir", &self.working_dir.is_some())
            .finish()
    }
}

pub(super) fn inspect<T>(
    owner: &exact::driver::Governance,
    bytes: &[u8],
    consume: impl FnOnce(&Spec<'_>) -> T,
) -> Result<T, exact::DecodeError> {
    owner.scope::<Spec<'_>>().inspect(bytes, consume)
}

#[test]
fn opaque_fields_borrow_the_original_bytes_until_dispatch() {
    let bytes = b"\x01\x01a\x01\x01K\x03e\xcc\x81\x01\x01\x01/";
    let owner = exact::driver::Governance::start();
    inspect(&owner, bytes, |spec| {
        assert_eq!(spec.argv[0].0.as_ptr(), bytes[2..].as_ptr());
        assert_eq!(spec.set[0].name.0.as_ptr(), bytes[5..].as_ptr());
        assert_eq!(spec.set[0].value.0.as_ptr(), bytes[7..].as_ptr());
        assert_eq!(spec.working_dir.unwrap().0.as_ptr(), bytes[13..].as_ptr());
        assert_eq!(
            exact::encode_guarded_bounded(&owner.scope::<Spec<'_>>(), spec)
                .unwrap()
                .as_ref(),
            bytes
        );
    })
    .unwrap();
    for end in 0..bytes.len() {
        assert!(
            inspect(&owner, &bytes[..end], |_| panic!(
                "truncated spec dispatched"
            ))
            .is_err()
        );
    }
    for index in [2, 5, 7, 13] {
        let mut invalid = *bytes;
        invalid[index] = 255;
        assert!(inspect(&owner, &invalid, |_| panic!("invalid UTF-8 dispatched")).is_err());
    }
}
