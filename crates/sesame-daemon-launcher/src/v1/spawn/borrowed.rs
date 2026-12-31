//! The launch document: what a helper is to become. The launcher encodes it
//! over the strings it holds, and the helper reads it where it lies in the
//! guarded frame, so neither end copies a secret out of guarded storage. The
//! kernel consumes bytes: every string is a byte string of UTF-8 in its own
//! spelling, never a normalized one.

use dcbor::bounded::decode::construction::in_place::CanonicalMap;
use dcbor::bounded::decode::project::Project;
use dcbor::bounded::encoding::ByteSlice;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use sesame_types::v1::exact::{self, driver, identifier::Text};

/// A command line, the variables it is given, and where it runs.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub(super) struct Spec<T = Text> {
    #[cbor(n = 0)]
    pub(super) argv: Vec<T>,
    /// Each variable once: the map admits no name twice.
    #[cbor(n = 1)]
    pub(super) set: CanonicalMap<T, T>,
    /// Whether the command is the application, not a wrapper it runs in.
    #[cbor(n = 2)]
    pub(super) application: bool,
    #[cbor(n = 3)]
    pub(super) working_dir: Option<T>,
}

/// The document as the launcher sends it.
pub(super) type Sent<'a> = Spec<ByteSlice<'a>>;

/// The document as the helper reads it, in the frame.
pub(super) type Received<'d, 'a> = <Spec as Project>::View<'d, 'a>;

impl<T> exact::Payload for Spec<T> {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl<T> driver::Contract for Spec<T> {
    // The version occupies one byte inside the length; the length itself is outside.
    const BYTES: usize = 16 * 1024 * 1024 - 1;
}

impl<T> std::fmt::Debug for Spec<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spec")
            .field("argc", &self.argv.len())
            .field("variables", &self.set.len())
            .field("application", &self.application)
            .field("working_dir", &self.working_dir.is_some())
            .finish()
    }
}

/// Lend a complete document to `consume`; no part of it leaves the frame.
pub(super) fn inspect<T>(
    owner: &driver::Governance,
    bytes: &[u8],
    consume: impl FnOnce(&Received<'_, '_>) -> T,
) -> Result<T, exact::DecodeError> {
    let scope = owner.scope::<Spec>();
    let inspected = scope.inspect::<Spec>(bytes)?;
    Ok(consume(&inspected.view()))
}

#[test]
fn a_document_is_read_where_it_lies_and_only_when_complete() {
    // {0: ['a'], 1: {'K': 'e\u{301}'}, 2: true, 3: '/'}
    let bytes = b"\xa4\x00\x81\x41a\x01\xa1\x41K\x43e\xcc\x81\x02\xf5\x03\x41/";
    let owner = driver::Governance::start();
    inspect(&owner, bytes, |spec| {
        let argument = spec.argv.iter().next().unwrap();
        let (name, value) = spec.set.iter().next().unwrap();
        for (text, expected, at) in [
            (argument, "a", 4),
            (name, "K", 8),
            (value, "e\u{301}", 10),
            (spec.working_dir.unwrap(), "/", 17),
        ] {
            assert_eq!(text, expected);
            assert_eq!(text.as_ptr(), bytes[at..].as_ptr());
        }
        assert!(spec.application);
    })
    .unwrap();

    let mut set = CanonicalMap::default();
    let (name, value) = (ByteSlice(b"K"), ByteSlice("e\u{301}".as_bytes()));
    assert!(matches!(set.insert(name, value), Ok(None)));
    let document = Spec {
        argv: vec![ByteSlice(b"a")],
        set,
        application: true,
        working_dir: Some(ByteSlice(b"/")),
    };
    let encoded = exact::encode_guarded_bounded(&owner.scope::<Sent<'_>>(), &document).unwrap();
    assert_eq!(encoded.as_ref(), bytes);

    let refused = |bytes: &[u8]| {
        assert!(
            inspect(&owner, bytes, |_| panic!("dispatched {bytes:02x?}")).is_err(),
            "{bytes:02x?}"
        );
    };
    for end in 0..bytes.len() {
        refused(&bytes[..end]);
    }
    for index in [4, 8, 10, 17] {
        let mut invalid = *bytes;
        invalid[index] = 0xff;
        refused(&invalid);
    }
    // One variable twice, which no sender can build.
    refused(b"\xa3\x00\x81\x41a\x01\xa2\x41K\x40\x41K\x40\x02\xf5");
}
