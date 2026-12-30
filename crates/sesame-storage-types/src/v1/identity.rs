//! Resource observations with their validation context, never mutation grants.

use dcbor::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, State, Step, ValueRule,
    Verbatim,
};
use sesame_types::v1::exact::identifier::LINUX_NAME_MAX;
use sesame_types::v1::exact::{IdentifierBytes, Positive};

use super::ids::BootId;

sesame_types::v1_uuid_identifier!(
    /// A native resource observation. No generator can establish continuity.
    ResourceUuid, reject(NilResourceUuid), observed, opaque
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("resource identity cannot be the nil UUID")]
pub struct NilResourceUuid;

/// Native filesystem handle, meaningful only on the recorded filesystem and
/// with the platform's supported handle-reopen contract. Not a pathname.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct FilesystemHandle {
    #[cbor(n = 0)]
    pub filesystem_uuid: ResourceUuid,
    #[cbor(n = 1)]
    pub handle_type: i32,
    #[cbor(n = 2)]
    pub bytes: IdentifierBytes<128>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid persistent device identifier")]
pub struct InvalidDeviceIdentifier;

/// Native lookup bytes. Spaces and Unicode spelling participate in identity.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct DeviceIdentifier(Verbatim<String, DeviceIdentifierRule>);

/// One `/dev/disk/by-id` link: a path component without control characters
/// that is not white space alone (`char::is_whitespace`).
pub enum DeviceIdentifierRule {}

impl ValueRule for DeviceIdentifierRule {
    const RULE: Rule = {
        // After `.` alone, `..` alone, white space alone, and any other name.
        const DOT: u16 = 1;
        const DOTS: u16 = 2;
        const BLANK: u16 = 3;
        const NAMED: u16 = 4;
        const ANY: &[Step] = &[
            Step::chars(' ', '.', NAMED),
            Step::chars('0', '~', NAMED),
            Step::chars('\u{A0}', char::MAX, NAMED),
        ];
        Rule::new(&[
            State::open(&[
                Step::chars(' ', ' ', BLANK),
                Step::chars('!', '-', NAMED),
                Step::chars('.', '.', DOT),
                Step::chars('0', '~', NAMED),
                Step::chars('\u{A0}', '\u{A0}', BLANK),
                Step::chars('\u{A1}', '\u{167F}', NAMED),
                Step::chars('\u{1680}', '\u{1680}', BLANK),
                Step::chars('\u{1681}', '\u{1FFF}', NAMED),
                Step::chars('\u{2000}', '\u{200A}', BLANK),
                Step::chars('\u{200B}', '\u{2027}', NAMED),
                Step::chars('\u{2028}', '\u{2029}', BLANK),
                Step::chars('\u{202A}', '\u{202E}', NAMED),
                Step::chars('\u{202F}', '\u{202F}', BLANK),
                Step::chars('\u{2030}', '\u{205E}', NAMED),
                Step::chars('\u{205F}', '\u{205F}', BLANK),
                Step::chars('\u{2060}', '\u{2FFF}', NAMED),
                Step::chars('\u{3000}', '\u{3000}', BLANK),
                Step::chars('\u{3001}', char::MAX, NAMED),
            ]),
            State::open(&[
                Step::chars(' ', '-', NAMED),
                Step::chars('.', '.', DOTS),
                Step::chars('0', '~', NAMED),
                Step::chars('\u{A0}', char::MAX, NAMED),
            ]),
            State::open(ANY),
            State::open(&[
                Step::chars(' ', ' ', BLANK),
                Step::chars('!', '.', NAMED),
                Step::chars('0', '~', NAMED),
                Step::chars('\u{A0}', '\u{A0}', BLANK),
                Step::chars('\u{A1}', '\u{167F}', NAMED),
                Step::chars('\u{1680}', '\u{1680}', BLANK),
                Step::chars('\u{1681}', '\u{1FFF}', NAMED),
                Step::chars('\u{2000}', '\u{200A}', BLANK),
                Step::chars('\u{200B}', '\u{2027}', NAMED),
                Step::chars('\u{2028}', '\u{2029}', BLANK),
                Step::chars('\u{202A}', '\u{202E}', NAMED),
                Step::chars('\u{202F}', '\u{202F}', BLANK),
                Step::chars('\u{2030}', '\u{205E}', NAMED),
                Step::chars('\u{205F}', '\u{205F}', BLANK),
                Step::chars('\u{2060}', '\u{2FFF}', NAMED),
                Step::chars('\u{3000}', '\u{3000}', BLANK),
                Step::chars('\u{3001}', char::MAX, NAMED),
            ]),
            State::ending(ANY),
        ])
        .length(1, LINUX_NAME_MAX)
    };
}

impl DeviceIdentifier {
    /// # Errors
    /// Refuses blank names, controls, path traversal and names exceeding Linux `NAME_MAX`.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidDeviceIdentifier> {
        Verbatim::new(value)
            .map(Self)
            .map_err(|_| InvalidDeviceIdentifier)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Evidence identifying backing. Matching these fields still requires native
/// validation of instance continuity and mapping stability at mutation time.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum BackingIdentity {
    #[cbor(n = 0)]
    Image {
        #[cbor(n = 0)]
        handle: FilesystemHandle,
        #[cbor(n = 1)]
        size_bytes: Positive,
    },
    #[cbor(n = 1)]
    Device {
        #[cbor(n = 0)]
        persistent_id: DeviceIdentifier,
        #[cbor(n = 1)]
        size_bytes: Positive,
    },
}

/// Native identity of workspace storage, by the kind of storage.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum StorageIdentity {
    #[cbor(n = 0)]
    Apfs {
        #[cbor(n = 0)]
        container_uuid: ResourceUuid,
        #[cbor(n = 1)]
        volume_uuid: ResourceUuid,
    },
    #[cbor(n = 1)]
    LinuxDedicated {
        #[cbor(n = 0)]
        backing: BackingIdentity,
        #[cbor(n = 1)]
        luks_uuid: Option<ResourceUuid>,
        #[cbor(n = 2)]
        filesystem_uuid: ResourceUuid,
    },
    #[cbor(n = 2)]
    Directory {
        #[cbor(n = 0)]
        handle: FilesystemHandle,
    },
}

impl sesame_types::v1::exact::Payload for StorageIdentity {
    type Storage = Vec<u8>;
}

impl StorageIdentity {
    /// Validate an observed APFS container and volume UUID pair.
    ///
    /// # Errors
    /// Rejects placeholder UUIDs in either component.
    pub fn apfs(
        container_uuid: uuid::Uuid,
        volume_uuid: uuid::Uuid,
    ) -> Result<Self, NilResourceUuid> {
        Ok(Self::Apfs {
            container_uuid: ResourceUuid::new(container_uuid)?,
            volume_uuid: ResourceUuid::new(volume_uuid)?,
        })
    }
}

/// Process instance evidence. A numeric PID alone is not process identity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct ProcessInstance {
    #[cbor(n = 0)]
    pub boot_id: BootId,
    #[cbor(n = 1)]
    pub pid: u32,
    #[cbor(n = 2)]
    pub start_time: u64,
}

/// Platform-specific workload observation. Darwin tracking does not acquire
/// Linux cgroup membership guarantees merely by sharing this representation.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum WorkloadScope {
    #[cbor(n = 0)]
    LinuxCgroup {
        #[cbor(n = 0)]
        boot_id: BootId,
        #[cbor(n = 1)]
        handle_type: i32,
        /// Retain evidence up to the lease frame ceiling. The kernel's
        /// narrower reopen bound decides whether observation can resume.
        #[cbor(n = 2)]
        handle: IdentifierBytes<
            { <super::session::LeaseRecord as sesame_types::v1::exact::driver::Contract>::BYTES },
        >,
    },
    #[cbor(n = 1)]
    DarwinTracked {
        #[cbor(n = 0)]
        root: ProcessInstance,
    },
}

impl WorkloadScope {
    #[must_use]
    pub const fn boot(&self) -> BootId {
        match self {
            Self::LinuxCgroup { boot_id, .. } => *boot_id,
            Self::DarwinTracked { root } => root.boot_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcbor::TryClone;

    #[test]
    fn retained_identity_has_independent_native_storage() {
        fn allocation(identity: &StorageIdentity) -> Option<*const u8> {
            match identity {
                StorageIdentity::Apfs { .. } => None,
                StorageIdentity::Directory { handle }
                | StorageIdentity::LinuxDedicated {
                    backing: BackingIdentity::Image { handle, .. },
                    ..
                } => Some(handle.bytes.as_ref().as_ptr()),
                StorageIdentity::LinuxDedicated {
                    backing: BackingIdentity::Device { persistent_id, .. },
                    ..
                } => Some(persistent_id.as_str().as_ptr()),
            }
        }
        let id = ResourceUuid::new(uuid::Uuid::from_u128(1)).unwrap();
        let handle = || FilesystemHandle {
            filesystem_uuid: id,
            handle_type: 2,
            bytes: vec![1, 2, 3].try_into().unwrap(),
        };
        let linux = |backing| StorageIdentity::LinuxDedicated {
            backing,
            luks_uuid: Some(id),
            filesystem_uuid: id,
        };
        for source in [
            StorageIdentity::Apfs {
                container_uuid: id,
                volume_uuid: id,
            },
            StorageIdentity::Directory { handle: handle() },
            linux(BackingIdentity::Image {
                handle: handle(),
                size_bytes: Positive::MIN,
            }),
            linux(BackingIdentity::Device {
                persistent_id: DeviceIdentifier::new("device").unwrap(),
                size_bytes: Positive::new(2).unwrap(),
            }),
        ] {
            let retained = source.try_clone().unwrap();
            assert_eq!(source, retained);
            if let Some(address) = allocation(&source) {
                assert_ne!(allocation(&retained).unwrap(), address);
            }
        }
    }
}
