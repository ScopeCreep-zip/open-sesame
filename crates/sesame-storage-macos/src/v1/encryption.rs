//! Volume encryption evidence on macOS.
//!
//! Encryption is a property of the specific APFS volume, never of the
//! startup volume: `FileVault` being on for the boot disk proves nothing
//! about the workspace volume. Evidence comes from the volume's own
//! `FileVault` and `Locked` fields in `diskutil apfs list`.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

use super::diskutil::ApfsVolume;

/// Encryption evidence for one volume, as the evidence of a plan records
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum VolumeEncryption {
    /// `FileVault` is enabled on this volume and it is unlocked.
    #[cbor(n = 0)]
    Encrypted,
    /// `FileVault` is enabled but the volume is locked: no credential is
    /// available to mount it.
    #[cbor(n = 1)]
    EncryptedLocked,
    /// `FileVault` is not enabled on this volume.
    #[cbor(n = 2)]
    Unencrypted,
    /// `diskutil` reported no encryption state for this volume.
    #[cbor(n = 3)]
    Unknown,
}

/// Classify a listed volume's encryption state.
#[must_use]
pub fn classify(volume: &ApfsVolume) -> VolumeEncryption {
    match (volume.file_vault, volume.locked) {
        (Some(true), Some(true)) => VolumeEncryption::EncryptedLocked,
        (Some(true), _) => VolumeEncryption::Encrypted,
        (Some(false), _) => VolumeEncryption::Unencrypted,
        (None, _) => VolumeEncryption::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::super::diskutil::DiskUtilApfsList;
    use super::*;

    const ENCRYPTED: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-encrypted.plist");
    const LOCKED: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-encrypted-locked.plist");
    const SINGLE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-single-volume.plist");
    const MISSING_UUID: &[u8] =
        include_bytes!("../../tests/v1/fixtures/apfs-missing-volume-uuid.plist");

    fn workspace(bytes: &[u8]) -> ApfsVolume {
        DiskUtilApfsList::parse(bytes)
            .unwrap()
            .volumes()
            .find(|(_, v)| v.name.as_deref() == Some("Workspace"))
            .map(|(_, v)| v.clone())
            .unwrap()
    }

    #[test]
    fn states_are_distinct_per_fixture() {
        assert_eq!(classify(&workspace(ENCRYPTED)), VolumeEncryption::Encrypted);
        assert_eq!(
            classify(&workspace(LOCKED)),
            VolumeEncryption::EncryptedLocked
        );
        assert_eq!(classify(&workspace(SINGLE)), VolumeEncryption::Unencrypted);
    }

    #[cfg(unix)]
    #[test]
    fn each_state_is_recorded_under_its_number() {
        sesame_types::v1::exact::test_seams::wire_cases(&[
            (&[0x00][..], VolumeEncryption::Encrypted),
            (&[0x01][..], VolumeEncryption::EncryptedLocked),
            (&[0x02][..], VolumeEncryption::Unencrypted),
            (&[0x03][..], VolumeEncryption::Unknown),
        ]);
    }

    #[test]
    fn absent_field_is_unknown_not_unencrypted() {
        assert_eq!(
            classify(&workspace(MISSING_UUID)),
            VolumeEncryption::Unknown
        );
    }
}
