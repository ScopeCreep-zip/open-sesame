//! APFS volume lifecycle operations.
//!
//! Every operation is a single bounded native invocation with no retry
//! and no name-based resolution afterwards. Identity is the volume UUID,
//! established by the caller from a fresh listing it inspects itself;
//! labels are discovery hints and never authority.

use uuid::Uuid;

use super::diskutil::{ApfsContainer, ApfsVolume, DiskUtilApfsList, DiskUtilError, mutate};

/// Why a name does not select one volume of a listing.
#[derive(Debug, thiserror::Error)]
pub enum ApfsError {
    #[error("no APFS volume has the requested name")]
    VolumeNotFound(String),
    #[error("multiple APFS volumes have the requested name")]
    AmbiguousLabel { label: String, uuids: Vec<Uuid> },
}

/// A volume together with the container that holds it.
#[derive(Debug, Clone)]
pub struct LocatedVolume {
    pub container: ApfsContainer,
    pub volume: ApfsVolume,
}

/// Every volume in `listing` whose name is exactly `name`, in listing
/// order. Names are not unique; the caller decides what multiplicity
/// means.
#[must_use]
pub fn volumes_named(listing: &DiskUtilApfsList, name: &str) -> Vec<LocatedVolume> {
    listing
        .volumes()
        .filter(|(_, volume)| volume.name.as_deref() == Some(name))
        .map(|(container, volume)| LocatedVolume {
            container: container.clone(),
            volume: volume.clone(),
        })
        .collect()
}

/// The unique volume named `name`.
///
/// # Errors
///
/// `VolumeNotFound` for none, `AmbiguousLabel` for more than one.
pub fn unique_volume_named(
    listing: &DiskUtilApfsList,
    name: &str,
) -> Result<LocatedVolume, ApfsError> {
    let mut found = volumes_named(listing, name);
    match found.len() {
        0 => Err(ApfsError::VolumeNotFound(name.to_owned())),
        1 => found
            .pop()
            .ok_or_else(|| ApfsError::VolumeNotFound(name.to_owned())),
        _ => Err(ApfsError::AmbiguousLabel {
            label: name.to_owned(),
            uuids: found
                .iter()
                .filter_map(|located| located.volume.volume_uuid.map(|uuid| uuid.0))
                .collect(),
        }),
    }
}

/// The volume with `volume_uuid`, if listed.
#[must_use]
pub fn volume_by_uuid(listing: &DiskUtilApfsList, volume_uuid: Uuid) -> Option<LocatedVolume> {
    listing
        .volumes()
        .find(|(_, volume)| volume.volume_uuid.is_some_and(|uuid| uuid.0 == volume_uuid))
        .map(|(container, volume)| LocatedVolume {
            container: container.clone(),
            volume: volume.clone(),
        })
}

/// The container with `container_uuid`, if listed.
#[must_use]
pub fn container_by_uuid(
    listing: &DiskUtilApfsList,
    container_uuid: Uuid,
) -> Option<&ApfsContainer> {
    listing.containers.iter().find(|container| {
        container
            .container_uuid
            .is_some_and(|uuid| uuid.0 == container_uuid)
    })
}

/// The container holding the volume with the `System` role: the
/// startup container, where a workspace volume is created when none
/// is enrolled.
#[must_use]
pub fn startup_container(listing: &DiskUtilApfsList) -> Option<&ApfsContainer> {
    listing.containers.iter().find(|container| {
        container
            .volumes
            .iter()
            .any(|volume| volume.roles.iter().any(|role| role == "System"))
    })
}

/// Create an APFS volume named `name` in `container_reference`, not
/// mounted (`-nomount`), so configuration is established before the
/// first mount. The caller lists again to learn the new volume's UUID.
///
/// # Errors
///
/// `diskutil apfs addVolume` failure or timeout.
pub fn create_volume(
    container_reference: &str,
    name: &str,
    case_sensitive: bool,
) -> Result<(), DiskUtilError> {
    let fs_type = if case_sensitive {
        "Case-sensitive APFS"
    } else {
        "APFS"
    };
    mutate(
        "apfs addVolume",
        &[
            "apfs",
            "addVolume",
            container_reference,
            fs_type,
            name,
            "-nomount",
        ],
    )
}

/// Rename the volume at `device_identifier` to `name`.
///
/// # Errors
///
/// `diskutil rename` failure or timeout.
pub fn rename_volume(device_identifier: &str, name: &str) -> Result<(), DiskUtilError> {
    mutate("rename", &["rename", device_identifier, name])
}

/// Delete the APFS volume at `device_identifier`. The caller unmounts
/// first and resolves the device from the UUID it intends to destroy.
///
/// # Errors
///
/// `diskutil apfs deleteVolume` failure or timeout.
pub fn delete_volume(device_identifier: &str) -> Result<(), DiskUtilError> {
    mutate(
        "apfs deleteVolume",
        &["apfs", "deleteVolume", device_identifier],
    )
}

/// Enable ownership (`diskutil enableOwnership`) on the volume at
/// `device_identifier`, so POSIX owner and permission bits are honored.
///
/// # Errors
///
/// `diskutil enableOwnership` failure or timeout.
pub fn enable_ownership(device_identifier: &str) -> Result<(), DiskUtilError> {
    mutate("enableOwnership", &["enableOwnership", device_identifier])
}

#[cfg(test)]
mod tests {
    use super::super::diskutil_tests::{STARTUP_CONTAINER, WORKSPACE_VOLUME};
    use super::*;

    const DUPLICATE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-duplicate-labels.plist");
    const SINGLE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-single-volume.plist");
    const WRONG_CONTAINER: &[u8] =
        include_bytes!("../../tests/v1/fixtures/apfs-wrong-container.plist");
    const EMPTY: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-empty.plist");

    fn uuid(text: &str) -> Uuid {
        Uuid::parse_str(text).unwrap()
    }

    #[test]
    fn unique_name_is_located_with_its_container() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        let located = unique_volume_named(&listing, "Workspace").unwrap();
        assert_eq!(
            located.container.container_uuid.map(|u| u.0),
            Some(uuid(STARTUP_CONTAINER))
        );
        assert_eq!(
            located.volume.volume_uuid.map(|u| u.0),
            Some(uuid(WORKSPACE_VOLUME))
        );
    }

    #[test]
    fn duplicate_names_are_ambiguous_not_first_match() {
        let listing = DiskUtilApfsList::parse(DUPLICATE).unwrap();
        assert!(matches!(
            unique_volume_named(&listing, "Workspace"),
            Err(ApfsError::AmbiguousLabel { ref uuids, .. }) if uuids.len() == 2
        ));
        assert_eq!(volumes_named(&listing, "Workspace").len(), 2);
    }

    #[test]
    fn missing_name_is_not_found() {
        let listing = DiskUtilApfsList::parse(EMPTY).unwrap();
        assert_eq!(
            unique_volume_named(&listing, "private-marker")
                .unwrap_err()
                .to_string(),
            "no APFS volume has the requested name"
        );
        assert!(matches!(
            unique_volume_named(&listing, "Workspace"),
            Err(ApfsError::VolumeNotFound(_))
        ));
        assert!(startup_container(&listing).is_none());
    }

    #[test]
    fn uuid_lookup_is_container_aware() {
        let listing = DiskUtilApfsList::parse(WRONG_CONTAINER).unwrap();
        let located =
            volume_by_uuid(&listing, uuid("E1000000-0000-4000-8000-000000000001")).unwrap();
        assert_ne!(
            located.container.container_uuid.map(|u| u.0),
            Some(uuid(STARTUP_CONTAINER))
        );
        assert!(container_by_uuid(&listing, uuid(STARTUP_CONTAINER)).is_some());
        assert_eq!(
            startup_container(&listing)
                .and_then(|c| c.container_uuid)
                .map(|u| u.0),
            Some(uuid(STARTUP_CONTAINER))
        );
        assert!(volume_by_uuid(&listing, Uuid::nil()).is_none());
    }
}
