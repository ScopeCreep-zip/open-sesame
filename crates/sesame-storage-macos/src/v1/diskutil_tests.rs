//! Fixture-driven parser tests. Fixtures carry real UUIDs; identity is
//! typed at the parse boundary and never defaulted.

use uuid::Uuid;

use super::diskutil::{DiskUtilApfsList, DiskUtilError, DiskUuid};

const FIXTURE_EMPTY: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-empty.plist");
const FIXTURE_SINGLE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-single-volume.plist");
const FIXTURE_DUPLICATE: &[u8] =
    include_bytes!("../../tests/v1/fixtures/apfs-duplicate-labels.plist");
const FIXTURE_ENCRYPTED: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-encrypted.plist");
const FIXTURE_LOCKED: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-encrypted-locked.plist");
const FIXTURE_WRONG_CONTAINER: &[u8] =
    include_bytes!("../../tests/v1/fixtures/apfs-wrong-container.plist");
const FIXTURE_MISSING_VOL_UUID: &[u8] =
    include_bytes!("../../tests/v1/fixtures/apfs-missing-volume-uuid.plist");
const FIXTURE_MISSING_CTR_UUID: &[u8] =
    include_bytes!("../../tests/v1/fixtures/apfs-missing-container-uuid.plist");
const FIXTURE_MALFORMED: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-malformed.plist");
const FIXTURE_TRUNCATED: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-truncated.plist");

pub(super) const STARTUP_CONTAINER: &str = "C621463F-3A0E-4B83-B07C-3E3F1A12B7D9";
pub(super) const WORKSPACE_VOLUME: &str = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";

fn uuid(text: &str) -> DiskUuid {
    DiskUuid(Uuid::parse_str(text).unwrap())
}

#[test]
fn empty_container_list_is_absent() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_EMPTY).expect("valid plist");
    assert!(parsed.containers.is_empty());
}

#[test]
fn single_expected_volume_identified_by_container_and_volume_uuid() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_SINGLE).expect("valid plist");
    assert_eq!(parsed.containers.len(), 1);
    let container = &parsed.containers[0];
    assert_eq!(container.container_uuid, Some(uuid(STARTUP_CONTAINER)));
    let workspace: Vec<_> = container
        .volumes
        .iter()
        .filter(|v| v.name.as_deref() == Some("Workspace"))
        .collect();
    assert_eq!(workspace.len(), 1);
    assert_eq!(workspace[0].volume_uuid, Some(uuid(WORKSPACE_VOLUME)));
    assert_eq!(workspace[0].device_identifier, "disk3s7");
}

#[test]
fn duplicate_labels_have_distinct_identity() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_DUPLICATE).expect("valid plist");
    let workspace: Vec<_> = parsed
        .volumes()
        .filter(|(_, v)| v.name.as_deref() == Some("Workspace"))
        .collect();
    assert_eq!(workspace.len(), 2);
    assert_ne!(workspace[0].1.volume_uuid, workspace[1].1.volume_uuid);
}

#[test]
fn matching_label_in_wrong_container() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_WRONG_CONTAINER).expect("valid plist");
    assert_eq!(parsed.containers.len(), 2);
    let external = &parsed.containers[0];
    assert_ne!(external.container_uuid, Some(uuid(STARTUP_CONTAINER)));
    assert!(
        external
            .volumes
            .iter()
            .any(|v| v.name.as_deref() == Some("Workspace"))
    );
    let startup = &parsed.containers[1];
    assert_eq!(startup.container_uuid, Some(uuid(STARTUP_CONTAINER)));
    assert!(
        !startup
            .volumes
            .iter()
            .any(|v| v.name.as_deref() == Some("Workspace"))
    );
}

#[test]
fn encrypted_volume_reports_file_vault() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_ENCRYPTED).expect("valid plist");
    let ws = &parsed.containers[0].volumes[0];
    assert_eq!(ws.file_vault, Some(true));
    assert_eq!(ws.locked, None);
}

#[test]
fn encrypted_locked_volume_reports_locked() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_LOCKED).expect("valid plist");
    let ws = &parsed.containers[0].volumes[0];
    assert_eq!(ws.file_vault, Some(true));
    assert_eq!(ws.locked, Some(true));
}

#[test]
fn missing_volume_uuid_is_none() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_MISSING_VOL_UUID).expect("valid plist");
    let ws = &parsed.containers[0].volumes[0];
    assert!(ws.volume_uuid.is_none());
    assert_eq!(ws.name.as_deref(), Some("Workspace"));
}

#[test]
fn missing_container_uuid_is_none_never_empty() {
    let parsed = DiskUtilApfsList::parse(FIXTURE_MISSING_CTR_UUID).expect("valid plist");
    assert!(parsed.containers[0].container_uuid.is_none());
}

#[test]
fn malformed_plist_rejected() {
    assert!(matches!(
        DiskUtilApfsList::parse(FIXTURE_MALFORMED),
        Err(DiskUtilError::Parse(_))
    ));
}

#[test]
fn truncated_plist_rejected() {
    assert!(matches!(
        DiskUtilApfsList::parse(FIXTURE_TRUNCATED),
        Err(DiskUtilError::Parse(_))
    ));
}
