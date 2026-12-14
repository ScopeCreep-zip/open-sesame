use sesame_storage_types::v1::WorkspaceMountPoint;

#[test]
fn wire_mount_point_cannot_bypass_constructor_validation() {
    for path in ["workspace", "/workspace/../etc", "/work\0space"] {
        assert!(WorkspaceMountPoint::new(path).is_err());
        assert!(
            serde_json::from_value::<WorkspaceMountPoint>(serde_json::json!({"path": path}))
                .is_err()
        );
    }
}

#[test]
fn backing_selection_cannot_smuggle_a_native_path_or_zero_sized_image() {
    use sesame_storage_types::v1::specification::{BackingSelection, DeviceSelection};

    for input in ["/dev/sda", "../sda", ".", "..", "", "disk\0name"] {
        assert!(DeviceSelection::new(input).is_err());
        assert!(
            serde_json::from_value::<BackingSelection>(serde_json::json!({
                "ApprovedDevice": { "selection": input }
            }))
            .is_err()
        );
    }
    assert!(
        serde_json::from_value::<BackingSelection>(serde_json::json!({
            "ManagedImage": { "size_bytes": 0 }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<BackingSelection>(serde_json::json!({
            "ManagedImage": { "size_bytes": 4096, "path": "/dev/sda" }
        }))
        .is_err()
    );
}
