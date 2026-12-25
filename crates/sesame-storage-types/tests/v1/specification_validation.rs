use sesame_storage_types::v1::WorkspaceMountPoint;
use sesame_types::v1::archive;

#[test]
fn wire_mount_point_cannot_bypass_constructor_validation() {
    for path in ["workspace", "/workspace/../etc", "/work\0space"] {
        assert!(WorkspaceMountPoint::new(path).is_err());
        assert!(
            archive::decode::<WorkspaceMountPoint>(
                serde_json::json!({"path": path}).to_string().as_bytes()
            )
            .is_err()
        );
    }
}

#[test]
fn account_lookup_counts_bytes_and_preserves_spelling() {
    use sesame_storage_types::v1::scope::AccountName;
    use sesame_types::v1::exact;
    for (name, admitted) in [
        (format!("{}e", "é".repeat(127)), true),
        ("é".repeat(128), false),
    ] {
        assert_eq!(AccountName::new(&name).is_ok(), admitted);
        assert_eq!(
            archive::decode::<AccountName>(format!("\"{name}\"").as_bytes()).is_ok(),
            admitted
        );
    }
    assert_eq!(
        exact::decode::<AccountName>(b"\x03e\xcc\x81")
            .unwrap()
            .as_str(),
        "e\u{301}"
    );
    let over = [b"\x80\x02".as_slice(), &[b'a'; 256]].concat();
    assert_eq!(
        exact::decode::<AccountName>(&over),
        Err(exact::DecodeError::Malformed)
    );
}

#[test]
fn backing_selection_cannot_smuggle_a_native_path_or_zero_sized_image() {
    use sesame_storage_types::v1::specification::{BackingSelection, DeviceSelection};

    for input in [
        "/dev/sda",
        "../sda",
        ".",
        "..",
        "",
        "disk\0name",
        &"x".repeat(129),
    ] {
        assert!(DeviceSelection::new(input).is_err());
        assert!(
            archive::decode::<BackingSelection>(
                serde_json::json!({
                    "ApprovedDevice": { "selection": input }
                })
                .to_string()
                .as_bytes()
            )
            .is_err()
        );
    }
    let selection = DeviceSelection::new("x".repeat(128)).unwrap();
    assert_eq!(
        serde_json::to_string(&selection).unwrap(),
        format!("\"{}\"", "x".repeat(128))
    );
    assert_eq!(
        sesame_types::v1::exact::decode::<DeviceSelection>(b"\x02.."),
        Err(sesame_types::v1::exact::DecodeError::Malformed)
    );
    assert!(archive::decode::<BackingSelection>(br#"{"ManagedImage":{"size_bytes":0}}"#).is_err());
    assert!(
        archive::decode::<BackingSelection>(
            br#"{"ManagedImage":{"size_bytes":4096,"path":"/dev/sda"}}"#
        )
        .is_err()
    );
}
