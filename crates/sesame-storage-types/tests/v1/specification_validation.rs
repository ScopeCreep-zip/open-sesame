use sesame_storage_types::v1::WorkspaceMountPoint;
use sesame_types::v1::exact::test_seams::{BYTES, TEXT, complete, refuses, string, vector};

#[test]
fn wire_mount_point_cannot_bypass_constructor_validation() {
    for path in ["workspace", "/workspace/../etc", "/work\0space", ""] {
        assert!(WorkspaceMountPoint::new(path).is_err(), "{path:?}");
        refuses::<WorkspaceMountPoint>(&string(BYTES, path.as_bytes()));
    }
    vector(
        &WorkspaceMountPoint::new("/workspace").unwrap(),
        &string(BYTES, b"/workspace"),
    );
    // A path is bytes: the same spelling as a text is no path.
    refuses::<WorkspaceMountPoint>(&string(TEXT, b"/workspace"));
}

#[test]
fn account_lookup_counts_bytes_and_preserves_spelling() {
    use sesame_storage_types::v1::scope::AccountName;
    for (name, admitted) in [
        (format!("{}e", "é".repeat(127)), true),
        ("é".repeat(128), false),
        (String::new(), false),
        ("a\nb".to_owned(), false),
    ] {
        let wire = string(BYTES, name.as_bytes());
        if let Ok(built) = AccountName::new(&name) {
            assert!(admitted, "{name:?}");
            vector(&built, &wire);
        } else {
            assert!(!admitted, "{name:?}");
            refuses::<AccountName>(&wire);
        }
    }
    // A decomposed spelling stays decomposed.
    complete(b"\x43e\xcc\x81", |name: &AccountName| {
        assert_eq!(name.as_str(), "e\u{301}");
    });
    refuses::<AccountName>(&string(BYTES, &[b'a'; 256]));
    refuses::<AccountName>(&string(TEXT, b"alice"));
}

#[test]
fn backing_selection_cannot_smuggle_a_native_path_or_zero_sized_image() {
    use sesame_storage_types::v1::specification::{BackingSelection, DeviceSelection};

    // `[1, {0: selection}]`.
    let approved = |selection: &str| {
        [
            &[0x82, 0x01, 0xa1, 0x00][..],
            &string(TEXT, selection.as_bytes()),
        ]
        .concat()
    };
    for input in [
        "/dev/sda",
        "../sda",
        ".",
        "..",
        "",
        "disk\0name",
        &"x".repeat(129),
    ] {
        assert!(DeviceSelection::new(input).is_err(), "{input:?}");
        refuses::<DeviceSelection>(&string(TEXT, input.as_bytes()));
        refuses::<BackingSelection>(&approved(input));
    }
    let longest = "x".repeat(128);
    let selection = DeviceSelection::new(longest.as_str()).unwrap();
    vector(&selection, &string(TEXT, longest.as_bytes()));
    vector(
        &BackingSelection::ApprovedDevice { selection },
        &approved(&longest),
    );
    // `[0, {0: 4096}]`: an image of a size, never of none, and never with a
    // path beside it.
    complete(
        &[0x82, 0x00, 0xa1, 0x00, 0x19, 0x10, 0x00],
        |selection: &BackingSelection| {
            assert!(matches!(selection, BackingSelection::ManagedImage { .. }));
        },
    );
    refuses::<BackingSelection>(&[0x82, 0x00, 0xa1, 0x00, 0x00]);
    refuses::<BackingSelection>(b"\x82\x00\xa2\x00\x19\x10\x00\x01\x48/dev/sda");
}
