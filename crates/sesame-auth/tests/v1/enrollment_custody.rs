//! Vault metadata is read and written through custody of the vault
//! directory: what custody refuses, and that a refusal changes nothing.

use sesame_auth::v1::{AuthError, MetadataPublication, VaultMetadata};
use sesame_layout::v1::Layout;
use sesame_platform_unix::v1::test_seams::CustodyRoot;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::test_seams::finished;
use sesame_types::v1::{AuthCombineMode, AuthFactorId, CryptoConfig, TrustProfileName};
use std::fs;
use std::future::pending;
use std::os::unix::fs::{PermissionsExt, symlink};

fn profile() -> TrustProfileName {
    TrustProfileName::try_from("custody").unwrap()
}

/// Metadata of a vault whose one factor is the password, under `policy`.
fn metadata(policy: AuthCombineMode) -> VaultMetadata {
    VaultMetadata::new(
        vec![(AuthFactorId::Password, "master password".into())],
        policy,
        &CryptoConfig::default(),
    )
    .unwrap()
}

fn prepared(metadata: &VaultMetadata, layout: &Layout) -> MetadataPublication {
    let owner = Governance::start();
    finished(metadata.prepare(&owner.scope(), layout, &profile(), pending())).unwrap()
}

fn load(layout: &Layout) -> Result<VaultMetadata, AuthError> {
    let owner = Governance::start();
    finished(VaultMetadata::load(
        &owner.scope(),
        layout,
        &profile(),
        pending(),
    ))
}

#[test]
fn a_link_in_the_vault_directorys_place_is_refused_and_its_target_untouched() {
    let root = CustodyRoot::new();
    let outside = CustodyRoot::new();
    let layout = Layout::under(root.path());
    let vaults = layout.vaults_dir().unwrap();
    sesame_layout::v1::file::create_private_dir(vaults.parent().unwrap()).unwrap();
    symlink(outside.path(), &vaults).unwrap();
    let replacement = prepared(&metadata(AuthCombineMode::Any), &layout);
    assert!(replacement.publish().is_err());
    assert!(load(&layout).is_err());
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn a_symbolic_or_hard_link_in_the_files_place_is_refused_and_its_target_untouched() {
    let root = CustodyRoot::new();
    let layout = Layout::under(root.path());
    prepared(&metadata(AuthCombineMode::Any), &layout)
        .publish()
        .unwrap();
    let path = VaultMetadata::path(&layout, &profile()).unwrap();
    let evidence = root.path().join("original");
    fs::rename(&path, &evidence).unwrap();
    let bytes = fs::read(&evidence).unwrap();
    let replacement = metadata(AuthCombineMode::All);

    let publication = prepared(&replacement, &layout);
    symlink(&evidence, &path).unwrap();
    assert!(load(&layout).is_err());
    assert!(publication.publish().is_err());
    assert_eq!(fs::read(&evidence).unwrap(), bytes);

    fs::remove_file(&path).unwrap();
    let publication = prepared(&replacement, &layout);
    fs::hard_link(&evidence, &path).unwrap();
    assert!(load(&layout).is_err());
    assert!(publication.publish().is_err());
    assert_eq!(fs::read(&evidence).unwrap(), bytes);
}

#[test]
fn a_vault_directory_others_can_write_in_is_refused_and_not_repaired() {
    let root = CustodyRoot::new();
    let layout = Layout::under(root.path());
    let original = metadata(AuthCombineMode::Any);
    prepared(&original, &layout).publish().unwrap();
    let publication = prepared(&original, &layout);
    let directory = layout.vaults_dir().unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o777)).unwrap();
    let path = VaultMetadata::path(&layout, &profile()).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(load(&layout).is_err());
    assert!(publication.publish().is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
        0o777
    );
}
