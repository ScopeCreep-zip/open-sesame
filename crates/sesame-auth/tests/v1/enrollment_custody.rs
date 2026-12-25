//! Vault metadata is read and written through custody of the vault
//! directory: what custody refuses, and that a refusal changes nothing.

use sesame_auth::v1::VaultMetadata;
use sesame_layout::v1::Layout;
use sesame_platform_unix::v1::test_seams::CustodyRoot;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{AuthCombineMode, AuthFactorId, CryptoConfig, TrustProfileName};
use std::fs;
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

#[test]
fn a_link_in_the_vault_directorys_place_is_refused_and_its_target_untouched() {
    let root = CustodyRoot::new();
    let outside = CustodyRoot::new();
    let layout = Layout::under(root.path());
    let vaults = layout.vaults_dir().unwrap();
    sesame_layout::v1::file::create_private_dir(vaults.parent().unwrap()).unwrap();
    symlink(outside.path(), &vaults).unwrap();
    assert!(
        metadata(AuthCombineMode::Any)
            .prepare(&Governance::start().scope(), &layout, &profile())
            .unwrap()
            .publish()
            .is_err()
    );
    assert!(VaultMetadata::load(&Governance::start().scope(), &layout, &profile()).is_err());
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn a_symbolic_or_hard_link_in_the_files_place_is_refused_and_its_target_untouched() {
    let root = CustodyRoot::new();
    let layout = Layout::under(root.path());
    let profile = profile();
    let owner = Governance::start();
    let scope = owner.scope();
    metadata(AuthCombineMode::Any)
        .prepare(&scope, &layout, &profile)
        .unwrap()
        .publish()
        .unwrap();
    let path = VaultMetadata::path(&layout, &profile).unwrap();
    let evidence = root.path().join("original");
    fs::rename(&path, &evidence).unwrap();
    let bytes = fs::read(&evidence).unwrap();
    let replacement = metadata(AuthCombineMode::All);
    let prepare = || replacement.prepare(&scope, &layout, &profile).unwrap();

    let pending = prepare();
    symlink(&evidence, &path).unwrap();
    assert!(VaultMetadata::load(&scope, &layout, &profile).is_err());
    assert!(pending.publish().is_err());
    assert_eq!(fs::read(&evidence).unwrap(), bytes);

    fs::remove_file(&path).unwrap();
    let pending = prepare();
    fs::hard_link(&evidence, &path).unwrap();
    assert!(VaultMetadata::load(&scope, &layout, &profile).is_err());
    assert!(pending.publish().is_err());
    assert_eq!(fs::read(&evidence).unwrap(), bytes);
}

#[test]
fn a_vault_directory_others_can_write_in_is_refused_and_not_repaired() {
    let root = CustodyRoot::new();
    let layout = Layout::under(root.path());
    let original = metadata(AuthCombineMode::Any);
    let owner = Governance::start();
    let prepare = || {
        original
            .prepare(&owner.scope(), &layout, &profile())
            .unwrap()
    };
    prepare().publish().unwrap();
    let pending = prepare();
    let directory = layout.vaults_dir().unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o777)).unwrap();
    let path = VaultMetadata::path(&layout, &profile()).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(VaultMetadata::load(&owner.scope(), &layout, &profile()).is_err());
    assert!(pending.publish().is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
        0o777
    );
}
