use sesame_platform_unix::v1::test_seams::CustodyRoot;
use zeroize::Zeroizing;

use super::*;

fn genesis(seed: u8, installation: Uuid) -> AuditGenesis {
    let authority = AuditAuthority::from_seed(Zeroizing::new([seed; 32]));
    AuditGenesis::create(AuditHash::Blake3, Uuid::new_v4(), installation, &authority).unwrap()
}

fn published(directory: &TrustedDirectory) -> Vec<u8> {
    directory
        .read_file(AuditFile::Genesis.file_name(), MAX_TRUST_BYTES)
        .unwrap()
        .unwrap()
}

#[test]
fn a_genesis_is_published_once_and_another_in_its_place_is_refused_and_left_as_it_is() {
    let root = CustodyRoot::new();
    let directory = root.held();
    let first = genesis(17, Uuid::new_v4());
    publish_genesis(&directory, &first).unwrap();
    let before = published(&directory);
    publish_genesis(&directory, &first).unwrap();
    assert_eq!(published(&directory), before);
    let substitute = genesis(17, first.installation_id);
    assert!(publish_genesis(&directory, &substitute).is_err());
    assert_eq!(published(&directory), before);
}

#[test]
fn a_link_in_the_genesis_files_place_is_refused_and_its_target_untouched() {
    let root = CustodyRoot::new();
    let directory = root.held();
    directory.create_file("target", b"retained").unwrap();
    std::os::unix::fs::symlink("target", root.path().join(AuditFile::Genesis.file_name())).unwrap();
    assert!(publish_genesis(&directory, &genesis(18, Uuid::new_v4())).is_err());
    assert_eq!(
        directory
            .read_file("target", MAX_TRUST_BYTES)
            .unwrap()
            .unwrap(),
        b"retained"
    );
}
