use sesame_platform_unix::v1::test_seams::CustodyRoot;
use zeroize::Zeroizing;

use super::*;
use sesame_types::v1::AuditLogId;
use sesame_types::v1::exact::driver::Stopped;
use uuid::Uuid;

fn installation() -> InstallationUuid {
    InstallationUuid::from_uuid(Uuid::new_v4())
}

/// A genesis of a history of its own: each call makes another log.
fn genesis(seed: u8, installation: InstallationUuid) -> AuditGenesis {
    let authority = AuditAuthority::from_seed(Zeroizing::new([seed; 32]));
    let log = AuditLogId::new(Uuid::new_v4()).unwrap();
    AuditGenesis::create(AuditHash::Blake3, log, installation, &authority).unwrap()
}

#[tokio::test]
async fn a_genesis_is_published_once_and_another_in_its_place_is_refused_and_left_as_it_is() {
    let root = CustodyRoot::new();
    let directory = Arc::new(root.held());
    let first = genesis(17, installation());
    let owner = Arc::new(Governance::start());
    let scope = owner.scope::<AuditGenesis>();
    let expired = RuntimeIo::within(std::time::Duration::ZERO);
    let failure = publish_genesis(&owner, &directory, &first, expired)
        .await
        .unwrap_err();
    assert_eq!(failure.downcast_ref::<Stopped>(), Some(&Stopped::Deadline));
    assert_eq!(owner.active(), 0);
    assert!(!directory.exists(AuditFile::Genesis.file_name()).unwrap());
    let deadline = RuntimeIo::within(AUDIT_CUSTODY_EXCHANGE_TIMEOUT);
    publish_genesis(&owner, &directory, &first, deadline)
        .await
        .unwrap();
    let published = || {
        directory
            .read_file(AuditFile::Genesis.file_name(), scope.file_bytes())
            .unwrap()
            .unwrap()
    };
    let before = published();
    let failure = publish_genesis(&owner, &directory, &first, expired)
        .await
        .unwrap_err();
    assert_eq!(failure.downcast_ref::<Stopped>(), Some(&Stopped::Deadline));
    assert_eq!(published(), before);
    publish_genesis(&owner, &directory, &first, deadline)
        .await
        .unwrap();
    assert_eq!(published(), before);
    let substitute = genesis(17, first.installation_id);
    assert!(
        publish_genesis(&owner, &directory, &substitute, deadline)
            .await
            .is_err()
    );
    assert_eq!(published(), before);
}

#[tokio::test]
async fn a_link_in_the_genesis_files_place_is_refused_and_its_target_untouched() {
    let root = CustodyRoot::new();
    let directory = Arc::new(root.held());
    directory.create_file("target", b"retained").unwrap();
    std::os::unix::fs::symlink("target", root.path().join(AuditFile::Genesis.file_name())).unwrap();
    assert!(
        publish_genesis(
            &Arc::new(Governance::start()),
            &directory,
            &genesis(18, installation()),
            RuntimeIo::within(AUDIT_CUSTODY_EXCHANGE_TIMEOUT),
        )
        .await
        .is_err()
    );
    assert_eq!(
        directory.read_file("target", 8).unwrap().unwrap(),
        b"retained"
    );
}
