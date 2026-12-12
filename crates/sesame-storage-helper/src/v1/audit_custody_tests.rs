use std::io::Write;

use sesame_platform_unix::v1::process::effective_uid;
use sesame_platform_unix::v1::test_seams::CustodyRoot;
use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::history::link_digest;
use sesame_storage_engine::v1::authentication::AuthorizationRefusal;
use sesame_types::v1::{AuditHash, AuthorizationInteraction};
use zeroize::Zeroizing;

use super::*;
use crate::v1::authentication::AuthorizationError;

/// The helper's authority as a test states it: one outcome for every ask,
/// each ask recorded with the uid it was about.
struct Authority {
    outcome: fn() -> Result<(), AuthorizationError>,
    asked: Mutex<Vec<(u32, AuthorizationAsk, AuthorizationEvidence)>>,
}

impl Authority {
    fn answering(outcome: fn() -> Result<(), AuthorizationError>) -> Arc<Self> {
        Arc::new(Self {
            outcome,
            asked: Mutex::new(Vec::new()),
        })
    }
}

impl OperationAuthorizer for Authority {
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
        self.asked.lock().unwrap().push((
            request.principal.effective_uid().as_raw(),
            request.asked,
            request.evidence.clone(),
        ));
        (self.outcome)()
    }
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "an outcome the stand-in authority answers with, of the type every outcome has"
)]
fn granted() -> Result<(), AuthorizationError> {
    Ok(())
}

fn principal(uid: u32) -> AuthenticatedClient {
    AuthenticatedClient::unix_peer(uid, uid, &[], 5)
}

fn interactive() -> AuthorizationEvidence {
    AuthorizationEvidence {
        proof: None,
        interaction: AuthorizationInteraction::Allowed,
    }
}

/// A custodian over a fresh state directory of this user's, asking
/// `authority`.
fn custodian(authority: Arc<Authority>) -> (CustodyRoot, AuditCustodian) {
    let temporary = CustodyRoot::new();
    let service = AuditCustodian::new(temporary.held(), authority);
    (temporary, service)
}

fn history(signer: &AuditAuthority) -> (AuditGenesis, AuditCheckpoint) {
    let genesis =
        AuditGenesis::create(AuditHash::Blake3, Uuid::new_v4(), Uuid::new_v4(), signer).unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), signer).unwrap();
    (genesis, initial)
}

fn enroll(genesis: &AuditGenesis, initial: &AuditCheckpoint) -> AuditCustodyRequest {
    request(
        genesis,
        CustodyOperation::Enroll {
            genesis: genesis.clone(),
            initial: initial.clone(),
            authorization: interactive(),
        },
    )
}

fn request(genesis: &AuditGenesis, operation: CustodyOperation) -> AuditCustodyRequest {
    AuditCustodyRequest {
        installation_id: genesis.installation_id,
        operation,
    }
}

/// A custodian holding one enrolled history of this user's.
fn fixture() -> (
    CustodyRoot,
    AuditCustodian,
    AuditAuthority,
    AuditGenesis,
    AuditCheckpoint,
) {
    let (temporary, service) = custodian(Authority::answering(granted));
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let (genesis, initial) = history(&signer);
    service
        .execute(&principal(effective_uid()), enroll(&genesis, &initial))
        .unwrap();
    (temporary, service, signer, genesis, initial)
}

/// Enrollment asks the helper's authority for the audit enrollment right,
/// about the connection's own uid, naming the installation and carrying
/// the request's evidence; it answers with what custody then retains, the
/// owner being the uid admitted.
#[test]
fn an_enrollment_is_authorized_about_the_admitted_uid_and_answered_with_what_is_held() {
    let authority = Authority::answering(granted);
    let (_temporary, service) = custodian(Arc::clone(&authority));
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let (genesis, initial) = history(&signer);
    let CustodyResult::Retained {
        genesis: held,
        custody_authority,
        checkpoint,
    } = service
        .execute(&principal(effective_uid()), enroll(&genesis, &initial))
        .unwrap()
    else {
        panic!("an enrollment is answered with what is retained");
    };
    assert_eq!(held, genesis);
    assert_eq!(checkpoint, initial);
    assert_ne!(custody_authority, genesis.authority);
    assert_eq!(
        *authority.asked.lock().unwrap(),
        [(
            effective_uid(),
            AuthorizationAsk::AuditEnrollment {
                installation: genesis.installation_id
            },
            interactive()
        )]
    );
    assert!(
        service
            .execute(
                &principal(effective_uid()),
                request(&genesis, CustodyOperation::Retained)
            )
            .is_ok()
    );
}

/// An enrollment the authority does not grant is refused by its class,
/// and nothing is written.
#[test]
fn an_enrollment_the_authority_refuses_writes_nothing() {
    for (outcome, refusal) in [
        (
            (|| Err(AuthorizationError::InteractionRequired))
                as fn() -> Result<(), AuthorizationError>,
            AuthorizationRefusal::Required,
        ),
        (
            || Err(AuthorizationError::Denied),
            AuthorizationRefusal::Denied,
        ),
        (
            || Err(AuthorizationError::Cancelled),
            AuthorizationRefusal::Cancelled,
        ),
    ] {
        let (temporary, service) = custodian(Authority::answering(outcome));
        let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
        let (genesis, initial) = history(&signer);
        match service.execute(&principal(effective_uid()), enroll(&genesis, &initial)) {
            Err(CustodyServiceError::Authorization(error)) => assert_eq!(error.refusal, refusal),
            other => panic!("expected a refusal of class {refusal:?}: {other:?}"),
        }
        assert!(
            !temporary
                .path()
                .join(genesis.installation_id.to_string())
                .exists()
        );
    }
}

/// The same enrollment asked again (a lost reply) is answered with the
/// same history and writes nothing; another genesis for the installation
/// is refused, and another uid's identical request is not its owner's.
#[test]
fn an_enrollment_asked_again_is_answered_alike_and_another_genesis_is_refused() {
    let (temporary, service, signer, genesis, initial) = fixture();
    let directory = temporary.path().join(genesis.installation_id.to_string());
    let names = ["custody.seed", "enrollment.json", "checkpoints.jsonl"];
    let before = names.map(|name| std::fs::read(directory.join(name)).unwrap());
    let first = service
        .execute(&principal(effective_uid()), enroll(&genesis, &initial))
        .unwrap();
    let second = service
        .execute(&principal(effective_uid()), enroll(&genesis, &initial))
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
    let foreign = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::new_v4(),
        genesis.installation_id,
        &signer,
    )
    .unwrap();
    let foreign_initial = AuditCheckpoint::create(&foreign, 0, foreign.digest(), &signer).unwrap();
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            enroll(&foreign, &foreign_initial)
        ),
        Err(CustodyServiceError::Enrollment(_))
    ));
    assert!(matches!(
        service.execute(
            &principal(effective_uid().wrapping_add(1)),
            enroll(&genesis, &initial)
        ),
        Err(CustodyServiceError::ForeignPrincipal)
    ));
    assert_eq!(
        names.map(|name| std::fs::read(directory.join(name)).unwrap()),
        before
    );
}

/// An enrollment whose genesis is another installation's than the request
/// names is refused before anything is asked or written.
#[test]
fn an_enrollment_of_another_installations_genesis_is_refused() {
    let authority = Authority::answering(granted);
    let (temporary, service) = custodian(Arc::clone(&authority));
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let (genesis, initial) = history(&signer);
    let named = Uuid::new_v4();
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            AuditCustodyRequest {
                installation_id: named,
                operation: CustodyOperation::Enroll {
                    genesis: genesis.clone(),
                    initial,
                    authorization: interactive(),
                },
            }
        ),
        Err(CustodyServiceError::WrongInstallation)
    ));
    assert!(!temporary.path().join(named.to_string()).exists());
    assert!(
        !temporary
            .path()
            .join(genesis.installation_id.to_string())
            .exists()
    );
}

#[test]
fn retained_checkpoint_is_native_principal_bound_before_and_after_cache_admission() {
    let (_temporary, service, _signer, genesis, initial) = fixture();
    assert!(matches!(
        service.execute(
            &principal(effective_uid().wrapping_add(1)),
            request(&genesis, CustodyOperation::Retained)
        ),
        Err(CustodyServiceError::ForeignPrincipal)
    ));
    let CustodyResult::Retained {
        checkpoint,
        custody_authority,
        ..
    } = service
        .execute(
            &principal(effective_uid()),
            request(&genesis, CustodyOperation::Retained),
        )
        .unwrap()
    else {
        panic!("expected enrolled checkpoint");
    };
    assert_eq!(checkpoint, initial);
    assert_ne!(custody_authority, genesis.authority);
    assert!(matches!(
        service.execute(
            &principal(effective_uid().wrapping_add(1)),
            request(&genesis, CustodyOperation::Retained)
        ),
        Err(CustodyServiceError::ForeignPrincipal)
    ));
}

/// A history never enrolled, and the nil installation, are each refused by
/// their own class.
#[test]
fn an_unenrolled_history_and_the_nil_installation_are_refused_by_their_class() {
    let (_temporary, service, _signer, _genesis, _initial) = fixture();
    let absent = Uuid::new_v4();
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            AuditCustodyRequest {
                installation_id: absent,
                operation: CustodyOperation::Retained,
            }
        ),
        Err(CustodyServiceError::NotEnrolled { installation }) if installation == absent
    ));
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            AuditCustodyRequest {
                installation_id: Uuid::nil(),
                operation: CustodyOperation::Retained,
            }
        ),
        Err(CustodyServiceError::WrongInstallation)
    ));
}

#[test]
fn lost_acknowledgement_retries_after_restart_without_a_duplicate_checkpoint() {
    let (temporary, service, signer, genesis, initial) = fixture();
    let digest = link_digest(genesis.digest(), genesis.digest(), 1, b"exact-record").unwrap();
    let next = AuditCheckpoint::create(&genesis, 1, digest, &signer).unwrap();
    let operation = CustodyOperation::Commit {
        expected: initial.clone(),
        next: next.clone(),
    };
    let CustodyResult::Acknowledged(first) = service
        .execute(
            &principal(effective_uid()),
            request(&genesis, operation.clone()),
        )
        .unwrap()
    else {
        panic!("expected durable acknowledgement");
    };
    let path = temporary
        .path()
        .join(genesis.installation_id.to_string())
        .join("checkpoints.jsonl");
    let length = std::fs::metadata(&path).unwrap().len();
    drop(service);
    let service = AuditCustodian::new(temporary.held(), Authority::answering(granted));
    let CustodyResult::Acknowledged(retry) = service
        .execute(&principal(effective_uid()), request(&genesis, operation))
        .unwrap()
    else {
        panic!("expected retained acknowledgement");
    };
    assert_eq!(first, retry);
    assert_eq!(std::fs::metadata(path).unwrap().len(), length);
    let conflict = AuditCheckpoint::create(&genesis, 1, genesis.digest(), &signer).unwrap();
    assert!(
        service
            .execute(
                &principal(effective_uid()),
                request(
                    &genesis,
                    CustodyOperation::Commit {
                        expected: initial,
                        next: conflict
                    }
                )
            )
            .is_err()
    );
}

#[test]
fn partial_checkpoint_tail_is_rejected_and_preserved_without_reenrollment() {
    let (temporary, service, _signer, genesis, initial) = fixture();
    let path = temporary
        .path()
        .join(genesis.installation_id.to_string())
        .join("checkpoints.jsonl");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    file.write_all(b"{partial").unwrap();
    file.sync_all().unwrap();
    let original = std::fs::read(&path).unwrap();
    drop(service);
    let service = AuditCustodian::new(temporary.held(), Authority::answering(granted));
    assert!(
        service
            .execute(
                &principal(effective_uid()),
                request(&genesis, CustodyOperation::Retained)
            )
            .is_err()
    );
    assert!(
        service
            .execute(&principal(effective_uid()), enroll(&genesis, &initial))
            .is_err()
    );
    assert_eq!(std::fs::read(path).unwrap(), original);
}

#[test]
fn symlinked_private_authority_is_rejected() {
    let (temporary, service, _signer, genesis, _initial) = fixture();
    let directory = temporary.path().join(genesis.installation_id.to_string());
    std::fs::rename(
        directory.join("custody.seed"),
        directory.join("original.seed"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        directory.join("original.seed"),
        directory.join("custody.seed"),
    )
    .unwrap();
    drop(service);
    let service = AuditCustodian::new(temporary.held(), Authority::answering(granted));
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            request(&genesis, CustodyOperation::Retained)
        ),
        Err(CustodyServiceError::Files(
            CustodyError::SymbolicLink { .. }
        ))
    ));
}
