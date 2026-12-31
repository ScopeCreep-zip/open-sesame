use std::io::Write;

use sesame_platform_unix::v1::process::effective_uid;
use sesame_platform_unix::v1::test_seams::CustodyRoot;
use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::history::link_digest;
use sesame_storage_engine::v1::authentication::AuthorizationRefusal;
use sesame_types::v1::log_frame::Frame;
use sesame_types::v1::{AuditHash, AuditLogId, AuthorizationInteraction};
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
        assert!(request.evidence.proof.is_none());
        self.asked.lock().unwrap().push((
            request.principal.effective_uid().as_raw(),
            request.asked,
            AuthorizationEvidence {
                interaction: request.evidence.interaction,
                proof: None,
            },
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
    let service =
        AuditCustodian::new(Arc::new(Governance::start()), temporary.held(), authority).unwrap();
    (temporary, service)
}

fn reopen(temporary: &CustodyRoot) -> AuditCustodian {
    AuditCustodian::new(
        Arc::new(Governance::start()),
        temporary.held(),
        Authority::answering(granted),
    )
    .unwrap()
}

fn history(signer: &AuditAuthority) -> (AuditGenesis, AuditCheckpoint) {
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        AuditLogId::new(Uuid::new_v4()).unwrap(),
        InstallationUuid::from_uuid(Uuid::new_v4()),
        signer,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), signer).unwrap();
    (genesis, initial)
}

fn enroll(genesis: &AuditGenesis, initial: &AuditCheckpoint) -> AuditCustodyRequest {
    request(
        genesis,
        CustodyOperation::Enroll {
            genesis: *genesis,
            initial: *initial,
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

/// The stored admission record: inline fields alone, so what is kept is the
/// copy of what the codec lent.
fn stored_enrollment(
    scope: &sesame_types::v1::exact::driver::Scope<'_, Wire>,
    bytes: &[u8],
) -> Wire {
    scope
        .decode(bytes, |wire: &Wire| Wire {
            owner_uid: wire.owner_uid,
            genesis: wire.genesis,
            custody_authority: wire.custody_authority,
        })
        .unwrap()
}

/// The directory where `uid`'s history of that installation is stored.
fn stored(temporary: &CustodyRoot, uid: u32, genesis: &AuditGenesis) -> std::path::PathBuf {
    temporary
        .path()
        .join(uid.to_string())
        .join(genesis.installation_id.to_string())
}

fn history_directory(temporary: &CustodyRoot, genesis: &AuditGenesis) -> TrustedDirectory {
    let root = temporary.held();
    root.open_directory(&effective_uid().to_string(), root.policy())
        .unwrap()
        .open_directory(&genesis.installation_id.to_string(), root.policy())
        .unwrap()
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
        .execute(&principal(effective_uid()), &enroll(&genesis, &initial))
        .unwrap();
    (temporary, service, signer, genesis, initial)
}

#[tokio::test]
async fn runtime_entry_is_refused_before_authorization_or_locking() {
    let (ready, receive) = tokio::sync::oneshot::channel();
    let (resume, wait) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        let (_root, service, _, genesis, _) = fixture();
        let service = Arc::new(service);
        let retained = request(&genesis, CustodyOperation::Retained);
        assert!(ready.send((Arc::clone(&service), genesis)).is_ok());
        wait.blocking_recv().unwrap();
        service
            .execute(&principal(effective_uid()), &retained)
            .unwrap();
    });
    let (service, genesis) = receive.await.unwrap();
    let retained = request(&genesis, CustodyOperation::Retained);
    assert!(matches!(
        service.execute(&principal(effective_uid()), &retained),
        Err(CustodyServiceError::RuntimeContext)
    ));
    drop(service);
    resume.send(()).unwrap();
    tokio::task::spawn_blocking(move || thread.join().unwrap())
        .await
        .unwrap();
}

#[test]
fn locking_one_history_leaves_another_available_and_misses_release_capacity() {
    let (_root, service, signer, genesis, _) = fixture();
    let uid = effective_uid();
    let slot = service.slot((uid, genesis.installation_id)).unwrap();
    let _busy = slot.lock().unwrap();
    let (other, initial) = history(&signer);
    let client = principal(uid);
    let lookup = request(&other, CustodyOperation::Retained);
    assert!(matches!(
        service.execute(&client, &lookup),
        Err(CustodyServiceError::NotEnrolled { .. })
    ));
    assert_eq!(service.histories.lock().unwrap().len(), 1);
    service.execute(&client, &enroll(&other, &initial)).unwrap();
    service.execute(&client, &lookup).unwrap();
    assert_eq!(service.histories.lock().unwrap().len(), 2);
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
        .execute(&principal(effective_uid()), &enroll(&genesis, &initial))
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
                installation: genesis.installation_id.into()
            },
            interactive()
        )]
    );
    assert!(
        service
            .execute(
                &principal(effective_uid()),
                &request(&genesis, CustodyOperation::Retained)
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
        match service.execute(&principal(effective_uid()), &enroll(&genesis, &initial)) {
            Err(CustodyServiceError::Authorization(error)) => assert_eq!(error.refusal, refusal),
            other => panic!("expected a refusal of class {refusal:?}: {other:?}"),
        }
        assert!(!temporary.path().join(effective_uid().to_string()).exists());
    }
}

/// A history is stored under the uid that enrolled it, and each uid
/// reaches the histories under its own directory alone. A second uid that
/// names the first's installation is answered `NotEnrolled`, enrolls a
/// history of its own under the same installation id, and leaves the
/// first's files unchanged.
#[test]
fn a_history_is_stored_under_its_owner_and_reached_by_no_other_uid() {
    let (temporary, service, _signer, genesis, initial) = fixture();
    let owner = effective_uid();
    let other = owner.wrapping_add(1);
    let names = [FILES.seed, ENROLLMENT, FILES.journal];
    let directory = stored(&temporary, owner, &genesis);
    let before = names.map(|name| std::fs::read(directory.join(name)).unwrap());
    assert!(
        !temporary
            .path()
            .join(genesis.installation_id.to_string())
            .exists(),
        "no history is stored beside the owners' directories"
    );
    assert!(matches!(
        service.execute(
            &principal(other),
            &request(&genesis, CustodyOperation::Retained)
        ),
        Err(CustodyServiceError::NotEnrolled { installation })
            if installation == genesis.installation_id
    ));
    let CustodyResult::Retained {
        custody_authority: others,
        ..
    } = service
        .execute(&principal(other), &enroll(&genesis, &initial))
        .unwrap()
    else {
        panic!("an enrollment is answered with what is retained");
    };
    assert!(
        stored(&temporary, other, &genesis)
            .join(ENROLLMENT)
            .exists()
    );
    let CustodyResult::Retained {
        custody_authority: owners,
        ..
    } = service
        .execute(
            &principal(owner),
            &request(&genesis, CustodyOperation::Retained),
        )
        .unwrap()
    else {
        panic!("the owner's history is retained");
    };
    assert_ne!(owners, others, "each history has its own custody authority");
    assert_eq!(
        names.map(|name| std::fs::read(directory.join(name)).unwrap()),
        before
    );
}

/// An account enrolls `MAX_HISTORIES_PER_OWNER` histories. The next
/// installation is refused `OwnerCapacity` and nothing is written for it.
/// An installation already enrolled is still answered, and another uid
/// enrolls.
#[test]
fn an_account_at_its_bound_enrolls_no_further_installation() {
    let (temporary, service) = custodian(Authority::answering(granted));
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let owner = effective_uid();
    let account = temporary.path().join(owner.to_string());
    std::fs::create_dir(&account).unwrap();
    std::fs::set_permissions(
        &account,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    for _ in 0..MAX_HISTORIES_PER_OWNER - 1 {
        std::fs::create_dir(account.join(Uuid::new_v4().to_string())).unwrap();
    }
    let (last, last_initial) = history(&signer);
    service
        .execute(&principal(owner), &enroll(&last, &last_initial))
        .unwrap();
    let (refused, refused_initial) = history(&signer);
    assert!(matches!(
        service.execute(&principal(owner), &enroll(&refused, &refused_initial)),
        Err(CustodyServiceError::OwnerCapacity)
    ));
    assert!(!stored(&temporary, owner, &refused).exists());
    assert!(
        service
            .execute(&principal(owner), &enroll(&last, &last_initial))
            .is_ok(),
        "an enrolled installation is answered at the bound"
    );
    assert!(
        service
            .execute(
                &principal(owner.wrapping_add(1)),
                &enroll(&refused, &refused_initial)
            )
            .is_ok(),
        "the bound is each account's own"
    );
}

/// The same enrollment asked again (a lost reply) is answered with the
/// same history and writes nothing; another genesis for the installation
/// is refused.
#[test]
fn an_enrollment_asked_again_is_answered_alike_and_another_genesis_is_refused() {
    let (temporary, service, signer, genesis, initial) = fixture();
    let directory = stored(&temporary, effective_uid(), &genesis);
    let names = [FILES.seed, ENROLLMENT, FILES.journal];
    let before = names.map(|name| std::fs::read(directory.join(name)).unwrap());
    let enrollment = enroll(&genesis, &initial);
    let first = service
        .execute(&principal(effective_uid()), &enrollment)
        .unwrap();
    let second = service
        .execute(&principal(effective_uid()), &enrollment)
        .unwrap();
    let held = |result: CustodyResult| match result {
        CustodyResult::Retained {
            genesis,
            custody_authority,
            checkpoint,
        } => (genesis, custody_authority, checkpoint),
        other => panic!("an enrollment is answered with {}", other.kind()),
    };
    assert_eq!(held(first), held(second));
    let foreign = AuditGenesis::create(
        AuditHash::Blake3,
        AuditLogId::new(Uuid::new_v4()).unwrap(),
        genesis.installation_id,
        &signer,
    )
    .unwrap();
    let foreign_initial = AuditCheckpoint::create(&foreign, 0, foreign.digest(), &signer).unwrap();
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            &enroll(&foreign, &foreign_initial)
        ),
        Err(CustodyServiceError::Enrollment(_))
    ));
    assert_eq!(
        names.map(|name| std::fs::read(directory.join(name)).unwrap()),
        before
    );
}

/// An upgraded installation, its earlier history's seed and journal in
/// custody: the journal's digest is answered to its owner alone, a genesis
/// that names none or another is refused, and one that names it is enrolled
/// under the same custody key. The earlier files are never changed.
#[test]
fn an_earlier_history_in_custody_is_named_by_the_genesis_that_follows_it() {
    let (temporary, service) = custodian(Authority::answering(granted));
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let (unnamed, unnamed_initial) = history(&signer);
    let uid = effective_uid();
    let client = principal(uid);
    let asked = |client: &AuthenticatedClient| {
        let answer = service
            .execute(
                client,
                &request(
                    &unnamed,
                    CustodyOperation::Sealed {
                        hash: AuditHash::Blake3,
                    },
                ),
            )
            .unwrap();
        let CustodyResult::Sealed { journal } = answer else {
            panic!("the question is answered with {}", answer.kind());
        };
        journal
    };
    assert_eq!(asked(&client), None);
    assert!(
        !temporary.path().join(uid.to_string()).exists(),
        "asking creates nothing"
    );

    let root = temporary.held();
    let directory = root
        .create_directory(&uid.to_string(), root.policy())
        .unwrap()
        .create_directory(&unnamed.installation_id.to_string(), root.policy())
        .unwrap();
    let (seed, journal) = ([9; 32], b"{\"sequence\":0}\n");
    directory.create_file(FILES.seed, &seed).unwrap();
    directory.create_file(SEALED_JOURNAL, journal).unwrap();
    let mut digester = sesame_types::v1::Digester::new(AuditHash::Blake3);
    digester.update(journal);
    let digest = *digester.finish().as_bytes();
    assert_eq!(asked(&client), Some(digest.into()));
    assert_eq!(asked(&principal(uid.wrapping_add(1))), None);

    let naming = |sealed| {
        let genesis = AuditGenesis::succeeding(
            AuditHash::Blake3,
            unnamed.log_id,
            unnamed.installation_id,
            Some(sealed),
            &signer,
        )
        .unwrap();
        let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &signer).unwrap();
        (genesis, initial)
    };
    for (genesis, initial) in [(unnamed, unnamed_initial), naming([0; 32])] {
        assert!(matches!(
            service.execute(&client, &enroll(&genesis, &initial)),
            Err(CustodyServiceError::Enrollment(_))
        ));
        assert!(!directory.exists(FILES.journal).unwrap());
        assert!(!directory.exists(ENROLLMENT).unwrap());
    }
    let (genesis, initial) = naming(digest);
    let CustodyResult::Retained {
        custody_authority, ..
    } = service
        .execute(&client, &enroll(&genesis, &initial))
        .unwrap()
    else {
        panic!("an enrollment is answered with what is retained");
    };
    let earlier =
        sesame_profile::v1::audit::attestation::CustodyAuthority::from_seed(Zeroizing::new(seed));
    assert_eq!(
        *custody_authority.as_array(),
        sesame_types::v1::AuditSigner::public_key(&earlier)
    );
    // Asked again, as an interrupted `sesame init` does.
    assert_eq!(asked(&client), Some(digest.into()));
    let held = |name| directory.read_file(name, 64).unwrap().unwrap();
    assert_eq!(held(SEALED_JOURNAL), journal);
    assert_eq!(held(FILES.seed), seed);
}

/// An enrollment whose genesis is another installation's than the request
/// names is refused before anything is asked or written.
#[test]
fn an_enrollment_of_another_installations_genesis_is_refused() {
    let authority = Authority::answering(granted);
    let (temporary, service) = custodian(Arc::clone(&authority));
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let (genesis, initial) = history(&signer);
    let named = InstallationUuid::from_uuid(Uuid::new_v4());
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            &AuditCustodyRequest {
                installation_id: named,
                operation: CustodyOperation::Enroll {
                    genesis,
                    initial,
                    authorization: interactive(),
                },
            }
        ),
        Err(CustodyServiceError::WrongInstallation)
    ));
    assert!(!temporary.path().join(effective_uid().to_string()).exists());
    assert!(authority.asked.lock().unwrap().is_empty());
}

#[test]
fn enrollment_rejects_a_changed_log_id_and_matches_custody() {
    let (temporary, service, _, genesis, _) = fixture();
    let directory = history_directory(&temporary, &genesis);
    let scope = service.owner.scope::<Wire>();
    let original = directory
        .read_file(ENROLLMENT, scope.file_bytes())
        .unwrap()
        .unwrap();
    let mut wire = stored_enrollment(&scope, &original);
    let retained = Enrollment::try_from(&wire).unwrap();
    // Another history's name under this genesis's signature.
    wire.genesis.log_id = AuditLogId::new(Uuid::new_v4()).unwrap();
    assert!(matches!(
        Enrollment::try_from(&wire),
        Err(CustodyServiceError::Evidence(_))
    ));
    let CustodyResult::Retained {
        genesis: held,
        custody_authority,
        ..
    } = service
        .execute(
            &principal(effective_uid()),
            &request(&genesis, CustodyOperation::Retained),
        )
        .unwrap()
    else {
        panic!("expected retained custody");
    };
    assert_eq!(retained.genesis, held);
    assert_eq!(retained.origin, held.digest());
    assert_eq!(retained.custody_authority, *custody_authority.as_array());
}

#[test]
fn custody_storage_refusal_is_internal() {
    let failure = String::new().try_reserve(usize::MAX).unwrap_err();
    let error = CustodyServiceError::from(failure);
    assert_eq!(
        crate::v1::session::custody_error(&error).code,
        sesame_storage_protocol::v1::HelperErrorCode::Internal
    );
}

#[test]
fn enrollment_limits_output_and_never_reflects_rejected_fields() {
    let (temporary, service, _signer, genesis, _initial) = fixture();
    let owner = effective_uid();
    let directory = history_directory(&temporary, &genesis);
    drop(service);
    let service = reopen(&temporary);
    let scope = service.owner.scope::<Wire>();
    let original = directory
        .read_file(ENROLLMENT, scope.file_bytes())
        .unwrap()
        .unwrap();
    let record = stored_enrollment(&scope, &original);
    let encode = sesame_types::v1::exact::encode_bounded;
    assert_eq!(encode(&scope, &record).unwrap(), original);
    // One byte short of the record is a local refusal, and states no class
    // of a record read.
    let short = encode(&scope.within_transport(original.len() - 1), &record)
        .map_err(|error| CustodyServiceError::Encoding(PrivateCause::new(error)))
        .unwrap_err();
    assert_eq!(PrivateCause::decode_class(&short), None);
    // {…, 2: h'authority'}: the record ends with its 32-byte authority.
    let (fields, authority) = original.split_at(original.len() - 34);
    assert_eq!(authority[..2], [0x58, 0x20]);
    for (head, size) in [([0x58, 0x1f], 31), ([0x58, 0x21], 33)] {
        directory
            .replace_file(ENROLLMENT, &[fields, &head, &vec![0; size]].concat())
            .unwrap();
        assert!(matches!(
            service.execute(
                &principal(owner),
                &request(&genesis, CustodyOperation::Retained)
            ),
            Err(CustodyServiceError::Encoding(_))
        ));
    }
    // {"private-field": true}: a record of this format and no enrollment.
    directory
        .replace_file(ENROLLMENT, b"\xa1\x6dprivate-field\xf5")
        .unwrap();
    let read = || {
        service
            .execute(
                &principal(owner),
                &request(&genesis, CustodyOperation::Retained),
            )
            .unwrap_err()
    };
    let (error, silent) = sesame_logging::v1::capture_log(tracing::Level::WARN, read);
    assert_eq!(silent, "");
    let (reply, log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
        crate::v1::session::handle_custody_failure(&principal(owner), &error)
    });
    let private = std::error::Error::source(&error).unwrap();
    assert!(private.is::<sesame_types::v1::PrivateCause>());
    assert!(private.source().is_none());
    // All the refusal states is its class, logged once where it is handled.
    assert_eq!(
        PrivateCause::decode_class(&error),
        Some(DecodeError::Malformed)
    );
    assert_eq!(log.lines().count(), 1);
    assert!(log.contains(&DecodeError::Malformed.to_string()), "{log}");
    assert!(!log.contains("private"));
    assert_eq!(error.to_string(), "invalid audit custody enrollment record");
    assert!(!format!("{error:?} {error}").contains("private"));
    assert_eq!(
        reply.code,
        sesame_storage_protocol::v1::HelperErrorCode::Internal
    );
    directory.replace_file(ENROLLMENT, &original).unwrap();
    service
        .execute(
            &principal(owner),
            &request(&genesis, CustodyOperation::Retained),
        )
        .unwrap();
}

#[test]
fn checkpoint_decode_failure_reaches_only_the_handling_boundary() {
    let (temporary, service, _, genesis, _) = fixture();
    let owner = effective_uid();
    let directory = history_directory(&temporary, &genesis);
    drop(service);
    // One whole record holding the text "private-checkpoint".
    let record = Frame::holding(b"\x72private-checkpoint", u64::MAX).unwrap();
    let invalid = record.stored();
    directory.replace_file(FILES.journal, invalid).unwrap();
    let service = reopen(&temporary);
    let client = principal(owner);
    let (error, silent) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
        service
            .execute(&client, &request(&genesis, CustodyOperation::Retained))
            .unwrap_err()
    });
    assert_eq!(silent, "");
    let class = PrivateCause::decode_class(&error).unwrap();
    assert_eq!(class, DecodeError::Malformed);
    let (reply, log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
        crate::v1::session::handle_custody_failure(&client, &error)
    });
    assert_eq!(log.lines().count(), 1);
    assert!(log.contains(&class.to_string()), "{log}");
    assert_eq!(
        reply.code,
        sesame_storage_protocol::v1::HelperErrorCode::Conflict
    );
    assert!(!format!("{log} {error:?} {reply:?}").contains("private-checkpoint"));
    assert_eq!(
        directory
            .read_file(FILES.journal, u64::try_from(invalid.len()).unwrap())
            .unwrap()
            .unwrap(),
        invalid
    );
}

/// A record stored under one uid that names another owner is refused
/// `ForeignPrincipal`.
#[test]
fn a_record_that_names_another_owner_than_its_directory_is_refused() {
    let (temporary, service, _signer, genesis, _initial) = fixture();
    let owner = effective_uid();
    let other = owner.wrapping_add(1);
    drop(service);
    std::fs::rename(
        temporary.path().join(owner.to_string()),
        temporary.path().join(other.to_string()),
    )
    .unwrap();
    let service = reopen(&temporary);
    assert!(matches!(
        service.execute(
            &principal(other),
            &request(&genesis, CustodyOperation::Retained)
        ),
        Err(CustodyServiceError::ForeignPrincipal)
    ));
}

#[test]
fn retained_checkpoint_is_native_principal_bound_before_and_after_cache_admission() {
    let (_temporary, service, _signer, genesis, initial) = fixture();
    let unenrolled = |outcome| {
        matches!(
            outcome,
            Err(CustodyServiceError::NotEnrolled { installation })
                if installation == genesis.installation_id
        )
    };
    assert!(unenrolled(service.execute(
        &principal(effective_uid().wrapping_add(1)),
        &request(&genesis, CustodyOperation::Retained)
    )));
    let CustodyResult::Retained {
        checkpoint,
        custody_authority,
        ..
    } = service
        .execute(
            &principal(effective_uid()),
            &request(&genesis, CustodyOperation::Retained),
        )
        .unwrap()
    else {
        panic!("expected enrolled checkpoint");
    };
    assert_eq!(checkpoint, initial);
    assert_ne!(custody_authority, genesis.authority);
    assert!(unenrolled(service.execute(
        &principal(effective_uid().wrapping_add(1)),
        &request(&genesis, CustodyOperation::Retained)
    )));
}

/// A history never enrolled, and the nil installation, are each refused by
/// their own class.
#[test]
fn an_unenrolled_history_and_the_nil_installation_are_refused_by_their_class() {
    let (_temporary, service, _signer, _genesis, _initial) = fixture();
    let absent = InstallationUuid::from_uuid(Uuid::new_v4());
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            &AuditCustodyRequest {
                installation_id: absent,
                operation: CustodyOperation::Retained,
            }
        ),
        Err(CustodyServiceError::NotEnrolled { installation }) if installation == absent
    ));
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            &AuditCustodyRequest {
                installation_id: InstallationUuid::from_uuid(Uuid::nil()),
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
    let commit = request(
        &genesis,
        CustodyOperation::Commit {
            expected: initial,
            next,
        },
    );
    let CustodyResult::Acknowledged(first) = service
        .execute(&principal(effective_uid()), &commit)
        .unwrap()
    else {
        panic!("expected durable acknowledgement");
    };
    let path = stored(&temporary, effective_uid(), &genesis).join(FILES.journal);
    let length = std::fs::metadata(&path).unwrap().len();
    drop(service);
    let service = reopen(&temporary);
    let CustodyResult::Acknowledged(retry) = service
        .execute(&principal(effective_uid()), &commit)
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
                &request(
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
    let path = stored(&temporary, effective_uid(), &genesis).join(FILES.journal);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    // A record's header, cut short.
    file.write_all(b"\x10\0\0").unwrap();
    file.sync_all().unwrap();
    let original = std::fs::read(&path).unwrap();
    drop(service);
    let service = reopen(&temporary);
    assert!(
        service
            .execute(
                &principal(effective_uid()),
                &request(&genesis, CustodyOperation::Retained)
            )
            .is_err()
    );
    assert!(
        service
            .execute(&principal(effective_uid()), &enroll(&genesis, &initial))
            .is_err()
    );
    assert_eq!(std::fs::read(path).unwrap(), original);
}

#[test]
fn symlinked_private_authority_is_rejected() {
    let (temporary, service, _signer, genesis, _initial) = fixture();
    let directory = stored(&temporary, effective_uid(), &genesis);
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
    let service = reopen(&temporary);
    assert!(matches!(
        service.execute(
            &principal(effective_uid()),
            &request(&genesis, CustodyOperation::Retained)
        ),
        Err(CustodyServiceError::Files(
            CustodyError::SymbolicLink { .. }
        ))
    ));
}
