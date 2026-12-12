use std::cell::Cell;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sesame_platform_unix::v1::custody::CustodyPolicy;
use sesame_platform_unix::v1::process::effective_uid;
use sesame_platform_unix::v1::test_seams::CustodyRoot;
use sesame_storage_engine::v1::authentication::AuthorizationRefusal;
use sesame_storage_engine::v1::test_seams::{FakeClock, FakeEntropy};
use sesame_storage_protocol::v1::HelperErrorCode;
use uuid::Uuid;

use super::*;
use crate::v1::session::{lease_error, refusal_code};

struct Fixture {
    _temporary: CustodyRoot,
    records: PathBuf,
    holds: PathBuf,
    policy: CustodyPolicy,
    boot: BootId,
    clock: FakeClock,
    entropy: FakeEntropy,
    custody: LeaseCustody,
}

fn fixture() -> Fixture {
    let temporary = CustodyRoot::new();
    let records = temporary.subdirectory("records");
    let holds = temporary.subdirectory("holds");
    let policy = CustodyPolicy::user_private();
    let boot = BootId::new(Uuid::now_v7()).unwrap();
    let clock = FakeClock::new();
    let entropy = FakeEntropy::new();
    let custody = open(&records, &holds, policy, boot, &clock, &entropy);
    Fixture {
        _temporary: temporary,
        records,
        holds,
        policy,
        boot,
        clock,
        entropy,
        custody,
    }
}

fn open(
    records: &Path,
    holds: &Path,
    policy: CustodyPolicy,
    boot: BootId,
    clock: &FakeClock,
    entropy: &FakeEntropy,
) -> LeaseCustody {
    LeaseCustody::open(
        TrustedDirectory::open(records, policy).unwrap(),
        TrustedDirectory::open(holds, policy).unwrap(),
        boot,
        Arc::new(clock.clone()),
        Arc::new(entropy.clone()),
    )
    .unwrap()
}

impl Fixture {
    /// Custody reopened on the same directories under `boot`, after the
    /// first has let go of its writer lock.
    fn reopen(self, boot: BootId) -> Self {
        let Self {
            _temporary: temporary,
            records,
            holds,
            policy,
            clock,
            entropy,
            custody,
            ..
        } = self;
        drop(custody);
        let custody = open(&records, &holds, policy, boot, &clock, &entropy);
        Self {
            _temporary: temporary,
            records,
            holds,
            policy,
            boot,
            clock,
            entropy,
            custody,
        }
    }

    /// Issue a lease under a fresh key, its session and token entropy
    /// queued.
    fn issued(&self) -> IssuedLease {
        self.entropy.push(vec![1; 16]);
        self.entropy.push(vec![2; 32]);
        self.custody.issue(&owner(), key()).unwrap()
    }

    fn holds_present(&self) -> usize {
        std::fs::read_dir(&self.holds).unwrap().count()
    }

    /// What `watches` opens scopes under. These tests' leases are pending,
    /// so no scope is opened: any directory serves.
    fn cgroupfs(&self) -> OwnedFd {
        rustix::fs::openat(
            rustix::fs::CWD,
            &self.holds,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap()
    }
}

fn owner() -> AuthenticatedClient {
    let uid = effective_uid();
    AuthenticatedClient::unix_peer(uid, uid, &[], 7)
}

fn key() -> IdempotencyKey {
    IdempotencyKey::new(Uuid::now_v7()).unwrap()
}

fn scope(boot: BootId) -> WorkloadScope {
    WorkloadScope::LinuxCgroup {
        boot_id: boot,
        handle_type: 1,
        handle: vec![1, 2, 3, 4],
    }
}

fn attach_request(lease: &IssuedLease) -> AttachRequest {
    AttachRequest {
        lease: lease.lease,
        token: lease.token.clone(),
    }
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the authorization custody asks of an attachment, of the type every answer has"
)]
fn allowed() -> Result<(), AuthorizationError> {
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("cgroup refused the stage")]
struct NativeRefusal;

#[test]
fn an_issued_lease_attaches_once_and_records_its_membership() {
    let fixture = fixture();
    let lease = fixture.issued();
    assert_eq!(lease.status.state, LeaseState::Pending);
    assert_eq!(lease.lease.lease_id, lease.status.lease_id);
    let response = fixture
        .custody
        .attach(&owner(), &attach_request(&lease), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    assert_eq!(
        response.status.state,
        LeaseState::Attached {
            scope: scope(fixture.boot)
        }
    );
    let replay = fixture
        .custody
        .attach(&owner(), &attach_request(&lease), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        });
    assert!(matches!(replay, Err(LeaseCustodyError::NotPending)));
}

#[test]
fn a_forged_token_is_refused_before_anything_native() {
    let fixture = fixture();
    let lease = fixture.issued();
    let established = Cell::new(false);
    let forged = AttachRequest {
        lease: lease.lease,
        token: AttachToken::from_entropy([9; 32]),
    };
    let result = fixture.custody.attach(&owner(), &forged, allowed, || {
        established.set(true);
        Ok::<_, NativeRefusal>(scope(fixture.boot))
    });
    assert!(matches!(result, Err(LeaseCustodyError::CredentialRefused)));
    assert!(!established.get());
}

#[test]
fn the_last_close_of_the_hold_releases_a_pending_lease_and_removes_the_hold() {
    let fixture = fixture();
    let IssuedLease {
        lease, hold, watch, ..
    } = fixture.issued();
    let second = rustix::io::dup(&hold).unwrap();
    assert_eq!(fixture.holds_present(), 1);
    drop(hold);
    assert!(held(&watch).unwrap(), "a holder remains");
    drop(second);
    assert!(!held(&watch).unwrap());
    let status = fixture.custody.hold_ended(lease).unwrap();
    assert_eq!(status.state, LeaseState::Released);
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn an_empty_scope_ends_an_attached_lease_and_nothing_else() {
    let fixture = fixture();
    let pending = fixture.issued();
    let status = fixture.custody.membership_ended(pending.lease).unwrap();
    assert_eq!(
        status.state,
        LeaseState::Pending,
        "a pending lease has no scope"
    );
    let attached = fixture.issued();
    fixture
        .custody
        .attach(&owner(), &attach_request(&attached), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    let present = fixture.holds_present();
    let status = fixture.custody.membership_ended(attached.lease).unwrap();
    assert_eq!(status.state, LeaseState::MembershipEnded);
    assert_eq!(
        fixture.holds_present(),
        present - 1,
        "the ended lease's hold is removed"
    );
}

#[test]
fn the_end_of_the_hold_leaves_an_attached_lease_to_its_membership() {
    let fixture = fixture();
    let issued = fixture.issued();
    fixture
        .custody
        .attach(&owner(), &attach_request(&issued), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    let status = fixture.custody.hold_ended(issued.lease).unwrap();
    assert!(matches!(status.state, LeaseState::Attached { .. }));
}

#[test]
fn a_lease_past_its_deadline_is_expired_before_authorization_and_its_hold_removed() {
    let fixture = fixture();
    let lease = fixture.issued();
    fixture
        .clock
        .advance(LEASE_ATTACH_DEADLINE + Duration::from_secs(1));
    let authorized = Cell::new(false);
    let result = fixture.custody.attach(
        &owner(),
        &attach_request(&lease),
        || {
            authorized.set(true);
            Ok(())
        },
        || Ok::<_, NativeRefusal>(scope(fixture.boot)),
    );
    assert!(matches!(result, Err(LeaseCustodyError::Expired)));
    assert!(!authorized.get());
    assert_eq!(fixture.holds_present(), 0);
    let fixture = {
        let boot = fixture.boot;
        fixture.reopen(boot)
    };
    let status = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(status.state, LeaseState::Expired);
}

#[test]
fn recovery_expires_a_pending_lease_past_its_deadline_and_keeps_one_within_it() {
    let fixture = fixture();
    let lease = fixture.issued();
    fixture.clock.advance(LEASE_ATTACH_DEADLINE);
    let within = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(within.state, LeaseState::Pending);
    fixture.clock.advance(Duration::from_secs(1));
    let expired = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(expired.state, LeaseState::Expired);
}

#[test]
fn another_principal_is_refused_by_its_mismatch() {
    let fixture = fixture();
    let lease = fixture.issued();
    let uid = effective_uid();
    let other = AuthenticatedClient::unix_peer(uid.wrapping_add(1), uid, &[], 7);
    let result = fixture
        .custody
        .attach(&other, &attach_request(&lease), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        });
    assert!(matches!(
        result,
        Err(LeaseCustodyError::ForeignPrincipal(
            RecoveryPrincipalMismatch::EffectiveUid
        ))
    ));
}

#[test]
fn a_refused_authorization_consumes_nothing() {
    let fixture = fixture();
    let lease = fixture.issued();
    let refused = fixture.custody.attach(
        &owner(),
        &attach_request(&lease),
        || {
            Err(AuthorizationError {
                refusal: AuthorizationRefusal::Denied,
                source: "polkit decided against the subject".into(),
            })
        },
        || Ok::<_, NativeRefusal>(scope(fixture.boot)),
    );
    assert!(matches!(
        refused,
        Err(LeaseCustodyError::Authorization(AuthorizationError {
            refusal: AuthorizationRefusal::Denied,
            ..
        }))
    ));
    let retried = fixture
        .custody
        .attach(&owner(), &attach_request(&lease), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    assert!(matches!(retried.status.state, LeaseState::Attached { .. }));
}

#[test]
fn a_failed_membership_is_retained_as_suspended_with_its_reason() {
    let fixture = fixture();
    let lease = fixture.issued();
    let result = fixture
        .custody
        .attach(&owner(), &attach_request(&lease), allowed, || {
            Err::<WorkloadScope, _>(NativeRefusal)
        });
    assert!(matches!(result, Err(LeaseCustodyError::Membership(_))));
    let status = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(
        status.state,
        LeaseState::Suspended {
            scope: None,
            reason: "cgroup refused the stage".to_owned()
        }
    );
}

#[test]
fn a_reboot_invalidates_the_earlier_boots_hold() {
    let fixture = fixture();
    let lease = fixture.issued();
    fixture
        .custody
        .attach(&owner(), &attach_request(&lease), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    let fixture = fixture.reopen(BootId::new(Uuid::now_v7()).unwrap());
    let status = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(status.state, LeaseState::InvalidatedByBoot);
}

#[test]
fn a_key_is_issued_once_and_its_record_is_unchanged() {
    let fixture = fixture();
    let key = key();
    fixture.entropy.push(vec![1; 16]);
    fixture.entropy.push(vec![2; 32]);
    let first = fixture.custody.issue(&owner(), key).unwrap();
    let before = fixture.custody.list(&owner()).unwrap();
    fixture.entropy.push(vec![3; 16]);
    fixture.entropy.push(vec![4; 32]);
    assert!(matches!(
        fixture.custody.issue(&owner(), key),
        Err(LeaseCustodyError::LeaseExists)
    ));
    let after = fixture.custody.list(&owner()).unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(after[0].status, before[0].status);
    assert_eq!(after[0].lease, first.lease);
}

#[test]
fn an_asker_without_a_process_identity_holds_nothing() {
    let fixture = fixture();
    fixture.entropy.push(vec![1; 16]);
    fixture.entropy.push(vec![2; 32]);
    assert!(matches!(
        fixture
            .custody
            .issue(&AuthenticatedClient::test_default(), key()),
        Err(LeaseCustodyError::UnattestedHolder)
    ));
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn a_lease_is_listed_to_its_owner_and_the_administrator_and_no_one_else() {
    let fixture = fixture();
    let lease = fixture.issued();
    let listed = fixture.custody.list(&owner()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].lease, lease.lease);
    assert_eq!(listed[0].issued_at, fixture.clock.wall_now());
    let uid = effective_uid();
    let stranger = AuthenticatedClient::unix_peer(uid.wrapping_add(1), uid, &[], 9);
    if uid != 0 {
        assert!(fixture.custody.list(&stranger).unwrap().is_empty());
    }
    let administrator = AuthenticatedClient::unix_peer(0, 0, &[], 11);
    assert_eq!(fixture.custody.list(&administrator).unwrap().len(), 1);
}

#[test]
fn a_restarted_keeper_watches_the_holds_still_held_and_releases_the_rest() {
    let fixture = fixture();
    let kept = fixture.issued();
    let gone = fixture.issued();
    std::fs::remove_file(fixture.holds.join(hold_name(gone.lease))).unwrap();
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    let watches = fixture
        .custody
        .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
        .unwrap();
    assert_eq!(watches.len(), 1);
    assert_eq!(watches[0].lease, kept.lease);
    let status = fixture.custody.recover(&owner(), gone.lease).unwrap();
    assert_eq!(status.state, LeaseState::Released);
    drop(kept.hold);
    let Watched::Hold(watch) = &watches[0].watched else {
        panic!("a pending lease is watched by its hold");
    };
    assert!(!held(watch).unwrap());
}

#[test]
fn a_holder_that_left_while_the_keeper_was_down_is_found_by_reading_its_hold() {
    let fixture = fixture();
    let IssuedLease {
        lease, hold, watch, ..
    } = fixture.issued();
    // The keeper stops (its read end closes), then the holder leaves; the
    // FIFO stays, and a read end opened now reports no hangup.
    drop(watch);
    drop(hold);
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    assert!(
        fixture
            .custody
            .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
            .unwrap()
            .is_empty()
    );
    let status = fixture.custody.recover(&owner(), lease).unwrap();
    assert_eq!(status.state, LeaseState::Released);
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn a_record_over_the_bound_is_refused_and_writes_nothing() {
    let fixture = fixture();
    let lease = fixture.issued();
    let expected = fixture.custody.recover(&owner(), lease.lease).unwrap();
    let mut next = expected.clone();
    next.state = LeaseState::Suspended {
        scope: None,
        reason: "x".repeat(20 * 1024),
    };
    assert!(matches!(
        fixture
            .custody
            .transition(&owner(), lease.lease, &expected, next),
        Err(LeaseCustodyError::Bound { .. })
    ));
    let unchanged = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(
        unchanged, expected,
        "custody still decides after the refusal"
    );
}

#[test]
fn a_second_writer_is_refused() {
    let fixture = fixture();
    let second = LeaseCustody::open(
        TrustedDirectory::open(&fixture.records, fixture.policy).unwrap(),
        TrustedDirectory::open(&fixture.holds, fixture.policy).unwrap(),
        fixture.boot,
        Arc::new(fixture.clock.clone()),
        Arc::new(fixture.entropy.clone()),
    );
    assert!(matches!(second, Err(LeaseCustodyError::Files(_))));
}

#[test]
fn each_refusal_a_client_acts_on_has_its_own_code() {
    let cases = [
        (
            LeaseCustodyError::UnknownLease,
            HelperErrorCode::InvalidRequest,
        ),
        (LeaseCustodyError::LeaseExists, HelperErrorCode::Conflict),
        (LeaseCustodyError::EarlierBoot, HelperErrorCode::Conflict),
        (LeaseCustodyError::NotPending, HelperErrorCode::Conflict),
        (
            LeaseCustodyError::ForeignPrincipal(RecoveryPrincipalMismatch::EffectiveUid),
            HelperErrorCode::AuthorizationDenied,
        ),
        (
            LeaseCustodyError::CredentialRefused,
            HelperErrorCode::AuthorizationInvalid,
        ),
        (
            LeaseCustodyError::Expired,
            HelperErrorCode::AuthorizationExpired,
        ),
        (
            LeaseCustodyError::Indeterminate,
            HelperErrorCode::RecoveryRequired,
        ),
        (
            LeaseCustodyError::Membership(Box::new(NativeRefusal)),
            HelperErrorCode::IoError,
        ),
    ];
    for (error, code) in cases {
        assert_eq!(lease_error(&error).code, code, "{error}");
    }
    for refusal in AuthorizationRefusal::ALL {
        let error = LeaseCustodyError::Authorization(AuthorizationError {
            refusal,
            source: "refused".into(),
        });
        assert_eq!(lease_error(&error).code, refusal_code(refusal));
    }
}

#[test]
fn a_membership_failure_reaches_the_client_without_native_detail() {
    let error = LeaseCustodyError::Membership(Box::new(NativeRefusal));
    assert!(!lease_error(&error).message.contains("cgroup"));
}
