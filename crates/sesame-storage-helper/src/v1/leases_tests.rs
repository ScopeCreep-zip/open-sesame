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
    let custody = open(&records, &holds, policy, boot, &clock, &entropy).unwrap();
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
) -> Result<LeaseCustody, LeaseCustodyError> {
    LeaseCustody::open(
        Arc::new(Governance::start()),
        TrustedDirectory::open(records, policy).unwrap(),
        TrustedDirectory::open(holds, policy).unwrap(),
        boot,
        Arc::new(clock.clone()),
        Arc::new(entropy.clone()),
    )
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
        let custody = open(&records, &holds, policy, boot, &clock, &entropy).unwrap();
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
        handle: vec![1, 2, 3, 4].try_into().unwrap(),
    }
}

fn attach_request(lease: &IssuedLease) -> AttachRequest {
    AttachRequest {
        lease: lease.lease,
        token: AttachToken::from_entropy(*lease.token.as_bytes()),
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

#[derive(Debug, PartialEq, Eq)]
struct CustodyEntry {
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
    bytes: Option<Vec<u8>>,
}

fn snapshot_directory(directory: &Path) -> Vec<CustodyEntry> {
    use std::os::unix::fs::MetadataExt;

    let mut entries = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        // Opening a FIFO could itself change the keeper's observation.
        let bytes = metadata.is_file().then(|| std::fs::read(&path).unwrap());
        entries.push(CustodyEntry {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            bytes,
        });
    }
    entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    entries
}

#[derive(Clone, Copy)]
enum RecordFault {
    Malformed,
    Oversized,
    WrongReference,
    WrongSession,
    WrongBoot,
}

impl RecordFault {
    #[track_caller]
    fn assert_refusal(self, error: &LeaseCustodyError) {
        match self {
            Self::Malformed => {
                assert!(matches!(error, LeaseCustodyError::Invalid(_)));
                assert!(PrivateCause::decode_class(error).is_some());
                assert_eq!(lease_error(error).code, HelperErrorCode::RecoveryRequired);
            }
            Self::Oversized => {
                assert!(matches!(
                    error,
                    LeaseCustodyError::Invalid(cause)
                        if matches!(cause.inspect::<CustodyError>(), Some(CustodyError::TooLarge { .. }))
                ));
                assert_eq!(lease_error(error).code, HelperErrorCode::RecoveryRequired);
            }
            Self::WrongReference | Self::WrongSession => {
                assert!(matches!(error, LeaseCustodyError::ReferenceMismatch));
            }
            Self::WrongBoot => assert!(matches!(error, LeaseCustodyError::BootMismatch(_))),
        }
    }
}

#[test]
fn invalid_records_block_every_open_before_expiration_or_cleanup() {
    use RecordFault as Fault;
    for (side, fault) in [
        (false, Fault::Malformed),
        (true, Fault::Malformed),
        (false, Fault::Oversized),
        (true, Fault::Oversized),
        (false, Fault::WrongReference),
        (true, Fault::WrongReference),
        (true, Fault::WrongSession),
        (true, Fault::WrongBoot),
    ] {
        let fixture = fixture();
        let first = fixture.issued();
        let second = fixture.issued();
        // Pin the public filenames independently of the listing filters. A
        // suffix change must not make both writer and reader skip the test.
        let suffix = if side { "scope" } else { "record" };
        let name = format!("{}.{suffix}", base_name(second.lease));
        let invalid = fixture.records.join(&name);
        assert_eq!(invalid.exists(), !side);
        let mut evidence = Established {
            reference: second.lease,
            session: second.status.session_id,
            scope: scope(fixture.boot),
        };
        let bytes = match fault {
            // A map that states seven entries and holds none.
            Fault::Malformed => vec![0xa7],
            Fault::Oversized => {
                let limit = fixture.custody.governance.scope::<LeaseRecord>().bytes();
                vec![0; limit + 1]
            }
            Fault::WrongReference if !side => {
                std::fs::read(fixture.records.join(record_name(first.lease))).unwrap()
            }
            Fault::WrongReference => {
                evidence.reference = first.lease;
                fixture.custody.encode(&evidence).unwrap()
            }
            Fault::WrongSession => {
                evidence.session = SessionId::from_random_bytes([9; 16]);
                assert_ne!(evidence.session, second.status.session_id);
                fixture.custody.encode(&evidence).unwrap()
            }
            Fault::WrongBoot => {
                evidence.scope = scope(BootId::new(Uuid::now_v7()).unwrap());
                fixture.custody.encode(&evidence).unwrap()
            }
        };
        fixture.custody.records.replace_file(&name, &bytes).unwrap();
        assert_eq!(fixture.holds_present(), 2);
        let markers = [(&first, b"first"), (&second, b"other")];
        for (lease, marker) in markers {
            assert_eq!(
                rustix::io::write(&lease.hold, marker).unwrap(),
                marker.len()
            );
        }
        let snapshot = || {
            [
                snapshot_directory(&fixture.records),
                snapshot_directory(&fixture.holds),
            ]
        };
        let before = snapshot();
        fixture
            .clock
            .advance(LEASE_ATTACH_DEADLINE + Duration::from_secs(1));
        drop(fixture.custody);
        for _ in 0..2 {
            let result = open(
                &fixture.records,
                &fixture.holds,
                fixture.policy,
                fixture.boot,
                &fixture.clock,
                &fixture.entropy,
            );
            let Err(error) = result else {
                panic!("invalid custody admitted");
            };
            fault.assert_refusal(&error);
            assert_eq!(snapshot(), before);
        }
        for (lease, marker) in markers {
            let mut bytes = [0_u8; 6];
            let count = rustix::io::read(&lease.watch, &mut bytes).unwrap();
            assert_eq!(&bytes[..count], marker);
            assert_eq!(held(&lease.watch).unwrap(), Hold::Open);
        }
    }
}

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
fn evidence_reservation_precedes_authorization_and_consumption() {
    let fixture = fixture();
    let issued = fixture.issued();
    let request = attach_request(&issued);
    let custody = &fixture.custody;
    let path = fixture.records.join(record_name(issued.lease));
    let original = std::fs::read(&path).unwrap();
    custody.decide().unwrap().refuse_evidence = true;
    let error = custody
        .attach(
            &owner(),
            &request,
            || panic!("authorization before evidence reservation"),
            || -> Result<_, NativeRefusal> { panic!("native action before reservation") },
        )
        .unwrap_err();
    assert!(matches!(error, LeaseCustodyError::Storage(_)));
    assert_eq!(lease_error(&error).code, HelperErrorCode::Internal);
    assert_eq!(std::fs::read(path).unwrap(), original);
    let attached = custody
        .attach(&owner(), &request, allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    assert_eq!(attached.status.state.scope(), Some(&scope(fixture.boot)));
}

#[test]
fn a_lost_watch_without_backup_storage_closes_admission() {
    let fixture = fixture();
    let issued = fixture.issued();
    let custody = &fixture.custody;
    let path = fixture.records.join(record_name(issued.lease));
    let saved = fixture.records.join("saved");
    std::fs::rename(&path, &saved).unwrap();
    custody.decide().unwrap().refuse_evidence = true;
    assert!(matches!(
        custody.suspend_watch(issued.lease, None, SuspensionReason::RetriesExhausted),
        Err(LeaseCustodyError::KeeperStopped)
    ));
    std::fs::rename(saved, path).unwrap();
    assert!(matches!(
        custody.issue(&owner(), key()),
        Err(LeaseCustodyError::KeeperStopped)
    ));
    assert_eq!(
        custody.recover(&owner(), issued.lease).unwrap().state,
        LeaseState::FifoSuspended {
            reason: SuspensionReason::KeeperStopped
        }
    );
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
    assert_eq!(held(&watch).unwrap(), Hold::Open);
    drop(second);
    assert_eq!(held(&watch).unwrap(), Hold::Closed);
    let status = fixture.custody.hold_ended(lease).unwrap();
    assert_eq!(status.state, LeaseState::Released);
    assert_eq!(fixture.holds_present(), 0);
}

fn check_unrelated_lease(fixture: &Fixture, other: &IssuedLease) {
    let custody = &fixture.custody;
    let listed = custody.list(&owner()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].lease, other.lease);
    let attached = custody
        .attach(&owner(), &attach_request(other), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    assert_eq!(
        attached.status.state,
        LeaseState::Attached {
            scope: scope(fixture.boot)
        }
    );
    assert_eq!(
        custody.recover(&owner(), other.lease).unwrap(),
        attached.status
    );
}

fn closed_hold_with_missing_record(
    restore_after: Option<usize>,
    expected_delays: &[u64],
) -> LeaseState {
    use std::sync::mpsc;

    let fixture = fixture();
    let issued = fixture.issued();
    let watch = Watch::hold(issued.lease, issued.watch);
    assert_eq!(
        keeper::observe(&fixture.custody, &watch, 0),
        keeper::Observation::Active
    );
    let path = fixture.records.join(record_name(issued.lease));
    let saved = fixture.records.join("saved");
    std::fs::rename(&path, &saved).unwrap();
    let (wake, _signal) = rustix::pipe::pipe_with(
        rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC,
    )
    .unwrap();
    let (register, registered) = mpsc::channel();
    let custody = &fixture.custody;
    drop(issued.hold);
    let mut register = Some(register);
    let mut calls = 0;
    let mut delays = expected_delays.iter();
    let mut terminal = None;
    keeper::watch(
        vec![watch],
        registered,
        &wake,
        custody,
        |fds, timeout| {
            if let Some(timeout) = timeout {
                assert_eq!(fds.len(), 1);
                let delay = Duration::from_millis(*delays.next().unwrap());
                assert_eq!(*timeout, rustix::event::Timespec::try_from(delay).unwrap());
                fixture.clock.advance(delay);
                Ok(0)
            } else if fds.len() == 1 {
                drop(register.take());
                Ok(0)
            } else {
                assert_eq!(fds.len(), 2);
                let ready = rustix::event::poll(fds, Some(&rustix::event::Timespec::default()))?;
                assert_eq!(ready, 1, "the closed FIFO must signal hangup");
                Ok(ready)
            }
        },
        |item, attempt| {
            assert_eq!(attempt, calls);
            calls += 1;
            let decision = keeper::observe(custody, item, attempt);
            if calls <= expected_delays.len() {
                assert!(matches!(
                    decision,
                    keeper::Observation::Retry { attempt: next, .. } if next == calls
                ));
            } else {
                assert_eq!(calls, expected_delays.len() + 1);
                terminal = Some(decision);
            }
            if restore_after == Some(calls) {
                std::fs::rename(&saved, &path).unwrap();
            }
            decision
        },
    );
    assert_eq!(delays.next(), None);
    if restore_after.is_none() {
        assert_eq!(
            terminal,
            Some(keeper::Observation::Suspended(
                SuspensionReason::RetriesExhausted
            ))
        );
        assert_eq!(fixture.holds_present(), 1);
        assert!(matches!(
            custody.recover(&owner(), issued.lease),
            Err(LeaseCustodyError::UnknownLease)
        ));
        let other = fixture.issued();
        check_unrelated_lease(&fixture, &other);
        std::fs::rename(saved, path).unwrap();
        let restored = custody
            .list(&owner())
            .unwrap()
            .into_iter()
            .find(|summary| summary.lease == issued.lease)
            .unwrap();
        assert_eq!(
            restored.status.state,
            LeaseState::FifoSuspended {
                reason: SuspensionReason::RetriesExhausted,
            }
        );
    } else {
        assert_eq!(terminal, Some(keeper::Observation::Finished));
        assert_eq!(fixture.holds_present(), 0);
    }
    custody.retained(issued.lease).unwrap().record.status.state
}

#[test]
fn continuous_input_cannot_monopolize_a_hold_observation() {
    let fixture = fixture();
    let issued = fixture.issued();
    let (wake, _signal) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK).unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut sender = Some(sender);
    let start = fixture.clock.monotonic_now();
    let mut reads = Vec::new();
    let mut delays = [500, 1000, 2000, 4000, 8000, 16000, 32000].into_iter();
    let ((), log) = capture_log(tracing::Level::WARN, || {
        keeper::watch(
            vec![Watch::hold(issued.lease, issued.watch)],
            receiver,
            &wake,
            &fixture.custody,
            |fds, timeout| {
                if fds.len() == 2 {
                    assert!(timeout.is_none());
                    rustix::io::write(&issued.hold, &[1]).unwrap();
                    return rustix::event::poll(fds, Some(&rustix::event::Timespec::default()));
                }
                assert_eq!(fds.len(), 1);
                if let Some(timeout) = timeout {
                    let delay = Duration::from_millis(delays.next().unwrap());
                    assert_eq!(*timeout, rustix::event::Timespec::try_from(delay).unwrap());
                    // Keep the real FIFO readable throughout each wait.
                    rustix::io::write(&issued.hold, &[1]).unwrap();
                    fixture.clock.advance(delay);
                } else {
                    drop(sender.take());
                }
                Ok(0)
            },
            |watch, attempt| {
                assert_eq!(attempt, reads.len());
                reads.push(fixture.clock.monotonic_now() - start);
                keeper::observe(&fixture.custody, watch, attempt)
            },
        );
    });
    assert_eq!(reads.len(), 8);
    assert!(
        reads
            .array_windows::<3>()
            .all(|[first, _, last]| last.checked_sub(*first).unwrap() >= Duration::from_secs(1))
    );
    assert_eq!(log.matches("unexpected hold data").count(), 1);
    assert_eq!(
        fixture
            .custody
            .retained(issued.lease)
            .unwrap()
            .record
            .status
            .state,
        LeaseState::FifoSuspended {
            reason: SuspensionReason::RetriesExhausted
        }
    );
}

#[test]
fn reopened_fifo_data_is_rechecked_even_without_another_notification() {
    let fixture = fixture();
    let issued = fixture.issued();
    rustix::io::write(&issued.hold, b"x").unwrap();
    let watches = fixture
        .custody
        .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
        .unwrap();
    drop(issued.hold);
    let (wake, _signal) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK).unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut sender = Some(sender);
    let mut waits = [0, 500].into_iter();
    keeper::watch(
        watches,
        receiver,
        &wake,
        &fixture.custody,
        |_, timeout| {
            if let Some(ms) = waits.next() {
                let delay = Duration::from_millis(ms);
                assert_eq!(
                    timeout.copied(),
                    Some(rustix::event::Timespec::try_from(delay).unwrap())
                );
                fixture.clock.advance(delay);
            } else {
                assert!(timeout.is_none());
                drop(sender.take());
            }
            Ok(0)
        },
        |watch, attempt| keeper::observe(&fixture.custody, watch, attempt),
    );
    assert_eq!(
        fixture
            .custody
            .retained(issued.lease)
            .unwrap()
            .record
            .status
            .state,
        LeaseState::Released
    );
}

#[test]
fn registration_failure_closes_admission_and_preserves_established_membership() {
    for disconnect_receiver in [false, true] {
        let fixture = fixture();
        let pending = fixture.issued();
        let attached = fixture.issued();
        let observed = scope(fixture.boot);
        fixture
            .custody
            .attach(&owner(), &attach_request(&attached), allowed, || {
                Ok::<_, NativeRefusal>(observed.clone())
            })
            .unwrap();
        let request = attach_request(&pending);
        let (keeper, receiver, wake) = keeper::Keeper::channel(Arc::new(fixture.custody)).unwrap();
        if disconnect_receiver {
            drop(receiver);
        } else {
            drop(wake);
        }
        let failure = keeper
            .keep(Watch::hold(pending.lease, pending.watch))
            .unwrap_err();
        assert!(matches!(failure, LeaseCustodyError::KeeperStopped));
        assert_eq!(
            lease_error(&failure).code,
            HelperErrorCode::RecoveryRequired
        );
        let custody = keeper.custody();
        assert!(matches!(
            custody.issue(&owner(), key()),
            Err(LeaseCustodyError::KeeperStopped)
        ));
        assert!(matches!(
            custody.attach(
                &owner(),
                &request,
                || panic!(),
                || -> Result<_, NativeRefusal> { panic!() }
            ),
            Err(LeaseCustodyError::KeeperStopped)
        ));
        assert_eq!(
            custody
                .retained(attached.lease)
                .unwrap()
                .record
                .status
                .state,
            LeaseState::Suspended {
                scope: Some(observed),
                reason: SuspensionReason::KeeperStopped,
            }
        );
        drop(pending.hold);
        assert_eq!(
            custody.hold_ended(pending.lease).unwrap().state,
            LeaseState::Released
        );
    }
}

#[test]
fn a_coalesced_wakeup_services_registrations_in_bounded_batches() {
    let fixture = fixture();
    let issued = fixture.issued();
    let (wake, signal) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK).unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    for _ in 0..65 {
        sender
            .send(Watch::hold(
                issued.lease,
                rustix::io::dup(&issued.watch).unwrap(),
            ))
            .unwrap();
    }
    rustix::io::write(&signal, &[1]).unwrap();
    let mut sender = Some(sender);
    let mut polls = Vec::new();
    keeper::watch(
        Vec::new(),
        receiver,
        &wake,
        &fixture.custody,
        |fds, timeout| {
            polls.push((fds.len(), timeout.copied()));
            if polls.len() == 3 {
                drop(sender.take());
            }
            Ok(0)
        },
        |_, _| panic!("no watches ready"),
    );
    assert_eq!(
        polls,
        [
            (1, None),
            (65, Some(rustix::event::Timespec::default())),
            (66, None)
        ]
    );
}

#[test]
fn poll_failure_suspends_active_and_queued_watches() {
    let fixture = fixture();
    let watch = |issued: IssuedLease| Watch::hold(issued.lease, issued.watch);
    let (wake, _signal) = rustix::pipe::pipe().unwrap();
    let (register, registered) = std::sync::mpsc::channel();
    let queued = fixture.issued();
    let request = attach_request(&queued);
    register.send(watch(queued)).unwrap();
    keeper::watch(
        vec![watch(fixture.issued())],
        registered,
        &wake,
        &fixture.custody,
        |_, _| Err(rustix::io::Errno::IO),
        |_, _| panic!("failed poll cannot confirm a holder ended"),
    );
    assert!(matches!(
        fixture.custody.issue(&owner(), key()),
        Err(LeaseCustodyError::KeeperStopped)
    ));
    let error = fixture
        .custody
        .attach(
            &owner(),
            &request,
            || panic!("stopped keeper authorized attachment"),
            || -> Result<_, NativeRefusal> { panic!("stopped keeper established membership") },
        )
        .unwrap_err();
    assert!(matches!(error, LeaseCustodyError::KeeperStopped));
    assert_eq!(lease_error(&error).code, HelperErrorCode::RecoveryRequired);
    assert_eq!(fixture.holds_present(), 2);
    let listed = fixture.custody.list(&owner()).unwrap();
    assert_eq!(listed.len(), 2);
    for item in listed {
        assert_eq!(
            item.status.state,
            LeaseState::FifoSuspended {
                reason: SuspensionReason::KeeperStopped,
            }
        );
    }
}

#[test]
fn keeper_rechecks_a_closed_hold_after_a_record_read_failure() {
    assert_eq!(
        closed_hold_with_missing_record(Some(1), &[500]),
        LeaseState::Released
    );
}

#[test]
fn permanent_observation_failure_backs_off_and_keeps_the_lease() {
    assert_eq!(
        closed_hold_with_missing_record(None, &[500, 1000, 2000, 4000, 8000, 16000, 32000]),
        LeaseState::FifoSuspended {
            reason: SuspensionReason::RetriesExhausted
        }
    );
}

#[test]
fn native_diagnostics_keep_errno_without_error_text() {
    use sesame_platform_linux::v1::membership::MembershipError;
    use sesame_platform_linux::v1::peer::PeerError;
    use sesame_platform_linux_bus::v1::systemd::UnitError;
    let invalid = MembershipError::Invalid("private evidence");
    assert_eq!(native_cause(&invalid), ("invalid cgroup evidence", None));
    let peer = MembershipError::Peer(PeerError::Io {
        operation: "private operation",
        source: std::io::Error::from_raw_os_error(9),
    });
    assert_eq!(native_cause(&peer), ("peer I/O", Some(9)));
    let job = UnitError::JobFailed {
        unit: "private unit".into(),
        result: "private result".into(),
    };
    assert_eq!(native_cause(&job), ("systemd job failed", None));
    let error = MembershipError::Io(std::io::Error::from_raw_os_error(13));
    assert_eq!(native_cause(&error), ("cgroup I/O", Some(13)));
    let private = std::io::Error::other("private native detail");
    assert_eq!(native_cause(&private), ("native operation", None));
}

use sesame_logging::v1::capture_log;

fn full_attachment(fixture: &Fixture, issued: &IssuedLease) -> LeaseWire {
    let mut retained = fixture.custody.retained(issued.lease).unwrap();
    retained.advance(LeaseState::Attaching).unwrap();
    retained
        .advance(LeaseState::Attached {
            scope: scope(fixture.boot),
        })
        .unwrap();
    let mut record = retained.record;
    // The handle is a byte string: each further byte is one byte of the
    // record, and a string of 256 bytes or more has a head of three bytes
    // where the four-byte handle has one.
    let room = fixture.custody.governance.scope::<LeaseRecord>().bytes()
        - fixture.custody.encode(&record).unwrap().len();
    let LeaseState::Attached {
        scope: WorkloadScope::LinuxCgroup { handle, .. },
    } = &mut record.status.state
    else {
        panic!("expected Linux membership");
    };
    let mut bytes = handle.as_ref().to_vec();
    bytes.resize(bytes.len() + room - 2, 1);
    *handle = bytes.try_into().unwrap();
    record
}

#[test]
fn an_unwritable_suspension_remains_visible_on_every_read() {
    let fixture = fixture();
    let issued = fixture.issued();
    let record = full_attachment(&fixture, &issued);
    let observed = record.status.state.scope().unwrap().clone();
    let custody = &fixture.custody;
    custody
        .records
        .replace_file(
            &record_name(issued.lease),
            &custody.encode(&record).unwrap(),
        )
        .unwrap();
    assert!(matches!(
        custody.suspend_watch(
            issued.lease,
            Some(&observed),
            SuspensionReason::ScopeUnavailable
        ),
        Err(LeaseCustodyError::Output(EncodeError::TooLarge))
    ));
    let expected = LeaseState::Suspended {
        scope: Some(observed.clone()),
        reason: SuspensionReason::ScopeUnavailable,
    };
    assert_eq!(custody.list(&owner()).unwrap()[0].status.state, expected);
    assert_eq!(
        custody.recover(&owner(), issued.lease).unwrap().state,
        expected
    );
    assert_eq!(
        custody.retained(issued.lease).unwrap().record.status,
        record.status
    );
    assert_eq!(
        custody
            .membership_ended(issued.lease, &observed)
            .unwrap()
            .state,
        LeaseState::MembershipEnded
    );
    assert!(custody.decide().unwrap().unobserved.is_empty());
    assert_eq!(
        custody.list(&owner()).unwrap()[0].status.state,
        LeaseState::MembershipEnded
    );
}

#[test]
fn terminal_publication_retires_scope_evidence_even_when_suspension_cannot_fit() {
    let fixture = fixture();
    let issued = fixture.issued();
    let custody = &fixture.custody;
    let mut record = custody.retained(issued.lease).unwrap();
    record.advance(LeaseState::Attaching).unwrap();
    custody
        .retain(&mut custody.decide().unwrap(), &record, Write::Replace)
        .unwrap();
    let established = |handle: usize| Established {
        reference: issued.lease,
        session: issued.status.session_id,
        scope: WorkloadScope::LinuxCgroup {
            boot_id: fixture.boot,
            handle_type: 1,
            handle: vec![1; handle].try_into().unwrap(),
        },
    };
    // Evidence that fills its record exactly: a suspension holds the same
    // scope beside the lease's other fields, so it cannot fit. From 256
    // bytes on, each byte of the handle is one byte of the record.
    let room = custody.governance.scope::<LeaseRecord>().bytes()
        - custody.encode(&established(256)).unwrap().len();
    let evidence = established(256 + room);
    let observed = evidence.scope.clone();
    let name = scope_name(issued.lease);
    custody
        .records
        .create_file(&name, &custody.encode(&evidence).unwrap())
        .unwrap();
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    let custody = &fixture.custody;
    for _ in 0..2 {
        assert_eq!(
            custody
                .recover(&owner(), issued.lease)
                .unwrap()
                .state
                .scope(),
            Some(&observed)
        );
        assert_eq!(
            custody.retained(issued.lease).unwrap().record.status.state,
            LeaseState::Attaching
        );
        assert!(custody.records.exists(&name).unwrap());
    }
    assert_eq!(
        custody
            .membership_ended(issued.lease, &observed)
            .unwrap()
            .state,
        LeaseState::MembershipEnded
    );
    assert!(!custody.records.exists(&name).unwrap());
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn uncertain_scope_publication_stops_admission_and_reconciliation_until_reopen() {
    let fixture = fixture();
    let issued = fixture.issued();
    let custody = &fixture.custody;
    let error = CustodyError::PublishedNotDurable {
        path: fixture.records.join(scope_name(issued.lease)),
        source: std::io::Error::from_raw_os_error(5),
    };
    assert!(matches!(
        LeaseCustody::publication(&mut custody.decide().unwrap(), Err(error)),
        Err(LeaseCustodyError::Files(
            CustodyError::PublishedNotDurable { .. }
        ))
    ));
    assert!(matches!(
        custody.list(&owner()),
        Err(LeaseCustodyError::Indeterminate)
    ));
    assert!(matches!(
        custody.issue(&owner(), key()),
        Err(LeaseCustodyError::Indeterminate)
    ));
    assert!(matches!(
        custody.attach(
            &owner(),
            &attach_request(&issued),
            || panic!(),
            || -> Result<_, NativeRefusal> { panic!() }
        ),
        Err(LeaseCustodyError::Indeterminate)
    ));
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    assert_eq!(
        fixture.custody.recover(&owner(), issued.lease).unwrap(),
        issued.status
    );
}

#[test]
fn established_scope_survives_a_failed_publication() {
    let fixture = fixture();
    let issued = fixture.issued();
    let mut record = fixture.custody.retained(issued.lease).unwrap();
    record.advance(LeaseState::Attaching).unwrap();
    let observed = scope(fixture.boot);
    let mut attempts = 0;
    let (result, log) = capture_log(tracing::Level::WARN, || {
        LeaseCustody::record_established(&mut record, &observed, |record| {
            attempts += 1;
            if attempts == 1 {
                return Err(CustodyError::TemporaryNameExhausted {
                    path: fixture.records.clone(),
                }
                .into());
            }
            fixture.custody.retain(
                &mut fixture.custody.decide().unwrap(),
                record,
                Write::Replace,
            )
        })
    });
    result.unwrap();
    assert_eq!(attempts, 2);
    assert!(log.contains(&format!("{observed:?}")));
    assert_eq!(
        fixture
            .custody
            .recover(&owner(), issued.lease)
            .unwrap()
            .state
            .scope(),
        Some(&observed)
    );
}

#[test]
fn failed_attachment_writes_preserve_membership_without_repeating_establishment() {
    let fixture = fixture();
    let issued = fixture.issued();
    let request = attach_request(&issued);
    let path = fixture.records.join(record_name(issued.lease));
    let saved = fixture.records.join("consumed");
    let observed = scope(fixture.boot);
    let custody = &fixture.custody;
    let (result, log) = capture_log(tracing::Level::ERROR, || {
        custody.attach(&owner(), &request, allowed, || {
            std::fs::rename(&path, &saved).unwrap();
            std::fs::create_dir(&path).unwrap();
            Ok::<_, NativeRefusal>(observed.clone())
        })
    });
    assert!(matches!(result, Err(LeaseCustodyError::Files(_))));
    assert_eq!(log.matches("established scope not recorded").count(), 1);
    assert!(log.contains(&format!("{observed:?}")));
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(saved, path).unwrap();
    // No listing or recovery may flush in-memory evidence before restart.
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    let custody = &fixture.custody;
    assert_eq!(
        custody.retained(issued.lease).unwrap().record.status.state,
        LeaseState::Attaching
    );
    assert!(matches!(
        custody.attach(
            &owner(),
            &request,
            allowed,
            || -> Result<_, NativeRefusal> { panic!("native establishment repeated") }
        ),
        Err(LeaseCustodyError::NotPending)
    ));
    let suspended = LeaseState::Suspended {
        scope: Some(observed.clone()),
        reason: SuspensionReason::MembershipUnrecorded,
    };
    assert_eq!(custody.list(&owner()).unwrap()[0].status.state, suspended);
    assert!(custody.decide().unwrap().unobserved.is_empty());
    assert!(!fixture.records.join(scope_name(issued.lease)).exists());
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    assert_eq!(
        fixture
            .custody
            .recover(&owner(), issued.lease)
            .unwrap()
            .state,
        suspended
    );
    assert_eq!(
        fixture
            .custody
            .membership_ended(issued.lease, &observed)
            .unwrap()
            .state,
        LeaseState::MembershipEnded
    );
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn pending_scope_evidence_requires_recovery_even_after_the_deadline() {
    for malformed in [false, true] {
        for suspended in [false, true] {
            pending_scope_evidence(malformed, suspended);
        }
    }
}

fn pending_scope_evidence(malformed: bool, suspended: bool) {
    let fixture = fixture();
    let issued = fixture.issued();
    if suspended {
        fixture
            .custody
            .suspend_watch(issued.lease, None, SuspensionReason::RetriesExhausted)
            .unwrap();
        assert!(matches!(
            fixture.custody.attach(
                &owner(),
                &attach_request(&issued),
                || panic!(),
                || -> Result<_, NativeRefusal> { panic!() }
            ),
            Err(LeaseCustodyError::NotPending)
        ));
    }
    let before = fixture
        .custody
        .retained(issued.lease)
        .unwrap()
        .record
        .status;
    let name = scope_name(issued.lease);
    let mut bytes = fixture
        .custody
        .encode(&Established {
            reference: issued.lease,
            session: issued.status.session_id,
            scope: scope(fixture.boot),
        })
        .unwrap();
    if malformed {
        bytes.truncate(1);
    }
    let boot = fixture.boot;
    let healthy = fixture.issued();
    // An unreadable side record can appear after startup. Its presence
    // alone contradicts an unconsumed issuance.
    fixture.custody.records.create_file(&name, &bytes).unwrap();
    let fixture = if malformed {
        fixture
    } else {
        fixture.reopen(boot)
    };
    let custody = &fixture.custody;
    let watches = custody
        .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
        .unwrap();
    assert_eq!(watches.len(), 1);
    assert_eq!(watches[0].lease, healthy.lease);
    assert!(matches!(
        custody.suspend_watch(issued.lease, None, SuspensionReason::RetriesExhausted),
        Err(LeaseCustodyError::UnexpectedScope)
    ));
    let (result, log) = capture_log(tracing::Level::ERROR, || {
        custody.attach(
            &owner(),
            &attach_request(&issued),
            || panic!("authorized contradictory evidence"),
            || -> Result<_, NativeRefusal> { panic!("repeated establishment") },
        )
    });
    let error = result.unwrap_err();
    assert!(matches!(error, LeaseCustodyError::UnexpectedScope));
    assert_eq!(lease_error(&error).code, HelperErrorCode::RecoveryRequired);
    assert_eq!(log.matches("unexpected scope evidence").count(), 1);
    fixture
        .clock
        .advance(LEASE_ATTACH_DEADLINE + Duration::from_secs(1));
    drop(issued.hold);
    every_mutation_refuses_unexpected_scope(custody, issued.lease, &before);
    assert_eq!(
        custody.retained(issued.lease).unwrap().record.status,
        before
    );
    assert_eq!(
        custody
            .records
            .read_file(
                &name,
                custody.governance.scope::<LeaseRecord>().file_bytes()
            )
            .unwrap()
            .unwrap(),
        bytes
    );
}

#[track_caller]
fn every_mutation_refuses_unexpected_scope(
    custody: &LeaseCustody,
    lease: LeaseReference,
    before: &SessionStatus,
) {
    #[track_caller]
    fn refused<T>(result: &Result<T, LeaseCustodyError>) {
        assert!(matches!(result, Err(LeaseCustodyError::UnexpectedScope)));
    }
    refused(&custody.recover(&owner(), lease));
    refused(&custody.list(&owner()));
    let released = SessionStatus {
        state: LeaseState::Released,
        ..before.clone()
    };
    refused(&custody.transition(&owner(), lease, before, released));
    refused(&custody.hold_ended(lease));
}

#[test]
fn primary_and_side_records_retain_independent_membership_after_admission() {
    fn address(scope: &WorkloadScope) -> *const u8 {
        let WorkloadScope::LinuxCgroup { handle, .. } = scope else {
            panic!("expected cgroup");
        };
        handle.as_ref().as_ptr()
    }

    let fixture = fixture();
    let issued = fixture.issued();
    let mut issuance = fixture.custody.retained(issued.lease).unwrap();
    let evidence = Established {
        reference: issued.lease,
        session: issued.status.session_id,
        scope: scope(fixture.boot),
    };
    let admit = |issuance: &RetainedLease| {
        WorkloadScope::try_from(&ScopeWire {
            issuance,
            evidence: &evidence,
        })
    };
    assert!(matches!(
        admit(&issuance),
        Err(LeaseCustodyError::ReferenceMismatch)
    ));
    issuance.advance(LeaseState::Attaching).unwrap();
    let membership = admit(&issuance).unwrap();
    assert_ne!(address(&membership), address(&evidence.scope));
    drop(evidence);
    issuance
        .advance(LeaseState::Attached { scope: membership })
        .unwrap();
    let bytes = fixture.custody.encode(&issuance.record).unwrap();
    // The stored record is lent; what is changed below is a copy retained
    // from it.
    let mut wire = fixture
        .custody
        .governance
        .scope::<LeaseRecord>()
        .decode(&bytes, |stored: &LeaseWire| RetainedLease::try_from(stored))
        .unwrap()
        .unwrap()
        .record;
    wire.status.lease_id = LeaseId::from(key());
    assert!(matches!(
        RetainedLease::retain(&wire, |_| panic!("retained substituted lease")),
        Err(LeaseCustodyError::ReferenceMismatch)
    ));
    wire.status.lease_id = issued.lease.lease_id;
    wire.status.boot_id = BootId::new(Uuid::now_v7()).unwrap();
    assert!(matches!(
        RetainedLease::retain(&wire, |_| panic!("retained substituted boot")),
        Err(LeaseCustodyError::BootMismatch(_))
    ));
    wire.status.boot_id = fixture.boot;
    assert!(matches!(
        RetainedLease::retain(&wire, |_| Err(Vec::<u8>::new()
            .try_reserve(usize::MAX)
            .unwrap_err())),
        Err(LeaseCustodyError::Storage(_))
    ));
    assert_eq!(fixture.custody.encode(&wire).unwrap(), bytes);
    let retained = RetainedLease::try_from(&wire).unwrap();
    assert_ne!(
        address(retained.record.status.state.scope().unwrap()),
        address(wire.status.state.scope().unwrap())
    );
    drop(wire);
    assert_eq!(fixture.custody.encode(&retained.record).unwrap(), bytes);
    assert_eq!(
        retained.record.status.state.scope(),
        Some(&scope(fixture.boot))
    );
}

#[test]
fn scope_evidence_requires_the_consumed_issuance_session_and_boot() {
    let fixture = fixture();
    let issued = fixture.issued();
    let custody = &fixture.custody;
    let name = scope_name(issued.lease);
    let mut retained = custody.retained(issued.lease).unwrap();
    retained.advance(LeaseState::Attaching).unwrap();
    custody
        .retain(&mut custody.decide().unwrap(), &retained, Write::Replace)
        .unwrap();
    // A map cut short of its entries, and `{1: h'..', 1: "private"}`: a
    // session stated twice.
    let twice = [&[0xa2, 0x01, 0x50][..], &[1; 16], b"\x01\x67private"].concat();
    for input in [&[0xa3][..], &twice] {
        use std::error::Error as _;
        custody.records.replace_file(&name, input).unwrap();
        let (result, log) = capture_log(tracing::Level::ERROR, || {
            custody.recover(&owner(), issued.lease)
        });
        let error = result.unwrap_err();
        let private = error.source().unwrap();
        assert!(private.is::<PrivateCause>());
        assert!(private.source().is_none());
        assert_eq!(log.matches("lease record decoding failed").count(), 1);
        // The log states the refusal's class and nothing of the record.
        let class = PrivateCause::decode_class(&error).unwrap();
        assert!(log.contains(&format!("class={class:?}")));
        assert!(!format!("{error:?} {error} {log} {:?}", lease_error(&error)).contains("private"));
    }
    let mut evidence = Established {
        reference: fixture.issued().lease,
        session: issued.status.session_id,
        scope: scope(fixture.boot),
    };
    let recover = |value: &Established| {
        custody
            .records
            .replace_file(&name, &custody.encode(value).unwrap())
            .unwrap();
        custody.recover(&owner(), issued.lease)
    };
    assert!(matches!(
        recover(&evidence),
        Err(LeaseCustodyError::ReferenceMismatch)
    ));
    evidence.reference = issued.lease;
    evidence.session = SessionId::from_random_bytes([9; 16]);
    assert!(matches!(
        recover(&evidence),
        Err(LeaseCustodyError::ReferenceMismatch)
    ));
    evidence.session = issued.status.session_id;
    evidence.scope = scope(BootId::new(Uuid::now_v7()).unwrap());
    assert!(matches!(
        recover(&evidence),
        Err(LeaseCustodyError::BootMismatch(_))
    ));
    assert_eq!(
        custody.retained(issued.lease).unwrap().record.status,
        retained.record.status
    );
    assert!(custody.records.exists(&name).unwrap());
}

#[test]
fn obstruction_of_both_names_keeps_the_scope_until_reconciliation() {
    let fixture = fixture();
    let issued = fixture.issued();
    let custody = &fixture.custody;
    let path = fixture.records.join(record_name(issued.lease));
    let evidence = fixture.records.join(scope_name(issued.lease));
    let saved = fixture.records.join("consumed");
    let observed = scope(fixture.boot);
    let result = custody.attach(&owner(), &attach_request(&issued), allowed, || {
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::create_dir(&evidence).unwrap();
        Ok::<_, NativeRefusal>(observed.clone())
    });
    assert!(matches!(result, Err(LeaseCustodyError::Files(_))));
    std::fs::remove_dir(evidence).unwrap();
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(saved, path).unwrap();
    assert_eq!(
        custody
            .recover(&owner(), issued.lease)
            .unwrap()
            .state
            .scope(),
        Some(&observed)
    );
    assert!(custody.decide().unwrap().unobserved.is_empty());
}

#[test]
fn unreadable_hold_logs_the_kernel_error_and_preserves_custody() {
    let fixture = fixture();
    let issued = fixture.issued();
    // Reading the write-only end produces EBADF, never EOF.
    let watch = Watch::hold(issued.lease, issued.hold);
    let (decision, line) = capture_log(tracing::Level::WARN, || {
        keeper::observe(&fixture.custody, &watch, 0)
    });
    assert_eq!(
        decision,
        keeper::Observation::Retry {
            attempt: 1,
            deadline: fixture.clock.monotonic_now() + Duration::from_millis(500),
        }
    );
    assert_eq!(line.matches("lease watch unreadable").count(), 1);
    assert_eq!(line.matches("errno=9").count(), 1);
    assert_eq!(
        fixture
            .custody
            .retained(issued.lease)
            .unwrap()
            .record
            .status,
        issued.status
    );
    assert_eq!(fixture.holds_present(), 1);
}

#[test]
fn exhausted_hold_is_listed_as_suspended_after_reopen() {
    let fixture = fixture();
    let issued = fixture.issued();
    let watch = Watch::hold(issued.lease, issued.hold);
    for attempt in 0..7 {
        let keeper::Observation::Retry { deadline, .. } =
            keeper::observe(&fixture.custody, &watch, attempt)
        else {
            panic!("watch stopped before exhaustion");
        };
        fixture
            .clock
            .advance(deadline - fixture.clock.monotonic_now());
    }
    assert_eq!(
        keeper::observe(&fixture.custody, &watch, 7),
        keeper::Observation::Suspended(SuspensionReason::RetriesExhausted)
    );
    let expected = LeaseState::FifoSuspended {
        reason: SuspensionReason::RetriesExhausted,
    };
    assert_eq!(
        fixture.custody.list(&owner()).unwrap()[0].status.state,
        expected
    );
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    assert_eq!(
        fixture.custody.list(&owner()).unwrap()[0].status.state,
        expected
    );
    assert_eq!(fixture.holds_present(), 1);
    let watches = fixture
        .custody
        .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
        .unwrap();
    assert_eq!(watches.len(), 1);
    assert_eq!(watches[0].lease, issued.lease);
    drop(watch);
    assert_eq!(
        keeper::observe(&fixture.custody, &watches[0], 0),
        keeper::Observation::Finished
    );
    assert_eq!(
        fixture.custody.list(&owner()).unwrap()[0].status.state,
        LeaseState::Released
    );
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn failed_scope_reopen_retains_the_exact_membership_in_listing() {
    let fixture = fixture();
    let issued = fixture.issued();
    let observed = scope(fixture.boot);
    fixture
        .custody
        .attach(&owner(), &attach_request(&issued), allowed, || {
            Ok::<_, NativeRefusal>(observed.clone())
        })
        .unwrap();
    let watches = fixture
        .custody
        .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
        .unwrap();
    assert!(watches.is_empty());
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    assert_eq!(
        fixture.custody.list(&owner()).unwrap()[0].status.state,
        LeaseState::Suspended {
            scope: Some(observed.clone()),
            reason: SuspensionReason::ScopeUnavailable,
        }
    );
    assert_eq!(
        fixture
            .custody
            .membership_ended(issued.lease, &observed)
            .unwrap()
            .state,
        LeaseState::MembershipEnded
    );
}

#[test]
fn attachment_errno_is_logged_once_and_stays_local() {
    use std::error::Error;
    let fixture = fixture();
    let lease = fixture.issued();
    let (error, line) = capture_log(tracing::Level::WARN, || {
        fixture
            .custody
            .attach(&owner(), &attach_request(&lease), allowed, || {
                Err(std::io::Error::from_raw_os_error(13))
            })
            .unwrap_err()
    });
    assert_eq!(line.matches("native attachment failed").count(), 1);
    assert_eq!(line.matches("errno=13").count(), 1);
    assert!(error.source().unwrap().is::<PrivateCause>());
    assert_eq!(PrivateCause::errno(&error), Some(13));
    // The answer is its code, and the record has no field for more.
    let sesame_storage_protocol::v1::HelperError { code } = lease_error(&error);
    assert_eq!(code, HelperErrorCode::IoError);
    let stored = std::fs::read(fixture.records.join(record_name(lease.lease))).unwrap();
    let record = String::from_utf8_lossy(&stored);
    assert!(!record.contains("errno"));
    assert!(!record.contains("os error 13"));
    assert!(!record.contains("Permission denied"));
}

#[test]
fn restart_finishes_unlink_after_a_durable_terminal_record() {
    let fixture = fixture();
    let issued = fixture.issued();
    let mut record = fixture.custody.retained(issued.lease).unwrap().record;
    record.status.state = LeaseState::Released;
    let stale = scope_name(issued.lease);
    let evidence = Established {
        reference: issued.lease,
        session: issued.status.session_id,
        scope: scope(fixture.boot),
    };
    fixture
        .custody
        .records
        .create_file(&stale, &fixture.custody.encode(&evidence).unwrap())
        .unwrap();
    fixture
        .custody
        .records
        .replace_file(
            &record_name(issued.lease),
            &fixture.custody.encode(&record).unwrap(),
        )
        .unwrap();
    assert_eq!(fixture.holds_present(), 1);
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    assert!(
        fixture
            .custody
            .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
            .unwrap()
            .is_empty()
    );
    assert_eq!(fixture.holds_present(), 0);
    assert!(!fixture.custody.records.exists(&stale).unwrap());
    assert_eq!(
        fixture.custody.recover(&owner(), issued.lease).unwrap(),
        record.status
    );
}

#[test]
fn an_empty_scope_ends_an_attached_lease_and_nothing_else() {
    let fixture = fixture();
    let pending = fixture.issued();
    let observed = scope(fixture.boot);
    let status = fixture
        .custody
        .membership_ended(pending.lease, &observed)
        .unwrap();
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
    let status = fixture
        .custody
        .membership_ended(attached.lease, &observed)
        .unwrap();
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
fn expiry_during_authorization_never_consumes_or_establishes() {
    let fixture = fixture();
    let issued = fixture.issued();
    let result = fixture.custody.attach(
        &owner(),
        &attach_request(&issued),
        || {
            fixture
                .clock
                .advance(LEASE_ATTACH_DEADLINE + Duration::from_nanos(1));
            Ok(())
        },
        || -> Result<WorkloadScope, NativeRefusal> { panic!("expired authorization") },
    );
    assert!(matches!(result, Err(LeaseCustodyError::Expired)));
    let retained = fixture.custody.retained(issued.lease).unwrap();
    assert_eq!(retained.record.status.state, LeaseState::Expired);
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn consumed_pending_lease_survives_holder_loss_expiry_and_keeper_restart() {
    for keeper_first in [true, false] {
        let fixture = fixture();
        let issued = fixture.issued();
        let lease = issued.lease;
        let mut record = fixture.custody.retained(lease).unwrap().record;
        record.status.state = LeaseState::Attaching;
        fixture
            .custody
            .records
            .replace_file(
                &record_name(lease),
                &fixture.custody.encode(&record).unwrap(),
            )
            .unwrap();
        drop(issued);
        fixture
            .clock
            .advance(LEASE_ATTACH_DEADLINE + Duration::from_secs(1));
        let boot = fixture.boot;
        let fixture = fixture.reopen(boot);
        if keeper_first {
            assert!(
                fixture
                    .custody
                    .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs()))
                    .unwrap()
                    .is_empty()
            );
        } else {
            fixture.custody.hold_ended(lease).unwrap();
        }
        let state = fixture.custody.retained(lease).unwrap().record.status.state;
        assert!(matches!(state, LeaseState::Suspended { scope: None, .. }));
        assert_eq!(
            fixture
                .custody
                .membership_ended(lease, &scope(boot))
                .unwrap()
                .state,
            state
        );
        assert_eq!(
            fixture.custody.list(&owner()).unwrap()[0].status.state,
            state
        );
        let fixture = fixture.reopen(boot);
        assert_eq!(
            fixture.custody.recover(&owner(), lease).unwrap().state,
            state
        );
        assert_eq!(fixture.holds_present(), 1);
    }
}

#[test]
fn listing_and_keeper_refuse_records_under_a_substituted_filename() {
    let fixture = fixture();
    let issued = fixture.issued();
    let path = fixture.records.join(record_name(issued.lease));
    std::fs::rename(
        path,
        fixture
            .records
            .join(format!("lease.other.1{RECORD_SUFFIX}")),
    )
    .unwrap();
    assert!(matches!(
        fixture.custody.list(&owner()),
        Err(LeaseCustodyError::ReferenceMismatch)
    ));
    assert!(matches!(
        fixture
            .custody
            .watches(std::os::fd::AsFd::as_fd(&fixture.cgroupfs())),
        Err(LeaseCustodyError::ReferenceMismatch)
    ));
    assert_eq!(fixture.holds_present(), 1);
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
fn native_failure_detail_never_enters_custody_listing_or_errors() {
    let fixture = fixture();
    let lease = fixture.issued();
    let result = fixture
        .custody
        .attach(&owner(), &attach_request(&lease), allowed, || {
            Err(std::io::Error::other("private native detail".repeat(1024)))
        });
    let error = result.unwrap_err();
    assert!(matches!(error, LeaseCustodyError::Membership(_)));
    assert_eq!(
        sesame_types::v1::Diagnostic(&error).to_string(),
        "native membership was not established"
    );
    assert!(!format!("{error:?} {error}").contains("private"));
    let sesame_storage_protocol::v1::HelperError { code } = lease_error(&error);
    assert_eq!(code, HelperErrorCode::IoError);
    let boot = fixture.boot;
    let fixture = fixture.reopen(boot);
    let status = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(
        status.state,
        LeaseState::Suspended {
            scope: None,
            reason: SuspensionReason::MembershipUnknown
        }
    );
    assert_eq!(fixture.custody.list(&owner()).unwrap()[0].status, status);
    assert_eq!(fixture.holds_present(), 1);
}

#[test]
fn unresolved_membership_cannot_end_through_a_status_update() {
    let fixture = fixture();
    let issued = fixture.issued();
    assert!(matches!(
        fixture
            .custody
            .attach(&owner(), &attach_request(&issued), allowed, || {
                Err::<WorkloadScope, _>(NativeRefusal)
            }),
        Err(LeaseCustodyError::Membership(_))
    ));
    let expected = fixture.custody.recover(&owner(), issued.lease).unwrap();
    for state in [LeaseState::MembershipEnded, LeaseState::InvalidatedByBoot] {
        let next = SessionStatus {
            state,
            ..expected.clone()
        };
        assert!(matches!(
            fixture
                .custody
                .transition(&owner(), issued.lease, &expected, next),
            Err(LeaseCustodyError::TransitionConflict)
        ));
        assert_eq!(
            fixture
                .custody
                .retained(issued.lease)
                .unwrap()
                .record
                .status,
            expected
        );
        assert_eq!(fixture.holds_present(), 1);
    }
}

#[test]
fn membership_observation_after_reboot_invalidates_the_old_lease() {
    let fixture = fixture();
    let issued = fixture.issued();
    fixture
        .custody
        .attach(&owner(), &attach_request(&issued), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap();
    let observed = scope(fixture.boot);
    let fixture = fixture.reopen(BootId::new(Uuid::now_v7()).unwrap());
    let status = fixture
        .custody
        .membership_ended(issued.lease, &observed)
        .unwrap();
    assert_eq!(status.state, LeaseState::InvalidatedByBoot);
    assert_eq!(fixture.holds_present(), 0);
}

#[test]
fn suspension_cannot_substitute_a_different_membership() {
    let fixture = fixture();
    let issued = fixture.issued();
    let attached = fixture
        .custody
        .attach(&owner(), &attach_request(&issued), allowed, || {
            Ok::<_, NativeRefusal>(scope(fixture.boot))
        })
        .unwrap()
        .status;
    let mut other = scope(fixture.boot);
    let WorkloadScope::LinuxCgroup { handle, .. } = &mut other else {
        panic!("expected Linux scope");
    };
    *handle = vec![1, 2, 3, 4, 5].try_into().unwrap();
    for stale in [None, Some(&other)] {
        fixture
            .custody
            .suspend_watch(issued.lease, stale, SuspensionReason::RetriesExhausted)
            .unwrap();
    }
    assert_eq!(
        fixture
            .custody
            .membership_ended(issued.lease, &other)
            .unwrap(),
        attached
    );
    assert_eq!(fixture.holds_present(), 1);
    let suspended = |scope| SessionStatus {
        state: LeaseState::Suspended {
            scope: Some(scope),
            reason: SuspensionReason::RetriesExhausted,
        },
        ..attached.clone()
    };
    assert!(matches!(
        fixture
            .custody
            .transition(&owner(), issued.lease, &attached, suspended(other)),
        Err(LeaseCustodyError::TransitionConflict)
    ));
    fixture
        .custody
        .transition(
            &owner(),
            issued.lease,
            &attached,
            suspended(scope(fixture.boot)),
        )
        .unwrap();
    assert_eq!(
        fixture
            .custody
            .membership_ended(issued.lease, &scope(fixture.boot))
            .unwrap()
            .state,
        LeaseState::MembershipEnded
    );
    assert_eq!(fixture.holds_present(), 0);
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
    assert_eq!(
        listed[0].issued_at,
        WallTime::try_from(fixture.clock.wall_now()).unwrap()
    );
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
    let Watched::Hold { reader, .. } = &watches[0].watched else {
        panic!("a pending lease is watched by its hold");
    };
    assert_eq!(held(reader).unwrap(), Hold::Closed);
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
fn retained_record_bound_includes_the_complete_native_handle() {
    let fixture = fixture();
    let issued = fixture.issued();
    let mut record = full_attachment(&fixture, &issued);
    let scope = fixture.custody.governance.scope::<LeaseRecord>();
    let bytes = fixture.custody.encode(&record).unwrap();
    assert_eq!(bytes.len(), scope.bytes());
    let retain = |stored: &LeaseWire| RetainedLease::try_from(stored);
    let retained = scope.decode(&bytes, retain).unwrap().unwrap();
    // A record one byte over what its scope admits is not read.
    assert!(matches!(
        scope
            .within_transport(bytes.len() - 1)
            .decode(&bytes, |_: &LeaseWire| panic!(
                "an oversized record was lent"
            )),
        Err::<(), _>(exact::DecodeError::Malformed)
    ));
    assert_eq!(retained.record.status, record.status);
    let LeaseState::Attached {
        scope: WorkloadScope::LinuxCgroup { handle, .. },
    } = &mut record.status.state
    else {
        panic!("expected Linux membership");
    };
    // One byte more of handle is one byte past the bound.
    let mut oversized = handle.as_ref().to_vec();
    oversized.push(1);
    *handle = oversized.try_into().unwrap();
    assert!(matches!(
        fixture.custody.encode(&record),
        Err(LeaseCustodyError::Output(EncodeError::TooLarge))
    ));
}

#[test]
fn a_record_over_the_bound_is_refused_and_writes_nothing() {
    let fixture = fixture();
    let lease = fixture.issued();
    let record = full_attachment(&fixture, &lease);
    let bytes = fixture.custody.encode(&record).unwrap();
    let name = record_name(lease.lease);
    fixture.custody.records.replace_file(&name, &bytes).unwrap();
    let expected = record.status;
    let mut next = expected.clone();
    next.state = LeaseState::Suspended {
        scope: expected.state.scope().cloned(),
        reason: SuspensionReason::DeadlineOverflow,
    };
    assert!(matches!(
        fixture
            .custody
            .transition(&owner(), lease.lease, &expected, next),
        Err(LeaseCustodyError::Output(EncodeError::TooLarge))
    ));
    assert_eq!(std::fs::read(fixture.records.join(name)).unwrap(), bytes);
    let unchanged = fixture.custody.recover(&owner(), lease.lease).unwrap();
    assert_eq!(
        unchanged, expected,
        "custody still decides after the refusal"
    );
}

#[test]
fn keeper_shutdown_continues_past_an_unreadable_record() {
    let fixture = fixture();
    let broken = fixture.issued();
    let other = fixture.issued();
    fixture
        .custody
        .records
        .replace_file(&record_name(broken.lease), b"{")
        .unwrap();
    let (failure, log) = capture_log(tracing::Level::ERROR, || {
        fixture
            .custody
            .stop_keeper(&mut fixture.custody.decide().unwrap())
    });
    assert!(matches!(failure, LeaseCustodyError::KeeperStopped));
    assert_eq!(log.matches("lease record decoding failed").count(), 1);
    assert!(matches!(
        fixture.custody.issue(&owner(), key()),
        Err(LeaseCustodyError::KeeperStopped)
    ));
    assert_eq!(
        fixture
            .custody
            .retained(other.lease)
            .unwrap()
            .record
            .status
            .state,
        LeaseState::FifoSuspended {
            reason: SuspensionReason::KeeperStopped
        }
    );
    fixture
        .clock
        .advance(LEASE_ATTACH_DEADLINE + Duration::from_nanos(1));
    assert_eq!(
        fixture
            .custody
            .recover(&owner(), other.lease)
            .unwrap()
            .state,
        LeaseState::Expired
    );
}

#[test]
fn a_second_writer_is_refused() {
    let fixture = fixture();
    let second = open(
        &fixture.records,
        &fixture.holds,
        fixture.policy,
        fixture.boot,
        &fixture.clock,
        &fixture.entropy,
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
            LeaseCustodyError::KeeperStopped,
            HelperErrorCode::RecoveryRequired,
        ),
        (
            LeaseCustodyError::Membership(MembershipFailure(PrivateCause::new(NativeRefusal))),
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
