//! The handlers driven as the daemon drives them: through a `Context`
//! whose session is with a hub, whose policy is a watched configuration,
//! and whose record of transitions is in custody.

use std::sync::Arc;
use std::time::Duration;

use sesame_auth::v1::VaultMetadata;
use sesame_bus::v1::dialler::{Attempts, Dialler};
use sesame_bus::v1::hub::{Hub, Inboxes};
use sesame_daemon::v1::ConfigWatch;
use sesame_layout::v1::{Layout, VaultFile};
use sesame_types::v1::exact::Held;
use sesame_types::v1::{
    AuthCombineMode, AuthFactorId, Daemon, DaemonId, EnrollmentFailure, Event, FactorFailure,
    FactorOutcome, NoiseCipher, NoiseHash, Principal, ProfileAvailability, ProfileId, Reply,
    SecretChange, SecretDenialReason, SecretKeys, SecretRead, SensitiveBytes, TransitionFailure,
    TransitionId, TransitionIntent, TransitionOutcome, TransitionStatus, UnlockRejectedReason,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::dispatch::{Context, Requester};
use super::persistence::{self, OperationCustody};
use super::rate_limit::SecretRateLimiter;
use super::test_support::{master_key, profile, transition_deadline};
use super::unlock::regulation::{self, MAX_FAILURES};
use super::unlock::test_support::{publish, two_factor};
use super::unlock::{self, Regulator};
use super::vault::{MasterKey, VaultState};
use super::{crud, lifecycle};
use sesame_crypto::v1::SecureBytes;

/// The configuration of the tests: profile `work`, whose access map
/// gives the user one key and names no other principal.
const CONFIG: &str = "[profiles.work.secrets.access]\nuser = [\"api-key\"]\n";

/// A secrets daemon's state under an isolated layout, in session with a
/// hub that records what it is told.
struct Harness {
    _root: sesame_platform_unix::v1::test_seams::CustodyRoot,
    hub: Arc<Hub>,
    client: Dialler,
    watch: ConfigWatch,
    told: mpsc::UnboundedReceiver<Held<Event>>,
    vault_state: VaultState,
    rate_limiter: SecretRateLimiter,
    regulator: Regulator,
    operations: OperationCustody,
    namespace: Uuid,
}

impl Harness {
    /// A daemon started after `sesame init`.
    async fn new() -> Self {
        Self::over(|layout| {
            std::fs::write(layout.config_file().unwrap(), CONFIG).unwrap();
            sesame_config::v1::write_installation(layout, &installation(7)).unwrap();
        })
        .await
    }

    /// A daemon started over what `write` leaves in the layout.
    async fn over(write: impl FnOnce(&Layout)) -> Self {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();
        write(&layout);
        let hub = Arc::new(
            Hub::open(
                &Arc::new(sesame_types::v1::exact::driver::Governance::start()),
                &layout,
                &Principal::ADMITTED,
                NoiseCipher::default(),
                NoiseHash::default(),
                Inboxes::default(),
            )
            .await
            .unwrap(),
        );
        tokio::spawn({
            let hub = Arc::clone(&hub);
            async move { hub.run().await }
        });
        let (events, told) = mpsc::unbounded_channel();
        tokio::spawn({
            let hub = Arc::clone(&hub);
            async move {
                while let Some(told) = hub.told().await {
                    if events.send(told.event).is_err() {
                        break;
                    }
                }
            }
        });
        let vault_state = crate::v1::test_support::empty_vault_state(root.path());
        let client = Dialler::join(
            &vault_state.owner,
            &layout,
            Principal::Daemon(Daemon::Secrets),
            Attempts::ONCE,
        )
        .await
        .unwrap();
        let config = sesame_config::v1::load_config(&layout).unwrap();
        let mut watch = sesame_daemon::v1::watch_config(&layout, config).unwrap();
        watch.candidate().unwrap().applied(&client).await;
        let (operations, table) = persistence::open(&vault_state.owner, &layout).unwrap();
        let regulator = Regulator::open(
            Arc::clone(&vault_state.owner),
            table,
            regulation::now().unwrap(),
        )
        .unwrap();
        Self {
            operations,
            regulator,
            vault_state,
            _root: root,
            hub,
            client,
            watch,
            told,
            rate_limiter: SecretRateLimiter::new(),
            namespace: installation(7).namespace,
        }
    }

    fn ctx(&mut self) -> Context<'_> {
        Context {
            client: &self.client,
            vault_state: &mut self.vault_state,
            rate_limiter: &mut self.rate_limiter,
            regulator: &mut self.regulator,
            config: self.watch.application(),
            operations: &mut self.operations,
        }
    }

    /// Enroll profile `work` with a password and an SSH agent key under
    /// `policy`.
    fn enroll(&self, policy: AuthCombineMode) -> VaultMetadata {
        let metadata = two_factor(policy);
        publish(&self.vault_state.layout, &profile("work"), &metadata);
        metadata
    }

    /// Create enrolled `work`'s vault database under the key `[byte; 32]`
    /// and its enrollment's derivation, with the secret `api-key`, and
    /// leave it locked.
    async fn create_vault(&mut self, byte: u8) {
        let work = profile("work");
        let hkdf = VaultMetadata::load(
            &self.vault_state.owner.scope(),
            &self.vault_state.layout,
            &work,
            std::future::pending(),
        )
        .await
        .unwrap()
        .algorithms
        .hkdf;
        self.vault_state.master_keys.insert(
            work.clone(),
            MasterKey {
                key: SecureBytes::try_new(vec![byte; 32]).unwrap(),
                hkdf,
            },
        );
        self.vault_state.activate_profile(&work);
        self.vault_state
            .vault_for(&work)
            .await
            .unwrap()
            .set("api-key", b"value")
            .await
            .unwrap();
        self.vault_state.lock(Some(&work)).await.unwrap();
    }

    async fn submit(&mut self, requester: &Requester, factor: AuthFactorId, byte: u8) -> Reply {
        self.submit_with(requester, factor, byte, regulation::now)
            .await
    }

    async fn submit_with(
        &mut self,
        requester: &Requester,
        factor: AuthFactorId,
        byte: u8,
        clock: fn() -> anyhow::Result<regulation::Moment>,
    ) -> Reply {
        let key = SensitiveBytes::try_from_slice(&[byte; 32]).unwrap();
        let mut ctx = self.ctx();
        unlock::handle_factor_submit(
            requester,
            &mut ctx,
            factor,
            &key,
            &profile("work"),
            &sesame_types::v1::FactorMetadata::default(),
            clock,
        )
        .await
        .unwrap()
    }

    async fn transition(
        &mut self,
        requester: &Requester,
        intent: &TransitionIntent,
        asked: lifecycle::Asked,
    ) -> Result<TransitionStatus, TransitionFailure> {
        use sesame_types::v1::TransitionResult;
        let mut ctx = self.ctx();
        let reply =
            lifecycle::handle(requester, &mut ctx, intent, asked, transition_deadline()).await;
        assert!(
            matches!(&reply, Reply::ProfileTransition { operation_id, .. } if *operation_id == intent.operation_id)
        );
        match intent.status_in(&reply) {
            TransitionResult::Reported(status) => Ok(status.clone()),
            TransitionResult::Refused(failure) => Err(failure),
            TransitionResult::Uncertain(reason) => {
                panic!("unexpected executor uncertainty: {reason}")
            }
        }
    }

    fn intent(&self, name: &str, desired: ProfileAvailability) -> TransitionIntent {
        TransitionIntent {
            operation_id: TransitionId::generate(),
            target: ProfileId::of_profile(&self.namespace, name),
            profile: profile(name),
            requested_by: DaemonId::new(),
            desired,
            compensates: None,
        }
    }

    /// The outcomes of the audit events the hub was told for `action`,
    /// in order, once the session has carried them.
    async fn audited(&mut self, action: &str) -> Vec<&'static str> {
        // An event told is acknowledged by the hub before `publish`
        // returns; its application's reader is another task.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut outcomes = Vec::new();
        while let Ok(event) = self.told.try_recv() {
            if let Event::SecretOperationAudit {
                action: told,
                outcome,
                ..
            } = &*event
                && told.label() == action
            {
                outcomes.push(outcome.label());
            }
        }
        outcomes
    }

    async fn assert_gate_audit(&mut self, expected_action: &str, expected_outcome: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let event = self.told.recv().await.expect("hub stopped before audit");
                if let Event::SecretOperationAudit {
                    action,
                    key,
                    outcome,
                    ..
                } = &*event
                {
                    assert_eq!(action.label(), expected_action);
                    assert_eq!(outcome.label(), expected_outcome);
                    assert_eq!(key, &None);
                    assert!(!format!("{event:?}").contains("private-marker"));
                    break;
                }
            }
        })
        .await
        .expect("missing gate audit");
    }

    async fn end(mut self) {
        self.vault_state.shutdown().await.unwrap();
        self.operations.shutdown().await.unwrap();
        self.client.leave().await;
        self.hub.stop();
    }
}

/// The installation whose id is `id`.
fn installation(id: u128) -> sesame_config::v1::InstallationConfig {
    sesame_config::v1::InstallationConfig::new(Uuid::from_u128(id), None, None)
}

fn requester(principal: impl Into<Principal>) -> Requester {
    Requester {
        id: DaemonId::new(),
        principal: principal.into(),
    }
}

fn user() -> Requester {
    requester(Principal::User)
}

fn hub() -> Requester {
    requester(Daemon::Profile)
}

/// Whether an accepted factor unlocked the vault, and the factors still named.
fn accepted(reply: &Reply) -> Option<(bool, Vec<AuthFactorId>)> {
    match reply {
        Reply::Factor {
            outcome: FactorOutcome::Unlocked,
            ..
        } => Some((true, vec![])),
        Reply::Factor {
            outcome: FactorOutcome::MoreRequired { factors, .. },
            ..
        } => Some((false, factors.clone())),
        _ => None,
    }
}

fn rejection(reply: &Reply) -> Option<FactorFailure> {
    match reply {
        Reply::Factor {
            outcome: FactorOutcome::Rejected(error),
            ..
        } => Some(*error),
        _ => None,
    }
}

#[tokio::test]
async fn one_factor_unlocks_an_any_vault_and_a_second_is_told_it_is_unlocked() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    daemon.create_vault(0x31).await;
    let reply = daemon.submit(&user(), AuthFactorId::SshAgent, 0x31).await;
    assert_eq!(accepted(&reply), Some((true, vec![])));
    let work = profile("work");
    assert!(daemon.vault_state.master_keys.contains_key(&work));
    // The store the verification opened is the vault's: not opened twice.
    assert!(daemon.vault_state.vaults.contains_key(&work));
    assert!(daemon.vault_state.active_profiles.is_empty());
    assert!(matches!(
        daemon.submit(&user(), AuthFactorId::Password, 0x31).await,
        Reply::UnlockRejected {
            reason: UnlockRejectedReason::AlreadyUnlocked,
            profile: Some(rejected),
        } if rejected == work
    ));
    assert_eq!(daemon.audited("factor-unlock").await, ["success"]);
    daemon.end().await;
}

#[tokio::test]
async fn a_key_that_does_not_open_the_vault_unlocks_nothing_and_repeated_ones_refuse_their_requester()
 {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    daemon.create_vault(0x31).await;
    let launcher = requester(Daemon::Launcher);
    for _ in 0..MAX_FAILURES {
        let reply = daemon.submit(&launcher, AuthFactorId::Password, 0x32).await;
        assert_eq!(rejection(&reply), Some(FactorFailure::KeyRejected));
        assert_eq!(daemon.vault_state.holdings().next(), None);
    }
    // Refused now, the right key included.
    let reply = daemon.submit(&launcher, AuthFactorId::Password, 0x31).await;
    assert!(matches!(
        rejection(&reply),
        Some(FactorFailure::Regulated { .. })
    ));
    assert_eq!(daemon.vault_state.holdings().next(), None);
    // Another requester is not.
    let reply = daemon.submit(&user(), AuthFactorId::Password, 0x31).await;
    assert_eq!(accepted(&reply), Some((true, vec![])));
    let audited = daemon.audited("factor-submit").await;
    assert_eq!(
        audited,
        [
            vec!["factor-verification-failed"; MAX_FAILURES],
            vec!["refused-regulated"]
        ]
        .concat()
    );
    // A daemon started again over the same table refuses it still.
    let previous = std::mem::replace(&mut daemon.regulator, Regulator::in_memory());
    daemon.regulator = previous.reopen(regulation::now().unwrap()).unwrap();
    assert!(
        daemon
            .regulator
            .refused_until(
                launcher.principal.name(),
                &profile("work"),
                regulation::now().unwrap()
            )
            .is_some()
    );
    daemon.end().await;
}

#[test]
fn clock_failure_is_logged_once_without_charging_an_attempt() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut daemon = runtime.block_on(Harness::new());
    daemon.enroll(AuthCombineMode::Any);
    runtime.block_on(daemon.create_vault(0x31));
    let requester = user();
    for _ in 0..MAX_FAILURES {
        let (reply, log) = sesame_logging::v1::capture_log(tracing::Level::ERROR, || {
            runtime.block_on(
                daemon.submit_with(&requester, AuthFactorId::Password, 0x32, || {
                    Err(anyhow::Error::new(std::io::Error::from_raw_os_error(13))
                        .context("private-marker"))
                }),
            )
        });
        assert_eq!(
            log.matches("unlock regulation clock unavailable").count(),
            1
        );
        assert!(
            log.contains("regulation-clock") && log.contains("errno=13"),
            "{log}"
        );
        assert!(!log.contains("private-marker"));
        assert_eq!(
            rejection(&reply),
            Some(FactorFailure::RegulationUnavailable)
        );
        assert_eq!(daemon.vault_state.holdings().next(), None);
        runtime.block_on(daemon.assert_gate_audit("factor-submit", "regulation-unavailable"));
    }
    let reply = runtime.block_on(daemon.submit(&requester, AuthFactorId::Password, 0x31));
    assert_eq!(accepted(&reply), Some((true, vec![])));
    runtime.block_on(daemon.end());
}

#[tokio::test]
async fn regulation_write_failure_refuses_even_a_correct_factor_until_reopen() {
    for failed_key in [true, false] {
        let mut daemon = Harness::new().await;
        daemon.enroll(AuthCombineMode::Any);
        daemon.create_vault(0x31).await;
        let requester = user();
        let path = daemon
            .vault_state
            .layout
            .operations_dir()
            .unwrap()
            .join(persistence::RegulationFile::NAME);
        if !failed_key {
            let first = daemon
                .submit(&requester, AuthFactorId::Password, 0x32)
                .await;
            assert_eq!(rejection(&first), Some(FactorFailure::KeyRejected));
            std::fs::rename(&path, path.with_extension("saved")).unwrap();
            assert_eq!(
                daemon.audited("factor-submit").await,
                ["factor-verification-failed"]
            );
        }
        std::fs::create_dir(&path).unwrap();
        for key in [if failed_key { 0x32 } else { 0x31 }, 0x31] {
            let reply = daemon.submit(&requester, AuthFactorId::Password, key).await;
            assert_eq!(
                rejection(&reply),
                Some(FactorFailure::RegulationUnavailable)
            );
            assert_eq!(daemon.vault_state.holdings().next(), None);
            assert!(daemon.vault_state.vaults.is_empty());
        }
        assert_eq!(
            daemon.audited("factor-submit").await,
            ["regulation-unavailable"; 2]
        );
        std::fs::remove_dir(&path).unwrap();
        if !failed_key {
            std::fs::rename(path.with_extension("saved"), &path).unwrap();
        }
        let still_refused = daemon
            .submit(&requester, AuthFactorId::Password, 0x31)
            .await;
        assert_eq!(
            rejection(&still_refused),
            Some(FactorFailure::RegulationUnavailable)
        );
        assert_eq!(daemon.vault_state.holdings().next(), None);
        let previous = std::mem::replace(&mut daemon.regulator, Regulator::in_memory());
        daemon.regulator = previous.reopen(regulation::now().unwrap()).unwrap();
        let retry = daemon
            .submit(&requester, AuthFactorId::Password, 0x31)
            .await;
        assert_eq!(accepted(&retry), Some((true, vec![])));
        daemon.end().await;
    }
}

#[tokio::test]
async fn a_full_regulation_table_blocks_the_next_correct_key() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    daemon.create_vault(0x31).await;
    let path = daemon
        .vault_state
        .layout
        .operations_dir()
        .unwrap()
        .join(persistence::RegulationFile::NAME);
    daemon
        .regulator
        .fill_to_limit(regulation::now().unwrap())
        .await;
    let table = std::fs::read(&path).unwrap();
    assert_eq!(table.len(), 1_048_576);
    let requester = user();
    for key in [0x32, 0x31] {
        let reply = daemon.submit(&requester, AuthFactorId::Password, key).await;
        assert_eq!(
            rejection(&reply),
            Some(FactorFailure::RegulationUnavailable)
        );
        assert_eq!(daemon.vault_state.holdings().next(), None);
        assert!(daemon.vault_state.vaults.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), table);
    }
    assert_eq!(
        daemon.audited("factor-submit").await,
        ["regulation-unavailable"; 2]
    );
    daemon.end().await;
}

#[tokio::test]
async fn unavailable_database_does_not_consume_key_attempts() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    daemon.create_vault(0x31).await;
    let work = profile("work");
    let database = daemon
        .vault_state
        .layout
        .vault_file(&work, VaultFile::Database)
        .unwrap();
    let retained = database.with_extension("retained");
    std::fs::rename(&database, &retained).unwrap();
    std::fs::create_dir(&database).unwrap();
    let requester = user();
    for _ in 0..MAX_FAILURES {
        let reply = daemon
            .submit(&requester, AuthFactorId::Password, 0x31)
            .await;
        assert_eq!(
            rejection(&reply),
            Some(FactorFailure::VerificationUnavailable)
        );
        assert_eq!(daemon.vault_state.holdings().next(), None);
    }
    std::fs::remove_dir(&database).unwrap();
    std::fs::rename(retained, database).unwrap();
    let retry = daemon
        .submit(&requester, AuthFactorId::Password, 0x31)
        .await;
    assert_eq!(accepted(&retry), Some((true, vec![])));
    assert_eq!(
        daemon.audited("factor-submit").await,
        ["factor-not-taken"; MAX_FAILURES]
    );
    daemon.end().await;
}

#[tokio::test]
async fn an_all_vault_unlocks_when_every_piece_is_in_and_the_pieces_open_it() {
    let mut daemon = Harness::new().await;
    let metadata = daemon.enroll(AuthCombineMode::All);
    let work = profile("work");
    // The vault's key is the combination of its pieces.
    let pieces: [(AuthFactorId, [u8; 32]); 2] = [
        (AuthFactorId::Password, [1; 32]),
        (AuthFactorId::SshAgent, [2; 32]),
    ];
    let combined = sesame_auth::v1::combine_factor_pieces(
        &work,
        metadata.algorithms.hkdf,
        pieces.each_ref().map(|(id, piece)| (*id, piece.as_slice())),
    )
    .unwrap();
    daemon.vault_state.master_keys.insert(
        work.clone(),
        MasterKey {
            key: combined,
            hkdf: metadata.algorithms.hkdf,
        },
    );
    daemon.vault_state.prepare_vault(&work).await.unwrap();
    daemon.vault_state.lock(Some(&work)).await.unwrap();

    let reply = daemon.submit(&user(), AuthFactorId::Password, 1).await;
    assert_eq!(
        accepted(&reply),
        Some((false, vec![AuthFactorId::SshAgent]))
    );
    assert!(!daemon.vault_state.master_keys.contains_key(&work));
    // The same factor again is the same factor.
    let reply = daemon.submit(&user(), AuthFactorId::Password, 1).await;
    assert_eq!(
        accepted(&reply),
        Some((false, vec![AuthFactorId::SshAgent]))
    );
    let reply = daemon.submit(&user(), AuthFactorId::SshAgent, 2).await;
    assert_eq!(accepted(&reply), Some((true, vec![])));
    assert!(daemon.vault_state.master_keys.contains_key(&work));
    assert!(daemon.vault_state.partial_unlocks.is_empty());
    daemon.end().await;
}

#[tokio::test]
async fn pieces_that_do_not_open_the_vault_unlock_nothing_and_are_not_kept() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::All);
    daemon.create_vault(0x31).await;
    daemon.submit(&user(), AuthFactorId::Password, 1).await;
    let reply = daemon.submit(&user(), AuthFactorId::SshAgent, 2).await;
    assert_eq!(rejection(&reply), Some(FactorFailure::CombinedKeyRejected));
    assert_eq!(daemon.vault_state.holdings().next(), None);
    daemon.end().await;
}

#[tokio::test]
async fn a_factor_received_under_one_enrollment_counts_for_no_other() {
    let mut daemon = Harness::new().await;
    let mut metadata = daemon.enroll(AuthCombineMode::All);
    let work = profile("work");
    let reply = daemon.submit(&user(), AuthFactorId::Password, 1).await;
    assert_eq!(
        accepted(&reply),
        Some((false, vec![AuthFactorId::SshAgent]))
    );
    metadata.enrolled_factors[1].label = "SHA256:replacement".into();
    publish(&daemon.vault_state.layout, &work, &metadata);
    // The SSH agent's piece is the first of a new unlock: the password's,
    // received under the enrollment before, is gone.
    let reply = daemon.submit(&user(), AuthFactorId::SshAgent, 2).await;
    assert_eq!(
        accepted(&reply),
        Some((false, vec![AuthFactorId::Password]))
    );
    daemon.end().await;
}

#[tokio::test]
async fn corrupt_enrollment_discards_progress_without_charging_the_requester() {
    let mut daemon = Harness::new().await;
    let metadata = daemon.enroll(AuthCombineMode::All);
    let work = profile("work");
    let requester = user();
    let first = daemon.submit(&requester, AuthFactorId::Password, 1).await;
    assert_eq!(
        accepted(&first),
        Some((false, vec![AuthFactorId::SshAgent]))
    );
    let path = VaultMetadata::path(&daemon.vault_state.layout, &work).unwrap();
    // This version, and nothing else of its record.
    std::fs::write(path, b"\xa1\x00\x04").unwrap();
    for _ in 0..MAX_FAILURES {
        let refused = daemon.submit(&requester, AuthFactorId::SshAgent, 2).await;
        assert_eq!(
            rejection(&refused),
            Some(FactorFailure::Enrollment(EnrollmentFailure::Invalid))
        );
        assert_eq!(daemon.vault_state.holdings().next(), None);
    }
    publish(&daemon.vault_state.layout, &work, &metadata);
    let retry = daemon.submit(&requester, AuthFactorId::SshAgent, 2).await;
    assert_eq!(
        accepted(&retry),
        Some((false, vec![AuthFactorId::Password]))
    );
    daemon.end().await;
}

#[tokio::test]
async fn a_factor_that_is_not_enrolled_and_a_vault_with_no_enrollment_are_each_rejected() {
    let mut daemon = Harness::new().await;
    let reply = daemon.submit(&user(), AuthFactorId::Password, 1).await;
    assert_eq!(
        rejection(&reply),
        Some(FactorFailure::Enrollment(EnrollmentFailure::Missing))
    );
    let mut metadata = daemon.enroll(AuthCombineMode::Any);
    metadata.remove_factor(AuthFactorId::SshAgent);
    publish(&daemon.vault_state.layout, &profile("work"), &metadata);
    let reply = daemon.submit(&user(), AuthFactorId::SshAgent, 1).await;
    assert_eq!(
        rejection(&reply),
        Some(FactorFailure::NotEnrolled {
            factor: AuthFactorId::SshAgent
        })
    );
    assert_eq!(daemon.vault_state.holdings().next(), None);
    daemon.end().await;
}

#[tokio::test]
async fn without_an_applied_policy_no_factor_is_taken_and_no_secret_is_read_but_a_lock_is_served() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    let work = profile("work");
    assert_eq!(
        accepted(&daemon.submit(&user(), AuthFactorId::Password, 1).await),
        Some((true, vec![]))
    );
    daemon.vault_state.activate_profile(&work);
    daemon
        .watch
        .application()
        .resource_lost(sesame_types::v1::ApplicationFailure::ResourceLost, None);
    daemon.vault_state.lock(Some(&work)).await.unwrap();
    let reply = daemon.submit(&user(), AuthFactorId::Password, 1).await;
    assert_eq!(rejection(&reply), Some(FactorFailure::PolicyUnavailable));
    let mut ctx = daemon.ctx();
    assert!(matches!(
        crud::handle_secret_get(&user(), &mut ctx, &work, "api-key").await.unwrap(),
        Reply::SecretGet(SecretRead::Denied(SecretDenialReason::PolicyUnavailable(class)))
            if class.label() == "policy-unavailable"
    ));
    assert!(matches!(
        unlock::handle_lock_request(&user(), &mut ctx, None)
            .await
            .unwrap(),
        Reply::Lock { success: true, .. }
    ));
    daemon.end().await;
}

fn captured_denial(
    runtime: &tokio::runtime::Runtime,
    operation: impl Future<Output = Reply>,
    class: &str,
) -> Reply {
    let (reply, log) =
        sesame_logging::v1::capture_log(tracing::Level::TRACE, || runtime.block_on(operation));
    let mut failures = log
        .lines()
        .filter(|line| line.contains("secret operation failed"));
    assert!(failures.next().unwrap().contains(class));
    assert_eq!(failures.next(), None);
    assert!(!log.contains("private-marker"));
    assert!(!format!("{reply:?}").contains("private-marker"));
    reply
}

#[test]
fn policy_and_key_denials_publish_only_their_classes() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut daemon = runtime.block_on(Harness::new());
    let work = profile("work");
    let requester = user();
    daemon.watch.application().resource_lost(
        sesame_types::v1::ApplicationFailure::ResourceLost,
        Some(sesame_types::v1::PrivateCause::new(std::io::Error::other(
            "private-marker",
        ))),
    );
    let failure = daemon.watch.application().policy().unwrap_err();
    let boundary = std::error::Error::source(&failure).unwrap();
    assert!(boundary.is::<sesame_types::v1::PrivateCause>());
    assert!(boundary.source().is_none());
    assert!(!format!("{failure} {failure:?}").contains("private-marker"));
    let reply = captured_denial(
        &runtime,
        async {
            crud::handle_secret_get(&requester, &mut daemon.ctx(), &work, "../private-marker")
                .await
                .unwrap()
        },
        "policy-unavailable",
    );
    assert!(matches!(
        reply,
        Reply::SecretGet(SecretRead::Denied(SecretDenialReason::PolicyUnavailable(class)))
            if class.label() == "policy-unavailable"
    ));
    runtime.block_on(daemon.assert_gate_audit("get", "denied-policy-unavailable"));
    std::fs::write(
        daemon.vault_state.layout.config_file().unwrap(),
        "[profiles.work]\n",
    )
    .unwrap();
    runtime.block_on(daemon.watch.reconcile()).unwrap();
    runtime.block_on(daemon.watch.candidate().unwrap().applied(&daemon.client));
    daemon
        .vault_state
        .master_keys
        .insert(work.clone(), master_key(vec![1; 32]));
    daemon.vault_state.activate_profile(&work);
    let reply = captured_denial(
        &runtime,
        async {
            crud::handle_secret_delete(&requester, &mut daemon.ctx(), &work, "../private-marker")
                .await
                .unwrap()
        },
        "validation",
    );
    assert!(matches!(
        reply,
        Reply::SecretDelete(SecretChange::Denied(SecretDenialReason::VaultError(class)))
            if class.label() == "validation"
    ));
    runtime.block_on(daemon.assert_gate_audit("delete", "denied-invalid-key"));
    assert!(daemon.vault_state.vaults.is_empty());
    runtime.block_on(daemon.end());
}

#[tokio::test]
async fn a_secret_is_read_through_every_gate_and_each_gate_denies_in_its_turn() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    daemon.create_vault(0x31).await;
    let work = profile("work");
    let read = |reply: Result<Reply, std::collections::TryReserveError>| match reply.unwrap() {
        Reply::SecretGet(read) => read,
        other => panic!("a get is answered {}", other.name()),
    };
    let denial = |reply| match read(reply) {
        SecretRead::Denied(reason) => reason,
        SecretRead::Found { .. } => panic!("the read was not denied"),
    };

    let mut ctx = daemon.ctx();
    let reply = crud::handle_secret_get(&user(), &mut ctx, &work, "api-key").await;
    assert_eq!(denial(reply), SecretDenialReason::Locked);

    daemon.submit(&user(), AuthFactorId::Password, 0x31).await;
    let mut ctx = daemon.ctx();
    let reply = crud::handle_secret_get(&user(), &mut ctx, &work, "api-key").await;
    assert_eq!(denial(reply), SecretDenialReason::ProfileNotActive);

    daemon.vault_state.activate_profile(&work);
    let mut ctx = daemon.ctx();
    let key = String::from("api-key");
    let reply = crud::handle_secret_get(&user(), &mut ctx, &work, &key).await;
    let SecretRead::Found {
        key: retained,
        value,
    } = read(reply)
    else {
        panic!("expected a secret")
    };
    assert_ne!(key.as_ptr(), retained.as_str().as_ptr());
    drop(key);
    assert_eq!(retained.as_str(), "api-key");
    // The value crosses the bus sealed under the profile's IPC key when
    // `ipc-field-encryption` is on, as stored otherwise: opened as the
    // daemon opens a value it is sent.
    let opened = crud::stored_value(ctx.vault_state, &work, &value).unwrap();
    assert!(opened.as_bytes() == b"value", "stored secret mismatch");
    // A key the user's list does not hold, and a principal the map does
    // not name.
    let reply = crud::handle_secret_get(&user(), &mut ctx, &work, "db-pass").await;
    assert_eq!(denial(reply), SecretDenialReason::AccessDenied);
    let launcher = requester(Daemon::Launcher);
    let reply = crud::handle_secret_get(&launcher, &mut ctx, &work, "api-key").await;
    assert_eq!(denial(reply), SecretDenialReason::AccessDenied);
    assert!(matches!(
        crud::handle_secret_list(&user(), &mut ctx, &work).await,
        Reply::SecretList(SecretKeys::Listed(keys)) if keys == [retained]
    ));
    assert_eq!(
        daemon.audited("get").await,
        [
            "denied-locked",
            "denied-profile-not-active",
            "success",
            "denied-acl",
            "denied-acl"
        ]
    );
    daemon.end().await;
}

#[tokio::test]
async fn a_transition_is_answered_for_the_hub_alone() {
    let mut daemon = Harness::new().await;
    let intent = daemon.intent("work", ProfileAvailability::Inactive);
    for asked in [lifecycle::Asked::Execution, lifecycle::Asked::Lookup] {
        assert_eq!(
            daemon.transition(&user(), &intent, asked).await,
            Err(TransitionFailure::Unauthorized)
        );
    }
    assert_eq!(
        daemon
            .transition(&hub(), &intent, lifecycle::Asked::Lookup)
            .await,
        Ok(TransitionStatus::Unknown)
    );
    daemon.end().await;
}

#[tokio::test]
async fn an_activation_is_executed_once_and_answered_from_the_record_after() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    let work = profile("work");
    daemon.submit(&user(), AuthFactorId::Password, 1).await;
    let intent = daemon.intent("work", ProfileAvailability::Active);
    let executed = daemon
        .transition(&hub(), &intent, lifecycle::Asked::Execution)
        .await
        .unwrap();
    let TransitionStatus::Executed(execution) = &executed else {
        panic!("the activation is {executed:?}");
    };
    assert_eq!(execution.outcome, TransitionOutcome::Applied);
    assert_eq!(execution.actual, ProfileAvailability::Active);
    assert_eq!(execution.executor, daemon.client.daemon_id());
    assert!(daemon.vault_state.active_profiles.contains(&work));
    assert!(
        daemon
            .vault_state
            .layout
            .vault_file(&work, VaultFile::Database)
            .unwrap()
            .exists()
    );

    // Asked again after the profile was deactivated by other means: the
    // record answers, and nothing is executed a second time.
    daemon.vault_state.deactivate_profile(&work).await.unwrap();
    for asked in [lifecycle::Asked::Execution, lifecycle::Asked::Lookup] {
        assert_eq!(
            daemon.transition(&hub(), &intent, asked).await.unwrap(),
            executed
        );
    }
    assert!(!daemon.vault_state.active_profiles.contains(&work));
    daemon.end().await;
}

#[tokio::test]
async fn an_activation_of_a_locked_or_unconfigured_profile_is_rejected_and_recorded_so() {
    let mut daemon = Harness::new().await;
    for name in ["work", "unconfigured"] {
        let intent = daemon.intent(name, ProfileAvailability::Active);
        let status = daemon
            .transition(&hub(), &intent, lifecycle::Asked::Execution)
            .await
            .unwrap();
        assert!(
            matches!(&status, TransitionStatus::Executed(execution)
                if execution.outcome == TransitionOutcome::Rejected
                    && execution.actual == ProfileAvailability::Inactive),
            "{status:?}"
        );
    }
    assert_eq!(daemon.vault_state.holdings().next(), None);
    daemon.end().await;
}

/// `sesame init` writes the configuration and the installation under a
/// running daemon and asks for its transition at once. The daemon has not
/// applied either file when it is asked, and executes the transition.
#[tokio::test]
async fn a_transition_asked_as_the_installation_is_written_is_executed() {
    for desired in [ProfileAvailability::Active, ProfileAvailability::Inactive] {
        let mut daemon = Harness::over(|_| {}).await;
        daemon.enroll(AuthCombineMode::Any);
        let work = profile("work");
        daemon.submit(&user(), AuthFactorId::Password, 1).await;
        let layout = daemon.vault_state.layout.clone();
        std::fs::write(layout.config_file().unwrap(), CONFIG).unwrap();
        sesame_config::v1::write_installation(&layout, &installation(7)).unwrap();
        let applied = daemon.watch.application().snapshot().unwrap();
        assert!(applied.installation.is_none(), "nothing is applied yet");

        let intent = daemon.intent("work", desired);
        let status = daemon
            .transition(&hub(), &intent, lifecycle::Asked::Execution)
            .await;
        assert!(
            matches!(&status, Ok(TransitionStatus::Executed(execution))
                if execution.outcome == TransitionOutcome::Applied
                    && execution.actual == desired),
            "{status:?}"
        );
        assert_eq!(
            daemon.vault_state.active_profiles.contains(&work),
            desired == ProfileAvailability::Active
        );
        daemon.end().await;
    }
}

/// With no installation on disk either, a transition names no profile of
/// one, and the record holds nothing of it.
#[tokio::test]
async fn a_transition_with_no_installation_is_invalid_and_unrecorded() {
    let mut daemon = Harness::over(|_| {}).await;
    let intent = daemon.intent("work", ProfileAvailability::Active);
    for (asked, answer) in [
        (
            lifecycle::Asked::Execution,
            Err(TransitionFailure::InvalidIntent),
        ),
        (lifecycle::Asked::Lookup, Ok(TransitionStatus::Unknown)),
    ] {
        assert_eq!(daemon.transition(&hub(), &intent, asked).await, answer);
    }
    daemon.end().await;
}

/// An installation rewritten under a running daemon requires its restart:
/// no profile of either identity is activated, and a profile of the
/// identity the daemon applied is still deactivated.
#[tokio::test]
async fn an_installation_rewritten_under_the_daemon_grants_nothing_and_vetoes_no_revocation() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    let work = profile("work");
    daemon.submit(&user(), AuthFactorId::Password, 1).await;
    daemon.vault_state.prepare_vault(&work).await.unwrap();
    daemon.vault_state.activate_profile(&work);
    let path = daemon.vault_state.layout.installation_file().unwrap();
    std::fs::remove_file(path).unwrap();
    sesame_config::v1::write_installation(&daemon.vault_state.layout, &installation(8)).unwrap();

    let activation = daemon.intent("work", ProfileAvailability::Active);
    let mut other = daemon.intent("work", ProfileAvailability::Active);
    other.target = ProfileId::of_profile(&installation(8).namespace, "work");
    for (intent, refused) in [
        (&activation, TransitionFailure::Unauthorized),
        (&other, TransitionFailure::InvalidIntent),
    ] {
        assert_eq!(
            daemon
                .transition(&hub(), intent, lifecycle::Asked::Execution)
                .await,
            Err(refused)
        );
    }
    let revocation = daemon.intent("work", ProfileAvailability::Inactive);
    let status = daemon
        .transition(&hub(), &revocation, lifecycle::Asked::Execution)
        .await;
    assert!(
        matches!(&status, Ok(TransitionStatus::Executed(execution))
            if execution.outcome == TransitionOutcome::Applied),
        "{status:?}"
    );
    assert!(!daemon.vault_state.active_profiles.contains(&work));
    daemon.end().await;
}

/// With the configuration on disk rejected, an activation is refused
/// before it is admitted, so the record holds nothing of it, and the
/// profile's deactivation is applied all the same.
#[tokio::test]
async fn without_an_applied_policy_an_activation_is_refused_unrecorded_and_a_deactivation_is_applied()
 {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    let work = profile("work");
    assert_eq!(
        accepted(&daemon.submit(&user(), AuthFactorId::Password, 1).await),
        Some((true, vec![]))
    );
    daemon.vault_state.prepare_vault(&work).await.unwrap();
    daemon.vault_state.activate_profile(&work);
    let config = daemon.vault_state.layout.config_file().unwrap();
    std::fs::write(config, "[profiles.work").unwrap();

    let activation = daemon.intent("work", ProfileAvailability::Active);
    assert_eq!(
        daemon
            .transition(&hub(), &activation, lifecycle::Asked::Execution)
            .await,
        Err(TransitionFailure::Unauthorized)
    );
    assert_eq!(
        daemon
            .transition(&hub(), &activation, lifecycle::Asked::Lookup)
            .await,
        Ok(TransitionStatus::Unknown)
    );
    assert_eq!(
        daemon
            .operations
            .pending(&work, transition_deadline())
            .await
            .unwrap(),
        None
    );

    let deactivation = daemon.intent("work", ProfileAvailability::Inactive);
    let status = daemon
        .transition(&hub(), &deactivation, lifecycle::Asked::Execution)
        .await
        .unwrap();
    assert!(
        matches!(&status, TransitionStatus::Executed(execution)
            if execution.outcome == TransitionOutcome::Applied
                && execution.actual == ProfileAvailability::Inactive),
        "{status:?}"
    );
    assert!(!daemon.vault_state.active_profiles.contains(&work));
    daemon.end().await;
}

/// An admission a stopped daemon left without its execution is closed by
/// the profile's next transition, with the profile's availability as it
/// is, and that transition is executed: a revocation is never refused for
/// it.
#[tokio::test]
async fn an_admission_left_unfinished_is_closed_by_the_profiles_next_transition() {
    let mut daemon = Harness::new().await;
    let work = profile("work");
    let unfinished = daemon.intent("work", ProfileAvailability::Active);
    let admitted_to = DaemonId::new();
    daemon
        .operations
        .admit(&unfinished, admitted_to, transition_deadline())
        .await
        .unwrap();
    assert_eq!(
        daemon
            .transition(&hub(), &unfinished, lifecycle::Asked::Execution)
            .await,
        Ok(TransitionStatus::Interrupted {
            intent: unfinished.clone(),
            executor: admitted_to,
        })
    );

    let revocation = daemon.intent("work", ProfileAvailability::Inactive);
    let status = daemon
        .transition(&hub(), &revocation, lifecycle::Asked::Execution)
        .await
        .unwrap();
    assert!(
        matches!(&status, TransitionStatus::Executed(execution)
            if execution.outcome == TransitionOutcome::Applied
                && execution.actual == ProfileAvailability::Inactive
                && execution.executor == daemon.client.daemon_id()),
        "{status:?}"
    );
    // The unfinished activation is closed as what it is now: not applied,
    // under the executor it was admitted to.
    let closed = daemon
        .transition(&hub(), &unfinished, lifecycle::Asked::Lookup)
        .await
        .unwrap();
    assert!(
        matches!(&closed, TransitionStatus::Executed(execution)
            if execution.outcome == TransitionOutcome::Rejected
                && execution.actual == ProfileAvailability::Inactive
                && execution.executor == admitted_to),
        "{closed:?}"
    );
    assert_eq!(
        daemon
            .operations
            .pending(&work, transition_deadline())
            .await
            .unwrap(),
        None
    );
    daemon.end().await;
}

#[tokio::test]
async fn an_intent_whose_target_is_not_its_profile_in_this_installation_is_invalid() {
    let mut daemon = Harness::new().await;
    let mut intent = daemon.intent("work", ProfileAvailability::Active);
    intent.target = ProfileId::of_profile(&Uuid::from_u128(8), "work");
    assert_eq!(
        daemon
            .transition(&hub(), &intent, lifecycle::Asked::Execution)
            .await,
        Err(TransitionFailure::InvalidIntent)
    );
    // Not admitted: the record holds nothing of it.
    assert_eq!(
        daemon
            .transition(&hub(), &intent, lifecycle::Asked::Lookup)
            .await,
        Ok(TransitionStatus::Unknown)
    );
    daemon.end().await;
}

#[tokio::test]
async fn a_deactivation_is_applied_for_a_profile_the_configuration_does_not_have() {
    let mut daemon = Harness::new().await;
    let gone = profile("gone");
    daemon
        .vault_state
        .master_keys
        .insert(gone.clone(), master_key(vec![1; 32]));
    daemon.vault_state.prepare_vault(&gone).await.unwrap();
    daemon.vault_state.activate_profile(&gone);
    let intent = daemon.intent("gone", ProfileAvailability::Inactive);
    let status = daemon
        .transition(&hub(), &intent, lifecycle::Asked::Execution)
        .await
        .unwrap();
    assert!(matches!(&status, TransitionStatus::Executed(execution)
        if execution.outcome == TransitionOutcome::Applied
            && execution.actual == ProfileAvailability::Inactive));
    assert!(!daemon.vault_state.active_profiles.contains(&gone));
    assert!(!daemon.vault_state.vaults.contains_key(&gone));
    daemon.end().await;
}
