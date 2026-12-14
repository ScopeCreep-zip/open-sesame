//! The handlers driven as the daemon drives them: through a `Context`
//! whose session is with a hub, whose policy is a watched configuration,
//! and whose record of transitions is in custody.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use sesame_auth::v1::VaultMetadata;
use sesame_bus::v1::dialler::{Attempts, Dialler};
use sesame_bus::v1::hub::{Hub, Inboxes};
use sesame_bus::v1::serve::Principal;
use sesame_daemon::v1::ConfigWatch;
use sesame_layout::v1::{Layout, VaultFile};
use sesame_types::v1::{
    AuthCombineMode, AuthFactorId, Daemon, DaemonId, Event, NoiseCipher, NoiseHash,
    ProfileAvailability, ProfileId, Reply, SecretDenialReason, SensitiveBytes, TransitionFailure,
    TransitionIntent, TransitionOutcome, TransitionStatus, UnlockRejectedReason,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::dispatch::{Context, Requester};
use super::persistence::{self, OperationCustody};
use super::rate_limit::SecretRateLimiter;
use super::test_support::{master_key, profile};
use super::unlock::regulation::{self, MAX_FAILURES};
use super::unlock::test_support::two_factor;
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
    told: mpsc::UnboundedReceiver<Event>,
    vault_state: VaultState,
    rate_limiter: SecretRateLimiter,
    regulator: Regulator,
    operations: OperationCustody,
    namespace: Uuid,
}

impl Harness {
    async fn new() -> Self {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();
        std::fs::write(layout.config_file().unwrap(), CONFIG).unwrap();
        let installation =
            sesame_config::v1::InstallationConfig::new(Uuid::from_u128(7), None, None);
        sesame_config::v1::write_installation(&layout, &installation).unwrap();
        let hub = Arc::new(
            Hub::open(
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
        let client = Dialler::join(&layout, Principal::Daemon(Daemon::Secrets), Attempts::ONCE)
            .await
            .unwrap();
        let config = sesame_config::v1::load_config(&layout).unwrap();
        let mut watch = sesame_daemon::v1::watch_config(&layout, config).unwrap();
        watch.candidate().unwrap().applied(&client).await;
        let operations = persistence::open(&layout).unwrap();
        let regulator = Regulator::open(&layout, regulation::now().unwrap()).unwrap();
        Self {
            operations,
            regulator,
            vault_state: VaultState::new(layout, Duration::from_mins(1)),
            _root: root,
            hub,
            client,
            watch,
            told,
            rate_limiter: SecretRateLimiter::new(),
            namespace: installation.namespace,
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
        metadata
            .save(&self.vault_state.layout, &profile("work"))
            .unwrap();
        metadata
    }

    /// Create enrolled `work`'s vault database under the key `[byte; 32]`
    /// and its enrollment's derivation, with the secret `api-key`, and
    /// leave it locked.
    async fn create_vault(&mut self, byte: u8) {
        let work = profile("work");
        let hkdf = VaultMetadata::load(&self.vault_state.layout, &work)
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
        self.vault_state
            .lock(&BTreeSet::from([work]))
            .await
            .unwrap();
    }

    async fn submit(&mut self, requester: &Requester, factor: AuthFactorId, byte: u8) -> Reply {
        let key = SensitiveBytes::try_from_slice(&[byte; 32]).unwrap();
        let mut ctx = self.ctx();
        unlock::handle_factor_submit(
            requester,
            &mut ctx,
            factor,
            &key,
            &profile("work"),
            &BTreeMap::new(),
        )
        .await
    }

    async fn transition(
        &mut self,
        requester: &Requester,
        intent: &TransitionIntent,
        asked: lifecycle::Asked,
    ) -> Result<TransitionStatus, TransitionFailure> {
        let mut ctx = self.ctx();
        match lifecycle::handle(requester, &mut ctx, intent, asked).await {
            Reply::ProfileTransition {
                operation_id,
                result,
            } => {
                assert_eq!(operation_id, intent.operation_id);
                result
            }
            other => panic!("a transition is answered {}", other.name()),
        }
    }

    fn intent(&self, name: &str, desired: ProfileAvailability) -> TransitionIntent {
        TransitionIntent {
            operation_id: Uuid::new_v4(),
            target: ProfileId::of_profile(&self.namespace, name),
            profile: profile(name),
            requested_by: DaemonId::new(),
            desired,
            compensates: None,
        }
    }

    /// The outcomes of the audit events the hub was told for `action`,
    /// in order, once the session has carried them.
    async fn audited(&mut self, action: &str) -> Vec<String> {
        // An event told is acknowledged by the hub before `publish`
        // returns; its application's reader is another task.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut outcomes = Vec::new();
        while let Ok(event) = self.told.try_recv() {
            if let Event::SecretOperationAudit {
                action: told,
                outcome,
                ..
            } = event
                && told == action
            {
                outcomes.push(outcome);
            }
        }
        outcomes
    }

    async fn end(mut self) {
        self.vault_state.shutdown().await.unwrap();
        self.client.leave().await;
        self.hub.stop();
    }
}

fn requester(name: &str) -> Requester {
    Requester {
        id: DaemonId::new(),
        name: name.to_owned(),
    }
}

fn user() -> Requester {
    requester(Principal::User.name())
}

fn hub() -> Requester {
    requester(Daemon::Profile.name())
}

fn accepted(reply: &Reply) -> Option<(bool, Vec<AuthFactorId>)> {
    match reply {
        Reply::Factor {
            accepted: true,
            unlock_complete,
            remaining_factors,
            error: None,
            ..
        } => Some((*unlock_complete, remaining_factors.clone())),
        _ => None,
    }
}

fn rejection(reply: &Reply) -> Option<&str> {
    match reply {
        Reply::Factor {
            accepted: false,
            unlock_complete: false,
            error: Some(error),
            ..
        } => Some(error),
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
    let launcher = requester(Daemon::Launcher.name());
    for _ in 0..MAX_FAILURES {
        let reply = daemon.submit(&launcher, AuthFactorId::Password, 0x32).await;
        assert_eq!(
            rejection(&reply),
            Some("the factor's key does not open the vault")
        );
        assert!(daemon.vault_state.held().is_empty());
    }
    // Refused now, the right key included.
    let reply = daemon.submit(&launcher, AuthFactorId::Password, 0x31).await;
    assert!(
        rejection(&reply).is_some_and(|error| error.contains("are refused for")),
        "{:?}",
        rejection(&reply)
    );
    assert!(daemon.vault_state.held().is_empty());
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
    let layout = daemon.vault_state.layout.clone();
    let restarted = Regulator::open(&layout, regulation::now().unwrap()).unwrap();
    assert!(
        restarted
            .refused_until(&launcher.name, &profile("work"), regulation::now().unwrap())
            .is_some()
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
        &pieces.each_ref().map(|(id, piece)| (*id, piece.as_slice())),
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
    daemon
        .vault_state
        .lock(&BTreeSet::from([work.clone()]))
        .await
        .unwrap();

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
    assert_eq!(
        rejection(&reply),
        Some("the submitted factors do not open the vault")
    );
    assert!(daemon.vault_state.held().is_empty());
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
    metadata.save(&daemon.vault_state.layout, &work).unwrap();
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
async fn a_factor_that_is_not_enrolled_and_a_vault_with_no_enrollment_are_each_rejected() {
    let mut daemon = Harness::new().await;
    let reply = daemon.submit(&user(), AuthFactorId::Password, 1).await;
    assert!(rejection(&reply).is_some_and(|error| error.contains("is not read")));
    let mut metadata = daemon.enroll(AuthCombineMode::Any);
    metadata.remove_factor(AuthFactorId::SshAgent);
    metadata
        .save(&daemon.vault_state.layout, &profile("work"))
        .unwrap();
    let reply = daemon.submit(&user(), AuthFactorId::SshAgent, 1).await;
    assert!(rejection(&reply).is_some_and(|error| error.contains("is not enrolled")));
    assert!(daemon.vault_state.held().is_empty());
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
        .resource_lost("the test rejects the applied configuration".into());
    daemon
        .vault_state
        .lock(&BTreeSet::from([work.clone()]))
        .await
        .unwrap();
    let reply = daemon.submit(&user(), AuthFactorId::Password, 1).await;
    assert!(
        rejection(&reply).is_some_and(|error| error.contains("no authorization policy is applied"))
    );
    let mut ctx = daemon.ctx();
    assert!(matches!(
        crud::handle_secret_get(&user(), &mut ctx, &work, "api-key").await,
        Reply::SecretGet {
            denial: Some(SecretDenialReason::PolicyUnavailable(_)),
            ..
        }
    ));
    assert!(matches!(
        unlock::handle_lock_request(&user(), &mut ctx, None).await,
        Reply::Lock { success: true, .. }
    ));
    daemon.end().await;
}

#[tokio::test]
async fn a_secret_is_read_through_every_gate_and_each_gate_denies_in_its_turn() {
    let mut daemon = Harness::new().await;
    daemon.enroll(AuthCombineMode::Any);
    daemon.create_vault(0x31).await;
    let work = profile("work");
    let get = |reply: Reply| match reply {
        Reply::SecretGet { value, denial, .. } => (value.as_bytes().to_vec(), denial),
        other => panic!("a get is answered {}", other.name()),
    };

    let mut ctx = daemon.ctx();
    let (_, denial) = get(crud::handle_secret_get(&user(), &mut ctx, &work, "api-key").await);
    assert_eq!(denial, Some(SecretDenialReason::Locked));

    daemon.submit(&user(), AuthFactorId::Password, 0x31).await;
    let mut ctx = daemon.ctx();
    let (_, denial) = get(crud::handle_secret_get(&user(), &mut ctx, &work, "api-key").await);
    assert_eq!(denial, Some(SecretDenialReason::ProfileNotActive));

    daemon.vault_state.activate_profile(&work);
    let mut ctx = daemon.ctx();
    let (value, denial) = get(crud::handle_secret_get(&user(), &mut ctx, &work, "api-key").await);
    assert_eq!(denial, None);
    // The value crosses the bus sealed under the profile's IPC key when
    // `ipc-field-encryption` is on, as stored otherwise: opened as the
    // daemon opens a value it is sent.
    let sent = SensitiveBytes::try_from_slice(&value).unwrap();
    let opened = crud::stored_value(ctx.vault_state, &work, &sent).unwrap();
    assert_eq!(opened.as_bytes(), b"value");
    // A key the user's list does not hold, and a principal the map does
    // not name.
    let (_, denial) = get(crud::handle_secret_get(&user(), &mut ctx, &work, "db-pass").await);
    assert_eq!(denial, Some(SecretDenialReason::AccessDenied));
    let launcher = requester(Daemon::Launcher.name());
    let (value, denial) = get(crud::handle_secret_get(&launcher, &mut ctx, &work, "api-key").await);
    assert!(value.is_empty());
    assert_eq!(denial, Some(SecretDenialReason::AccessDenied));
    assert!(matches!(
        crud::handle_secret_list(&user(), &mut ctx, &work).await,
        Reply::SecretList { keys, denial: None } if keys == ["api-key"]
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
    assert!(daemon.vault_state.held().is_empty());
    daemon.end().await;
}

/// With the applied configuration rejected, an activation is refused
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
    daemon
        .watch
        .application()
        .resource_lost("the test rejects the applied configuration".into());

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
    assert_eq!(daemon.operations.pending(&work).unwrap(), None);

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
    daemon.operations.admit(&unfinished, admitted_to).unwrap();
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
    assert_eq!(daemon.operations.pending(&work).unwrap(), None);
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
