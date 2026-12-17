//! The profile daemon's state and what it does with the bus: answers the
//! requests the hub serves itself, acts on the events the daemons tell it,
//! records the hub's refusals, runs the context engine, applies
//! configuration reloads, and reconciles its view of the vaults with the
//! secrets daemon.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::{AnswerError, Asked};
use sesame_bus::v1::hub::{Hub, RefusedSend, RefusedWhat, Told};
use sesame_bus::v1::serve::Served;
use sesame_daemon::v1::{ConfigApplicationState, Reload};
use sesame_profile::v1::{AuditAction, ContextEngine, ContextSignal};
use sesame_types::v1::{
    AuditMeters, Daemon, DaemonAnnouncement, DaemonEnforcement, DaemonId, DaemonRequest, Event,
    HubRequest, ProfileAvailability, ProfileId, ProfileSummary, Reply, SecretsRequest,
    SecurityLevel, TransitionFailure, TransitionIntent, TransitionStatus, TrustProfileName,
    VaultsObserved,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::activation;
use super::audit::ProductionAudit;
use super::key_rotation::PendingRotation;
use super::runtime::KEY_ROTATION_GRACE;

/// What each daemon runs under: the profile daemon's own enforcement, and each
/// daemon's as it announced it (`Event::DaemonStarted`). Whose
/// announcement it is, is the daemon its session was admitted as
/// (`Told::publisher`), never anything the announcement states.
pub(crate) struct Enforcements {
    own: DaemonEnforcement,
    announced: HashMap<Daemon, DaemonEnforcement>,
}

impl Enforcements {
    pub(crate) fn new(own: DaemonEnforcement) -> Self {
        Self {
            own,
            announced: HashMap::new(),
        }
    }

    /// Record the enforcement `daemon` announces.
    pub(crate) fn record(&mut self, daemon: Daemon, announcement: &DaemonAnnouncement) {
        self.announced.insert(
            daemon,
            DaemonEnforcement {
                confinement: announcement.confinement.clone(),
                process: announcement.process.clone(),
            },
        );
    }

    /// The report `status` gives: the profile daemon's own enforcement, then
    /// that of each daemon of `connected` (in session with the hub now), in
    /// `Daemon::ALL` order. A daemon in session that announced nothing is
    /// absent.
    pub(crate) fn report(&self, connected: &[Daemon]) -> Vec<(Daemon, DaemonEnforcement)> {
        std::iter::once((Daemon::Profile, self.own.clone()))
            .chain(Daemon::ALL.into_iter().filter_map(|daemon| {
                (daemon != Daemon::Profile && connected.contains(&daemon))
                    .then(|| self.announced.get(&daemon))
                    .flatten()
                    .map(|enforcement| (daemon, enforcement.clone()))
            }))
            .collect()
    }
}

/// The incarnation each daemon last announced
/// (`DaemonAnnouncement::incarnation`).
///
/// Who a daemon is and which run of it this is are two facts. Its id is
/// its key's, which a rotation changes and a restart does not; its
/// incarnation is made when its process starts, which a rotation does not
/// change and a restart does. A restart is known by the incarnation
/// alone: an announcement again under a rotated key carries the same one.
#[derive(Default)]
pub(crate) struct DaemonTracker {
    incarnations: HashMap<Daemon, uuid::Uuid>,
}

impl DaemonTracker {
    /// Note that `daemon` announced itself as `incarnation`. True when it
    /// had announced another before: the daemon has started again.
    pub(crate) fn track(&mut self, daemon: Daemon, incarnation: uuid::Uuid) -> bool {
        self.incarnations
            .insert(daemon, incarnation)
            .is_some_and(|before| before != incarnation)
    }
}

/// How often the event loop asks the secrets daemon for its state.
pub(crate) const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// How long the secrets daemon's account of its vaults stands for after it
/// was given: three intervals of asking. One unanswered request leaves the
/// account standing with its age; an account older than this is not
/// reported.
pub(crate) const ACCOUNT_STANDS_FOR: Duration = RECONCILE_INTERVAL.saturating_mul(3);

/// What the hub knows of the secrets daemon's vaults.
///
/// The secrets daemon alone says what is locked and what is active. The
/// hub keeps what it last said and when, and reports that with its age
/// while it stands ([`ACCOUNT_STANDS_FOR`]). Without an account that
/// stands, the vaults' state is not known, and is reported as not known:
/// neither as locked nor as it last was. Every decision here takes the
/// instant it is made at.
pub(crate) struct Vaults {
    account: Option<Account>,
    /// Why there is no account, or why the last request for one went
    /// unanswered.
    without: String,
    /// Why the latest request went unanswered, until one is answered: the
    /// account that stands is then the one before.
    unrenewed: Option<String>,
}

/// The secrets daemon's account of its vaults, given at `at`.
struct Account {
    at: Instant,
    locked: bool,
    active: HashSet<TrustProfileName>,
    lock_state: Result<BTreeMap<TrustProfileName, bool>, String>,
}

impl Vaults {
    /// No account, for `reason`.
    pub(crate) fn unknown(reason: impl Into<String>) -> Self {
        Self {
            account: None,
            without: reason.into(),
            unrenewed: None,
        }
    }

    /// The secrets daemon's account, given at `now`.
    fn told(
        &mut self,
        now: Instant,
        locked: bool,
        active_profiles: Vec<TrustProfileName>,
        lock_state: Result<BTreeMap<TrustProfileName, bool>, String>,
    ) {
        self.account = Some(Account {
            at: now,
            locked,
            active: active_profiles.into_iter().collect(),
            lock_state,
        });
        self.unrenewed = None;
    }

    /// A request for the account went unanswered, for `reason`. The
    /// account before stands until its time is out, reported with the
    /// reason it is not renewed.
    fn unanswered(&mut self, reason: String) {
        self.unrenewed = Some(reason.clone());
        self.without = reason;
    }

    /// Whatever was known is known no longer, for `reason`: the secrets
    /// daemon that gave the account is not the one running now.
    fn forget(&mut self, reason: impl Into<String>) {
        *self = Self::unknown(reason);
    }

    /// The secrets daemon announced that `profile`'s vault is unlocked.
    fn unlocked(&mut self, profile: &TrustProfileName) {
        if let Some(account) = &mut self.account {
            account.locked = false;
            if let Ok(lock_state) = &mut account.lock_state {
                lock_state.insert(profile.clone(), false);
            }
        }
    }

    /// The secrets daemon announced that the vaults of `profiles` are
    /// locked; none named means every vault.
    fn locked(&mut self, profiles: &[TrustProfileName]) {
        let Some(account) = &mut self.account else {
            return;
        };
        if profiles.is_empty() {
            account.locked = true;
            account.active.clear();
            if let Ok(lock_state) = &mut account.lock_state {
                for locked in lock_state.values_mut() {
                    *locked = true;
                }
            }
            return;
        }
        for profile in profiles {
            account.active.remove(profile);
            if let Ok(lock_state) = &mut account.lock_state {
                lock_state.insert(profile.clone(), true);
            }
        }
        if let Ok(lock_state) = &account.lock_state
            && lock_state.values().all(|locked| *locked)
        {
            account.locked = true;
        }
    }

    /// The account that stands at `now`, if one does.
    fn standing(&self, now: Instant) -> Option<&Account> {
        self.account
            .as_ref()
            .filter(|account| now.saturating_duration_since(account.at) <= ACCOUNT_STANDS_FOR)
    }

    /// Whether `profile` is active at `now`; `None` when no account
    /// stands.
    fn is_active(&self, now: Instant, profile: &TrustProfileName) -> Option<bool> {
        self.standing(now)
            .map(|account| account.active.contains(profile))
    }

    /// What is reported at `now`.
    pub(crate) fn report(&self, now: Instant) -> VaultsObserved {
        match self.standing(now) {
            Some(account) => VaultsObserved::Observed {
                observed_ms_ago: u64::try_from(
                    now.saturating_duration_since(account.at).as_millis(),
                )
                .unwrap_or(u64::MAX),
                locked: account.locked,
                active_profiles: account.active.iter().cloned().collect(),
                lock_state: account.lock_state.clone(),
                unrenewed: self.unrenewed.clone(),
            },
            None => VaultsObserved::Unknown {
                reason: self.without.clone(),
            },
        }
    }
}

/// Log an answer its asker did not take: the asker is gone, or is told by
/// its session that the request went unanswered.
pub(crate) fn given(answered: Result<(), AnswerError>, request: &'static str) {
    if let Err(error) = answered {
        tracing::warn!(%error, request, "an answer is not given");
    }
}

/// Profile, lock and key state, served over the hub.
pub(crate) struct Orchestrator {
    pub(crate) application: ConfigApplicationState,
    pub(crate) hub: Arc<Hub>,
    /// When the hub opened: the profile daemon's uptime in `status`.
    pub(crate) started: Instant,
    pub(crate) audit: ProductionAudit,
    /// The meters of the audit log's connections, reported by `status`.
    pub(crate) audit_meters: AuditMeters,
    /// What the secrets daemon last said of its vaults, and when.
    pub(crate) vaults: Vaults,
    pub(crate) default_profile_name: TrustProfileName,
    /// The configured profile names that may be activated.
    pub(crate) config_profile_names: Vec<TrustProfileName>,
    pub(crate) install_ns: uuid::Uuid,
    /// Selects the default profile from context signals.
    pub(crate) context_engine: ContextEngine,
    pub(crate) daemon_tracker: DaemonTracker,
    /// What each daemon runs under, reported by `status`.
    pub(crate) enforcements: Enforcements,
    /// Signals the event loop to run key rotation phase 2.
    pub(crate) rotation_done_tx: mpsc::Sender<()>,
    /// The rotation between its phases, if one is.
    pub(crate) pending_rotation: Option<PendingRotation>,
    /// The tasks the daemon owns (context monitors, the rotation's grace
    /// timer): joined at shutdown (`children::finish`).
    pub(crate) children: JoinSet<()>,
}

impl Orchestrator {
    /// Publish the hub's own `event` to every session subscribed to it and
    /// admitted at `Internal`. One that is not published is logged.
    pub(crate) fn announce(&self, event: &Event) {
        if let Err(error) = self.hub.publish(event, SecurityLevel::Internal) {
            tracing::error!(%error, event = event.name(), "an announcement is not published");
        }
    }

    /// Commit `action` to the audit log.
    ///
    /// # Errors
    ///
    /// When the record is not committed. The writer accepts no record
    /// after one it could not commit, so the daemon stops: it does not go
    /// on deciding what it cannot record.
    pub(crate) fn record(&mut self, action: AuditAction) -> anyhow::Result<()> {
        self.audit
            .append(action)
            .map(drop)
            .context("an audit record is not committed")
    }

    /// Run key rotation phase 2 after the grace period, through the event
    /// loop's rotation channel.
    pub(crate) fn schedule_rotation_phase2(&mut self) {
        let tx = self.rotation_done_tx.clone();
        self.children.spawn(async move {
            tokio::time::sleep(Duration::from_secs(u64::from(KEY_ROTATION_GRACE))).await;
            if tx.send(()).await.is_err() {
                tracing::warn!("the event loop is gone; key rotation phase 2 is not run");
            }
        });
    }

    /// Answer one request the hub serves itself. The answer goes to its
    /// asker's session and to no other. The request is logged when it
    /// arrives and its answer with the milliseconds it took (a message's
    /// `Debug` redacts secret values).
    ///
    /// # Errors
    ///
    /// The daemon's own failure (an audit record not committed), never the
    /// asker's: an answer its asker did not take is logged.
    pub(crate) async fn serve(
        &mut self,
        question: Asked<Served<HubRequest>>,
    ) -> anyhow::Result<()> {
        let (asker, request, _level, owed) = question.into_parts();
        let name = request.name();
        tracing::info!(request = name, asker = %asker.name, "request received");
        let started = Instant::now();
        let reply = match request {
            Served::OfItself(DaemonRequest::ConfigStatus) => match self.application.status() {
                Ok(status) => Reply::ConfigStatus {
                    daemon: Daemon::Profile,
                    status,
                },
                Err(error) => {
                    tracing::error!(%error, "the configuration status is unavailable");
                    let detail = format!("the configuration status is unavailable: {error:#}");
                    given(owed.refuse(Refusal::Failed, &detail).await, name);
                    return Ok(());
                }
            },
            // The asker's id is its key's, as the hub admitted it: what a
            // request states of its requester is held to it.
            Served::Own(request) => {
                self.answer(asker.daemon_id(), request, owed.deadline())
                    .await?
            }
        };
        given(owed.reply(&reply).await, name);
        tracing::info!(
            request = name,
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "request answered"
        );
        Ok(())
    }

    /// The reply to one of the hub's own requests, asked by the end whose
    /// id is `sender` and waits for it until `deadline`.
    async fn answer(
        &mut self,
        sender: DaemonId,
        request: HubRequest,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<Reply> {
        Ok(match request {
            HubRequest::Status => self.status(deadline).await,
            HubRequest::ProfileList => self.profile_list(),
            HubRequest::ProfileTransition { intent } => Reply::ProfileTransition {
                operation_id: intent.operation_id,
                result: self.transition(&intent, sender, Asking::Execution).await,
            },
            HubRequest::ProfileTransitionLookup { intent } => Reply::ProfileTransition {
                operation_id: intent.operation_id,
                result: self.transition(&intent, sender, Asking::Lookup).await,
            },
            HubRequest::ProfileReceiptLookup { intent } => Reply::ProfileReceipt {
                operation_id: intent.operation_id,
                result: self.receipt(&intent, sender),
            },
            HubRequest::SetDefaultProfile { profile_name } => Reply::SetDefaultProfile {
                success: self.set_default(&profile_name)?,
            },
            HubRequest::KeyRotation => self.rotate_on_request().await?,
        })
    }

    /// Hold `intent` to its asker and to this installation.
    ///
    /// What binds an intent to its asker is the key the asker's session
    /// authenticated, never a name the request states.
    fn admitted(
        &self,
        intent: &TransitionIntent,
        sender: DaemonId,
    ) -> Result<(), TransitionFailure> {
        if intent.requested_by != sender {
            return Err(TransitionFailure::Unauthorized);
        }
        if intent.validate().is_err()
            || intent.target != ProfileId::of_profile(&self.install_ns, intent.profile.as_ref())
        {
            return Err(TransitionFailure::InvalidIntent);
        }
        Ok(())
    }

    /// Execute `intent`, or look up what the secrets daemon retains of its
    /// execution, for the asker whose id is `sender`; then observe the
    /// secrets daemon's state, which alone says what is active now:
    /// retained execution is not current authorization.
    async fn transition(
        &mut self,
        intent: &TransitionIntent,
        sender: DaemonId,
        asking: Asking,
    ) -> Result<TransitionStatus, TransitionFailure> {
        self.admitted(intent, sender)?;
        let result = match asking {
            Asking::Execution => self.execute(intent).await,
            Asking::Lookup => {
                let lookup = SecretsRequest::TransitionExecutionLookup {
                    intent: intent.clone(),
                };
                match activation::ask(&self.hub, lookup).await {
                    Ok(response) => intent.status_in(&response),
                    Err(error) => {
                        tracing::error!(%error, operation = %intent.operation_id, "the operation's lookup is not answered");
                        Err(TransitionFailure::PersistenceUnavailable)
                    }
                }
            }
        };
        self.reconcile_secrets_state().await;
        result
    }

    /// Execute `intent`, announcing its beginning and its end.
    ///
    /// An activation is of a configured profile under an applied policy. A
    /// deactivation is neither: access is revoked even after configuration
    /// removes the profile, and the secrets daemon owns the activation
    /// state, so no local view vetoes a revocation.
    async fn execute(
        &mut self,
        intent: &TransitionIntent,
    ) -> Result<TransitionStatus, TransitionFailure> {
        if intent.desired == ProfileAvailability::Active {
            if let Err(error) = self.application.policy() {
                tracing::warn!(%error, profile = %intent.profile, "activation denied: the accepted policy is not applied");
                return Err(TransitionFailure::Unauthorized);
            }
            if !self.configured(&intent.profile, "activate") {
                return Err(TransitionFailure::InvalidIntent);
            }
        }
        let started = Instant::now();
        self.announce(&activation::begun(intent));
        let result = activation::execute(intent.clone(), &self.hub, &mut self.audit).await;
        self.announce(&activation::ended(intent, &result, started.elapsed()));
        match &result {
            Ok(status) => {
                tracing::info!(profile = %intent.profile, desired = ?intent.desired, ?status, "profile transition executed");
            }
            Err(failure) => {
                tracing::warn!(profile = %intent.profile, desired = ?intent.desired, ?failure, "profile transition not executed");
            }
        }
        result
    }

    /// The audit log's receipt of `intent`'s execution, as JSON, for the
    /// asker whose id is `sender`. Evidence of what happened; it conveys no
    /// authorization.
    fn receipt(
        &mut self,
        intent: &TransitionIntent,
        sender: DaemonId,
    ) -> Result<Vec<u8>, TransitionFailure> {
        self.admitted(intent, sender)?;
        match self.audit.execution_receipt(intent) {
            Ok(Some(receipt)) => serde_json::to_vec(&receipt).map_err(|error| {
                tracing::error!(%error, operation = %intent.operation_id, "the receipt is not encoded");
                TransitionFailure::PersistenceUnavailable
            }),
            Ok(None) => Err(TransitionFailure::PersistenceUnavailable),
            Err(error) => {
                tracing::error!(%error, operation = %intent.operation_id, "the receipt is not retrieved");
                Err(TransitionFailure::PersistenceUnavailable)
            }
        }
    }

    /// Every configured profile, under its installation-scoped id, active
    /// or not as the secrets daemon's standing account says.
    fn profile_list(&self) -> Reply {
        let now = Instant::now();
        let profiles = self
            .config_profile_names
            .iter()
            .map(|name| ProfileSummary {
                id: ProfileId::of_profile(&self.install_ns, name.as_ref()),
                name: name.clone(),
                is_active: self.vaults.is_active(now, name),
                is_default: *name == self.default_profile_name,
            })
            .collect();
        Reply::ProfileList { profiles }
    }

    /// Whether `profile_name` is configured; a request naming another is
    /// logged and refused.
    fn configured(&self, profile_name: &TrustProfileName, request: &str) -> bool {
        let configured = self.config_profile_names.contains(profile_name);
        if !configured {
            tracing::warn!(profile = %profile_name, request, "the profile is not configured");
        }
        configured
    }

    /// Make a configured profile the default: the context engine's default
    /// and the one `status` reports, recorded and announced when it
    /// changed.
    fn set_default(&mut self, profile_name: &TrustProfileName) -> anyhow::Result<bool> {
        if !self.configured(profile_name, "set default") {
            return Ok(false);
        }
        tracing::info!(previous = %self.default_profile_name, new = %profile_name, "set default profile requested");
        self.default_profile_name = profile_name.clone();
        let current = ProfileId::of_profile(&self.install_ns, profile_name.as_ref());
        if let Some(previous) = self.context_engine.set_default(current) {
            self.default_changed(previous, current)?;
        }
        Ok(true)
    }

    /// Record and announce the default profile's change from `previous` to
    /// `current` (the clipboard daemon files new entries under the
    /// default).
    fn default_changed(&mut self, previous: ProfileId, current: ProfileId) -> anyhow::Result<()> {
        self.record(AuditAction::DefaultProfileChanged { previous, current })?;
        self.announce(&Event::DefaultProfileChanged { previous, current });
        Ok(())
    }

    /// Apply `reload`: rebuild the context engine, the default profile and
    /// the activatable profile names from its configuration, then
    /// acknowledge and announce it. The path of the configuration watcher,
    /// of SIGHUP (`systemctl reload`) and of startup.
    ///
    /// # Errors
    ///
    /// When a changed default is not recorded.
    pub(crate) fn reload(&mut self, reload: Reload) -> anyhow::Result<()> {
        let previous = ProfileId::of_profile(&self.install_ns, self.default_profile_name.as_ref());
        let config = &reload.snapshot.config;
        self.context_engine = super::context::context_engine(config, &self.install_ns);
        self.default_profile_name = config.global.default_profile.clone();
        self.config_profile_names = super::context::profile_names(config);
        tracing::info!(
            default_profile = %self.default_profile_name,
            "context engine rebuilt from the reloaded configuration"
        );
        if let Some(event) = reload.applied_event(self.hub.daemon_id()) {
            self.announce(&event);
            let current =
                ProfileId::of_profile(&self.install_ns, self.default_profile_name.as_ref());
            if current != previous {
                self.default_changed(previous, current)?;
            }
        }
        Ok(())
    }

    /// Evaluate a context signal: a changed default profile is the default
    /// `status` reports, recorded and announced.
    ///
    /// # Errors
    ///
    /// When the change is not recorded.
    pub(crate) fn context_changed(&mut self, signal: &ContextSignal) -> anyhow::Result<()> {
        let previous = self.context_engine.default_profile();
        let Some(current) = self
            .context_engine
            .evaluate(signal)
            .filter(|&current| current != previous)
        else {
            return Ok(());
        };
        tracing::info!(%previous, new_default = %current, ?signal, "default profile changed by the context engine");
        if let Some(name) =
            super::context::profile_named(&self.config_profile_names, &self.install_ns, current)
        {
            self.default_profile_name = name.clone();
        } else {
            tracing::error!(
                profile = %current,
                "the context engine chose a profile that is not configured"
            );
        }
        self.default_changed(previous, current)
    }

    /// Act on one event a daemon told the hub, which has carried it on to
    /// its subscribers already. Who told it is the daemon its session was
    /// admitted as, which the hub has held to who may publish the event:
    /// nothing the event states of its sender is read.
    ///
    /// # Errors
    ///
    /// When an audit record is not committed.
    pub(crate) async fn told(&mut self, told: Told) -> anyhow::Result<()> {
        let Told {
            publisher, event, ..
        } = told;
        match event {
            Event::DaemonStarted {
                daemon_id,
                announcement,
            } => {
                self.enforcements.record(publisher, &announcement);
                if self
                    .daemon_tracker
                    .track(publisher, announcement.incarnation)
                {
                    self.daemon_restarted(publisher, daemon_id).await?;
                }
            }
            Event::VaultUnlocked { profile } => {
                self.vaults.unlocked(&profile);
                tracing::info!(%profile, "vault unlocked");
            }
            Event::VaultsLocked { profiles } => {
                self.vaults.locked(&profiles);
                tracing::info!(
                    audit = "security",
                    ?profiles,
                    "vault(s) locked (none named: every vault)"
                );
            }
            // The secrets daemon's account of a secret operation, kept in
            // the audit log.
            Event::SecretOperationAudit {
                action,
                profile,
                key,
                requester,
                requester_name,
                outcome,
            } => self.record(AuditAction::SecretOperationAudited {
                action,
                profile,
                key,
                requester,
                requester_name,
                outcome,
            })?,
            // Every other event is its subscribers': the profile daemon
            // does nothing with it. Named, so that an event added is
            // decided here.
            Event::DaemonStopped { .. }
            | Event::ConfigReloaded { .. }
            | Event::WindowFocused { .. }
            | Event::WindowMoved { .. }
            | Event::WorkspaceSwitched { .. }
            | Event::LayoutChanged { .. }
            | Event::WmOverlayShown
            | Event::WmOverlayDismissed
            | Event::ClipboardChanged { .. }
            | Event::ClipboardEntryExpired { .. }
            | Event::ClipboardScopeSealed { .. }
            | Event::HotkeyFired { .. }
            | Event::LayerChanged { .. }
            | Event::MacroTriggered { .. }
            | Event::SecretResolved { .. }
            | Event::SecretExpired { .. }
            | Event::SsoSessionExpired { .. }
            | Event::AppLaunched { .. }
            | Event::QuerySubmitted { .. }
            // The hub's own to say (`serve::publisher`): no end tells the
            // hub one, and one that did was refused before it came here.
            | Event::ProfileActivationBegun { .. }
            | Event::ProfileActivated { .. }
            | Event::ProfileDeactivationBegun { .. }
            | Event::ProfileDeactivated { .. }
            | Event::ProfileActivationFailed { .. }
            | Event::ProfileDeactivationFailed { .. }
            | Event::DefaultProfileChanged { .. }
            | Event::ContextChanged { .. }
            | Event::KeyRotationPending { .. }
            | Event::KeyRotationComplete { .. }
            | Event::PolicyApplied { .. }
            | Event::AgentConnected { .. }
            | Event::AgentDisconnected { .. }
            | Event::InstallationCreated { .. }
            | Event::AuthorizationRequired { .. }
            | Event::AuthorizationGrant { .. }
            | Event::AuthorizationDenied { .. }
            | Event::AuthorizationTimeout { .. }
            | Event::DelegationRevoked { .. }
            | Event::HeartbeatRenewed { .. }
            | Event::FederationSessionEstablished { .. }
            | Event::FederationSessionTerminated { .. }
            | Event::PostureEvaluated { .. } => {}
        }
        Ok(())
    }

    /// `daemon` started again, now under the id `id`: revoke the key it
    /// holds, issue one under the next generation, and announce it so the
    /// daemon dials under it from then on.
    ///
    /// A key that is not issued leaves the daemon's registration as it was
    /// and is logged: the daemon goes on under the key it has.
    async fn daemon_restarted(&mut self, daemon: Daemon, id: DaemonId) -> anyhow::Result<()> {
        tracing::warn!(
            audit = "security",
            event_type = "daemon-restart-detected",
            %daemon,
            daemon_id = %id,
            "daemon restart detected: its key is revoked and a new one issued"
        );
        // The account held is the run's before; this run has given none.
        if daemon == Daemon::Secrets {
            self.vaults.forget(
                "the secrets daemon started again and has given no account of its vaults yet",
            );
            tracing::warn!(
                audit = "security",
                event_type = "vaults-account-forgotten",
                "the secrets daemon restarted: its account of the vaults is forgotten"
            );
        }
        let reissued = match self.hub.reissue(daemon).await {
            Ok(reissued) => reissued,
            Err(error) => {
                tracing::error!(%error, %daemon, "a restarted daemon's key is not reissued");
                return Ok(());
            }
        };
        tracing::info!(
            audit = "security",
            event_type = "key-revocation",
            %daemon,
            generation = reissued.generation,
            "the key before is revoked and a new key registered"
        );
        self.record(AuditAction::KeyRevoked {
            daemon_name: daemon.name().into(),
            reason: "crash-restart-detected".into(),
            generation: reissued.generation,
        })?;
        self.announce(&Event::KeyRotationPending {
            daemon_name: daemon.name().into(),
            new_pubkey: reissued.key,
            grace_period_s: KEY_ROTATION_GRACE,
        });
        Ok(())
    }

    /// Record a refusal the hub made of an end that sent what it may not:
    /// written where every other decision of the installation is, with who
    /// was refused, what for, and of whom it was asked.
    ///
    /// # Errors
    ///
    /// When the record is not committed.
    pub(crate) fn refused(&mut self, refused: RefusedSend) -> anyhow::Result<()> {
        let (operation, asked_of) = match refused.what {
            RefusedWhat::Request { name, server } => (name, Some(server.name().to_owned())),
            RefusedWhat::Event { name } => (name, None),
            // The session itself, closed for what it kept sending: each
            // refusal before it has its own record here.
            RefusedWhat::Session { refusals } => {
                tracing::warn!(refusals, "a session is closed for the refusals it caused");
                (
                    "session closed: more refusals than a session may cause",
                    None,
                )
            }
        };
        tracing::warn!(
            audit = "access-denied",
            sender = %refused.sender,
            sender_name = ?refused.principal,
            operation,
            asked_of = ?asked_of,
            "the bus refused what an end may not send"
        );
        self.record(AuditAction::BusSendRefused {
            sender: refused.sender,
            sender_name: refused.principal,
            operation: operation.to_owned(),
            asked_of,
        })
    }

    /// The status reply: the secrets daemon's account of its vaults, asked
    /// for now, or the one before with its age while it stands, or that
    /// none is known; and the enforcement of every daemon in session with the
    /// hub.
    ///
    /// The status is answered inside the time its asker waits, `deadline`.
    /// A secrets daemon that holds no session is not waited for: that it
    /// holds none is known now, and the account before is reported with
    /// that. One in session is asked within half of what is left, which
    /// leaves the other half for this answer to reach its asker.
    async fn status(&mut self, deadline: tokio::time::Instant) -> Reply {
        if self.hub.connected().contains(&Daemon::Secrets) {
            let now = tokio::time::Instant::now();
            let left = deadline.saturating_duration_since(now);
            let asked =
                activation::ask_by(&self.hub, SecretsRequest::SecretsState, now + left / 2).await;
            self.account_renewed(asked);
        } else {
            self.account_renewed(Err(format!(
                "{} holds no session with the hub",
                Daemon::Secrets
            )));
        }
        let uptime_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Reply::Status {
            default_profile: self.default_profile_name.clone(),
            daemon_uptimes_ms: vec![(self.hub.daemon_id(), uptime_ms)],
            vaults: self.vaults.report(Instant::now()),
            enforcement: self.enforcements.report(&self.hub.connected()),
            connections: self.hub.connections(Some(self.audit_meters.measured())),
        }
    }

    /// Ask the secrets daemon for its account of its vaults and keep it.
    /// A request that goes unanswered, or is answered with another reply,
    /// is logged with why and leaves the account before standing until its
    /// time is out: loss of contact establishes neither that a vault is
    /// locked nor that a profile is still active.
    pub(crate) async fn reconcile_secrets_state(&mut self) {
        let asked = activation::ask(&self.hub, SecretsRequest::SecretsState).await;
        self.account_renewed(asked);
    }

    /// Keep the secrets daemon's answer to a state request as its account,
    /// or record why it is not renewed.
    fn account_renewed(&mut self, asked: Result<Reply, String>) {
        let unanswered = match asked {
            Ok(Reply::SecretsState {
                locked,
                active_profiles,
                lock_state,
            }) => {
                self.vaults
                    .told(Instant::now(), locked, active_profiles, lock_state);
                return;
            }
            Ok(other) => format!(
                "the secrets daemon answered its state request with {}",
                other.name()
            ),
            Err(error) => format!("the secrets daemon did not answer: {error}"),
        };
        tracing::warn!(
            reason = unanswered,
            "the secrets daemon's account of its vaults is not renewed"
        );
        self.vaults.unanswered(unanswered);
    }
}

/// What a transition request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    /// The transition's execution.
    Execution,
    /// What is retained of its execution; nothing is executed.
    Lookup,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str) -> TrustProfileName {
        TrustProfileName::try_from(name).unwrap()
    }

    /// An account of `work` unlocked and active and `home` locked.
    fn told_at(vaults: &mut Vaults, at: Instant) {
        vaults.told(
            at,
            false,
            vec![profile("work")],
            Ok(BTreeMap::from([
                (profile("work"), false),
                (profile("home"), true),
            ])),
        );
    }

    #[test]
    fn with_no_account_the_vaults_are_not_known_and_no_profile_is_said_active_or_inactive() {
        let vaults = Vaults::unknown("no account yet");
        let now = Instant::now();
        assert_eq!(
            vaults.report(now),
            VaultsObserved::Unknown {
                reason: "no account yet".into()
            }
        );
        assert_eq!(vaults.is_active(now, &profile("work")), None);
    }

    #[test]
    fn an_account_is_reported_with_its_age_while_it_stands_and_not_after() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown("no account yet");
        told_at(&mut vaults, given);

        let later = given + Duration::from_secs(40);
        let VaultsObserved::Observed {
            observed_ms_ago,
            locked,
            active_profiles,
            ..
        } = vaults.report(later)
        else {
            panic!("an account 40 s old stands");
        };
        assert_eq!((observed_ms_ago, locked), (40_000, false));
        assert_eq!(active_profiles, [profile("work")]);
        assert_eq!(vaults.is_active(later, &profile("work")), Some(true));
        assert_eq!(vaults.is_active(later, &profile("home")), Some(false));

        let at_the_bound = given + ACCOUNT_STANDS_FOR;
        assert!(matches!(
            vaults.report(at_the_bound),
            VaultsObserved::Observed { .. }
        ));
        let past = at_the_bound + Duration::from_millis(1);
        assert!(matches!(
            vaults.report(past),
            VaultsObserved::Unknown { .. }
        ));
        assert_eq!(vaults.is_active(past, &profile("work")), None);
    }

    #[test]
    fn an_unanswered_request_leaves_the_account_standing_and_names_why_once_it_does_not() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown("no account yet");
        told_at(&mut vaults, given);
        vaults.unanswered("the secrets daemon did not answer: timeout".into());
        assert!(
            matches!(
                vaults.report(given + Duration::from_secs(31)),
                VaultsObserved::Observed { locked: false, .. }
            ),
            "one request unanswered establishes nothing"
        );
        assert_eq!(
            vaults.report(given + ACCOUNT_STANDS_FOR + Duration::from_secs(1)),
            VaultsObserved::Unknown {
                reason: "the secrets daemon did not answer: timeout".into()
            }
        );
    }

    /// An account that stands after an unanswered request is reported with
    /// why it is not renewed, and one the secrets daemon gave since is
    /// reported without.
    #[test]
    fn a_standing_account_states_why_it_is_not_renewed_until_it_is() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown("no account yet");
        let unrenewed = |vaults: &Vaults| match vaults.report(given) {
            VaultsObserved::Observed { unrenewed, .. } => unrenewed,
            other @ VaultsObserved::Unknown { .. } => panic!("no account stands: {other:?}"),
        };
        told_at(&mut vaults, given);
        assert_eq!(unrenewed(&vaults), None);
        vaults.unanswered("sesame-daemon-secrets holds no session with the hub".into());
        assert_eq!(
            unrenewed(&vaults).as_deref(),
            Some("sesame-daemon-secrets holds no session with the hub")
        );
        told_at(&mut vaults, given);
        assert_eq!(unrenewed(&vaults), None);
    }

    #[test]
    fn a_secrets_daemon_that_started_again_has_given_no_account() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown("no account yet");
        told_at(&mut vaults, given);
        vaults.forget("started again");
        assert_eq!(
            vaults.report(given),
            VaultsObserved::Unknown {
                reason: "started again".into()
            }
        );
    }

    #[test]
    fn what_the_secrets_daemon_announces_changes_the_account_it_gave() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown("no account yet");
        told_at(&mut vaults, given);

        vaults.unlocked(&profile("home"));
        vaults.locked(&[profile("work")]);
        let VaultsObserved::Observed {
            locked,
            active_profiles,
            lock_state,
            ..
        } = vaults.report(given)
        else {
            panic!("the account stands");
        };
        assert!(!locked, "home is unlocked");
        assert!(active_profiles.is_empty(), "work is locked: not active");
        assert_eq!(
            lock_state,
            Ok(BTreeMap::from([
                (profile("work"), true),
                (profile("home"), false)
            ]))
        );

        vaults.locked(&[]);
        assert!(matches!(
            vaults.report(given),
            VaultsObserved::Observed { locked: true, .. }
        ));

        let mut none = Vaults::unknown("no account yet");
        none.unlocked(&profile("work"));
        none.locked(&[]);
        assert!(
            matches!(none.report(given), VaultsObserved::Unknown { .. }),
            "an announcement is no account"
        );
    }

    #[test]
    fn a_daemon_announced_under_another_incarnation_has_started_again() {
        let mut tracker = DaemonTracker::default();
        let first = uuid::Uuid::from_u128(1);
        let second = uuid::Uuid::from_u128(2);
        assert!(!tracker.track(Daemon::Wm, first), "the first start");
        assert!(
            !tracker.track(Daemon::Wm, first),
            "the same process, announced again under its rotated key"
        );
        assert!(tracker.track(Daemon::Wm, second), "started again");
        assert!(
            !tracker.track(Daemon::Input, first),
            "daemons are tracked apart"
        );
        assert!(!tracker.track(Daemon::Wm, second));
    }

    /// The report is the profile daemon's own enforcement, then each daemon's
    /// that is in session and announced one, in `Daemon::ALL` order, each
    /// as its announcement states its confinement and its process.
    #[test]
    fn the_enforcement_report_is_of_the_daemons_in_session_that_announced_one() {
        use sesame_types::v1::{Confinement, ProcessEnforcement, TransportIo, UserNamespace};
        let process = |mapped| ProcessEnforcement {
            transport_io: TransportIo::Ring,
            user_namespace: UserNamespace::Private { mapped },
            custody_home: None,
            unit_unenforced: vec![],
            process_unenforced: vec![],
            helper_unenforced: vec![],
        };
        let enforcement = |confinement, mapped| DaemonEnforcement {
            confinement,
            process: process(mapped),
        };
        let announcement = |confinement: Confinement, mapped| DaemonAnnouncement {
            incarnation: uuid::Uuid::from_u128(1),
            version: "0".into(),
            capabilities: vec![],
            confinement,
            process: process(mapped),
        };
        let own = enforcement(Confinement::Unsupported, 0);
        let mut enforcements = Enforcements::new(own.clone());
        enforcements.record(Daemon::Launcher, &announcement(Confinement::UnitOnly, 1));
        enforcements.record(Daemon::Wm, &announcement(Confinement::Unsupported, 2));
        assert_eq!(
            enforcements.report(&[Daemon::Launcher, Daemon::Wm, Daemon::Snippets]),
            [
                (Daemon::Profile, own.clone()),
                (Daemon::Wm, enforcement(Confinement::Unsupported, 2)),
                (Daemon::Launcher, enforcement(Confinement::UnitOnly, 1)),
            ],
            "a daemon in session that announced nothing (snippets) is absent"
        );
        assert_eq!(
            enforcements.report(&[Daemon::Wm]),
            [
                (Daemon::Profile, own),
                (Daemon::Wm, enforcement(Confinement::Unsupported, 2))
            ],
            "a daemon no longer in session (launcher) is absent"
        );
    }
}
