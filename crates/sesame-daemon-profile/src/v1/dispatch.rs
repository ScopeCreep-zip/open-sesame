//! The profile daemon's state and what it does with the bus: answers the
//! requests the hub serves itself, acts on the events the daemons tell it,
//! records the hub's refusals, runs the context engine, applies
//! configuration reloads, and reconciles its view of the vaults with the
//! secrets daemon.

use std::collections::{HashMap, TryReserveError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::audit::daemon_io;
use anyhow::Context;
use dcbor::TryClone;
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::{AnswerError, Served};
use sesame_bus::v1::hub::{Hub, RefusedSend, RefusedWhat, Told};
use sesame_daemon::v1::{ConfigApplicationState, Reload};
use sesame_profile::v1::audit::provisioned::{ExchangeClock, RuntimeIo, Steps};
use sesame_profile::v1::{AuditAction, ContextEngine, ContextSignal, Refused};
use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::identifier::Operation;
use sesame_types::v1::{
    AccountFailure, AuditMeters, AuditReceipt, Daemon, DaemonAnnouncement, DaemonEnforcement,
    DaemonId, DaemonRequest, DaemonUptime, EnforcementReport, Event, HubRequest, HubStatus,
    Incarnation, ProfileAvailability, ProfileId, ProfileSummary, Reply, Request, SecretsRequest,
    SecurityLevel, TransitionFailure, TransitionIntent, TransitionStatus, TrustProfileName,
    VaultInventory, VaultsObserved,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::activation;
use super::activation::Outcome;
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
                confinement: announcement.confinement,
                process: announcement.process.clone(),
            },
        );
    }

    /// The report `status` gives: the profile daemon's own enforcement, then
    /// that of each daemon of `connected` (in session with the hub now), in
    /// `Daemon::ALL` order. A daemon in session that announced nothing is
    /// absent.
    pub(crate) fn report(&self, connected: &[Daemon]) -> Vec<EnforcementReport> {
        std::iter::once(EnforcementReport {
            daemon: Daemon::Profile,
            enforcement: self.own.clone(),
        })
        .chain(Daemon::ALL.into_iter().filter_map(|daemon| {
            (daemon != Daemon::Profile && connected.contains(&daemon))
                .then(|| self.announced.get(&daemon))
                .flatten()
                .map(|enforcement| EnforcementReport {
                    daemon,
                    enforcement: enforcement.clone(),
                })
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
    incarnations: HashMap<Daemon, Incarnation>,
}

impl DaemonTracker {
    /// Note that `daemon` announced itself as `incarnation`. True when it
    /// had announced another before: the daemon has started again.
    pub(crate) fn track(&mut self, daemon: Daemon, incarnation: Incarnation) -> bool {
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
    /// Cleared on renewal. A stale account without a later failure expired.
    failure: Option<AccountFailure>,
}

/// The secrets daemon's account of its vaults, given at `at`.
struct Account {
    at: Instant,
    active: Vec<TrustProfileName>,
    lock_state: VaultInventory,
}

impl Vaults {
    /// No account, for `reason`.
    pub(crate) fn unknown(reason: AccountFailure) -> Self {
        Self {
            account: None,
            failure: Some(reason),
        }
    }

    /// Keep a copy of the secrets daemon's account, given at `now`: later
    /// announcements change it. A refused copy leaves the account before.
    fn told(
        &mut self,
        now: Instant,
        active_profiles: &Vec<TrustProfileName>,
        lock_state: &VaultInventory,
    ) -> Result<(), TryReserveError> {
        let mut active = active_profiles.try_clone()?;
        active.sort_unstable();
        active.dedup();
        self.account = Some(Account {
            at: now,
            active,
            lock_state: lock_state.try_clone()?,
        });
        self.failure = None;
        Ok(())
    }

    /// A request for the account went unanswered, for `reason`. The
    /// account before stands until its time is out, reported with the
    /// reason it is not renewed.
    fn unanswered(&mut self, reason: AccountFailure) {
        self.failure = Some(reason);
    }

    /// Whatever was known is known no longer, for `reason`: the secrets
    /// daemon that gave the account is not the one running now.
    fn forget(&mut self, reason: AccountFailure) {
        *self = Self::unknown(reason);
    }

    // Never keep an earlier unlocked observation after a failed update.
    fn update(&mut self, profile: &TrustProfileName, locked: bool) {
        let Some(Account {
            lock_state: VaultInventory::Known(lock_state),
            ..
        }) = &mut self.account
        else {
            return;
        };
        if let Some(held) = lock_state.get_mut::<str>(profile) {
            *held = locked;
            return;
        }
        let kept = profile
            .try_clone()
            .and_then(|name| lock_state.insert(name, locked));
        if kept.is_err() {
            tracing::error!("vault announcement storage unavailable");
            self.forget(AccountFailure::Unanswered);
        }
    }

    /// The secrets daemon announced that the vaults of `profiles` are
    /// locked; none named means every vault.
    fn locked(&mut self, profiles: &[TrustProfileName]) {
        let Some(account) = &mut self.account else {
            return;
        };
        if profiles.is_empty() {
            account.active.clear();
            if let VaultInventory::Known(lock_state) = &mut account.lock_state {
                for (_, locked) in lock_state.iter_mut() {
                    *locked = true;
                }
            }
            return;
        }
        for profile in profiles {
            if let Ok(index) = account.active.binary_search(profile) {
                account.active.remove(index);
            }
        }
        for profile in profiles {
            self.update(profile, true);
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
            .map(|account| account.active.binary_search(profile).is_ok())
    }

    /// What is reported at `now`.
    fn report(&self, now: Instant) -> Result<VaultsObserved, TryReserveError> {
        Ok(match self.standing(now) {
            Some(account) => VaultsObserved::Observed {
                observed_ms_ago: u64::try_from(
                    now.saturating_duration_since(account.at).as_millis(),
                )
                .unwrap_or(u64::MAX),
                active_profiles: account.active.try_clone()?,
                lock_state: account.lock_state.try_clone()?,
                unrenewed: self.failure,
            },
            None => VaultsObserved::Unknown {
                reason: self.failure.unwrap_or(AccountFailure::Expired),
            },
        })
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
    pub(crate) async fn announce(&self, event: &Event) {
        if let Err(error) = self.hub.publish(event, SecurityLevel::Internal).await {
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
    pub(crate) async fn record(
        &mut self,
        io: &impl Steps<Io: ExchangeClock>,
        action: AuditAction,
    ) -> anyhow::Result<()> {
        self.audit
            .append(&io.step(), action)
            .await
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
        question: Served<HubRequest, Request>,
    ) -> anyhow::Result<()> {
        let name = question.name();
        let started = Instant::now();
        let answered = match question {
            Served::OfItself(asked) => {
                let DaemonRequest::ConfigStatus = asked.request();
                tracing::info!(
                    request = name,
                    asker = asked.asker().principal().name(),
                    "request received"
                );
                match self.application.status() {
                    Ok(status) => {
                        let reply = Reply::ConfigStatus {
                            daemon: Daemon::Profile,
                            status,
                        };
                        asked.reply(&reply).await
                    }
                    Err(error) => {
                        tracing::error!(%error, "the configuration status is unavailable");
                        asked
                            .refuse(Refusal::Failed, "configuration status unavailable")
                            .await
                    }
                }
            }
            Served::Own(asked) => {
                tracing::info!(
                    request = name,
                    asker = asked.asker().principal().name(),
                    "request received"
                );
                // The asker's id is its key's, as the hub admitted it: what a
                // request states of its requester is held to it.
                let sender = asked.asker().daemon_id();
                match self.answer(sender, asked.request(), asked.deadline()).await {
                    Ok(reply) => asked.reply(&reply).await,
                    Err(error) if error.is::<TryReserveError>() => {
                        tracing::error!(operation = name, "reply storage unavailable");
                        asked
                            .refuse(Refusal::Failed, "reply storage unavailable")
                            .await
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        given(answered, name);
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
        request: &HubRequest,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<Reply> {
        let io = RuntimeIo::until(deadline);
        Ok(match request {
            HubRequest::Status => self.status(deadline).await?,
            HubRequest::ProfileList => self.profile_list()?,
            HubRequest::ProfileTransition { intent } => {
                self.transition(&io, intent, sender, Asking::Execution)
                    .await?
            }
            HubRequest::ProfileTransitionLookup { intent } => {
                self.transition(&io, intent, sender, Asking::Lookup).await?
            }
            HubRequest::ProfileReceiptLookup { intent } => Reply::ProfileReceipt {
                operation_id: intent.operation_id,
                result: self.receipt(&io, intent, sender).await.into(),
            },
            HubRequest::SetDefaultProfile { profile_name } => Reply::SetDefaultProfile {
                success: self.set_default(&io, profile_name).await?,
            },
            HubRequest::KeyRotation => self.rotate_on_request(&io).await?,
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
        io: &impl ExchangeClock,
        intent: &TransitionIntent,
        sender: DaemonId,
        asking: Asking,
    ) -> anyhow::Result<Reply> {
        if let Err(failure) = self.admitted(intent, sender) {
            return Ok(intent.answer(Err(failure)));
        }
        let result = match asking {
            Asking::Execution => self.execute(io, intent).await,
            Asking::Lookup => {
                let lookup = SecretsRequest::TransitionExecutionLookup {
                    intent: intent.try_clone()?,
                };
                let response = activation::ask_by(&self.hub, lookup, io.expires()).await;
                activation::lookup_status(intent, response.as_deref().ok())
            }
        };
        self.reconcile_secrets_state().await;
        match result {
            Ok(status) => Ok(intent.answer(Ok(status))),
            Err(Outcome::Refused(failure)) => Ok(intent.answer(Err(failure))),
            Err(Outcome::Uncertain(reason)) => Ok(intent.answer_uncertain(reason)),
            Err(Outcome::Storage(error)) => Err(error.into()),
        }
    }

    /// Execute `intent`, announcing its beginning and its end.
    ///
    /// An activation is of a configured profile under an applied policy. A
    /// deactivation is neither: access is revoked even after configuration
    /// removes the profile, and the secrets daemon owns the activation
    /// state, so no local view vetoes a revocation.
    async fn execute(
        &mut self,
        io: &impl ExchangeClock,
        intent: &TransitionIntent,
    ) -> Result<TransitionStatus, Outcome> {
        if intent.desired == ProfileAvailability::Active {
            if let Err(error) = self.application.policy() {
                tracing::warn!(%error, profile = %intent.profile, "activation denied: the accepted policy is not applied");
                return Err(TransitionFailure::Unauthorized.into());
            }
            if !self.configured(&intent.profile, "activate") {
                return Err(TransitionFailure::InvalidIntent.into());
            }
        }
        let started = Instant::now();
        self.announce(&activation::begun(intent)).await;
        let result = activation::execute(io, intent, &self.hub, &mut self.audit).await;
        self.announce(&activation::ended(intent, &result, started.elapsed()))
            .await;
        match &result {
            Ok(status) => {
                tracing::info!(profile = %intent.profile, desired = ?intent.desired, ?status, "profile transition status received");
            }
            Err(Outcome::Refused(failure)) => {
                tracing::warn!(profile = %intent.profile, desired = ?intent.desired, ?failure, "profile transition refused");
            }
            Err(Outcome::Uncertain(_) | Outcome::Storage(_)) => {}
        }
        result
    }

    /// The audit log's receipt of `intent`'s execution for the
    /// asker whose id is `sender`. Evidence of what happened; it conveys no
    /// authorization.
    async fn receipt(
        &mut self,
        io: &impl ExchangeClock,
        intent: &TransitionIntent,
        sender: DaemonId,
    ) -> Result<AuditReceipt, TransitionFailure> {
        self.admitted(intent, sender)?;
        match self.audit.execution_receipt(io, intent).await {
            Ok(Some(receipt)) => Ok(receipt.into()),
            Ok(None) => Err(TransitionFailure::PersistenceUnavailable),
            Err(error) => {
                tracing::error!(%error, operation = %intent.operation_id, "the receipt is not retrieved");
                Err(TransitionFailure::PersistenceUnavailable)
            }
        }
    }

    /// Every configured profile, under its installation-scoped id, active
    /// or not as the secrets daemon's standing account says.
    fn profile_list(&self) -> Result<Reply, TryReserveError> {
        let now = Instant::now();
        let mut profiles = Vec::new();
        profiles.try_reserve_exact(self.config_profile_names.len())?;
        for name in &self.config_profile_names {
            profiles.push(ProfileSummary {
                id: ProfileId::of_profile(&self.install_ns, name.as_ref()),
                name: name.try_clone()?,
                is_active: self.vaults.is_active(now, name),
                is_default: *name == self.default_profile_name,
            });
        }
        Ok(Reply::ProfileList { profiles })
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
    async fn set_default(
        &mut self,
        io: &impl ExchangeClock,
        profile_name: &TrustProfileName,
    ) -> anyhow::Result<bool> {
        if !self.configured(profile_name, "set default") {
            return Ok(false);
        }
        tracing::info!(previous = %self.default_profile_name, new = %profile_name, "set default profile requested");
        self.default_profile_name = profile_name.try_clone()?;
        let current = ProfileId::of_profile(&self.install_ns, profile_name.as_ref());
        if let Some(previous) = self.context_engine.set_default(current) {
            self.default_changed(io, previous, current).await?;
        }
        Ok(true)
    }

    /// Record and announce the default profile's change from `previous` to
    /// `current` (the clipboard daemon files new entries under the
    /// default).
    async fn default_changed(
        &mut self,
        io: &impl Steps<Io: ExchangeClock>,
        previous: ProfileId,
        current: ProfileId,
    ) -> anyhow::Result<()> {
        self.record(io, AuditAction::DefaultProfileChanged { previous, current })
            .await?;
        self.announce(&Event::DefaultProfileChanged { previous, current })
            .await;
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
    pub(crate) async fn reload(&mut self, reload: Reload) -> anyhow::Result<()> {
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
            self.announce(&event).await;
            let current =
                ProfileId::of_profile(&self.install_ns, self.default_profile_name.as_ref());
            if current != previous {
                self.default_changed(&daemon_io(), previous, current)
                    .await?;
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
    pub(crate) async fn context_changed(&mut self, signal: &ContextSignal) -> anyhow::Result<()> {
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
        self.default_changed(&daemon_io(), previous, current).await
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
        match &*event {
            Event::DaemonStarted {
                daemon_id,
                announcement,
            } => {
                self.enforcements.record(publisher, announcement);
                if self
                    .daemon_tracker
                    .track(publisher, announcement.incarnation)
                {
                    self.daemon_restarted(publisher, *daemon_id).await?;
                }
            }
            Event::VaultUnlocked { profile } => {
                self.vaults.update(profile, false);
                tracing::info!(%profile, "vault unlocked");
            }
            Event::VaultsLocked { profiles } => {
                self.vaults.locked(profiles);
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
                requester_principal,
                outcome,
            } => {
                let audited = AuditAction::SecretOperationAudited {
                    action: *action,
                    profile: profile.try_clone()?,
                    key: key.try_clone()?,
                    requester: *requester,
                    requester_principal: *requester_principal,
                    outcome: *outcome,
                };
                self.record(&daemon_io(), audited).await?;
            }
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
            self.vaults.forget(AccountFailure::Restarted);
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
        self.record(
            &daemon_io(),
            AuditAction::KeyRevoked {
                daemon,
                reason: sesame_types::v1::KeyRevocation::DaemonRestarted,
                generation: reissued.generation,
            },
        )
        .await?;
        self.announce(&Event::KeyRotationPending {
            principal: daemon.into(),
            new_pubkey: reissued.key.into(),
            grace_period_s: KEY_ROTATION_GRACE,
        })
        .await;
        Ok(())
    }

    /// Record a refusal the hub made of an end that sent what it may not:
    /// written where every other decision of the installation is, with who
    /// was refused, what for, and of whom it was asked.
    ///
    /// # Errors
    ///
    /// When the record is not committed.
    pub(crate) async fn refused(&mut self, refused: RefusedSend) -> anyhow::Result<()> {
        let sender_principal = refused.principal;
        // A name the bus states is one of its own operations' names; the
        // codec's refusal, which can state a character, is not carried on.
        let operation = |name: &'static str| {
            Operation::new(name)
                .map(|name| Refused::Operation { name })
                .map_err(|_| anyhow::anyhow!("a refused operation's name is no operation name"))
        };
        let (what, asked_of) = match refused.what {
            RefusedWhat::Request { name, server } => (operation(name)?, Some(server)),
            RefusedWhat::Event { name } => (operation(name)?, None),
            // The session itself, closed for what it kept sending: each
            // refusal before it has its own record here.
            RefusedWhat::Session { refusals } => (Refused::SessionClosed { refusals }, None),
        };
        tracing::warn!(
            audit = "access-denied",
            sender = %refused.sender,
            ?sender_principal,
            refused = ?what,
            asked_of = ?asked_of,
            "the bus refused what an end may not send"
        );
        self.record(
            &daemon_io(),
            AuditAction::BusSendRefused {
                sender: refused.sender,
                sender_principal,
                refused: what,
                asked_of,
            },
        )
        .await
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
    async fn status(&mut self, deadline: tokio::time::Instant) -> Result<Reply, TryReserveError> {
        if self.hub.connected().contains(&Daemon::Secrets) {
            let now = tokio::time::Instant::now();
            let left = deadline.saturating_duration_since(now);
            let asked =
                activation::ask_by(&self.hub, SecretsRequest::SecretsState, now + left / 2).await;
            self.account_renewed(&asked.map_err(|_| AccountFailure::Unanswered));
        } else {
            self.account_renewed(&Err(AccountFailure::Disconnected));
        }
        let uptime_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(Reply::Status(HubStatus {
            default_profile: self.default_profile_name.try_clone()?,
            daemon_uptimes_ms: vec![DaemonUptime {
                daemon_id: self.hub.daemon_id(),
                uptime_ms,
            }],
            vaults: self.vaults.report(Instant::now())?,
            enforcement: self.enforcements.report(&self.hub.connected()),
            connections: self.hub.connections(Some(self.audit_meters.measured())),
        }))
    }

    /// Ask the secrets daemon for its account of its vaults and keep it.
    /// A request that goes unanswered, or is answered with another reply,
    /// is logged with why and leaves the account before standing until its
    /// time is out: loss of contact establishes neither that a vault is
    /// locked nor that a profile is still active.
    pub(crate) async fn reconcile_secrets_state(&mut self) {
        let asked = activation::ask(&self.hub, SecretsRequest::SecretsState).await;
        self.account_renewed(&asked.map_err(|_| AccountFailure::Unanswered));
    }

    /// Keep the secrets daemon's answer to a state request as its account,
    /// or record why it is not renewed.
    fn account_renewed(&mut self, asked: &Result<Held<Reply>, AccountFailure>) {
        let unanswered = match asked.as_deref() {
            Ok(Reply::SecretsState {
                active_profiles,
                lock_state,
            }) => {
                let kept = self
                    .vaults
                    .told(Instant::now(), active_profiles, lock_state);
                if kept.is_ok() {
                    return;
                }
                tracing::error!("vault account storage unavailable");
                AccountFailure::Unanswered
            }
            Ok(_) => AccountFailure::WrongReply,
            Err(failure) => *failure,
        };
        tracing::warn!(
            reason = unanswered.description(),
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

    /// The inventory of these vaults, each with whether it is locked.
    fn known(vaults: &[(&str, bool)]) -> VaultInventory {
        let mut locks = sesame_types::v1::VaultLocks::default();
        for (name, locked) in vaults {
            assert_eq!(locks.insert(profile(name), *locked), Ok(None));
        }
        VaultInventory::Known(locks)
    }

    /// An account of `work` unlocked and active and `home` locked.
    fn told_at(vaults: &mut Vaults, at: Instant) {
        let inventory = known(&[("work", false), ("home", true)]);
        vaults.told(at, &vec![profile("work")], &inventory).unwrap();
    }

    #[test]
    fn with_no_account_the_vaults_are_not_known_and_no_profile_is_said_active_or_inactive() {
        let vaults = Vaults::unknown(AccountFailure::Awaiting);
        let now = Instant::now();
        assert_eq!(
            vaults.report(now).unwrap(),
            VaultsObserved::Unknown {
                reason: AccountFailure::Awaiting
            }
        );
        assert_eq!(vaults.is_active(now, &profile("work")), None);
    }

    #[test]
    fn an_account_is_reported_with_its_age_while_it_stands_and_not_after() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown(AccountFailure::Awaiting);
        told_at(&mut vaults, given);

        let later = given + Duration::from_secs(40);
        let report = vaults.report(later).unwrap();
        assert_eq!(report.locked(), Some(false));
        let VaultsObserved::Observed {
            observed_ms_ago,
            active_profiles,
            ..
        } = report
        else {
            panic!("an account 40 s old stands");
        };
        assert_eq!(observed_ms_ago, 40_000);
        assert_eq!(active_profiles, [profile("work")]);
        assert_eq!(vaults.is_active(later, &profile("work")), Some(true));
        assert_eq!(vaults.is_active(later, &profile("home")), Some(false));

        let at_the_bound = given + ACCOUNT_STANDS_FOR;
        assert!(matches!(
            vaults.report(at_the_bound).unwrap(),
            VaultsObserved::Observed { .. }
        ));
        let past = at_the_bound + Duration::from_millis(1);
        assert!(matches!(
            vaults.report(past).unwrap(),
            VaultsObserved::Unknown {
                reason: AccountFailure::Expired
            }
        ));
        assert_eq!(vaults.is_active(past, &profile("work")), None);
    }

    #[test]
    fn an_unanswered_request_leaves_the_account_standing_and_names_why_once_it_does_not() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown(AccountFailure::Awaiting);
        told_at(&mut vaults, given);
        vaults.unanswered(AccountFailure::Unanswered);
        assert_eq!(
            vaults
                .report(given + Duration::from_secs(31))
                .unwrap()
                .locked(),
            Some(false),
            "one request unanswered establishes nothing"
        );
        assert_eq!(
            vaults
                .report(given + ACCOUNT_STANDS_FOR + Duration::from_secs(1))
                .unwrap(),
            VaultsObserved::Unknown {
                reason: AccountFailure::Unanswered
            }
        );
    }

    /// An account that stands after an unanswered request is reported with
    /// why it is not renewed, and one the secrets daemon gave since is
    /// reported without.
    #[test]
    fn a_standing_account_states_why_it_is_not_renewed_until_it_is() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown(AccountFailure::Awaiting);
        let unrenewed = |vaults: &Vaults| match vaults.report(given).unwrap() {
            VaultsObserved::Observed { unrenewed, .. } => unrenewed,
            other @ VaultsObserved::Unknown { .. } => panic!("no account stands: {other:?}"),
        };
        told_at(&mut vaults, given);
        assert_eq!(unrenewed(&vaults), None);
        vaults.unanswered(AccountFailure::Disconnected);
        assert_eq!(unrenewed(&vaults), Some(AccountFailure::Disconnected));
        told_at(&mut vaults, given);
        assert_eq!(unrenewed(&vaults), None);
    }

    #[test]
    fn a_secrets_daemon_that_started_again_has_given_no_account() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown(AccountFailure::Awaiting);
        told_at(&mut vaults, given);
        vaults.forget(AccountFailure::Restarted);
        assert_eq!(
            vaults.report(given).unwrap(),
            VaultsObserved::Unknown {
                reason: AccountFailure::Restarted
            }
        );
    }

    #[test]
    fn what_the_secrets_daemon_announces_changes_the_account_it_gave() {
        let given = Instant::now();
        let mut vaults = Vaults::unknown(AccountFailure::Awaiting);
        told_at(&mut vaults, given);

        vaults.update(&profile("home"), false);
        vaults.locked(&[profile("work")]);
        let report = vaults.report(given).unwrap();
        assert_eq!(report.locked(), Some(false), "home is unlocked");
        let VaultsObserved::Observed {
            active_profiles,
            lock_state,
            ..
        } = report
        else {
            panic!("the account stands");
        };
        assert!(active_profiles.is_empty(), "work is locked: not active");
        assert_eq!(lock_state, known(&[("work", true), ("home", false)]));

        // A vault the account did not name is one it names from then on.
        vaults.update(&profile("new"), false);
        vaults.locked(&[profile("home")]);
        let VaultsObserved::Observed { lock_state, .. } = vaults.report(given).unwrap() else {
            panic!("the account stands");
        };
        assert_eq!(
            lock_state,
            known(&[("work", true), ("home", true), ("new", false)])
        );

        vaults.locked(&[]);
        assert_eq!(vaults.report(given).unwrap().locked(), Some(true));
        let unavailable = VaultInventory::Unavailable(sesame_types::v1::InventoryFailure::Io);
        vaults
            .told(given, &vec![profile("work")], &unavailable)
            .unwrap();
        vaults.update(&profile("home"), false);
        assert_eq!(vaults.report(given).unwrap().locked(), None);
        vaults.locked(&[]);
        assert_eq!(vaults.report(given).unwrap().locked(), None);
        assert_eq!(vaults.is_active(given, &profile("work")), Some(false));

        let mut none = Vaults::unknown(AccountFailure::Awaiting);
        none.update(&profile("work"), false);
        none.locked(&[]);
        assert!(
            matches!(none.report(given).unwrap(), VaultsObserved::Unknown { .. }),
            "an announcement is no account"
        );
    }

    #[test]
    fn a_daemon_announced_under_another_incarnation_has_started_again() {
        let mut tracker = DaemonTracker::default();
        let first = Incarnation::from_uuid(uuid::Uuid::from_u128(1));
        let second = Incarnation::from_uuid(uuid::Uuid::from_u128(2));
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
            unit_unenforced: sesame_types::v1::UnitProtections::EMPTY,
            process_unenforced: sesame_types::v1::ProcessProtections::EMPTY,
            helper_unenforced: sesame_types::v1::HelperProtections::EMPTY,
        };
        let enforcement = |confinement, mapped| DaemonEnforcement {
            confinement,
            process: process(mapped),
        };
        let announcement = |confinement: Confinement, mapped| DaemonAnnouncement {
            incarnation: Incarnation::from_uuid(uuid::Uuid::from_u128(1)),
            version: "0".parse().unwrap(),
            capabilities: sesame_types::v1::BusCapabilities::default(),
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
                EnforcementReport {
                    daemon: Daemon::Profile,
                    enforcement: own.clone()
                },
                EnforcementReport {
                    daemon: Daemon::Wm,
                    enforcement: enforcement(Confinement::Unsupported, 2)
                },
                EnforcementReport {
                    daemon: Daemon::Launcher,
                    enforcement: enforcement(Confinement::UnitOnly, 1)
                },
            ],
            "a daemon in session that announced nothing (snippets) is absent"
        );
        assert_eq!(
            enforcements.report(&[Daemon::Wm]),
            [
                EnforcementReport {
                    daemon: Daemon::Profile,
                    enforcement: own
                },
                EnforcementReport {
                    daemon: Daemon::Wm,
                    enforcement: enforcement(Confinement::Unsupported, 2)
                }
            ],
            "a daemon no longer in session (launcher) is absent"
        );
    }
}
