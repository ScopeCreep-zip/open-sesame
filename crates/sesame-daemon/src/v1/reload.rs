//! Consumer-owned configuration application, distinct from source acceptance.

use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::Context as _;
use sesame_bus::v1::dialler::Dialler;
use sesame_config::v1::{ConfigSnapshot, ConfigState, ReconcileTrigger};
use sesame_types::v1::{
    ApplicationFailure, ConfigApplication, ConfigAttempt, ConfigConsumerStatus, ConfigRevision,
    Event, PrivateCause, ReconcileStatus, RestartField,
};

#[derive(Debug)]
struct Applied {
    snapshot: Option<ConfigSnapshot>,
    application: ConfigApplication,
    rejection: Option<PrivateCause>,
}

impl Applied {
    /// Whether this consumer applied exactly the observation `observed`:
    /// the one rule authorization and retry decide by.
    fn is_current(&self, observed: &ConfigSnapshot) -> bool {
        matches!(self.application, ConfigApplication::Applied { revision } if revision == observed.revision)
            && self
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.observation == observed.observation)
    }
}

/// Readable consumer application state; only a reload acknowledgement publishes into it.
#[derive(Clone)]
pub struct ConfigApplicationState {
    observed: ConfigState,
    trigger: ReconcileTrigger,
    startup: sesame_config::v1::Config,
    applied: Arc<Mutex<Applied>>,
}

impl std::fmt::Debug for ConfigApplicationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigApplicationState")
            .field("observed", &self.observed)
            .field("startup", &self.startup)
            .field("applied", &self.applied)
            .finish_non_exhaustive()
    }
}

impl ConfigApplicationState {
    pub(crate) fn new(
        observed: ConfigState,
        trigger: ReconcileTrigger,
        startup: sesame_config::v1::Config,
    ) -> Self {
        Self {
            observed,
            trigger,
            startup,
            applied: Arc::new(Mutex::new(Applied {
                snapshot: None,
                application: ConfigApplication::Pending,
                rejection: None,
            })),
        }
    }

    /// The application record, under its lock. A panic while holding it
    /// leaves no record that can be trusted, so poisoning is fatal.
    fn lock(&self) -> MutexGuard<'_, Applied> {
        self.applied
            .lock()
            .expect("configuration application lock poisoned")
    }

    /// Request and await the same reconciliation used by events and the timer.
    ///
    /// # Errors
    ///
    /// The reconciliation task stops or the on-disk configuration is rejected.
    pub(crate) async fn reconcile(&self) -> anyhow::Result<()> {
        let trigger = self.trigger.clone();
        tokio::task::spawn_blocking(move || trigger.reconcile())
            .await
            .context("configuration reconciliation task failed")??;
        Ok(())
    }

    /// Apply the configuration as it is on disk now, and announce it on
    /// `client`'s session when that changes what is applied. For a request
    /// decided by files its asker may just have written, which the watch
    /// reports only later. A consumer calls it that prepares no resource
    /// for a configuration: one that does applies candidates in its loop
    /// (`ConfigWatch::reload`).
    ///
    /// # Errors
    ///
    /// The configuration on disk is unreadable, rejected or requires a
    /// restart. What was applied stays applied, and [`policy`](Self::policy)
    /// is unavailable.
    pub async fn converge(&self, client: &Dialler) -> anyhow::Result<()> {
        self.reconcile().await?;
        if self.needs_retry()? {
            self.begin()?.applied(client).await;
        }
        Ok(())
    }

    /// Whether the latest accepted observation still awaits application: a
    /// failed or abandoned attempt is retried on the reconciliation timer.
    pub(crate) fn needs_retry(&self) -> anyhow::Result<bool> {
        let observed = self.observed.snapshot()?;
        let applied = self.lock();
        Ok(observed.status.reconciliation == ReconcileStatus::Accepted
            && match applied.application {
                ConfigApplication::Pending | ConfigApplication::Rejected { .. } => true,
                ConfigApplication::Applied { .. } => !applied.is_current(&observed),
                ConfigApplication::Applying { .. } | ConfigApplication::RestartRequired { .. } => {
                    false
                }
            })
    }

    /// Record loss of a resource previously acknowledged by this consumer.
    pub fn resource_lost(&self, reason: ApplicationFailure, cause: Option<PrivateCause>) {
        let mut applied = self.lock();
        if let Some(snapshot) = &applied.snapshot {
            applied.application = ConfigApplication::Rejected {
                revision: snapshot.revision,
                reason,
            };
            applied.rejection = cause;
        }
    }

    /// Configuration actually committed by this consumer.
    ///
    /// # Errors
    ///
    /// The consumer has not applied its startup configuration.
    pub fn snapshot(&self) -> anyhow::Result<ConfigSnapshot> {
        self.lock()
            .snapshot
            .clone()
            .ok_or_else(|| anyhow::anyhow!("configuration has not been applied"))
    }

    /// Acquire accepted policy only when the consumer has applied that observation.
    ///
    /// # Errors
    ///
    /// Observation failure, pending application, rejection, or restart-required changes.
    pub fn policy(&self) -> sesame_types::v1::Result<sesame_config::v1::Config> {
        use sesame_types::v1::{ConfigError, Error};

        let unavailable = |cause: Error| Error::PolicyUnavailable(PrivateCause::new(cause));
        let observed = self.observed.snapshot().map_err(unavailable)?;
        observed
            .status
            .reconciliation
            .into_result()
            .map_err(unavailable)?;
        let applied = self.lock();
        if !applied.is_current(&observed) {
            let failure = match applied.application {
                ConfigApplication::Rejected { reason, .. } => ConfigError::Application {
                    reason,
                    cause: applied.rejection.clone(),
                },
                ConfigApplication::Pending
                | ConfigApplication::Applying { .. }
                | ConfigApplication::Applied { .. }
                | ConfigApplication::RestartRequired { .. } => ConfigError::Unapplied,
            };
            return Err(unavailable(Error::Config(failure)));
        }
        Ok(observed.config)
    }

    /// Observe acceptance and application independently.
    ///
    /// # Errors
    ///
    /// The observation lock is poisoned.
    pub fn status(&self) -> anyhow::Result<ConfigConsumerStatus> {
        let observed = self.observed.snapshot()?;
        let applied = self.lock();
        let application = match &applied.application {
            ConfigApplication::Applied { .. } if !applied.is_current(&observed) => {
                ConfigApplication::Pending
            }
            application => application.clone(),
        };
        Ok(ConfigConsumerStatus {
            accepted: Some(observed.revision),
            applied: applied.snapshot.as_ref().map(|snapshot| snapshot.revision),
            observation: observed.status,
            application,
        })
    }

    /// The fields of `candidate` this process cannot change while running:
    /// those its startup read (sandbox floor, bus, cryptography) and the
    /// installation identity it applied.
    fn restart_fields(
        &self,
        candidate: &ConfigSnapshot,
        previous: Option<&ConfigSnapshot>,
    ) -> anyhow::Result<Vec<RestartField>> {
        let mut fields = Vec::new();
        if candidate.config.global.sandbox != self.startup.global.sandbox {
            fields.push(RestartField::Sandbox);
        }
        if candidate.config.global.ipc != self.startup.global.ipc {
            fields.push(RestartField::Ipc);
        }
        if candidate.config.crypto()? != self.startup.crypto()? {
            fields.push(RestartField::Crypto);
        }
        if let Some(identity) = previous.and_then(|previous| previous.installation.as_ref())
            && Some(identity) != candidate.installation.as_ref()
        {
            fields.push(RestartField::Installation);
        }
        Ok(fields)
    }

    pub(crate) fn begin(&self) -> anyhow::Result<Reload> {
        let snapshot = self.observed.snapshot()?;
        snapshot.status.reconciliation.into_result()?;
        let attempt = ConfigAttempt::new();
        let fields = {
            let mut applied = self.lock();
            let fields = self.restart_fields(&snapshot, applied.snapshot.as_ref())?;
            applied.rejection = None;
            applied.application = ConfigApplication::Applying {
                revision: snapshot.revision,
                attempt,
            };
            fields
        };
        let reload = Reload {
            snapshot: Box::new(snapshot),
            attempt,
            state: self.clone(),
            finished: false,
        };
        if fields.is_empty() {
            Ok(reload)
        } else {
            let names: Vec<_> = fields.iter().copied().map(RestartField::name).collect();
            let reason = format!("configuration requires restart: {}", names.join(", "));
            reload.restart_required(fields);
            anyhow::bail!(reason)
        }
    }
}

/// A candidate whose owner must confirm resource application or record its failure.
#[derive(Debug)]
#[must_use = "configuration candidates require a resource acknowledgement or rejection"]
pub struct Reload {
    /// Coherent candidate to prepare and apply. Boxed: a reload travels in
    /// every daemon's wake-up enum beside small variants.
    pub snapshot: Box<ConfigSnapshot>,
    attempt: ConfigAttempt,
    state: ConfigApplicationState,
    finished: bool,
}

impl Reload {
    /// Correlates an asynchronous resource acknowledgement with this attempt.
    #[must_use]
    pub fn attempt(&self) -> ConfigAttempt {
        self.attempt
    }

    /// Record failure while retaining the previous applied configuration.
    pub fn reject(mut self, reason: ApplicationFailure, cause: Option<PrivateCause>) {
        self.finish_rejected(reason, cause);
    }

    /// Record fields requiring process replacement, retaining the applied configuration.
    fn restart_required(mut self, fields: Vec<RestartField>) {
        let revision = self.snapshot.revision;
        self.finish(
            ConfigApplication::RestartRequired { revision, fields },
            None,
        );
    }

    fn finish_rejected(&mut self, reason: ApplicationFailure, cause: Option<PrivateCause>) {
        let revision = self.snapshot.revision;
        self.finish(ConfigApplication::Rejected { revision, reason }, cause);
    }

    /// Record `result` for this attempt unless a later attempt superseded
    /// it; on acknowledgement, record the settings adopted by resources even if
    /// observation advanced, but certify success only for the current observation.
    fn finish(&mut self, result: ConfigApplication, cause: Option<PrivateCause>) -> bool {
        self.finished = true;
        let mut applied = self.state.lock();
        if !matches!(applied.application, ConfigApplication::Applying { attempt, .. } if attempt == self.attempt)
        {
            return false;
        }
        if matches!(result, ConfigApplication::Applied { .. }) {
            let revision = self.snapshot.revision;
            // A stale resource completion cannot certify a newer observation.
            let current = match self.state.observed.snapshot() {
                Ok(current) => current,
                Err(error) => {
                    applied.application = ConfigApplication::Rejected {
                        revision,
                        reason: ApplicationFailure::Observation,
                    };
                    applied.rejection = Some(PrivateCause::new(error));
                    return false;
                }
            };
            applied.snapshot = Some(ConfigSnapshot::clone(&self.snapshot));
            if current.observation != self.snapshot.observation
                || current.status.reconciliation != ReconcileStatus::Accepted
            {
                applied.application = ConfigApplication::Rejected {
                    revision,
                    reason: ApplicationFailure::Superseded,
                };
                return false;
            }
        }
        applied.application = result;
        applied.rejection = cause;
        true
    }

    /// Commit after resource acknowledgement: the revision applied, when
    /// this attempt is the one that applied it.
    fn commit(mut self) -> Option<ConfigRevision> {
        let revision = self.snapshot.revision;
        self.finish(ConfigApplication::Applied { revision }, None)
            .then_some(revision)
    }

    /// Commit after resource acknowledgement; only this transition creates
    /// a success event. For the hub, which publishes its own events under
    /// its own daemon id; a daemon in session with it uses
    /// [`Self::applied`].
    #[must_use]
    pub fn applied_event(self, daemon_id: sesame_types::v1::DaemonId) -> Option<Event> {
        self.commit().map(|revision| Event::ConfigReloaded {
            daemon_id,
            revision,
        })
    }

    /// Commit acknowledged resources and announce the applied revision on
    /// `client`'s session, under the daemon id the session has when it is
    /// sent. A failed publication is logged.
    pub async fn applied(self, client: &Dialler) {
        if let Some(revision) = self.commit()
            && let Err(error) = client.announce_reloaded(revision).await
        {
            tracing::warn!(event = "ConfigReloaded", %error, "bus publish failed");
        }
    }
}

impl Drop for Reload {
    fn drop(&mut self) {
        if !self.finished {
            self.finish_rejected(ApplicationFailure::Abandoned, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (
        tempfile::TempDir,
        sesame_layout::v1::Layout,
        crate::v1::ConfigWatch,
    ) {
        let root = tempfile::tempdir().unwrap();
        let layout = sesame_layout::v1::Layout::under(root.path());
        layout.bootstrap().unwrap();
        let watch = crate::v1::watch_config(&layout, sesame_config::v1::Config::default()).unwrap();
        (root, layout, watch)
    }

    #[tokio::test]
    async fn installation_restart_compares_the_admitted_identity() {
        let (_root, _layout, watch) = fixture();
        let state = watch.application();
        let mut previous = state.observed.snapshot().unwrap();
        let installation = |machine| {
            sesame_config::v1::InstallationConfig::new(
                uuid::Uuid::from_u128(7),
                None,
                Some(machine),
            )
        };
        previous.installation = Some(installation("one"));
        let mut candidate = previous.clone();
        let changes =
            |candidate: &ConfigSnapshot| state.restart_fields(candidate, Some(&previous)).unwrap();
        assert_eq!(changes(&candidate), Vec::<RestartField>::new());
        candidate.installation = Some(installation("two"));
        assert_eq!(changes(&candidate), [RestartField::Installation]);
        candidate.installation = None;
        assert_eq!(changes(&candidate), [RestartField::Installation]);
        assert_eq!(
            state.restart_fields(&previous, Some(&candidate)).unwrap(),
            Vec::<RestartField>::new()
        );
    }

    #[tokio::test]
    async fn acknowledgement_and_abandonment_preserve_application_truth() {
        let (_root, _layout, mut watch) = fixture();
        let error = watch.application().policy().unwrap_err();
        assert_eq!(error.class(), "policy-unavailable");
        assert_eq!(
            sesame_types::v1::Diagnostic(&error).to_string(),
            "authorization policy unavailable"
        );
        assert!(
            std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<sesame_types::v1::PrivateCause>()
                .unwrap()
                .inspect::<sesame_types::v1::Error>()
                .is_some()
        );
        let initial = watch.candidate().unwrap();
        let revision = initial.snapshot.revision;
        assert!(
            initial
                .applied_event(sesame_types::v1::DaemonId::new())
                .is_some()
        );
        assert!(watch.application().policy().is_ok());
        drop(watch.candidate().unwrap());
        let status = watch.application().status().unwrap();
        assert_eq!(status.applied, Some(revision));
        assert!(matches!(
            status.application,
            ConfigApplication::Rejected {
                reason: ApplicationFailure::Abandoned,
                ..
            }
        ));
        assert!(watch.application().policy().is_err());
        assert!(watch.application().needs_retry().unwrap());
    }

    #[tokio::test]
    async fn rejected_configuration_keeps_the_diagnostic_local_until_retry() {
        let (_root, _layout, mut watch) = fixture();
        let _ = watch
            .candidate()
            .unwrap()
            .applied_event(sesame_types::v1::DaemonId::new());
        let state = watch.application().clone();
        state.resource_lost(
            ApplicationFailure::ResourceLost,
            Some(PrivateCause::new(std::io::Error::from_raw_os_error(13))),
        );
        for expected in [
            ApplicationFailure::ResourceLost,
            ApplicationFailure::Preparation,
        ] {
            if expected == ApplicationFailure::Preparation {
                watch.candidate().unwrap().reject(
                    expected,
                    Some(PrivateCause::new(std::io::Error::other("private-marker"))),
                );
            }
            let status = state.status().unwrap();
            assert!(matches!(status.application,
                ConfigApplication::Rejected { reason, .. } if reason == expected));
            assert!(!format!("{status:?}").contains("private-marker"));
            let error = state.policy().unwrap_err();
            let cause = std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<PrivateCause>()
                .unwrap();
            assert!(matches!(
                cause.inspect::<sesame_types::v1::Error>(),
                Some(sesame_types::v1::Error::Config(sesame_types::v1::ConfigError::Application {
                    reason, cause: Some(native),
                })) if *reason == expected && native.inspect::<std::io::Error>().is_some()
            ));
            assert_eq!(
                PrivateCause::errno(&error),
                (expected == ApplicationFailure::ResourceLost).then_some(13)
            );
            assert!(!format!("{error:?}").contains("private-marker"));
            assert!(state.needs_retry().unwrap());
        }
        let _ = watch
            .candidate()
            .unwrap()
            .applied_event(sesame_types::v1::DaemonId::new());
        assert!(state.policy().is_ok());
        assert!(state.lock().rejection.is_none());
    }

    #[tokio::test]
    async fn a_failure_without_a_native_cause_cannot_inherit_one() {
        use sesame_types::v1::{ConfigError, Error};

        let (_root, _layout, mut watch) = fixture();
        let revision = watch.candidate().unwrap().commit().unwrap();
        let state = watch.application().clone();
        for expected in [
            ApplicationFailure::ShortcutsEnded,
            ApplicationFailure::RendererUnavailable,
            ApplicationFailure::RendererPending,
        ] {
            state.resource_lost(
                ApplicationFailure::ResourceLost,
                Some(PrivateCause::new(std::io::Error::from_raw_os_error(13))),
            );
            let superseded = watch.candidate().unwrap();
            if expected == ApplicationFailure::RendererPending {
                watch.candidate().unwrap().reject(expected, None);
            } else {
                state.resource_lost(expected, None);
            }
            superseded.reject(
                ApplicationFailure::RendererUnconfirmed,
                Some(PrivateCause::new(std::io::Error::from_raw_os_error(13))),
            );
            let status = state.status().unwrap();
            assert_eq!(status.applied, Some(revision));
            assert_eq!(
                status.application,
                ConfigApplication::Rejected {
                    revision,
                    reason: expected
                }
            );
            let Error::PolicyUnavailable(cause) = state.policy().unwrap_err() else {
                panic!("resource failure must block policy");
            };
            assert!(matches!(
                cause.inspect::<Error>(),
                Some(Error::Config(ConfigError::Application { reason, cause: None }))
                    if *reason == expected
            ));
            assert!(state.needs_retry().unwrap());
            assert_eq!(watch.candidate().unwrap().commit(), Some(revision));
            assert!(state.policy().is_ok());
        }
    }

    #[tokio::test]
    async fn superseded_attempt_cannot_acknowledge_the_new_attempt() {
        let (_root, _layout, mut watch) = fixture();
        let old = watch.candidate().unwrap();
        let current = watch.candidate().unwrap();
        assert!(
            old.applied_event(sesame_types::v1::DaemonId::new())
                .is_none()
        );
        assert!(matches!(watch.application().status().unwrap().application,
            ConfigApplication::Applying { attempt, .. } if attempt == current.attempt()));
        assert!(
            current
                .applied_event(sesame_types::v1::DaemonId::new())
                .is_some()
        );
    }

    #[tokio::test]
    async fn failed_observation_and_restart_changes_block_policy() {
        let (_root, layout, mut watch) = fixture();
        let _ = watch
            .candidate()
            .unwrap()
            .applied_event(sesame_types::v1::DaemonId::new());
        std::fs::write(layout.config_file().unwrap(), "[broken").unwrap();
        assert!(watch.reconcile().await.is_err());
        assert!(watch.application().policy().is_err());
        std::fs::write(
            layout.config_file().unwrap(),
            "[global.ipc]\nchannel_capacity = 17\n",
        )
        .unwrap();
        watch.reconcile().await.unwrap();
        assert!(watch.candidate().is_err());
        assert!(matches!(
            watch.application().status().unwrap().application,
            ConfigApplication::RestartRequired { .. }
        ));
        assert!(watch.application().policy().is_err());
    }

    #[tokio::test]
    async fn stale_observation_completion_reports_adoption_without_convergence() {
        let (_root, layout, mut watch) = fixture();
        let old = watch.candidate().unwrap();
        let old_revision = old.snapshot.revision;
        std::fs::write(layout.config_file().unwrap(), "[profiles.work]\n").unwrap();
        watch.reconcile().await.unwrap();
        assert!(
            old.applied_event(sesame_types::v1::DaemonId::new())
                .is_none()
        );
        let status = watch.application().status().unwrap();
        assert_eq!(status.applied, Some(old_revision));
        assert_ne!(status.accepted, status.applied);
        assert!(status.converged().is_err());
        assert!(watch.application().policy().is_err());
        assert!(
            watch
                .candidate()
                .unwrap()
                .applied_event(sesame_types::v1::DaemonId::new())
                .is_some()
        );
        assert!(watch.application().policy().is_ok());
        assert!(watch.application().status().unwrap().converged().is_ok());
    }

    #[tokio::test]
    async fn returning_to_identical_sources_requires_a_new_observation_acknowledgement() {
        let (_root, layout, mut watch) = fixture();
        let initial = watch.candidate().unwrap();
        let revision = initial.snapshot.revision;
        assert!(
            initial
                .applied_event(sesame_types::v1::DaemonId::new())
                .is_some()
        );
        let path = layout.config_file().unwrap();
        std::fs::write(&path, "[profiles.work]\n").unwrap();
        watch.reconcile().await.unwrap();
        std::fs::remove_file(&path).unwrap();
        watch.reconcile().await.unwrap();

        let status = watch.application().status().unwrap();
        assert_eq!(status.accepted, Some(revision));
        assert_eq!(status.applied, Some(revision));
        assert!(status.converged().is_err());
        assert!(watch.application().policy().is_err());
        assert!(watch.application().needs_retry().unwrap());
        assert!(
            watch
                .candidate()
                .unwrap()
                .applied_event(sesame_types::v1::DaemonId::new())
                .is_some()
        );
        assert!(watch.application().status().unwrap().converged().is_ok());
    }
}
