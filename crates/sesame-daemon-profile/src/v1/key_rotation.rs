//! Key rotation: the key of every end the hub admits (each daemon's and
//! the user's) replaced in two phases with a grace period between them.
//!
//! A rotation bounds how long a key is good for anything: from the second
//! phase the key before admits no dial and holds no session. Phase 1
//! writes each principal's new key into that principal's own key directory
//! (the only key a daemon's sandbox grants it), admits it beside the key
//! the principal has, and announces it. Each daemon's session reads the
//! key and dials a second session under it; the hub carries new requests
//! there and closes the session under the key before once every request
//! already carried to it is settled, so none is lost to the swap. Phase 2,
//! after the grace period, makes each new key the only one its principal
//! is admitted under and closes every session still under the key before:
//! an end that did not dial again is ended, and dials under the new key
//! when its supervisor starts it again. A principal whose key was reissued
//! in between (a restart) already holds a newer key and is left as it is.

use anyhow::Context;
use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::provisioned::{ExchangeClock, Steps};
use sesame_types::v1::Principal;
use sesame_types::v1::{Event, Reply, RotationFailure, Unrotated};

use super::dispatch::Orchestrator;
use super::runtime::KEY_ROTATION_GRACE;

/// A rotation between its phases: each principal phase 1 issued a pending
/// key to, with the generation its registration was under then.
#[derive(Debug, Default)]
pub(crate) struct PendingRotation {
    generations: Vec<(Principal, u64)>,
}

impl Orchestrator {
    /// Rotation phase 1: issue, admit and announce a new key for every
    /// principal, then schedule phase 2 after the grace period. Returns
    /// once the keys are announced; it does not wait.
    ///
    /// A principal whose key is not issued keeps the key it has and is
    /// left out of the rotation; the others rotate.
    ///
    /// # Errors
    ///
    /// `Ok(Err(..))` when a rotation is already between its phases, or
    /// naming every principal whose key was not issued. `Err` when a
    /// rotation's audit record is not committed.
    pub(crate) async fn begin_key_rotation(
        &mut self,
        io: &impl Steps<Io: ExchangeClock>,
    ) -> anyhow::Result<Result<(), RotationFailure>> {
        if self.pending_rotation.is_some() {
            return Ok(Err(RotationFailure::InProgress));
        }
        let mut pending = PendingRotation::default();
        if pending
            .generations
            .try_reserve_exact(Principal::ADMITTED.len())
            .is_err()
        {
            return Ok(Err(RotationFailure::Storage));
        }
        let mut failed: Option<Unrotated> = None;
        for principal in Principal::ADMITTED {
            let name = principal.name();
            let identity = match principal {
                Principal::User => Unrotated::user(),
                Principal::Daemon(daemon) => {
                    Unrotated::daemon(daemon).context("the hub cannot hold a client key")?
                }
            };
            let mut keep = || failed = Some(failed.map_or(identity, |set| set.union(identity)));
            let Some(generation) = self.hub.generation(principal) else {
                tracing::error!(
                    principal = name,
                    "an admitted principal holds no registered key; not rotated"
                );
                keep();
                continue;
            };
            let new_pubkey = match self.hub.begin_rotation(principal).await {
                Ok(public) => public,
                Err(error) => {
                    tracing::error!(
                        principal = name,
                        errno = sesame_types::v1::PrivateCause::errno(&error),
                        "a rotated key is not issued"
                    );
                    keep();
                    continue;
                }
            };
            pending.generations.push((principal, generation));
            self.record(
                io,
                AuditAction::KeyRotationStarted {
                    principal,
                    generation,
                },
            )
            .await?;
            // Admitted before it is announced, so the dial under the new
            // key is recognised.
            self.announce(&Event::KeyRotationPending {
                daemon_name: name.into(),
                new_pubkey,
                grace_period_s: KEY_ROTATION_GRACE,
            })
            .await;
            tracing::info!(
                audit = "key-management",
                event_type = "key-rotation-pending",
                principal = name,
                generation,
                grace_period_s = KEY_ROTATION_GRACE,
                "key rotation announced"
            );
        }
        if !pending.generations.is_empty() {
            self.pending_rotation = Some(pending);
            self.schedule_rotation_phase2();
        }
        Ok(match failed {
            None => Ok(()),
            Some(principals) => Err(RotationFailure::NotIssued { principals }),
        })
    }

    /// Rotation phase 2: make each pending key the only one its principal
    /// is admitted under, close the sessions still under the key before,
    /// and record and announce each.
    ///
    /// # Errors
    ///
    /// When a rotation's audit record is not committed.
    pub(crate) async fn finish_key_rotation(&mut self) -> anyhow::Result<()> {
        let Some(pending) = self.pending_rotation.take() else {
            tracing::warn!("rotation phase 2 signalled with no rotation between its phases");
            return Ok(());
        };
        for (principal, generation) in pending.generations {
            let name = principal.name();
            let current = self.hub.generation(principal);
            if current != Some(generation) {
                tracing::info!(
                    audit = "key-management",
                    event_type = "rotation-skipped",
                    principal = name,
                    rotated_generation = generation,
                    current_generation = ?current,
                    "the key was reissued during the grace period; its rotation is skipped"
                );
                continue;
            }
            if !self.hub.finalize_rotation(principal) {
                tracing::warn!(principal = name, "no pending key to make current");
                continue;
            }
            let generation = self.hub.generation(principal).with_context(|| {
                format!("{name} holds no registered key after its rotation was finalized")
            })?;
            self.record(
                &super::audit::daemon_io(),
                AuditAction::KeyRotationCompleted {
                    principal,
                    generation,
                },
            )
            .await?;
            tracing::info!(
                audit = "key-management",
                event_type = "key-rotation-complete",
                principal = name,
                generation,
                "key rotation finalized"
            );
            self.announce(&Event::KeyRotationComplete {
                daemon_name: name.into(),
            })
            .await;
        }
        Ok(())
    }

    /// Run rotation phase 1 for a request: the reply carries why it did
    /// not begin, or which keys were not issued.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_key_rotation`].
    pub(crate) async fn rotate_on_request(
        &mut self,
        io: &impl ExchangeClock,
    ) -> anyhow::Result<Reply> {
        tracing::info!(audit = "key-management", "key rotation requested");
        let error = self.begin_key_rotation(io).await?.err();
        if let Some(error) = &error {
            tracing::error!(%error, "the requested key rotation did not complete phase 1");
        }
        Ok(Reply::KeyRotation { error })
    }
}
