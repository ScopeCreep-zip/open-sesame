//! Factor submission: one factor of a vault's unlock, held to the
//! enrollment that admits it.

use super::policy::Progress;
use super::regulation::{self, Moment};
use super::{enrollment, policy};
use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::vault::{MasterKey, PARTIAL_UNLOCK_TIMEOUT, PartialUnlock, VaultState, verify};

use sesame_auth::v1::{FactorContribution, VaultMetadata};
use sesame_crypto::v1::SecureBytes;
use sesame_secrets::v1::{JitDelivery, SqlCipherStore};
use sesame_types::v1::{
    AuthFactorId, FactorFailure, PrivateCause, Reply, SecretAction, SecretOutcome, SensitiveBytes,
    TrustProfileName, UnlockRejectedReason,
};
use std::collections::{HashMap, TryReserveError};
use std::sync::Arc;
use tokio::time::Instant;

/// A `Reply::Factor` that does not accept the factor, for `error`.
fn rejected(profile: TrustProfileName, error: FactorFailure) -> Reply {
    Reply::Factor {
        accepted: false,
        unlock_complete: false,
        remaining_factors: vec![],
        remaining_additional: 0,
        profile,
        error: Some(error),
    }
}

async fn unregulated(
    ctx: &Context<'_>,
    requester: &Requester<'_>,
    profile: &TrustProfileName,
) -> FactorFailure {
    audit(
        ctx,
        requester,
        SecretAction::FactorSubmit,
        profile,
        None,
        SecretOutcome::RegulationUnavailable,
    )
    .await;
    FactorFailure::RegulationUnavailable
}

/// Record `factor_id`'s `key` in `partial` and evaluate `meta`'s policy
/// over what it now holds.
fn record(
    partial: &mut PartialUnlock,
    factor_id: AuthFactorId,
    key: SecureBytes,
    meta: &VaultMetadata,
    prepared: Progress,
) -> Progress {
    partial.received_factors.insert(factor_id, key);
    policy::reconcile(partial, |factor| meta.has_factor(*factor));
    prepared.evaluate(partial)
}

/// Only a failed key check consumes an attempt. Local failures leave
/// regulation unchanged, including failures from a previous worker.
async fn verify_submission(
    ctx: &mut Context<'_>,
    requester: &Requester<'_>,
    profile: &TrustProfileName,
    moment: Moment,
    master: &MasterKey,
    contribution: FactorContribution,
) -> Result<Option<SqlCipherStore>, FactorFailure> {
    let Ok(attempt) = ctx.regulator.prepare(requester.name, profile, moment) else {
        tracing::error!(
            class = "regulation-storage",
            "unlock attempt storage unavailable"
        );
        return Err(unregulated(ctx, requester, profile).await);
    };
    let state = &mut *ctx.vault_state;
    let error = match verify(&mut state.preparation, &state.layout, profile, master).await {
        Ok(store) => return Ok(store),
        Err(error) if error.is_memory_refusal() => {
            return Err(not_taken(ctx, requester, profile, &error).await);
        }
        Err(error) => error,
    };
    if !SqlCipherStore::key_rejected(&error) {
        tracing::error!(
            class = error.class(),
            errno = PrivateCause::errno(&error),
            "vault verification unavailable"
        );
        audit(
            ctx,
            requester,
            SecretAction::FactorSubmit,
            profile,
            None,
            SecretOutcome::FactorNotTaken,
        )
        .await;
        return Err(FactorFailure::VerificationUnavailable);
    }
    let (outcome, reason) = match contribution {
        FactorContribution::CompleteMasterKey => {
            (SecretOutcome::KeyRejected, FactorFailure::KeyRejected)
        }
        FactorContribution::FactorPiece => (
            SecretOutcome::CombinedKeyRejected,
            FactorFailure::CombinedKeyRejected,
        ),
    };
    tracing::warn!(%profile, outcome = outcome.label(), "vault key rejected");
    let Ok(refusal) = attempt.rejected().await else {
        return Err(unregulated(ctx, requester, profile).await);
    };
    if let Some(until) = refusal {
        tracing::warn!(
            audit = "unlock-regulated",
            requester = %requester.name,
            %profile,
            refused_for_s = until.saturating_sub(moment) / 1000,
            "failed unlock attempts reach the bound: further attempts are refused"
        );
    }
    audit(
        ctx,
        requester,
        SecretAction::FactorSubmit,
        profile,
        None,
        outcome,
    )
    .await;
    Err(reason)
}

/// Refuse a factor that protected memory has no room to take, verify or
/// record, for `error`, audited as `factor-not-taken`. Nothing is counted
/// against `requester`: the refusal says nothing of the key.
async fn not_taken(
    ctx: &Context<'_>,
    requester: &Requester<'_>,
    profile: &TrustProfileName,
    error: &(dyn std::error::Error + Send + Sync + 'static),
) -> FactorFailure {
    tracing::error!(
        class = "protected-memory",
        errno = PrivateCause::errno(error),
        "factor not taken"
    );
    audit(
        ctx,
        requester,
        SecretAction::FactorSubmit,
        profile,
        None,
        SecretOutcome::FactorNotTaken,
    )
    .await;
    FactorFailure::MemoryUnavailable
}

/// The reply and each retained table have independent lifetimes. Reserve
/// their identifiers before verification can consume an attempt.
struct Names {
    reply: TrustProfileName,
    partial: TrustProfileName,
    vault: TrustProfileName,
    master: TrustProfileName,
}

impl Names {
    fn reserve(
        mut name: impl FnMut() -> Result<TrustProfileName, TryReserveError>,
    ) -> Result<Self, TryReserveError> {
        Ok(Self {
            reply: name()?,
            partial: name()?,
            vault: name()?,
            master: name()?,
        })
    }
}

// Reserve all potential insertions before verification can consume an
// attempt. A new factor table stays local until the key is admitted.
fn reserve_tables(
    state: &mut VaultState,
    profile: &TrustProfileName,
    mut slot: impl FnMut() -> usize,
) -> Result<HashMap<AuthFactorId, SecureBytes>, TryReserveError> {
    state.master_keys.try_reserve(slot())?;
    state.vaults.try_reserve(slot())?;
    let mut received = HashMap::new();
    if let Some(partial) = state.partial_unlocks.get_mut(profile) {
        partial.received_factors.try_reserve(slot())?;
    } else {
        state.partial_unlocks.try_reserve(slot())?;
        received.try_reserve(slot())?;
    }
    Ok(received)
}

/// Handle `FactorSubmit`: verify and record the factor under the vault's
/// policy, and install the master key once the policy is satisfied.
///
/// The order: an applied authorization policy (an unlock increases
/// authority); not already unlocked; the requester not regulated for
/// this profile; the enrollment read and the factor enrolled; the key
/// verified against the vault database, where one factor is a whole key;
/// the factor recorded and the key installed, each under the enrollment
/// that admitted it and only while that enrollment still stands.
#[expect(
    clippy::too_many_lines,
    reason = "the order above is the unlock's security contract, read as one sequence; each \
              step's refusal is audited where it happens"
)]
pub(crate) async fn handle_factor_submit(
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    factor_id: AuthFactorId,
    key_material: &SensitiveBytes,
    profile: &TrustProfileName,
    audit_metadata: &sesame_types::v1::FactorMetadata,
    clock: fn() -> anyhow::Result<Moment>,
) -> Result<Reply, TryReserveError> {
    let names = Names::reserve(|| TrustProfileName::try_from(profile))?;
    if let Err(error) = ctx.config.policy() {
        tracing::warn!(
            class = error.class(),
            errno = PrivateCause::errno(&error),
            "factor refused"
        );
        audit(
            ctx,
            requester,
            SecretAction::FactorSubmit,
            profile,
            None,
            SecretOutcome::PolicyUnavailable,
        )
        .await;
        return Ok(rejected(names.reply, FactorFailure::PolicyUnavailable));
    }
    if ctx.vault_state.master_keys.contains_key(profile) {
        audit(
            ctx,
            requester,
            SecretAction::FactorSubmit,
            profile,
            None,
            SecretOutcome::AlreadyUnlocked,
        )
        .await;
        return Ok(Reply::UnlockRejected {
            reason: UnlockRejectedReason::AlreadyUnlocked,
            profile: Some(names.reply),
        });
    }
    if ctx.regulator.check_health().is_err() {
        return Ok(rejected(
            names.reply,
            unregulated(ctx, requester, profile).await,
        ));
    }
    let Some(moment) = regulation::sample(clock) else {
        return Ok(rejected(
            names.reply,
            unregulated(ctx, requester, profile).await,
        ));
    };
    if let Some(until) = ctx.regulator.refused_until(requester.name, profile, moment) {
        audit(
            ctx,
            requester,
            SecretAction::FactorSubmit,
            profile,
            None,
            SecretOutcome::Regulated,
        )
        .await;
        return Ok(rejected(
            names.reply,
            FactorFailure::Regulated {
                seconds: std::num::NonZeroU64::new(until.saturating_sub(moment) / 1000)
                    .unwrap_or(std::num::NonZeroU64::MIN),
            },
        ));
    }
    let now = Instant::now();

    let admission = match enrollment::admit(ctx.vault_state, profile).await {
        Ok(admission) => Arc::new(admission),
        Err(error) => {
            return Ok(rejected(
                names.reply,
                FactorFailure::Enrollment(error.report()),
            ));
        }
    };
    let meta = &admission.metadata;
    if !meta.has_factor(factor_id) {
        return Ok(rejected(
            names.reply,
            FactorFailure::NotEnrolled { factor: factor_id },
        ));
    }

    let prepared = Progress::prepare(
        &meta.auth_policy,
        meta.enrolled_factors.iter().map(|factor| factor.factor_id),
    )?;
    let received = reserve_tables(ctx.vault_state, profile, || 1)?;

    // Copied from the request's protected allocation into this one, and
    // once more for the partial unlock that retains it; every key of the
    // vault derives under its metadata's algorithm.
    let copies = SecureBytes::try_from_slice(key_material.as_bytes())
        .and_then(|key| Ok((key.try_clone()?, key)));
    let (retained, key) = match copies {
        Ok(copies) => copies,
        Err(error) => {
            return Ok(rejected(
                names.reply,
                not_taken(ctx, requester, profile, &error).await,
            ));
        }
    };
    let submitted = MasterKey {
        key,
        hkdf: meta.algorithms.hkdf,
    };
    // Any and policy modes: a factor unwraps the master key itself, so it
    // is verified against the vault database now, and the store it opens
    // is kept for the unlock it may complete. All mode: a piece is no key.
    let mut verified = None;
    if meta.contribution_type() == FactorContribution::CompleteMasterKey {
        match verify_submission(
            ctx,
            requester,
            profile,
            moment,
            &submitted,
            FactorContribution::CompleteMasterKey,
        )
        .await
        {
            Ok(store) => verified = store,
            Err(reason) => return Ok(rejected(names.reply, reason)),
        }
    }

    let owner = Arc::clone(&ctx.vault_state.owner);
    let scope = owner.scope::<VaultMetadata>();
    let deadline = now + sesame_types::v1::FACTOR_REPLY_TIMEOUT;
    let partial = ctx
        .vault_state
        .partial_unlocks
        .entry(names.partial)
        .or_insert_with(|| PartialUnlock {
            custody: Arc::clone(&admission),
            received_factors: received,
            deadline: now + PARTIAL_UNLOCK_TIMEOUT,
        });
    if partial.is_expired(Instant::now()) {
        ctx.vault_state.partial_unlocks.remove(profile);
        return Ok(rejected(names.reply, FactorFailure::Expired));
    }

    // Recorded under the enrollment that admitted the first factor, and
    // only while it still stands.
    let custody = Arc::clone(&partial.custody);
    let layout = ctx.vault_state.layout.clone();
    let deadline = deadline.min(partial.deadline);
    let recorded = custody
        .publish(
            &scope,
            &layout,
            profile,
            tokio::time::sleep_until(deadline),
            || record(partial, factor_id, retained, meta, prepared),
        )
        .await;
    let progress = match recorded {
        Ok(progress) => progress,
        Err(error) => {
            ctx.vault_state.partial_unlocks.remove(profile);
            audit(
                ctx,
                requester,
                SecretAction::FactorSubmit,
                profile,
                None,
                SecretOutcome::EnrollmentChanged,
            )
            .await;
            return Ok(rejected(
                names.reply,
                FactorFailure::Enrollment(error.report()),
            ));
        }
    };
    if !progress.complete() {
        tracing::info!(
            %profile,
            factor = %factor_id,
            remaining = ?progress.remaining,
            additional = progress.additional,
            "factor accepted, awaiting more"
        );
        audit(
            ctx,
            requester,
            SecretAction::FactorSubmit,
            profile,
            None,
            SecretOutcome::AcceptedPartial,
        )
        .await;
        return Ok(Reply::Factor {
            accepted: true,
            unlock_complete: false,
            remaining_factors: progress.remaining,
            remaining_additional: progress.additional,
            profile: names.reply,
            error: None,
        });
    }

    // The policy is satisfied. The partial unlock leaves the state with
    // its pieces, which are dropped (zeroized) at the end of this call.
    let Some(partial) = ctx.vault_state.partial_unlocks.remove(profile) else {
        return Ok(rejected(names.reply, FactorFailure::Lost));
    };
    let master = if meta.contribution_type() == FactorContribution::FactorPiece {
        // The combined key exists here first, so it is verified here: no
        // piece alone shows that the whole opens the vault.
        let pieces = partial
            .received_factors
            .iter()
            .map(|(id, piece)| (*id, piece.as_bytes()));
        let key =
            match sesame_auth::v1::combine_factor_pieces(profile, meta.algorithms.hkdf, pieces) {
                Ok(key) => key,
                Err(error) => {
                    return Ok(rejected(
                        names.reply,
                        not_taken(ctx, requester, profile, &error).await,
                    ));
                }
            };
        let combined = MasterKey {
            key,
            hkdf: meta.algorithms.hkdf,
        };
        match verify_submission(
            ctx,
            requester,
            profile,
            moment,
            &combined,
            FactorContribution::FactorPiece,
        )
        .await
        {
            Ok(store) => verified = store,
            Err(reason) => return Ok(rejected(names.reply, reason)),
        }
        combined
    } else {
        // Every factor unwraps the same master key; this submission's is
        // the one verified against the vault a moment ago.
        submitted
    };

    // Installed under the admitted enrollment, with the store the
    // verification opened: the vault is not opened a second time.
    let clearance = match ctx
        .regulator
        .clearance(requester.name, profile, tokio::time::sleep_until(deadline))
        .await
    {
        Ok(clearance) => clearance,
        Err(error) => {
            tracing::error!(
                class = "regulation-preparation",
                errno = PrivateCause::errno(error.as_ref()),
                "unlock regulation storage unavailable"
            );
            return Ok(rejected(
                names.reply,
                unregulated(ctx, requester, profile).await,
            ));
        }
    };
    let state = &mut *ctx.vault_state;
    let installed = partial
        .custody
        .publish(
            &scope,
            &layout,
            profile,
            tokio::time::sleep_until(deadline),
            move || {
                clearance.publish().map(|()| {
                    if let Some(store) = verified {
                        state
                            .vaults
                            .insert(names.vault, JitDelivery::new(store, state.ttl));
                    }
                    state.master_keys.insert(names.master, master);
                })
            },
        )
        .await;
    match installed {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            return Ok(rejected(
                names.reply,
                unregulated(ctx, requester, profile).await,
            ));
        }
        Err(error) => {
            audit(
                ctx,
                requester,
                SecretAction::FactorUnlock,
                profile,
                None,
                SecretOutcome::EnrollmentChanged,
            )
            .await;
            return Ok(rejected(
                names.reply,
                FactorFailure::Enrollment(error.report()),
            ));
        }
    }
    tracing::info!(
        %profile,
        factor = %factor_id,
        has_ssh_fingerprint = audit_metadata.get("ssh_fingerprint").is_some(),
        "vault unlocked"
    );
    audit(
        ctx,
        requester,
        SecretAction::FactorUnlock,
        profile,
        None,
        SecretOutcome::Success,
    )
    .await;
    Ok(Reply::Factor {
        accepted: true,
        unlock_complete: true,
        remaining_factors: vec![],
        remaining_additional: 0,
        profile: names.reply,
        error: None,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::v1::unlock::test_support::{admitted, two_factor};
    use sesame_layout::v1::Layout;
    use sesame_types::v1::{AuthCombineMode, AuthPolicy};

    #[test]
    fn table_refusal_keeps_existing_progress_and_publishes_no_new_partial() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let mut state = crate::v1::test_support::empty_vault_state(root.path());
        let (work, custody) = admitted(&state.layout, "work", &two_factor(AuthCombineMode::All));
        let other = TrustProfileName::try_from("other").unwrap();
        let deadline = Instant::now() + PARTIAL_UNLOCK_TIMEOUT;
        let key = SecureBytes::try_from_slice(&[7; 32]).unwrap();
        let address = key.as_bytes().as_ptr();
        state.partial_unlocks.insert(
            TrustProfileName::try_from(&work).unwrap(),
            PartialUnlock {
                custody,
                received_factors: HashMap::from([(AuthFactorId::Password, key)]),
                deadline,
            },
        );
        for (profile, slots) in [(&work, 3), (&other, 4)] {
            for failure in 1..=slots {
                let mut calls = 0;
                let result = reserve_tables(&mut state, profile, || {
                    calls += 1;
                    if calls == failure { usize::MAX } else { 1 }
                });
                assert!(result.is_err());
                assert_eq!(calls, failure);
                assert!(state.master_keys.is_empty());
                assert!(state.vaults.is_empty());
                assert_eq!(state.partial_unlocks.len(), 1);
                let partial = &state.partial_unlocks[&work];
                assert_eq!(partial.deadline, deadline);
                assert_eq!(partial.received_factors.len(), 1);
                assert_eq!(
                    partial.received_factors[&AuthFactorId::Password]
                        .as_bytes()
                        .as_ptr(),
                    address
                );
            }
            let fresh = reserve_tables(&mut state, profile, || 1).unwrap();
            assert_eq!(fresh.capacity() > 0, profile == &other);
        }
    }

    #[test]
    fn profile_reservation_stops_at_each_failed_owner() {
        let profile = TrustProfileName::try_from("work").unwrap();
        for failure in 1..=4 {
            let mut calls = 0;
            let result = Names::reserve(|| {
                calls += 1;
                if calls == failure {
                    String::new().try_reserve_exact(usize::MAX)?;
                }
                TrustProfileName::try_from(&profile)
            });
            assert!(result.is_err());
            assert_eq!(calls, failure);
        }
    }

    /// Submit `factors` in order to a partial unlock of a vault under
    /// `policy`; the progress after each.
    fn submit(policy: AuthCombineMode, factors: &[AuthFactorId]) -> Vec<Progress> {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        let meta = two_factor(policy);
        let (_, custody) = admitted(&layout, "work", &meta);
        let mut partial = PartialUnlock {
            custody,
            received_factors: HashMap::new(),
            deadline: Instant::now() + PARTIAL_UNLOCK_TIMEOUT,
        };
        factors
            .iter()
            .enumerate()
            .map(|(index, &factor)| {
                let key = SecureBytes::try_from_slice(&[u8::try_from(index).unwrap(); 32]).unwrap();
                let prepared = Progress::prepare(
                    &meta.auth_policy,
                    meta.enrolled_factors.iter().map(|entry| entry.factor_id),
                )
                .unwrap();
                record(&mut partial, factor, key, &meta, prepared)
            })
            .collect()
    }

    #[test]
    fn any_completes_on_the_first_factor() {
        let progress = submit(AuthCombineMode::Any, &[AuthFactorId::SshAgent]);
        assert!(progress[0].complete());
    }

    #[test]
    fn all_completes_once_every_factor_is_received() {
        let progress = submit(
            AuthCombineMode::All,
            &[AuthFactorId::Password, AuthFactorId::SshAgent],
        );
        assert!(!progress[0].complete());
        assert_eq!(progress[0].remaining, [AuthFactorId::SshAgent]);
        assert_eq!(progress[0].additional, 0);
        assert!(progress[1].complete());
    }

    #[test]
    fn a_policy_counts_a_factor_outside_the_required_set_as_additional() {
        let policy = AuthCombineMode::Policy(AuthPolicy {
            required: vec![AuthFactorId::Password],
            additional_required: 1,
        });
        let progress = submit(policy, &[AuthFactorId::SshAgent, AuthFactorId::Password]);
        assert!(!progress[0].complete());
        assert_eq!(progress[0].remaining, [AuthFactorId::Password]);
        assert_eq!(progress[0].additional, 0);
        assert!(progress[1].complete());
    }

    #[test]
    fn one_factor_submitted_twice_is_one_factor() {
        let policy = AuthCombineMode::Policy(AuthPolicy {
            required: vec![],
            additional_required: 2,
        });
        let progress = submit(policy, &[AuthFactorId::SshAgent, AuthFactorId::SshAgent]);
        assert!(!progress[1].complete());
        assert_eq!(progress[1].additional, 1);
    }
}
