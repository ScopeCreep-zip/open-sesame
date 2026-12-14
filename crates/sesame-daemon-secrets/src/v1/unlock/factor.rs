//! Factor submission: one factor of a vault's unlock, held to the
//! enrollment that admits it.

use super::regulation::{self, Moment};
use super::{enrollment, policy};
use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::vault::{MasterKey, PARTIAL_UNLOCK_TIMEOUT, PartialUnlock, verify};

use sesame_auth::v1::{FactorContribution, VaultMetadata};
use sesame_crypto::v1::SecureBytes;
use sesame_secrets::v1::{JitDelivery, SqlCipherStore};
use sesame_types::v1::{
    AuthFactorId, Reply, SensitiveBytes, TrustProfileName, UnlockRejectedReason,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use tokio::time::Instant;

/// A `Reply::Factor` that does not accept the factor, for `error`.
fn rejected(profile: &TrustProfileName, error: String) -> Reply {
    Reply::Factor {
        accepted: false,
        unlock_complete: false,
        remaining_factors: vec![],
        remaining_additional: 0,
        profile: profile.clone(),
        error: Some(error),
    }
}

/// Where a vault's unlock stands after a factor.
struct Progress {
    complete: bool,
    /// The factors still required, in `AuthFactorId` order.
    remaining: Vec<AuthFactorId>,
    additional: u32,
}

/// Record `factor_id`'s `key` in `partial` and evaluate `meta`'s policy
/// over what it now holds.
fn record(
    partial: &mut PartialUnlock,
    factor_id: AuthFactorId,
    key: SecureBytes,
    meta: &VaultMetadata,
) -> Progress {
    partial.received_factors.insert(factor_id, key);
    policy::reconcile(
        partial,
        &meta.auth_policy,
        meta.enrolled_factors.iter().map(|factor| factor.factor_id),
    );
    let mut remaining: Vec<AuthFactorId> = partial.remaining_required.iter().copied().collect();
    remaining.sort_unstable();
    Progress {
        complete: partial.is_complete(),
        remaining,
        additional: partial.remaining_additional,
    }
}

/// Count a key that does not open `profile`'s vault against `requester`
/// at `moment`, audit it as `outcome`, and reject the factor.
async fn failed(
    ctx: &mut Context<'_>,
    requester: &Requester,
    profile: &TrustProfileName,
    moment: Moment,
    outcome: &str,
    error: &str,
) -> Reply {
    if let Some(until) = ctx.regulator.failed(&requester.name, profile, moment) {
        tracing::warn!(
            audit = "unlock-regulated",
            requester = %requester.name,
            %profile,
            refused_for_s = until.saturating_sub(moment) / 1000,
            "failed unlock attempts reach the bound: further attempts are refused"
        );
    }
    audit(ctx, requester, "factor-submit", profile, None, outcome).await;
    rejected(profile, error.to_owned())
}

/// Refuse a factor that protected memory has no room to take, verify or
/// record, for `error`, audited as `factor-not-taken`. Nothing is counted
/// against `requester`: the refusal says nothing of the key.
async fn not_taken(
    ctx: &Context<'_>,
    requester: &Requester,
    profile: &TrustProfileName,
    error: &dyn std::fmt::Display,
) -> Reply {
    tracing::error!(%error, %profile, "factor not taken: no protected memory for it");
    audit(
        ctx,
        requester,
        "factor-submit",
        profile,
        None,
        "factor-not-taken",
    )
    .await;
    rejected(
        profile,
        format!("the factor is not taken, and no attempt is counted: {error}"),
    )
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
    requester: &Requester,
    ctx: &mut Context<'_>,
    factor_id: AuthFactorId,
    key_material: &SensitiveBytes,
    profile: &TrustProfileName,
    audit_metadata: &BTreeMap<String, String>,
) -> Reply {
    if let Err(error) = ctx.config.policy() {
        tracing::warn!(%error, %profile, "factor refused: no applied authorization policy");
        audit(
            ctx,
            requester,
            "factor-submit",
            profile,
            None,
            "denied-policy-unavailable",
        )
        .await;
        return rejected(
            profile,
            format!("no authorization policy is applied, so no vault is unlocked: {error}"),
        );
    }
    if ctx.vault_state.master_keys.contains_key(profile) {
        audit(
            ctx,
            requester,
            "factor-submit",
            profile,
            None,
            "rejected-already-unlocked",
        )
        .await;
        return Reply::UnlockRejected {
            reason: UnlockRejectedReason::AlreadyUnlocked,
            profile: Some(profile.clone()),
        };
    }
    let moment = match regulation::now() {
        Ok(moment) => moment,
        Err(error) => {
            return rejected(
                profile,
                format!("unlock attempts are not regulated, so no factor is taken: {error:#}"),
            );
        }
    };
    if let Some(until) = ctx
        .regulator
        .refused_until(&requester.name, profile, moment)
    {
        audit(
            ctx,
            requester,
            "factor-submit",
            profile,
            None,
            "refused-regulated",
        )
        .await;
        return rejected(
            profile,
            format!(
                "unlock attempts on profile '{profile}' are refused for {} more seconds \
                 after repeated failures",
                (until.saturating_sub(moment) / 1000).max(1)
            ),
        );
    }
    let now = Instant::now();

    let admission = match enrollment::Admission::open(&ctx.vault_state.layout, profile) {
        Ok(admission) => Arc::new(admission),
        Err(error) => {
            ctx.vault_state.partial_unlocks.remove(profile);
            return rejected(
                profile,
                format!("the enrollment of profile '{profile}' is not read: {error}"),
            );
        }
    };
    let meta = admission.metadata.clone();
    if let Err(error) = enrollment::discard_stale(ctx.vault_state, profile, &meta) {
        return rejected(profile, error.to_string());
    }
    if !meta.has_factor(factor_id) {
        return rejected(
            profile,
            format!("factor {factor_id} is not enrolled for profile '{profile}'"),
        );
    }

    // Copied from the request's protected allocation into this one, and
    // once more for the partial unlock that retains it; every key of the
    // vault derives under its metadata's algorithm.
    let copies = SecureBytes::try_from_slice(key_material.as_bytes())
        .and_then(|key| Ok((key.try_clone()?, key)));
    let (retained, key) = match copies {
        Ok(copies) => copies,
        Err(error) => return not_taken(ctx, requester, profile, &error).await,
    };
    let submitted = MasterKey {
        key,
        hkdf: meta.algorithms.hkdf,
    };
    // Any and policy modes: a factor unwraps the master key itself, so it
    // is verified against the vault database now, and the store it opens
    // is kept for the unlock it may complete. All mode: a piece is no key.
    let mut verified: Option<SqlCipherStore> = None;
    if meta.contribution_type() == FactorContribution::CompleteMasterKey {
        let state = &mut *ctx.vault_state;
        match verify(&mut state.preparation, &state.layout, profile, &submitted).await {
            Ok(store) => verified = store,
            Err(error @ sesame_types::v1::Error::SecureMemory(_)) => {
                return not_taken(ctx, requester, profile, &error).await;
            }
            Err(error) => {
                tracing::warn!(%error, %profile, factor = %factor_id, "the factor's key does not open the vault");
                return failed(
                    ctx,
                    requester,
                    profile,
                    moment,
                    "factor-verification-failed",
                    "the factor's key does not open the vault",
                )
                .await;
            }
        }
    }

    let partial = ctx
        .vault_state
        .partial_unlocks
        .entry(profile.clone())
        .or_insert_with(|| PartialUnlock {
            custody: Arc::clone(&admission),
            received_factors: HashMap::new(),
            remaining_required: HashSet::new(),
            remaining_additional: 0,
            deadline: now + PARTIAL_UNLOCK_TIMEOUT,
        });
    if partial.is_expired(now) {
        ctx.vault_state.partial_unlocks.remove(profile);
        return rejected(
            profile,
            format!("the partial unlock of profile '{profile}' expired; submit the factors again"),
        );
    }

    // Recorded under the enrollment that admitted the first factor, and
    // only while it still stands.
    let custody = Arc::clone(&partial.custody);
    let layout = ctx.vault_state.layout.clone();
    let recorded = custody.publish(&layout, profile, || {
        record(partial, factor_id, retained, &meta)
    });
    let progress = match recorded {
        Ok(progress) => progress,
        Err(error) => {
            ctx.vault_state.partial_unlocks.remove(profile);
            audit(
                ctx,
                requester,
                "factor-submit",
                profile,
                None,
                "enrollment-changed",
            )
            .await;
            return rejected(profile, error.to_string());
        }
    };
    if !progress.complete {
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
            "factor-submit",
            profile,
            None,
            "accepted-partial",
        )
        .await;
        return Reply::Factor {
            accepted: true,
            unlock_complete: false,
            remaining_factors: progress.remaining,
            remaining_additional: progress.additional,
            profile: profile.clone(),
            error: None,
        };
    }

    // The policy is satisfied. The partial unlock leaves the state with
    // its pieces, which are dropped (zeroized) at the end of this call.
    let Some(partial) = ctx.vault_state.partial_unlocks.remove(profile) else {
        return rejected(
            profile,
            format!("the partial unlock of profile '{profile}' is no longer held"),
        );
    };
    let master = if meta.contribution_type() == FactorContribution::FactorPiece {
        // The combined key exists here first, so it is verified here: no
        // piece alone shows that the whole opens the vault.
        let pieces: Vec<(AuthFactorId, &[u8])> = partial
            .received_factors
            .iter()
            .map(|(id, piece)| (*id, piece.as_bytes()))
            .collect();
        let key =
            match sesame_auth::v1::combine_factor_pieces(profile, meta.algorithms.hkdf, &pieces) {
                Ok(key) => key,
                Err(error) => return not_taken(ctx, requester, profile, &error).await,
            };
        let combined = MasterKey {
            key,
            hkdf: meta.algorithms.hkdf,
        };
        let state = &mut *ctx.vault_state;
        match verify(&mut state.preparation, &state.layout, profile, &combined).await {
            Ok(store) => verified = store,
            Err(error @ sesame_types::v1::Error::SecureMemory(_)) => {
                return not_taken(ctx, requester, profile, &error).await;
            }
            Err(error) => {
                tracing::warn!(%error, %profile, "the combined key does not open the vault");
                return failed(
                    ctx,
                    requester,
                    profile,
                    moment,
                    "combined-key-rejected",
                    "the submitted factors do not open the vault",
                )
                .await;
            }
        }
        combined
    } else {
        // Every factor unwraps the same master key; this submission's is
        // the one verified against the vault a moment ago.
        submitted
    };

    // Installed under the admitted enrollment, with the store the
    // verification opened: the vault is not opened a second time.
    let state = &mut *ctx.vault_state;
    let installed = partial.custody.publish(&layout, profile, || {
        if let Some(store) = verified {
            state
                .vaults
                .insert(profile.clone(), JitDelivery::new(store, state.ttl));
        }
        state.master_keys.insert(profile.clone(), master);
    });
    if let Err(error) = installed {
        audit(
            ctx,
            requester,
            "factor-unlock",
            profile,
            None,
            "enrollment-changed",
        )
        .await;
        return rejected(profile, error.to_string());
    }
    ctx.regulator.succeeded(&requester.name, profile);
    tracing::info!(
        %profile,
        factor = %factor_id,
        ssh_fingerprint = audit_metadata.get("ssh_fingerprint").map(String::as_str),
        "vault unlocked"
    );
    audit(ctx, requester, "factor-unlock", profile, None, "success").await;
    Reply::Factor {
        accepted: true,
        unlock_complete: true,
        remaining_factors: vec![],
        remaining_additional: 0,
        profile: profile.clone(),
        error: None,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::v1::unlock::test_support::{admitted, two_factor};
    use sesame_layout::v1::Layout;
    use sesame_types::v1::{AuthCombineMode, AuthPolicy};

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
            remaining_required: HashSet::new(),
            remaining_additional: 0,
            deadline: Instant::now() + PARTIAL_UNLOCK_TIMEOUT,
        };
        factors
            .iter()
            .map(|&factor| {
                let key = SecureBytes::try_from_slice(&[factor as u8; 32]).unwrap();
                record(&mut partial, factor, key, &meta)
            })
            .collect()
    }

    #[test]
    fn any_completes_on_the_first_factor() {
        let progress = submit(AuthCombineMode::Any, &[AuthFactorId::SshAgent]);
        assert!(progress[0].complete);
    }

    #[test]
    fn all_completes_once_every_factor_is_received() {
        let progress = submit(
            AuthCombineMode::All,
            &[AuthFactorId::Password, AuthFactorId::SshAgent],
        );
        assert!(!progress[0].complete);
        assert_eq!(progress[0].remaining, [AuthFactorId::SshAgent]);
        assert_eq!(progress[0].additional, 0);
        assert!(progress[1].complete);
    }

    #[test]
    fn a_policy_counts_a_factor_outside_the_required_set_as_additional() {
        let policy = AuthCombineMode::Policy(AuthPolicy {
            required: vec![AuthFactorId::Password],
            additional_required: 1,
        });
        let progress = submit(policy, &[AuthFactorId::SshAgent, AuthFactorId::Password]);
        assert!(!progress[0].complete);
        assert_eq!(progress[0].remaining, [AuthFactorId::Password]);
        assert_eq!(progress[0].additional, 0);
        assert!(progress[1].complete);
    }

    #[test]
    fn one_factor_submitted_twice_is_one_factor() {
        let policy = AuthCombineMode::Policy(AuthPolicy {
            required: vec![],
            additional_required: 2,
        });
        let progress = submit(policy, &[AuthFactorId::SshAgent, AuthFactorId::SshAgent]);
        assert!(!progress[1].complete);
        assert_eq!(progress[1].additional, 1);
    }
}
