//! What a partial unlock still needs, under the vault's policy.
//!
//! The policy is evaluated over the distinct factors retained, never over
//! how many submissions arrived: one factor submitted twice is one factor.

use std::collections::TryReserveError;

use sesame_types::v1::{AuthCombineMode, AuthFactorId};

use crate::v1::vault::PartialUnlock;

/// Queries discard revoked pieces without allocating a submission reply.
pub(super) fn reconcile(partial: &mut PartialUnlock, enrolled: impl Fn(&AuthFactorId) -> bool) {
    partial
        .received_factors
        .retain(|factor, _| enrolled(factor));
}

/// Reserve the reply before verification. The required list becomes the
/// remaining list in place once the submission is admitted.
pub(super) struct Progress {
    pub(super) remaining: Vec<AuthFactorId>,
    pub(super) additional: u32,
}

impl Progress {
    pub(super) fn prepare(
        policy: &AuthCombineMode,
        enrolled: impl ExactSizeIterator<Item = AuthFactorId>,
    ) -> Result<Self, TryReserveError> {
        let mut remaining = Vec::new();
        let additional = match policy {
            AuthCombineMode::Any => 1,
            AuthCombineMode::All => {
                remaining.try_reserve_exact(enrolled.len())?;
                remaining.extend(enrolled);
                0
            }
            AuthCombineMode::Policy(policy) => {
                remaining.try_reserve_exact(policy.required.len())?;
                remaining.extend_from_slice(&policy.required);
                policy.additional_required
            }
        };
        remaining.sort_unstable();
        remaining.dedup();
        Ok(Self {
            remaining,
            additional,
        })
    }

    pub(super) fn evaluate(mut self, partial: &PartialUnlock) -> Self {
        for factor in partial.received_factors.keys() {
            if let Ok(index) = self.remaining.binary_search(factor) {
                self.remaining.remove(index);
            } else {
                self.additional = self.additional.saturating_sub(1);
            }
        }
        self
    }

    pub(super) fn complete(&self) -> bool {
        self.remaining.is_empty() && self.additional == 0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use sesame_crypto::v1::SecureBytes;
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_types::v1::{AuthCombineMode, AuthFactorId, AuthPolicy};

    use super::{PartialUnlock, Progress};
    use crate::v1::unlock::test_support::{admitted, two_factor};

    fn partial() -> (CustodyRoot, PartialUnlock) {
        let directory = CustodyRoot::new();
        let layout = sesame_layout::v1::Layout::under(directory.path());
        let (_, custody) = admitted(&layout, "fixture", &two_factor(AuthCombineMode::Any));
        (
            directory,
            PartialUnlock {
                custody,
                received_factors: HashMap::new(),
                deadline: tokio::time::Instant::now() + Duration::from_mins(2),
            },
        )
    }

    fn reconcile<const N: usize>(
        partial: &mut PartialUnlock,
        policy: &AuthCombineMode,
        enrolled: [AuthFactorId; N],
    ) -> Progress {
        let prepared = Progress::prepare(policy, enrolled.into_iter()).unwrap();
        super::reconcile(partial, |factor| enrolled.contains(factor));
        prepared.evaluate(partial)
    }

    #[test]
    fn progress_refusal_precedes_iteration_and_preserves_the_held_factor() {
        let (_directory, mut partial) = partial();
        let password = AuthFactorId::Password;
        let ssh = AuthFactorId::SshAgent;
        partial
            .received_factors
            .insert(password, SecureBytes::try_from_slice(&[7; 32]).unwrap());
        let enrolled = (0..usize::MAX).map(|_| panic!("read before reservation"));
        assert!(Progress::prepare(&AuthCombineMode::All, enrolled).is_err());
        let retry = reconcile(&mut partial, &AuthCombineMode::All, [password, ssh]);
        assert_eq!(retry.remaining, [ssh]);
    }

    #[test]
    fn repeated_requirements_have_one_slot_and_never_count_as_additional() {
        let (_directory, mut partial) = partial();
        let factor = AuthFactorId::Password;
        let policy = AuthCombineMode::Policy(AuthPolicy {
            required: vec![factor, factor],
            additional_required: 1,
        });
        assert_eq!(
            reconcile(&mut partial, &policy, [factor]).remaining,
            [factor]
        );
        partial
            .received_factors
            .insert(factor, SecureBytes::try_from_slice(&[7; 32]).unwrap());
        let progress = reconcile(&mut partial, &policy, [factor]);
        assert_eq!(progress.remaining, []);
        assert_eq!(progress.additional, 1);
    }

    #[test]
    fn repeated_factor_cannot_satisfy_distinct_additional_requirement() {
        let (_directory, mut partial) = partial();
        let policy = AuthCombineMode::Policy(AuthPolicy {
            required: vec![AuthFactorId::Password],
            additional_required: 2,
        });
        let enrolled = [
            AuthFactorId::Password,
            AuthFactorId::SshAgent,
            AuthFactorId::Fido2,
        ];
        for factor in [
            AuthFactorId::Password,
            AuthFactorId::SshAgent,
            AuthFactorId::SshAgent,
        ] {
            partial
                .received_factors
                .insert(factor, SecureBytes::try_from_slice(&[7; 32]).unwrap());
            assert!(!reconcile(&mut partial, &policy, enrolled).complete());
        }
        assert_eq!(reconcile(&mut partial, &policy, enrolled).additional, 1);
        partial.received_factors.insert(
            AuthFactorId::Fido2,
            SecureBytes::try_from_slice(&[7; 32]).unwrap(),
        );
        assert!(reconcile(&mut partial, &policy, enrolled).complete());
    }

    #[test]
    fn changed_policy_and_revoked_enrollment_recompute_retained_progress() {
        let (_directory, mut partial) = partial();
        partial.received_factors.insert(
            AuthFactorId::Password,
            SecureBytes::try_from_slice(&[7; 32]).unwrap(),
        );
        let any = reconcile(
            &mut partial,
            &AuthCombineMode::Any,
            [AuthFactorId::Password],
        );
        assert!(any.complete());
        let all = reconcile(
            &mut partial,
            &AuthCombineMode::All,
            [AuthFactorId::Password, AuthFactorId::SshAgent],
        );
        assert!(!all.complete());
        assert_eq!(all.remaining, [AuthFactorId::SshAgent]);
        let revoked = reconcile(
            &mut partial,
            &AuthCombineMode::Any,
            [AuthFactorId::SshAgent],
        );
        assert!(partial.received_factors.is_empty());
        assert!(!revoked.complete());
    }
}
