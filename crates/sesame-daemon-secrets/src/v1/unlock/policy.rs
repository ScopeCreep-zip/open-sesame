//! What a partial unlock still needs, under the vault's policy.
//!
//! The policy is evaluated over the distinct factors retained, never over
//! how many submissions arrived: one factor submitted twice is one factor.

use std::collections::HashSet;

use sesame_types::v1::{AuthCombineMode, AuthFactorId};

use crate::v1::vault::PartialUnlock;

/// Set what `partial` still needs under `policy` with `enrolled` the
/// vault's factors. A retained factor that is no longer enrolled is
/// dropped first. `Any` needs one factor of any kind; `All` every
/// enrolled factor; a `Policy` its required factors and its count of
/// additional ones, each a distinct factor outside the required set.
pub(super) fn reconcile(
    partial: &mut PartialUnlock,
    policy: &AuthCombineMode,
    enrolled: impl IntoIterator<Item = AuthFactorId>,
) {
    let enrolled: HashSet<_> = enrolled.into_iter().collect();
    partial
        .received_factors
        .retain(|factor, _| enrolled.contains(factor));
    let received: HashSet<_> = partial.received_factors.keys().copied().collect();
    let (required, additional) = match policy {
        AuthCombineMode::Any => (HashSet::new(), u32::from(received.is_empty())),
        AuthCombineMode::All => (enrolled, 0),
        AuthCombineMode::Policy(policy) => {
            let required: HashSet<_> = policy.required.iter().copied().collect();
            let distinct_additional = received.difference(&required).count();
            let remaining = policy
                .additional_required
                .saturating_sub(u32::try_from(distinct_additional).unwrap_or(u32::MAX));
            (required, remaining)
        }
    };
    partial.remaining_required = required.difference(&received).copied().collect();
    partial.remaining_additional = additional;
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::time::Duration;

    use sesame_crypto::v1::SecureBytes;
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_types::v1::{AuthCombineMode, AuthFactorId, AuthPolicy};

    use super::{PartialUnlock, reconcile};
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
                remaining_required: HashSet::new(),
                remaining_additional: 0,
                deadline: tokio::time::Instant::now() + Duration::from_mins(2),
            },
        )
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
            reconcile(&mut partial, &policy, enrolled);
            assert!(!partial.is_complete());
        }
        assert_eq!(partial.remaining_additional, 1);
        partial.received_factors.insert(
            AuthFactorId::Fido2,
            SecureBytes::try_from_slice(&[7; 32]).unwrap(),
        );
        reconcile(&mut partial, &policy, enrolled);
        assert!(partial.is_complete());
    }

    #[test]
    fn changed_policy_and_revoked_enrollment_recompute_retained_progress() {
        let (_directory, mut partial) = partial();
        partial.received_factors.insert(
            AuthFactorId::Password,
            SecureBytes::try_from_slice(&[7; 32]).unwrap(),
        );
        reconcile(
            &mut partial,
            &AuthCombineMode::Any,
            [AuthFactorId::Password],
        );
        assert!(partial.is_complete());
        reconcile(
            &mut partial,
            &AuthCombineMode::All,
            [AuthFactorId::Password, AuthFactorId::SshAgent],
        );
        assert!(!partial.is_complete());
        assert!(partial.remaining_required.contains(&AuthFactorId::SshAgent));
        reconcile(
            &mut partial,
            &AuthCombineMode::Any,
            [AuthFactorId::SshAgent],
        );
        assert!(partial.received_factors.is_empty());
        assert!(!partial.is_complete());
    }
}
