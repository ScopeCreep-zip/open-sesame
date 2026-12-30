//! What the secrets daemon answers about an unlock: the progress after one
//! submitted factor, and the factors a vault still requires. Every client
//! that unlocks a vault (the CLI, the overlay) reads the answers here.

use sesame_types::v1::{
    AuthFactorId, EnrollmentFailure, FactorFailure, FactorOutcome, Reply, UnlockRejectedReason,
};

/// Where an unlock stands after one `FactorSubmit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactorProgress {
    /// The factor completed the unlock.
    Unlocked,
    /// The vault was already unlocked; the factor was not needed.
    AlreadyUnlocked,
    /// The factor was accepted; the vault's policy requires more factors.
    MoreRequired,
    /// The secrets daemon refused the factor.
    Rejected(FactorFailure),
}

/// An answer of the secrets daemon that carries no unlock progress.
#[derive(Debug, thiserror::Error)]
pub enum ResponseError {
    /// The secrets daemon could not read the vault's requirements.
    #[error("vault requirements unavailable: {0}")]
    Requirements(EnrollmentFailure),
    /// The reply is not one the request is answered with (its redacted
    /// form).
    #[error("unexpected response: {0}")]
    Unexpected(&'static str),
}

impl ResponseError {
    fn unexpected(response: &Reply) -> Self {
        Self::Unexpected(response.name())
    }
}

impl FactorProgress {
    /// The progress the reply to a `FactorSubmit` reports.
    ///
    /// # Errors
    ///
    /// `ResponseError::Unexpected` for any reply other than a
    /// [`Reply::Factor`] or an already-unlocked [`Reply::UnlockRejected`].
    pub fn from_response(response: &Reply) -> Result<Self, ResponseError> {
        match response {
            Reply::Factor { outcome, .. } => Ok(match outcome {
                FactorOutcome::Unlocked => Self::Unlocked,
                FactorOutcome::MoreRequired { .. } => Self::MoreRequired,
                FactorOutcome::Rejected(reason) => Self::Rejected(*reason),
            }),
            Reply::UnlockRejected {
                reason: UnlockRejectedReason::AlreadyUnlocked,
                ..
            } => Ok(Self::AlreadyUnlocked),
            other => Err(ResponseError::unexpected(other)),
        }
    }

    /// Whether the vault is unlocked after this factor.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked | Self::AlreadyUnlocked)
    }
}

/// The factors a vault still requires, in enrollment order, from the reply
/// to a `VaultAuthQuery`: its enrolled factors less those a partial unlock
/// has received.
///
/// # Errors
///
/// `ResponseError::Requirements` when the secrets daemon could not read the
/// vault's metadata ([`Reply::VaultAuthFailed`]);
/// `ResponseError::Unexpected` for any reply other than it and
/// [`Reply::VaultAuth`].
pub fn remaining_factors(response: &Reply) -> Result<Vec<AuthFactorId>, ResponseError> {
    match response {
        Reply::VaultAuthFailed { error, .. } => Err(ResponseError::Requirements(*error)),
        Reply::VaultAuth {
            enrolled_factors,
            partial,
            ..
        } => {
            let received = partial.as_deref().unwrap_or_default();
            Ok(enrolled_factors
                .iter()
                .copied()
                .filter(|factor| !received.contains(factor))
                .collect())
        }
        other => Err(ResponseError::unexpected(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::profile;
    use sesame_types::v1::AuthCombineMode;

    fn factor_response(outcome: FactorOutcome) -> Reply {
        Reply::Factor {
            profile: profile("work"),
            outcome,
        }
    }

    fn query(partial: Option<Vec<AuthFactorId>>) -> Reply {
        Reply::VaultAuth {
            profile: profile("work"),
            enrolled_factors: vec![AuthFactorId::Password, AuthFactorId::SshAgent],
            auth_policy: AuthCombineMode::All,
            partial,
        }
    }

    /// A reply that answers neither a factor submission nor an
    /// authentication query.
    fn another_reply() -> Reply {
        Reply::SetDefaultProfile { success: true }
    }

    #[test]
    fn factor_responses_map_to_their_progress() {
        let progress = |response: Reply| FactorProgress::from_response(&response).unwrap();
        assert_eq!(
            progress(factor_response(FactorOutcome::Unlocked)),
            FactorProgress::Unlocked
        );
        assert_eq!(
            progress(factor_response(FactorOutcome::MoreRequired {
                factors: vec![AuthFactorId::SshAgent],
                additional: 0,
            })),
            FactorProgress::MoreRequired
        );
        assert_eq!(
            progress(factor_response(FactorOutcome::Rejected(
                FactorFailure::Expired
            ))),
            FactorProgress::Rejected(FactorFailure::Expired)
        );
        let already = Reply::UnlockRejected {
            reason: UnlockRejectedReason::AlreadyUnlocked,
            profile: Some(profile("work")),
        };
        assert_eq!(progress(already), FactorProgress::AlreadyUnlocked);
        assert!(FactorProgress::AlreadyUnlocked.is_unlocked());
        assert!(!FactorProgress::MoreRequired.is_unlocked());
    }

    #[test]
    fn an_answer_to_another_request_is_unexpected() {
        assert!(matches!(
            FactorProgress::from_response(&another_reply()),
            Err(ResponseError::Unexpected("SetDefaultProfile"))
        ));
        assert!(matches!(
            remaining_factors(&another_reply()),
            Err(ResponseError::Unexpected("SetDefaultProfile"))
        ));
    }

    #[test]
    fn remaining_factors_exclude_those_a_partial_unlock_received() {
        for none_received in [None, Some(vec![])] {
            assert_eq!(
                remaining_factors(&query(none_received)).unwrap(),
                [AuthFactorId::Password, AuthFactorId::SshAgent]
            );
        }
        assert_eq!(
            remaining_factors(&query(Some(vec![AuthFactorId::Password]))).unwrap(),
            [AuthFactorId::SshAgent]
        );
        let unreadable = Reply::VaultAuthFailed {
            profile: profile("work"),
            error: EnrollmentFailure::Unreadable,
        };
        assert!(matches!(
            remaining_factors(&unreadable),
            Err(ResponseError::Requirements(EnrollmentFailure::Unreadable))
        ));
    }
}
