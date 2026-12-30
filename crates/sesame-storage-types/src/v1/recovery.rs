//! Recovery obligations and evidence provenance. A stop state is not retry authority.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};
use sesame_types::v1::exact::duration::Span;

use super::authorization::principal::RecoveryPrincipal;
use std::time::Duration;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum RecoveryPolicy {
    /// Inspect only; an unmet postcondition needs explicit intervention.
    #[cbor(n = 0)]
    VerifyOnly,
    /// Retry only after native validation of the persisted preconditions.
    #[cbor(n = 1)]
    RetryIfPreconditionsUnchanged,
    /// Pause until the helper validates fresh authorization for this action.
    #[cbor(n = 2)]
    RequiresFreshAuthorization,
    /// An indeterminate result forbids automatic re-execution.
    #[cbor(n = 3)]
    ManualInterventionOnIndeterminate,
}

/// Bounded postcondition polling. Neither a process exit nor expiration
/// proves convergence.
///
/// A closed record of two durations. Its bound relates the two, which no
/// field's own type states: construction checks it ([`Self::bounded`]), and
/// whoever decodes one holds it to [`Self::admitted`] before reading it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct ConvergencePolicy {
    #[cbor(n = 0)]
    deadline: Span,
    #[cbor(n = 1)]
    poll_interval: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConvergencePolicyError {
    #[error("poll interval must be non-zero when a deadline is set")]
    ZeroPollInterval,
    #[error("poll interval exceeds the deadline")]
    IntervalExceedsDeadline,
}

impl ConvergencePolicy {
    pub const IMMEDIATE: Self = Self {
        deadline: Span::ZERO,
        poll_interval: Span::ZERO,
    };

    /// Construct bounded polling with an interval no longer than its deadline.
    ///
    /// # Errors
    /// Rejects a zero interval for a non-zero deadline or an interval exceeding
    /// the deadline.
    pub fn bounded(
        deadline: Duration,
        poll_interval: Duration,
    ) -> Result<Self, ConvergencePolicyError> {
        let policy = Self {
            deadline: deadline.into(),
            poll_interval: poll_interval.into(),
        };
        policy.admitted().map(|()| policy)
    }

    /// Whether the two durations keep the policy's bound: what
    /// [`Self::bounded`] checks, for a policy that was decoded.
    ///
    /// # Errors
    /// As [`Self::bounded`].
    pub fn admitted(&self) -> Result<(), ConvergencePolicyError> {
        let (deadline, poll_interval) = (self.deadline.get(), self.poll_interval.get());
        if !deadline.is_zero() && poll_interval.is_zero() {
            return Err(ConvergencePolicyError::ZeroPollInterval);
        }
        if poll_interval > deadline {
            return Err(ConvergencePolicyError::IntervalExceedsDeadline);
        }
        Ok(())
    }

    #[must_use]
    pub fn deadline(&self) -> Duration {
        self.deadline.get()
    }

    #[must_use]
    pub fn poll_interval(&self) -> Duration {
        self.poll_interval.get()
    }
}

/// Neither decision proves that the native operation completed.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum Abandonment {
    #[cbor(n = 0)]
    OwnershipUnresolved,
    #[cbor(n = 1)]
    ManagementTransferred,
}

/// Attestation is never silently converted to a verified native postcondition.
/// A closed record.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct OperatorAttestation {
    /// The durable identity of the operator.
    #[cbor(n = 0)]
    pub authenticated_operator: RecoveryPrincipal,
    #[cbor(n = 1)]
    pub reason: Abandonment,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    #[test]
    fn policies_and_decisions_are_their_numbers() {
        use RecoveryPolicy::{
            ManualInterventionOnIndeterminate, RequiresFreshAuthorization,
            RetryIfPreconditionsUnchanged, VerifyOnly,
        };
        wire_cases(&[
            (&[0x00][..], VerifyOnly),
            (&[0x01], RetryIfPreconditionsUnchanged),
            (&[0x02], RequiresFreshAuthorization),
            (&[0x03], ManualInterventionOnIndeterminate),
        ]);
        wire_cases(&[
            (&[0x00][..], Abandonment::OwnershipUnresolved),
            (&[0x01], Abandonment::ManagementTransferred),
        ]);
        refuses::<RecoveryPolicy>(b"\x6bRetryAlways");
    }

    /// `{0: {0: 5, 1: 0}, 1: {0: 0, 1: 100000000}}`: five seconds, polled
    /// every tenth of one.
    #[test]
    fn a_decoded_policy_is_held_to_the_bound_construction_checks() {
        let policy =
            ConvergencePolicy::bounded(Duration::from_secs(5), Duration::from_millis(100)).unwrap();
        let wire = [
            0xa2, 0x00, 0xa2, 0x00, 0x05, 0x01, 0x00, 0x01, 0xa2, 0x00, 0x00, 0x01, 0x1a, 0x05,
            0xf5, 0xe1, 0x00,
        ];
        vector(&policy, &wire);
        vector(
            &ConvergencePolicy::IMMEDIATE,
            &[
                0xa2, 0x00, 0xa2, 0x00, 0x00, 0x01, 0x00, 0x01, 0xa2, 0x00, 0x00, 0x01, 0x00,
            ],
        );
        // A deadline of five seconds never polled, and an interval of six.
        for (wire, refusal) in [
            (
                &[
                    0xa2, 0x00, 0xa2, 0x00, 0x05, 0x01, 0x00, 0x01, 0xa2, 0x00, 0x00, 0x01, 0x00,
                ][..],
                ConvergencePolicyError::ZeroPollInterval,
            ),
            (
                &[
                    0xa2, 0x00, 0xa2, 0x00, 0x05, 0x01, 0x00, 0x01, 0xa2, 0x00, 0x06, 0x01, 0x00,
                ],
                ConvergencePolicyError::IntervalExceedsDeadline,
            ),
        ] {
            complete(wire, |decoded: &ConvergencePolicy| {
                assert_eq!(decoded.admitted(), Err(refusal));
            });
        }
        // No interval, and a third duration.
        refuses::<ConvergencePolicy>(&[0xa1, 0x00, 0xa2, 0x00, 0x05, 0x01, 0x00]);
        refuses::<ConvergencePolicy>(&[
            0xa3, 0x00, 0xa2, 0x00, 0x00, 0x01, 0x00, 0x01, 0xa2, 0x00, 0x00, 0x01, 0x00, 0x02,
            0x00,
        ]);
    }
}
