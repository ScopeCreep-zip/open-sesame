//! Configuration observation and consumer application contracts carried over IPC.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};

use super::ConfigAttempt;

/// Content identity of the ordered source documents, including installation identity:
/// exactly 32 digest bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ConfigRevision(FixedBytes<32>);

impl ConfigRevision {
    #[must_use]
    pub const fn new(digest: [u8; 32]) -> Self {
        Self(FixedBytes::new(digest))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_array()
    }
}

/// Latest observation, independent of resource application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ReconcileStatus {
    /// No observation has completed.
    #[cbor(n = 0)]
    Pending,
    /// The latest observed layers passed validation.
    #[cbor(n = 1)]
    Accepted,
    /// The latest observed layers failed validation.
    #[cbor(n = 2)]
    Rejected,
    /// The layers could not be captured consistently.
    #[cbor(n = 3)]
    Unreadable,
}

impl ReconcileStatus {
    /// Require an accepted observation.
    ///
    /// # Errors
    ///
    /// No observation completed, or the latest observation failed.
    pub fn into_result(self) -> super::Result<()> {
        match self {
            Self::Accepted => Ok(()),
            Self::Rejected => Err(super::ConfigError::Rejected.into()),
            Self::Unreadable => Err(super::ConfigError::Unreadable.into()),
            Self::Pending => Err(super::ConfigError::Pending.into()),
        }
    }
}

/// Native event coverage; timer reconciliation remains active in either state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum WatchStatus {
    /// Every requested directory registration succeeded.
    #[cbor(n = 0)]
    Native,
    #[cbor(n = 1)]
    Pending,
    #[cbor(n = 2)]
    Unavailable,
    #[cbor(n = 3)]
    Layout,
    #[cbor(n = 4)]
    Registration,
}

impl WatchStatus {
    /// Why changes currently depend on timer reconciliation.
    #[must_use]
    pub const fn degradation(self) -> Option<&'static str> {
        match self {
            Self::Native => None,
            Self::Pending => Some("watch registration has not completed"),
            Self::Unavailable => Some("native configuration watcher unavailable"),
            Self::Layout => Some("configuration directories unavailable"),
            Self::Registration => Some("directory watch registration failed"),
        }
    }
}

/// Observation health acquired atomically with the accepted configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ConfigStatus {
    /// Latest acquisition and validation result.
    #[cbor(n = 0)]
    pub reconciliation: ReconcileStatus,
    /// Latest native registration result.
    #[cbor(n = 1)]
    pub watch: WatchStatus,
}

/// Why an application failed. Native causes remain with the consumer.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum ApplicationFailure {
    #[error("an applied resource was lost")]
    #[cbor(n = 0)]
    ResourceLost,
    #[error("resource preparation failed")]
    #[cbor(n = 1)]
    Preparation,
    #[error("the current observation was unavailable")]
    #[cbor(n = 2)]
    Observation,
    #[error("the candidate was superseded before acknowledgement")]
    #[cbor(n = 3)]
    Superseded,
    #[error("the candidate was abandoned without acknowledgement")]
    #[cbor(n = 4)]
    Abandoned,
    #[error("renderer recovery is pending")]
    #[cbor(n = 5)]
    RendererPending,
    #[error("the renderer is unavailable")]
    #[cbor(n = 6)]
    RendererUnavailable,
    #[error("the renderer did not acknowledge the configuration in time")]
    #[cbor(n = 7)]
    RendererUnconfirmed,
    #[error("the shortcut activation stream ended")]
    #[cbor(n = 8)]
    ShortcutsEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum RestartField {
    #[cbor(n = 0)]
    Sandbox,
    #[cbor(n = 1)]
    Ipc,
    #[cbor(n = 2)]
    Crypto,
    #[cbor(n = 3)]
    Installation,
}

configuration_names!(RestartField {
    Sandbox => "global.sandbox",
    Ipc => "global.ipc",
    Crypto => "crypto",
    Installation => "installation",
});

/// A consumer's result for its latest application attempt.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ConfigApplication {
    /// No candidate has reached the consumer.
    #[cbor(n = 0)]
    Pending,
    /// Resource preparation or acknowledgement is outstanding.
    #[cbor(n = 1)]
    Applying {
        #[cbor(n = 0)]
        revision: ConfigRevision,
        #[cbor(n = 1)]
        attempt: ConfigAttempt,
    },
    /// Every relevant field is applied.
    #[cbor(n = 2)]
    Applied {
        #[cbor(n = 0)]
        revision: ConfigRevision,
    },
    /// Preparation or application failed.
    #[cbor(n = 3)]
    Rejected {
        #[cbor(n = 0)]
        revision: ConfigRevision,
        #[cbor(n = 1)]
        reason: ApplicationFailure,
    },
    /// These fields cannot be changed in the running process.
    #[cbor(n = 4)]
    RestartRequired {
        #[cbor(n = 0)]
        revision: ConfigRevision,
        #[cbor(n = 1)]
        fields: Vec<RestartField>,
    },
}

/// The independently observable acquisition and application sides of convergence.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ConfigConsumerStatus {
    /// Most recently accepted source revision; absent before first acceptance.
    #[cbor(n = 0)]
    pub accepted: Option<ConfigRevision>,
    /// Last fully applied revision, retained when a subsequent attempt fails.
    #[cbor(n = 1)]
    pub applied: Option<ConfigRevision>,
    /// Current observation and event coverage.
    #[cbor(n = 2)]
    pub observation: ConfigStatus,
    /// Current consumer-owned application result.
    #[cbor(n = 3)]
    pub application: ConfigApplication,
}

impl ConfigConsumerStatus {
    /// The revision this consumer accepted and fully applied: the one
    /// definition of convergence every reporter uses.
    ///
    /// # Errors
    ///
    /// Why the consumer has not converged: a failed or pending observation,
    /// or an application that is outstanding, rejected, restart-required,
    /// or of an older revision than the accepted one.
    pub fn converged(&self) -> Result<ConfigRevision, String> {
        if self.observation.reconciliation != ReconcileStatus::Accepted {
            return Err(format!(
                "observation: {:?}",
                self.observation.reconciliation
            ));
        }
        match (&self.application, self.accepted, self.applied) {
            (ConfigApplication::Applied { revision }, Some(accepted), Some(applied))
                if *revision == accepted && applied == accepted =>
            {
                Ok(accepted)
            }
            (application, ..) => Err(format!("application: {application:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector, wire_cases};

    fn status(
        application: ConfigApplication,
        applied: Option<ConfigRevision>,
    ) -> ConfigConsumerStatus {
        ConfigConsumerStatus {
            accepted: Some(ConfigRevision::new([1; 32])),
            applied,
            observation: ConfigStatus {
                reconciliation: ReconcileStatus::Accepted,
                watch: WatchStatus::Native,
            },
            application,
        }
    }

    #[test]
    fn only_the_applied_accepted_revision_is_converged() {
        let (current, older) = (ConfigRevision::new([1; 32]), ConfigRevision::new([2; 32]));
        assert_eq!(
            status(
                ConfigApplication::Applied { revision: current },
                Some(current)
            )
            .converged(),
            Ok(current)
        );
        assert!(
            status(ConfigApplication::Applied { revision: older }, Some(older))
                .converged()
                .is_err()
        );
        assert!(
            status(
                ConfigApplication::RestartRequired {
                    revision: current,
                    fields: vec![RestartField::Crypto],
                },
                Some(older)
            )
            .converged()
            .is_err()
        );
        let mut rejected = status(
            ConfigApplication::Applied { revision: current },
            Some(current),
        );
        rejected.observation.reconciliation = ReconcileStatus::Rejected;
        assert!(rejected.converged().is_err());
    }

    #[test]
    fn observation_refuses_diagnostics_and_unknown_members() {
        use ReconcileStatus as R;
        use WatchStatus as W;
        wire_cases(&[
            (&[0][..], R::Pending),
            (&[1], R::Accepted),
            (&[2], R::Rejected),
            (&[3], R::Unreadable),
        ]);
        wire_cases(&[
            (&[0][..], W::Native),
            (&[1], W::Pending),
            (&[2], W::Unavailable),
            (&[3], W::Layout),
            (&[4], W::Registration),
        ]);
        vector(
            &ConfigStatus {
                reconciliation: R::Rejected,
                watch: W::Registration,
            },
            &[0xa2, 0, 2, 1, 4],
        );
        for invalid in [
            // An unknown status, an unknown coverage, a text for a status,
            // a missing coverage and an unknown key.
            &[0xa2, 0, 4, 1, 0][..],
            &[0xa2, 0, 1, 1, 5],
            b"\xa2\x00\x67private\x01\x00",
            &[0xa1, 0, 0],
            &[0xa3, 0, 0, 1, 0, 2, 0],
        ] {
            refuses::<ConfigStatus>(invalid);
        }
    }

    #[test]
    fn observation_failures_preserve_their_class() {
        use crate::v1::{ConfigError, Error};

        assert!(ReconcileStatus::Accepted.into_result().is_ok());
        assert!(matches!(
            ReconcileStatus::Pending.into_result(),
            Err(Error::Config(ConfigError::Pending))
        ));
        assert!(matches!(
            ReconcileStatus::Rejected.into_result(),
            Err(Error::Config(ConfigError::Rejected))
        ));
        assert!(matches!(
            ReconcileStatus::Unreadable.into_result(),
            Err(Error::Config(ConfigError::Unreadable))
        ));
    }

    #[test]
    fn application_rejections_carry_only_the_declared_reason() {
        use ApplicationFailure as F;
        use RestartField as S;
        wire_cases(&[
            (&[0][..], F::ResourceLost),
            (&[1], F::Preparation),
            (&[2], F::Observation),
            (&[3], F::Superseded),
            (&[4], F::Abandoned),
            (&[5], F::RendererPending),
            (&[6], F::RendererUnavailable),
            (&[7], F::RendererUnconfirmed),
            (&[8], F::ShortcutsEnded),
        ]);
        wire_cases(&[
            (&[0][..], S::Sandbox),
            (&[1], S::Ipc),
            (&[2], S::Crypto),
            (&[3], S::Installation),
        ]);

        // A revision is a byte string of 32 bytes: 0x58 0x20, then the digest.
        let revision = ConfigRevision::new([9; 32]);
        let digest = [&[0x58, 0x20][..], &[9; 32]].concat();
        vector(&revision, &digest);
        refuses::<ConfigRevision>(&[&[0x58, 0x1f][..], &[9; 31]].concat());
        refuses::<ConfigRevision>(&[&[0x98, 0x20][..], &[9; 32]].concat());

        let attempt = ConfigAttempt::from_uuid(uuid::Uuid::from_u128(7));
        let mut attempted = [0; 17];
        attempted[0] = 0x50;
        attempted[16] = 7;
        let record = |number: u8, rest: &[u8]| {
            let count = if rest.is_empty() { 0xa1 } else { 0xa2 };
            [&[0x82, number, count, 0][..], &digest, rest].concat()
        };
        let applying = record(1, &[&[1][..], &attempted].concat());
        let applied = record(2, &[]);
        let rejected = record(3, &[1, 4]);
        let restart = record(4, &[1, 0x82, 0, 2]);
        wire_cases(&[
            (&[0][..], ConfigApplication::Pending),
            (
                &applying[..],
                ConfigApplication::Applying { revision, attempt },
            ),
            (&applied[..], ConfigApplication::Applied { revision }),
            (
                &rejected[..],
                ConfigApplication::Rejected {
                    revision,
                    reason: F::Abandoned,
                },
            ),
            (
                &restart[..],
                ConfigApplication::RestartRequired {
                    revision,
                    fields: vec![S::Sandbox, S::Crypto],
                },
            ),
        ]);
        // No reason has number 9, and no reason is a text.
        refuses::<ConfigApplication>(&record(3, &[1, 9]));
        refuses::<ConfigApplication>(&record(3, b"\x01\x67private"));
    }

    #[test]
    fn a_consumer_that_accepted_nothing_states_no_revision() {
        let mut state = status(ConfigApplication::Pending, None);
        state.accepted = None;
        vector(&state, &[0xa2, 2, 0xa2, 0, 1, 1, 0, 3, 0]);
        // Null is no absent revision.
        refuses::<ConfigConsumerStatus>(&[0xa3, 0, 0xf6, 2, 0xa2, 0, 1, 1, 0, 3, 0]);
    }
}
