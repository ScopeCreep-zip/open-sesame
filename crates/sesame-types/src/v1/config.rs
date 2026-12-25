//! Configuration observation and consumer application contracts carried over IPC.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Content identity of the ordered source documents, including installation identity.
/// Wire carrier: exactly 32 digest bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRevision(
    #[serde(deserialize_with = "crate::v1::exact::fixed::tuple")] pub [u8; 32],
);

/// Latest observation, independent of resource application.
/// Wire variants: 0 `Pending`, 1 `Accepted`, 2 `Rejected`, 3 `Unreadable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ReconcileStatus {
    /// No observation has completed.
    Pending = 0,
    /// The latest observed layers passed validation.
    Accepted = 1,
    /// The latest observed layers failed validation.
    Rejected = 2,
    /// The layers could not be captured consistently.
    Unreadable = 3,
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
/// Wire variants: 0 `Native`, 1 `Pending`, 2 `Unavailable`, 3 `Layout`, 4 `Registration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum WatchStatus {
    /// Every requested directory registration succeeded.
    Native = 0,
    Pending = 1,
    Unavailable = 2,
    Layout = 3,
    Registration = 4,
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
/// Wire keys: 0 `reconciliation`, 1 `watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigStatus {
    /// Latest acquisition and validation result.
    pub reconciliation: ReconcileStatus,
    /// Latest native registration result.
    pub watch: WatchStatus,
}

/// Wire variants: 0 `ResourceLost`, 1 `Preparation`, 2 `Observation`,
/// 3 `Superseded`, 4 `Abandoned`, 5 `RendererPending`, 6 `RendererUnavailable`,
/// 7 `RendererUnconfirmed`, 8 `ShortcutsEnded`. Native causes remain with the consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
pub enum ApplicationFailure {
    #[error("an applied resource was lost")]
    ResourceLost = 0,
    #[error("resource preparation failed")]
    Preparation = 1,
    #[error("the current observation was unavailable")]
    Observation = 2,
    #[error("the candidate was superseded before acknowledgement")]
    Superseded = 3,
    #[error("the candidate was abandoned without acknowledgement")]
    Abandoned = 4,
    #[error("renderer recovery is pending")]
    RendererPending = 5,
    #[error("the renderer is unavailable")]
    RendererUnavailable = 6,
    #[error("the renderer did not acknowledge the configuration in time")]
    RendererUnconfirmed = 7,
    #[error("the shortcut activation stream ended")]
    ShortcutsEnded = 8,
}

/// Wire variants: 0 `Sandbox`, 1 `Ipc`, 2 `Crypto`, 3 `Installation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RestartField {
    Sandbox = 0,
    Ipc = 1,
    Crypto = 2,
    Installation = 3,
}

configuration_names!(RestartField {
    Sandbox => "global.sandbox",
    Ipc => "global.ipc",
    Crypto => "crypto",
    Installation => "installation",
});

/// A consumer's result for its latest application attempt.
/// Wire variants: 0 `Pending`, 1 `Applying` (0 `revision`, 1 `attempt`),
/// 2 `Applied` (0 `revision`), 3 `Rejected` (0 `revision`, 1 `reason`),
/// 4 `RestartRequired` (0 `revision`, 1 `fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ConfigApplication {
    /// No candidate has reached the consumer.
    Pending = 0,
    /// Resource preparation or acknowledgement is outstanding.
    Applying {
        revision: ConfigRevision,
        attempt: Uuid,
    } = 1,
    /// Every relevant field is applied.
    Applied { revision: ConfigRevision } = 2,
    /// Preparation or application failed.
    Rejected {
        revision: ConfigRevision,
        reason: ApplicationFailure,
    } = 3,
    /// These fields cannot be changed in the running process.
    RestartRequired {
        revision: ConfigRevision,
        fields: Vec<RestartField>,
    } = 4,
}

/// The independently observable acquisition and application sides of convergence.
/// Wire keys: 0 `accepted`, 1 `applied`, 2 `observation`, 3 `application`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigConsumerStatus {
    /// Most recently accepted source revision; absent before first acceptance.
    pub accepted: Option<ConfigRevision>,
    /// Last fully applied revision, retained when a subsequent attempt fails.
    pub applied: Option<ConfigRevision>,
    /// Current observation and event coverage.
    pub observation: ConfigStatus,
    /// Current consumer-owned application result.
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

    fn status(
        application: ConfigApplication,
        applied: Option<ConfigRevision>,
    ) -> ConfigConsumerStatus {
        ConfigConsumerStatus {
            accepted: Some(ConfigRevision([1; 32])),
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
        let (current, older) = (ConfigRevision([1; 32]), ConfigRevision([2; 32]));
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
        use crate::v1::{archive, exact};
        assert_eq!(
            exact::decode::<ConfigStatus>(&[2, 4]),
            Ok(ConfigStatus {
                reconciliation: ReconcileStatus::Rejected,
                watch: WatchStatus::Registration,
            })
        );
        for invalid in [
            b"\x04\x00".as_slice(),
            b"\x01\x05",
            b"\x02\x07private\x00",
            b"\x00",
        ] {
            assert!(exact::decode::<ConfigStatus>(invalid).is_err());
        }
        for invalid in [
            br#"{"reconciliation":"Accepted","watch":"Native","extra":1}"#.as_slice(),
            br#"{"reconciliation":{"Rejected":"private"},"watch":"Native"}"#,
            br#"{"reconciliation":"Pending","watch":{"Degraded":["private"]}}"#,
        ] {
            assert!(archive::decode::<ConfigStatus>(invalid).is_err());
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
        use crate::v1::exact;

        let mut rejected = [0_u8; 34];
        rejected[0] = 3;
        for (code, reason) in [
            (0, ApplicationFailure::ResourceLost),
            (1, ApplicationFailure::Preparation),
            (2, ApplicationFailure::Observation),
            (3, ApplicationFailure::Superseded),
            (4, ApplicationFailure::Abandoned),
            (5, ApplicationFailure::RendererPending),
            (6, ApplicationFailure::RendererUnavailable),
            (7, ApplicationFailure::RendererUnconfirmed),
            (8, ApplicationFailure::ShortcutsEnded),
        ] {
            rejected[33] = code;
            assert_eq!(reason as u8, code);
            assert_eq!(
                exact::decode::<ConfigApplication>(&rejected),
                Ok(ConfigApplication::Rejected {
                    revision: ConfigRevision([0; 32]),
                    reason,
                })
            );
        }
        rejected[33] = 9;
        assert!(exact::decode::<ConfigApplication>(&rejected).is_err());
        assert!(exact::decode::<RestartField>(&[4]).is_err());
    }
}
