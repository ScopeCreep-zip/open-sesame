//! A message's security level as the clearance a session carries it at.
//!
//! open-sesame states four levels (`sesame_types::v1::SecurityLevel`), in
//! order. A session of the transport is admitted at a clearance and carries
//! nothing above it: a request sent above it is refused unsent, and an
//! event published above it is withheld from that session. The four levels
//! are four of the transport's tiers, in the same order, so "at or below
//! the session's level" is the transport's own comparison and is made in
//! one place, by the session.

use rekindle_transport_ipc::v4::wire::clearance::Clearance;
use sesame_types::v1::SecurityLevel;

/// The clearance a session carries `level` at.
#[must_use]
pub const fn clearance(level: SecurityLevel) -> Clearance {
    match level {
        SecurityLevel::Open => Clearance::Public,
        SecurityLevel::Internal => Clearance::Internal,
        SecurityLevel::ProfileScoped => Clearance::Confidential,
        SecurityLevel::SecretsOnly => Clearance::Secret,
    }
}

/// A clearance that is none of open-sesame's four levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the transport clearance has no Open Sesame security level")]
pub struct NotALevel(pub Clearance);

/// The level a peer stated a message at.
///
/// # Errors
///
/// [`NotALevel`] for a clearance no end of open-sesame's sends at: the
/// message is not one of this application's.
pub const fn level(clearance: Clearance) -> Result<SecurityLevel, NotALevel> {
    match clearance {
        Clearance::Public => Ok(SecurityLevel::Open),
        Clearance::Internal => Ok(SecurityLevel::Internal),
        Clearance::Confidential => Ok(SecurityLevel::ProfileScoped),
        Clearance::Secret => Ok(SecurityLevel::SecretsOnly),
        Clearance::Unclassified | Clearance::Restricted | Clearance::TopSecret => {
            Err(NotALevel(clearance))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEVELS: [SecurityLevel; 4] = [
        SecurityLevel::Open,
        SecurityLevel::Internal,
        SecurityLevel::ProfileScoped,
        SecurityLevel::SecretsOnly,
    ];

    #[test]
    fn a_level_is_the_clearance_that_names_it_back() {
        for stated in LEVELS {
            assert_eq!(level(clearance(stated)), Ok(stated));
        }
    }

    #[test]
    fn the_levels_order_as_their_clearances_do() {
        for pair in LEVELS.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(clearance(pair[0]) < clearance(pair[1]));
        }
    }

    #[test]
    fn a_clearance_open_sesame_does_not_send_at_is_no_level() {
        for other in [
            Clearance::Unclassified,
            Clearance::Restricted,
            Clearance::TopSecret,
        ] {
            assert_eq!(level(other), Err(NotALevel(other)));
            assert_eq!(
                NotALevel(other).to_string(),
                "the transport clearance has no Open Sesame security level"
            );
        }
    }
}
