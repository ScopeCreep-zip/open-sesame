//! Recovery preserves unresolved ownership; credential consumption is not
//! evidence that native membership was established or has ended.

use sesame_storage_types::v1::session::{LeaseReference, LeaseState, SessionStatus};

use super::{LeaseCustody, LeaseCustodyError, Write};
use crate::v1::authentication::context::AuthenticatedClient;

impl LeaseCustody {
    /// Recover one exact issuance under the custody mutation lock, now:
    /// - a hold of an earlier boot is invalidated;
    /// - a pending lease whose token was consumed with no membership
    ///   recorded is suspended until native ownership is resolved;
    /// - a pending lease past its attach deadline is expired.
    ///
    /// Each is durable before the status is returned; a lease that ends
    /// has its hold removed.
    ///
    /// # Errors
    /// Refuses another principal, a mismatched record, and a transition the
    /// state machine forbids; fails on encoding or files. Custody whose
    /// durability is unknown must be reopened first.
    pub fn recover(
        &self,
        client: &AuthenticatedClient,
        lease: LeaseReference,
    ) -> Result<SessionStatus, LeaseCustodyError> {
        let mut durability = self.decide()?;
        let mut retained = self.owned(client, lease)?;
        let pending = retained.status.state == LeaseState::Pending;
        if retained.status.boot_id != self.boot && retained.status.state.retains_mount() {
            self.end(
                &mut durability,
                &mut retained,
                LeaseState::InvalidatedByBoot,
            )?;
        } else if pending && retained.attachment_consumed {
            let next = LeaseState::Suspended {
                scope: None,
                reason: "attachment consumed without retained native membership".to_owned(),
            };
            if !retained.status.state.may_transition_to(&next) {
                return Err(LeaseCustodyError::TransitionConflict);
            }
            retained.status.state = next;
            self.retain(&mut durability, &retained, Write::Replace)?;
        } else if pending && self.clock.wall_now() > retained.attach_deadline {
            self.end(&mut durability, &mut retained, LeaseState::Expired)?;
        }
        Ok(retained.status)
    }
}
