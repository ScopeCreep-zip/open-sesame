//! Recovery preserves unresolved ownership; credential consumption is not
//! evidence that native membership was established or has ended.

use dcbor::TryClone;
use sesame_storage_types::v1::identity::WorkloadScope;
use sesame_storage_types::v1::session::{
    LeaseReference, LeaseState, SessionStatus, SuspensionReason,
};

use super::{Durability, LeaseCustody, LeaseCustodyError, RetainedLease, Unobserved, Write};
use crate::v1::authentication::context::AuthenticatedClient;

impl Durability {
    pub(super) fn unobserved(&self, retained: &RetainedLease) -> Option<&Unobserved> {
        let record = &retained.record;
        self.unobserved.iter().find_map(|(lease, evidence)| {
            let applies = match evidence {
                Unobserved::Watch { scope, .. } => scope.as_ref() == record.status.state.scope(),
                Unobserved::Established(evidence) => evidence.session == record.status.session_id,
            };
            (*lease == record.reference && applies).then_some(evidence)
        })
    }
}

impl LeaseCustody {
    // Close admission before scanning. An unreadable record cannot reopen
    // admission or prevent suspension of another holder.
    pub(super) fn stop_keeper(&self, durability: &mut Durability) -> LeaseCustodyError {
        if durability.stopped {
            return LeaseCustodyError::KeeperStopped;
        }
        durability.stopped = true;
        let names = match self
            .records
            .file_names(super::NAME_PREFIX, super::RECORD_SUFFIX)
        {
            Ok(names) => names,
            Err(error) => {
                tracing::error!(%error, "cannot enumerate leases at keeper shutdown");
                return LeaseCustodyError::KeeperStopped;
            }
        };
        for name in names {
            let result = self
                .read(&name)
                .and_then(|mut retained| self.reconcile(durability, &mut retained));
            if let Err(error) = result {
                tracing::error!(%error, "cannot suspend lease at keeper shutdown");
                if durability.indeterminate {
                    return LeaseCustodyError::Indeterminate;
                }
            }
        }
        LeaseCustodyError::KeeperStopped
    }

    /// A late FIFO notification cannot suspend an attached workload. A
    /// scope watch likewise speaks only for the membership it observed.
    pub(crate) fn suspend_watch(
        &self,
        lease: LeaseReference,
        observed: Option<&WorkloadScope>,
        reason: SuspensionReason,
    ) -> Result<(), LeaseCustodyError> {
        let mut durability = self.decide()?;
        let result = self.retained(lease).and_then(|mut retained| {
            self.reconcile(&mut durability, &mut retained)?;
            if retained.record.status.state.scope() == observed {
                self.suspend(&mut durability, &mut retained, reason)?;
            }
            Ok(())
        });
        if result.is_err() && !durability.indeterminate && !durability.stopped {
            // Losing the last observation must close admission if even the
            // in-memory evidence cannot be retained.
            let backup = durability
                .reserve_evidence()
                .and_then(|()| observed.map(WorkloadScope::try_clone).transpose());
            let Ok(scope) = backup else {
                return Err(self.stop_keeper(&mut durability));
            };
            durability.unobserved.retain(|(id, evidence)| {
                *id != lease
                    || !matches!(evidence, Unobserved::Watch { scope, .. } if scope.as_ref() == observed)
            });
            durability
                .unobserved
                .push((lease, Unobserved::Watch { scope, reason }));
        }
        result
    }

    fn suspend(
        &self,
        durability: &mut Durability,
        retained: &mut RetainedLease,
        reason: SuspensionReason,
    ) -> Result<(), LeaseCustodyError> {
        let state = &retained.record.status.state;
        let next = match state {
            LeaseState::Pending => LeaseState::FifoSuspended { reason },
            LeaseState::Attaching | LeaseState::Attached { .. } => LeaseState::Suspended {
                scope: state.scope().map(WorkloadScope::try_clone).transpose()?,
                reason,
            },
            LeaseState::FifoSuspended { .. }
            | LeaseState::Suspended { .. }
            | LeaseState::Released
            | LeaseState::Expired
            | LeaseState::MembershipEnded
            | LeaseState::InvalidatedByBoot
            | LeaseState::OwnershipAbandoned(_) => return Ok(()),
        };
        retained.advance(next)?;
        self.retain(durability, retained, Write::Replace)
    }

    /// Recover one exact issuance under the custody mutation lock, now:
    /// - a hold of an earlier boot is invalidated;
    /// - a pending lease whose token was consumed with no membership
    ///   recorded is suspended until native ownership is resolved;
    /// - a pending lease past its attach deadline is expired.
    ///
    /// Each is durable before the status is returned; a lease that ends
    /// has its hold removed. A failed watch is also reported as suspended
    /// while custody retries its publication from memory.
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
        self.reconcile(&mut durability, &mut retained)?;
        Ok(retained.record.status)
    }

    // A consumed credential leaves native membership unresolved even when
    // the issuer's FIFO has closed or the original deadline has passed.
    pub(super) fn reconcile(
        &self,
        durability: &mut Durability,
        retained: &mut RetainedLease,
    ) -> Result<(), LeaseCustodyError> {
        let record = &retained.record;
        if !record.status.state.retains_mount() {
            return self.cleanup(durability, retained);
        }
        if record.status.boot_id != self.boot {
            return self.end(durability, retained, LeaseState::InvalidatedByBoot);
        }
        self.check_scope(retained)?;
        if record.status.state.unconsumed() && self.past_deadline(record) {
            return self.end(durability, retained, LeaseState::Expired);
        }
        let evidence = durability.unobserved(retained);
        let reason = if record.status.state == LeaseState::Attaching {
            let admit = |evidence: &super::Established| {
                WorkloadScope::try_from(&super::ScopeWire {
                    issuance: retained,
                    evidence,
                })
            };
            let established = match evidence {
                Some(Unobserved::Established(value)) => Some(admit(value)?),
                Some(Unobserved::Watch { .. }) | None => {
                    self.read_record(&super::scope_name(record.reference), admit)?
                }
            };
            if let Some(scope) = established {
                retained.advance(LeaseState::Attached { scope })?;
                Some(SuspensionReason::MembershipUnrecorded)
            } else {
                self.suspend(durability, retained, SuspensionReason::MembershipUnknown)?;
                None
            }
        } else if let Some(Unobserved::Watch { reason, .. }) = evidence {
            Some(*reason)
        } else {
            durability
                .stopped
                .then_some(SuspensionReason::KeeperStopped)
        };
        // Even when the file remains unwritable the checked transition is
        // visible in this snapshot. Keep its evidence for the next read.
        if let Some(reason) = reason
            && let Err(error) = self.suspend(durability, retained, reason)
        {
            if durability.indeterminate
                || !matches!(
                    retained.record.status.state,
                    LeaseState::FifoSuspended { .. } | LeaseState::Suspended { .. }
                )
            {
                return Err(error);
            }
            tracing::error!(lease = %retained.record.reference.lease_id, %error, "suspension held in memory");
            return Ok(());
        }
        self.cleanup(durability, retained)
    }
}
