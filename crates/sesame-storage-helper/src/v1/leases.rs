//! Durable lease custody: the helper's record of one workload's hold on the
//! managed storage, per lease generation and boot.
//!
//! A lease is issued under the caller's idempotency key with an attach
//! token, which the stage presents once, and a hold: the write end of a
//! FIFO this custody keeps (`TrustedDirectory::create_hold`). The kernel
//! counts the hold's write ends; when the last one closes, whatever ended
//! the processes holding it, the keeper's read end reads end of file and
//! [`LeaseCustody::hold_ended`] decides again, under the lock, whether a
//! pending lease ends (systemd-homed's reference FIFO; logind's inhibitor
//! FIFO). An attached lease is held by its workload's native membership
//! and ends when that membership is observed to end. A pending lease not
//! attached by its deadline ([`LEASE_ATTACH_DEADLINE`], on the wall clock,
//! as containerd's `containerd.io/gc.expire`) is expired when next read. A
//! boot ends every hold of the boot before it (`recovery`).
//!
//! Time and entropy are the engine's seams (`traits::{Clock, Entropy}`),
//! as the coordinator's are. Records live in a persistent custody
//! directory; holds in a runtime one, which a reboot empties.
//!
//! Every write is durable before it is acknowledged. A write that may have
//! reached the disk without being durable (`PublishedNotDurable`), or a
//! native membership that could not be recorded, leaves custody's
//! knowledge unknown: every later decision is refused until custody is
//! reopened. A write that failed before publication changed nothing.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sesame_platform_linux::v1::membership::{CgroupScope, ScopeEvents, ScopeHandle};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyFile, TrustedDirectory, held};
use sesame_storage_engine::v1::authentication::AuthorizationError;
use sesame_storage_engine::v1::traits::{Clock, Entropy, EntropyError};
use sesame_storage_protocol::v1::session::{
    AttachRequest, AttachResponse, AttachToken, LeaseSummary,
};
use sesame_storage_types::v1::authorization::principal::{
    RecoveryPrincipal, RecoveryPrincipalMismatch,
};
use sesame_storage_types::v1::identity::WorkloadScope;
use sesame_storage_types::v1::ids::{BootId, Generation, IdempotencyKey, LeaseId, SessionId};
use sesame_storage_types::v1::session::{
    LaunchOutcome, LeaseReference, LeaseState, SessionBootMismatch, SessionStatus,
};
use sesame_types::v1::LEASE_ATTACH_DEADLINE;
use zeroize::Zeroizing;

use super::authentication::context::{AuthenticatedClient, PlanBinding};

pub mod keeper;
mod recovery;

/// Bound on one retained lease record.
const MAX_LEASE_BYTES: u64 = 16 * 1024;

/// Key-derivation context of the attach token: its retained key is never
/// the token.
const ATTACHMENT_KEY_CONTEXT: &str = "sesame lease attachment v1";

/// The file whose exclusive lock, held for custody's life, excludes a
/// second writer.
const WRITER_LOCK: &str = "leases.lock";

/// Names of records and holds: `lease.<id>.<generation>.<suffix>`.
const NAME_PREFIX: &str = "lease.";
const RECORD_SUFFIX: &str = ".json";
const HOLD_SUFFIX: &str = ".ref";

/// The effective uid that lists every lease.
const ADMINISTRATOR_UID: u32 = 0;

/// Why lease custody refused or failed. One variant per class; the
/// helper's wire mapping (`session::lease_error`) gives each its code.
#[derive(Debug, thiserror::Error)]
pub enum LeaseCustodyError {
    #[error("lease files: {0}")]
    Files(#[from] CustodyError),
    #[error("lease record encoding: {0}")]
    Encoding(#[from] serde_json::Error),
    #[error("lease record of {length} bytes exceeds the {MAX_LEASE_BYTES}-byte bound")]
    Bound { length: usize },
    #[error("lease identity entropy: {0}")]
    Entropy(#[from] EntropyError),
    #[error("the wall clock cannot represent the lease's attach deadline")]
    Clock,
    #[error("lease custody's lock is poisoned")]
    LockPoisoned,
    #[error("an earlier lease write's durability is unknown; lease custody must be reopened")]
    Indeterminate,
    #[error("the asker has no process identity a lease's holder is recorded by")]
    UnattestedHolder,
    #[error("unknown lease")]
    UnknownLease,
    #[error("a lease was already issued under this key")]
    LeaseExists,
    #[error("the lease record names another lease or generation")]
    ReferenceMismatch,
    #[error("lease belongs to another principal: {0}")]
    ForeignPrincipal(RecoveryPrincipalMismatch),
    #[error("lease status: {0}")]
    BootMismatch(#[from] SessionBootMismatch),
    #[error("the lease belongs to an earlier boot; acquire a fresh lease")]
    EarlierBoot,
    #[error("the lease is not pending")]
    NotPending,
    #[error("the lease credential is refused")]
    CredentialRefused,
    #[error("the lease was not attached by its deadline and is expired")]
    Expired,
    #[error("the lease's state does not permit this transition")]
    TransitionConflict,
    #[error("attachment authorization: {0}")]
    Authorization(#[source] AuthorizationError),
    #[error("reading a lease's hold: {0}")]
    Hold(#[source] std::io::Error),
    #[error("native membership was not established: {0}")]
    Membership(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error(
        "native membership was not established: {source}; retaining that also failed: {retention}"
    )]
    MembershipRetention {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        retention: Box<LeaseCustodyError>,
    },
}

/// Whether every acknowledged write is known to be on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Durability {
    Known,
    Indeterminate,
}

/// How a record reaches its file.
#[derive(Debug, Clone, Copy)]
enum Write {
    /// A fresh issuance: the file must not exist.
    Create,
    /// A transition of an existing record.
    Replace,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedLease {
    reference: LeaseReference,
    owner: RecoveryPrincipal,
    /// The issuing process's pidfs inode, a process identity within this
    /// boot (logind's `PIDFDID`), for audit and listing.
    issuer_process: u64,
    status: SessionStatus,
    issued_at: SystemTime,
    attach_deadline: SystemTime,
    attachment_digest: [u8; 32],
    attachment_consumed: bool,
}

/// What issuance hands back: the reply's values, the holder's write end
/// of the hold, which the reply carries, and the keeper's read end, which
/// the helper watches.
pub struct IssuedLease {
    pub lease: LeaseReference,
    pub token: AttachToken,
    pub status: SessionStatus,
    pub hold: OwnedFd,
    pub watch: OwnedFd,
}

/// What the keeper watches of a lease.
pub struct Watch {
    pub lease: LeaseReference,
    pub watched: Watched,
}

/// A pending lease's hold, or an attached lease's native membership.
pub enum Watched {
    /// The read end of the hold's FIFO.
    Hold(OwnedFd),
    /// The `cgroup.events` of the workload's scope.
    Scope(ScopeEvents),
}

/// Exclusive helper-owned persistence for generation-bound leases.
pub struct LeaseCustody {
    records: TrustedDirectory,
    holds: TrustedDirectory,
    boot: BootId,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    durability: Mutex<Durability>,
    writer_lock: CustodyFile,
}

impl LeaseCustody {
    /// Open administrator-selected custody: `records` persistent, `holds`
    /// a runtime directory. Never accepts a wire target path.
    ///
    /// # Errors
    /// Refuses when the lifetime exclusive writer lock is held elsewhere.
    pub fn open(
        records: TrustedDirectory,
        holds: TrustedDirectory,
        boot: BootId,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Result<Self, LeaseCustodyError> {
        let writer_lock = records.open_append(WRITER_LOCK)?;
        writer_lock.try_lock_exclusive_until_close()?;
        Ok(Self {
            records,
            holds,
            boot,
            clock,
            entropy,
            durability: Mutex::new(Durability::Known),
            writer_lock,
        })
    }

    /// Borrow the retained writer descriptor for host shutdown ownership.
    #[must_use]
    pub fn writer_lock(&self) -> &CustodyFile {
        &self.writer_lock
    }

    /// Issue the lease named by `key`, pending on this boot, its attach
    /// deadline running from now, and its hold made.
    ///
    /// # Errors
    /// Refuses a key already issued and an asker with no process identity;
    /// fails on entropy, the clock, encoding or files.
    pub fn issue(
        &self,
        client: &AuthenticatedClient,
        key: IdempotencyKey,
    ) -> Result<IssuedLease, LeaseCustodyError> {
        let mut durability = self.decide()?;
        let PlanBinding::LinuxProcess(process) = client.plan_binding() else {
            return Err(LeaseCustodyError::UnattestedHolder);
        };
        let lease = LeaseReference {
            lease_id: LeaseId::from(key),
            generation: Generation::INITIAL,
        };
        let mut session = [0_u8; 16];
        self.entropy.fill(&mut session)?;
        let mut token = Zeroizing::new([0_u8; 32]);
        self.entropy.fill(token.as_mut())?;
        let status = SessionStatus {
            session_id: SessionId::from_random_bytes(session),
            lease_id: lease.lease_id,
            boot_id: self.boot,
            state: LeaseState::Pending,
            launch: LaunchOutcome::NotAttempted,
            exit: None,
        };
        let issued_at = self.clock.wall_now();
        let attach_deadline = issued_at
            .checked_add(LEASE_ATTACH_DEADLINE)
            .ok_or(LeaseCustodyError::Clock)?;
        let retained = RetainedLease {
            reference: lease,
            owner: client.recovery_principal(),
            issuer_process: process.boot_local_inode(),
            status,
            issued_at,
            attach_deadline,
            attachment_digest: credential_key(&token),
            attachment_consumed: false,
        };
        // The hold first: a record names only a hold that exists, and a
        // key already issued has its hold, so a second issuance is refused
        // here before anything is written.
        let (watch, hold) =
            self.holds
                .create_hold(&hold_name(lease))
                .map_err(|error| match error {
                    CustodyError::AlreadyExists { .. } => LeaseCustodyError::LeaseExists,
                    other => LeaseCustodyError::Files(other),
                })?;
        if let Err(error) = self.retain(&mut durability, &retained, Write::Create) {
            // The hold of a lease never recorded is removed; its ends close
            // when they are dropped with this error.
            self.holds.remove_hold(&hold_name(lease))?;
            return Err(error);
        }
        Ok(IssuedLease {
            lease,
            token: AttachToken::from_entropy(*token),
            status: retained.status,
            hold,
            watch,
        })
    }

    /// Authorize, consume, establish membership, and record it, under one
    /// mutation lock. Native actions run only after the token's consumption
    /// is durable. The host supplies policy and native admission, never the
    /// requesting stage. A lease past its deadline is recorded expired and
    /// refused before authorization is asked.
    ///
    /// # Errors
    /// Refuses another principal, an earlier boot, a lease not pending, a
    /// consumed or forged token, an expired lease, and a refused
    /// authorization; fails on native membership, encoding or files.
    pub fn attach<E>(
        &self,
        client: &AuthenticatedClient,
        request: &AttachRequest,
        authorize: impl FnOnce() -> Result<(), AuthorizationError>,
        establish: impl FnOnce() -> Result<WorkloadScope, E>,
    ) -> Result<AttachResponse, LeaseCustodyError>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let mut durability = self.decide()?;
        let mut retained = self.owned(client, request.lease)?;
        if retained.status.boot_id != self.boot {
            return Err(LeaseCustodyError::EarlierBoot);
        }
        if retained.status.state != LeaseState::Pending {
            return Err(LeaseCustodyError::NotPending);
        }
        if retained.attachment_consumed
            || !credential_matches(request.token.as_bytes(), retained.attachment_digest)
        {
            return Err(LeaseCustodyError::CredentialRefused);
        }
        if self.clock.wall_now() > retained.attach_deadline {
            self.end(&mut durability, &mut retained, LeaseState::Expired)?;
            return Err(LeaseCustodyError::Expired);
        }
        authorize().map_err(LeaseCustodyError::Authorization)?;
        retained.attachment_consumed = true;
        self.retain(&mut durability, &retained, Write::Replace)?;
        match establish() {
            Ok(scope) => {
                retained.status.state = LeaseState::Attached { scope };
                // Membership exists now: a record that fails to say so
                // leaves custody's knowledge of it unknown.
                let recorded = retained
                    .status
                    .validate()
                    .map_err(LeaseCustodyError::from)
                    .and_then(|()| self.retain(&mut durability, &retained, Write::Replace));
                if let Err(error) = recorded {
                    *durability = Durability::Indeterminate;
                    return Err(error);
                }
                Ok(AttachResponse {
                    lease: request.lease,
                    status: retained.status,
                })
            }
            Err(failure) => {
                // The consumed token is durable: a record of the failure
                // that is not written leaves a consumed pending lease, which
                // recovery suspends.
                retained.status.state = LeaseState::Suspended {
                    scope: None,
                    reason: failure.to_string(),
                };
                if let Err(retention) = self.retain(&mut durability, &retained, Write::Replace) {
                    return Err(LeaseCustodyError::MembershipRetention {
                        source: Box::new(failure),
                        retention: Box::new(retention),
                    });
                }
                Err(LeaseCustodyError::Membership(Box::new(failure)))
            }
        }
    }

    /// Every write end of `lease`'s hold is closed. Decided again under the
    /// lock: a pending lease of this boot is released and its hold
    /// removed; a lease already ended has its hold removed; an attached or
    /// suspended lease is held by its native membership and is unchanged.
    ///
    /// # Errors
    /// An unknown or mismatched record; fails on encoding or files.
    pub fn hold_ended(&self, lease: LeaseReference) -> Result<SessionStatus, LeaseCustodyError> {
        let mut durability = self.decide()?;
        let mut retained = self.retained(lease)?;
        if retained.status.state == LeaseState::Pending && retained.status.boot_id == self.boot {
            self.end(&mut durability, &mut retained, LeaseState::Released)?;
        } else if !retained.status.state.retains_mount() {
            self.holds.remove_hold(&hold_name(lease))?;
        }
        Ok(retained.status)
    }

    /// The workload's scope is observed empty. Decided again under the
    /// lock: an attached or suspended lease ends (`MembershipEnded`) and
    /// its hold is removed; any other is unchanged.
    ///
    /// # Errors
    /// An unknown or mismatched record; fails on encoding or files.
    pub fn membership_ended(
        &self,
        lease: LeaseReference,
    ) -> Result<SessionStatus, LeaseCustodyError> {
        let mut durability = self.decide()?;
        let mut retained = self.retained(lease)?;
        if matches!(
            retained.status.state,
            LeaseState::Attached { .. } | LeaseState::Suspended { .. }
        ) {
            self.end(&mut durability, &mut retained, LeaseState::MembershipEnded)?;
        }
        Ok(retained.status)
    }

    /// Retain a host-observed transition, matched exactly against the
    /// expected status. Client reports neither establish membership nor end
    /// it. A transition that ends the lease removes its hold.
    ///
    /// # Errors
    /// Refuses another principal, a status other than `expected`, a session
    /// or boot substitution, a transition the state machine forbids, an
    /// attachment whose token was never consumed, a client-style end of a
    /// consumed lease, and a non-boot transition of an earlier boot's lease;
    /// fails on encoding or files.
    pub fn transition(
        &self,
        client: &AuthenticatedClient,
        lease: LeaseReference,
        expected: &SessionStatus,
        next: SessionStatus,
    ) -> Result<(), LeaseCustodyError> {
        let mut durability = self.decide()?;
        next.validate()?;
        if next.lease_id != lease.lease_id {
            return Err(LeaseCustodyError::ReferenceMismatch);
        }
        let mut retained = self.owned(client, lease)?;
        if &retained.status != expected
            || next.session_id != expected.session_id
            || next.boot_id != expected.boot_id
            || !expected.state.may_transition_to(&next.state)
            || (matches!(next.state, LeaseState::Attached { .. }) && !retained.attachment_consumed)
            || (retained.attachment_consumed
                && matches!(next.state, LeaseState::Released | LeaseState::Expired))
        {
            return Err(LeaseCustodyError::TransitionConflict);
        }
        if next.boot_id != self.boot && next.state != LeaseState::InvalidatedByBoot {
            return Err(LeaseCustodyError::EarlierBoot);
        }
        let ends = !next.state.retains_mount();
        retained.status = next;
        self.retain(&mut durability, &retained, Write::Replace)?;
        if ends {
            self.holds.remove_hold(&hold_name(lease))?;
        }
        Ok(())
    }

    /// The leases `client` owns, or every lease for the administrator, in
    /// lease order, each read and verified as an issuance is.
    ///
    /// # Errors
    /// A record that fails to read or decode; custody refuses to answer
    /// from part of its records.
    pub fn list(
        &self,
        client: &AuthenticatedClient,
    ) -> Result<Vec<LeaseSummary>, LeaseCustodyError> {
        let _durability = self.decide()?;
        let every = client.effective_uid().as_raw() == ADMINISTRATOR_UID;
        let mut leases = Vec::new();
        for name in self.records.file_names(NAME_PREFIX, RECORD_SUFFIX)? {
            let retained = self.read(&name)?;
            if every || retained.owner.admits(client).is_ok() {
                leases.push(LeaseSummary {
                    lease: retained.reference,
                    status: retained.status,
                    issued_at: retained.issued_at,
                });
            }
        }
        Ok(leases)
    }

    /// What the keeper watches of this boot's leases, reopened after the
    /// keeper's own restart, each read now: a pending lease's hold, an
    /// attached or suspended lease's scope (by its retained handle, under
    /// `cgroupfs`). A pending lease whose holder left, and a lease whose
    /// scope is empty, end here. A scope that cannot be reopened is
    /// logged and its lease left as it is: an unknown state is never an
    /// ended one.
    ///
    /// # Errors
    /// A record or hold that fails custody; fails on encoding or files.
    pub fn watches(&self, cgroupfs: BorrowedFd<'_>) -> Result<Vec<Watch>, LeaseCustodyError> {
        let mut watches = Vec::new();
        for name in self.records.file_names(NAME_PREFIX, RECORD_SUFFIX)? {
            let retained = self.read(&name)?;
            if retained.status.boot_id != self.boot || !retained.status.state.retains_mount() {
                continue;
            }
            let lease = retained.reference;
            let scope = match &retained.status.state {
                LeaseState::Attached { scope }
                | LeaseState::Suspended {
                    scope: Some(scope), ..
                } => Some(scope),
                LeaseState::Suspended { scope: None, .. } => continue,
                _ => None,
            };
            match scope {
                Some(WorkloadScope::LinuxCgroup {
                    handle_type,
                    handle,
                    ..
                }) => {
                    let retained_handle = ScopeHandle {
                        kind: *handle_type,
                        bytes: handle.clone(),
                    };
                    let reopened = CgroupScope::recover(cgroupfs, &retained_handle)
                        .and_then(|scope| scope.events())
                        .and_then(|events| events.populated().map(|populated| (events, populated)));
                    match reopened {
                        Ok((events, true)) => watches.push(Watch {
                            lease,
                            watched: Watched::Scope(events),
                        }),
                        Ok((_, false)) => {
                            self.membership_ended(lease)?;
                        }
                        Err(error) => {
                            tracing::error!(lease = %lease.lease_id, %error, "lease scope not reopened; the lease is kept as recorded");
                        }
                    }
                }
                Some(WorkloadScope::DarwinTracked { .. }) => {
                    tracing::error!(lease = %lease.lease_id, "a Darwin scope in Linux lease custody; the lease is kept as recorded");
                }
                None => {
                    // A read end opened while no writer is open reports no
                    // hangup until a writer opens (`fs/pipe.c:1170-1174`),
                    // so a holder that left while the keeper was down is
                    // found by reading.
                    match self.holds.reopen_hold(&hold_name(lease))? {
                        Some(watch) if held(&watch).map_err(LeaseCustodyError::Hold)? => {
                            watches.push(Watch {
                                lease,
                                watched: Watched::Hold(watch),
                            });
                        }
                        Some(_) | None => {
                            self.hold_ended(lease)?;
                        }
                    }
                }
            }
        }
        Ok(watches)
    }

    /// The mutation lock, refused while an earlier write's durability is
    /// unknown.
    fn decide(&self) -> Result<MutexGuard<'_, Durability>, LeaseCustodyError> {
        let durability = self
            .durability
            .lock()
            .map_err(|_| LeaseCustodyError::LockPoisoned)?;
        if *durability == Durability::Indeterminate {
            return Err(LeaseCustodyError::Indeterminate);
        }
        Ok(durability)
    }

    /// The record of `lease`, owned by `client`'s durable identity.
    fn owned(
        &self,
        client: &AuthenticatedClient,
        lease: LeaseReference,
    ) -> Result<RetainedLease, LeaseCustodyError> {
        let retained = self.retained(lease)?;
        retained
            .owner
            .admits(client)
            .map_err(LeaseCustodyError::ForeignPrincipal)?;
        Ok(retained)
    }

    /// The record of `lease`, verified to be that lease's.
    fn retained(&self, lease: LeaseReference) -> Result<RetainedLease, LeaseCustodyError> {
        let retained = self.read(&record_name(lease))?;
        if retained.reference != lease {
            return Err(LeaseCustodyError::ReferenceMismatch);
        }
        Ok(retained)
    }

    /// The record in file `name`, decoded and validated.
    fn read(&self, name: &str) -> Result<RetainedLease, LeaseCustodyError> {
        let bytes = self
            .records
            .read_file(name, MAX_LEASE_BYTES)?
            .ok_or(LeaseCustodyError::UnknownLease)?;
        let retained: RetainedLease = serde_json::from_slice(&bytes)?;
        if retained.status.lease_id != retained.reference.lease_id {
            return Err(LeaseCustodyError::ReferenceMismatch);
        }
        retained.status.validate()?;
        Ok(retained)
    }

    /// Record `state`, which ends the lease, then remove its hold.
    fn end(
        &self,
        durability: &mut Durability,
        retained: &mut RetainedLease,
        state: LeaseState,
    ) -> Result<(), LeaseCustodyError> {
        if !retained.status.state.may_transition_to(&state) {
            return Err(LeaseCustodyError::TransitionConflict);
        }
        retained.status.state = state;
        self.retain(durability, retained, Write::Replace)?;
        self.holds.remove_hold(&hold_name(retained.reference))?;
        Ok(())
    }

    /// Encode within the bound, then write durably. Only a publication that
    /// may not be durable leaves what is on disk unknown; every other
    /// failure changed nothing.
    fn retain(
        &self,
        durability: &mut Durability,
        retained: &RetainedLease,
        write: Write,
    ) -> Result<(), LeaseCustodyError> {
        let bytes = encode(retained)?;
        let file = record_name(retained.reference);
        let written = match write {
            Write::Create => self.records.create_file(&file, &bytes),
            Write::Replace => self.records.replace_file(&file, &bytes),
        };
        match written {
            Ok(()) => Ok(()),
            Err(CustodyError::AlreadyExists { .. }) => Err(LeaseCustodyError::LeaseExists),
            Err(error) => {
                if matches!(error, CustodyError::PublishedNotDurable { .. }) {
                    *durability = Durability::Indeterminate;
                }
                Err(error.into())
            }
        }
    }
}

fn encode(retained: &RetainedLease) -> Result<Vec<u8>, LeaseCustodyError> {
    let bytes = serde_json::to_vec(retained)?;
    let length = bytes.len();
    match u64::try_from(length) {
        Ok(bound) if bound <= MAX_LEASE_BYTES => Ok(bytes),
        Ok(_) | Err(_) => Err(LeaseCustodyError::Bound { length }),
    }
}

fn base_name(lease: LeaseReference) -> String {
    format!(
        "{NAME_PREFIX}{}.{}",
        lease.lease_id,
        lease.generation.value()
    )
}

fn record_name(lease: LeaseReference) -> String {
    format!("{}{RECORD_SUFFIX}", base_name(lease))
}

fn hold_name(lease: LeaseReference) -> String {
    format!("{}{HOLD_SUFFIX}", base_name(lease))
}

fn credential_key(credential: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(ATTACHMENT_KEY_CONTEXT, credential)
}

/// Constant-time comparison (`blake3::Hash`'s equality) of a presented
/// token's key with the retained one.
fn credential_matches(presented: &[u8; 32], retained: [u8; 32]) -> bool {
    blake3::Hash::from(credential_key(presented)) == blake3::Hash::from(retained)
}

#[cfg(test)]
#[path = "leases_tests.rs"]
mod tests;
