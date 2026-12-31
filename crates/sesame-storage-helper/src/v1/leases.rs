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
//! and ends when that membership is observed to end. Only an unconsumed
//! pending lease expires after [`LEASE_ATTACH_DEADLINE`] on the wall clock.
//! Consumption without a recorded scope suspends the lease even after FIFO
//! closure: the native action may have succeeded before a crash. A
//! boot ends every hold of the boot before it (`recovery`).
//!
//! Time and entropy are the engine's seams (`traits::{Clock, Entropy}`),
//! as the coordinator's are. Records live in a persistent custody
//! directory; holds in a runtime one, which a reboot empties.
//!
//! Every write is durable before it is acknowledged. A write that may have
//! reached the disk without being durable (`PublishedNotDurable`) leaves custody's
//! knowledge unknown: every later decision is refused until custody is
//! reopened. A write that failed before publication changed nothing.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard};

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes, TryClone, TryReserveError};
use sesame_platform_linux::v1::membership::{CgroupScope, ScopeEvents, ScopeHandle};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyFile, Hold, TrustedDirectory, held};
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
    LaunchOutcome, LeaseRecord, LeaseReference, LeaseState, SessionBootMismatch, SessionStatus,
    SuspensionReason,
};
use sesame_types::v1::exact::driver::{Carries, Governance};
use sesame_types::v1::exact::duration::WallTime;
use sesame_types::v1::exact::{self, Decode, Encode, EncodeError, Payload};
use sesame_types::v1::{LEASE_ATTACH_DEADLINE, PrivateCause};

use super::authentication::context::{AuthenticatedClient, PlanBinding};

pub mod keeper;
mod recovery;

/// Local diagnostics retain the failure class and OS code without formatting
/// an error supplied by the service manager or its nested sources.
fn native_cause(error: &(dyn std::error::Error + 'static)) -> (&'static str, Option<i32>) {
    use sesame_platform_linux::v1::membership::MembershipError;
    use sesame_platform_linux::v1::peer::PeerError;
    use sesame_platform_linux_bus::v1::systemd::UnitError;

    let mut class = "native operation";
    for error in sesame_types::v1::diagnostic_chain(error) {
        if let Some(membership) = error.downcast_ref::<MembershipError>() {
            class = membership.class();
        } else if let Some(peer) = error.downcast_ref::<PeerError>() {
            class = peer.class();
        } else if let Some(unit) = error.downcast_ref::<UnitError>() {
            class = unit.class();
        }
    }
    (class, PrivateCause::errno(error))
}

/// Only explicit source inspection can reach service-manager diagnostics.
#[derive(thiserror::Error)]
#[error("native membership was not established")]
pub struct MembershipFailure(#[source] PrivateCause);

impl std::fmt::Debug for MembershipFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Key-derivation context of the attach token: its retained key is never
/// the token.
const ATTACHMENT_KEY_CONTEXT: &str = "sesame lease attachment v1";

/// The file whose exclusive lock, held for custody's life, excludes a
/// second writer.
const WRITER_LOCK: &str = "leases.lock";

/// Names of records and holds: `lease.<id>.<generation>.<suffix>`.
const NAME_PREFIX: &str = "lease.";
const RECORD_SUFFIX: &str = ".record";
const SCOPE_SUFFIX: &str = ".scope";
const HOLD_SUFFIX: &str = ".ref";

/// The effective uid that lists every lease.
const ADMINISTRATOR_UID: u32 = 0;

/// Why lease custody refused or failed. One variant per class; the
/// helper's wire mapping (`session::lease_error`) gives each its code.
#[derive(Debug, thiserror::Error)]
pub enum LeaseCustodyError {
    #[error("lease files failed")]
    Files(#[from] CustodyError),
    #[error("invalid lease record")]
    Invalid(#[source] PrivateCause),
    #[error("lease record encoding failed")]
    Encoding(#[source] PrivateCause),
    #[error("lease storage unavailable")]
    Storage(#[from] TryReserveError),
    #[error("scope evidence contradicts unconsumed lease; recovery required")]
    UnexpectedScope,
    /// The record is over its bound, or its storage was refused.
    #[error("lease record output failed")]
    Output(#[source] EncodeError),
    #[error("lease identity entropy unavailable")]
    Entropy(#[from] EntropyError),
    #[error("the wall clock cannot represent the lease's attach deadline")]
    Clock,
    #[error("lease custody's lock is poisoned")]
    LockPoisoned,
    #[error("the lease keeper has stopped")]
    KeeperStopped,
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
    #[error("lease status boot mismatch")]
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
    #[error("attachment authorization failed")]
    Authorization(#[source] AuthorizationError),
    #[error("reading a lease's hold failed")]
    Hold(#[source] std::io::Error),
    #[error(transparent)]
    Membership(MembershipFailure),
    #[error("membership and suspension failed")]
    MembershipRetention {
        #[source]
        membership: MembershipFailure,
        retention: Box<LeaseCustodyError>,
    },
}

#[derive(Default)]
struct Durability {
    indeterminate: bool,
    stopped: bool,
    unobserved: Vec<(LeaseReference, Unobserved)>,
    #[cfg(test)]
    refuse_evidence: bool,
}

impl Durability {
    fn reserve_evidence(&mut self) -> Result<(), TryReserveError> {
        #[cfg(test)]
        if std::mem::take(&mut self.refuse_evidence) {
            return self.unobserved.try_reserve(usize::MAX);
        }
        self.unobserved.try_reserve(1)
    }
}

enum Unobserved {
    Watch {
        scope: Option<WorkloadScope>,
        reason: SuspensionReason,
    },
    // Only the native attachment path can supply membership missing on disk.
    Established(Established),
}

/// The membership a native attachment established, as its side record
/// stores it. A closed record.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
struct Established {
    #[cbor(n = 0)]
    reference: LeaseReference,
    #[cbor(n = 1)]
    session: SessionId,
    #[cbor(n = 2)]
    scope: WorkloadScope,
}

// A side record is evidence only for the consumed issuance that requested it.
struct ScopeWire<'a> {
    issuance: &'a RetainedLease,
    evidence: &'a Established,
}

impl ScopeWire<'_> {
    // Cleanup can be interrupted after a terminal transition. The evidence
    // still belongs to this issuance even when it can no longer establish it.
    fn check_owner(&self) -> Result<(), LeaseCustodyError> {
        let record = &self.issuance.record;
        if self.evidence.reference != record.reference
            || self.evidence.session != record.status.session_id
        {
            return Err(LeaseCustodyError::ReferenceMismatch);
        }
        if self.evidence.scope.boot() != record.status.boot_id {
            return Err(SessionBootMismatch.into());
        }
        Ok(())
    }
}

impl TryFrom<&ScopeWire<'_>> for WorkloadScope {
    type Error = LeaseCustodyError;

    fn try_from(wire: &ScopeWire<'_>) -> Result<Self, Self::Error> {
        if wire.issuance.record.status.state != LeaseState::Attaching {
            return Err(LeaseCustodyError::ReferenceMismatch);
        }
        wire.check_owner()?;
        Ok(wire.evidence.scope.try_clone()?)
    }
}

/// How a record reaches its file.
#[derive(Debug, Clone, Copy)]
enum Write {
    /// A fresh issuance: the file must not exist.
    Create,
    /// A transition of an existing record.
    Replace,
}

/// One issuance as its record stores it. A closed record: every key is
/// stated.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
struct LeaseWire {
    #[cbor(n = 0)]
    reference: LeaseReference,
    #[cbor(n = 1)]
    owner: RecoveryPrincipal,
    /// The issuing process's pidfs inode, a process identity within this
    /// boot (logind's `PIDFDID`), for audit and listing.
    #[cbor(n = 2)]
    issuer_process: u64,
    #[cbor(n = 3)]
    status: SessionStatus,
    #[cbor(n = 4)]
    issued_at: WallTime,
    #[cbor(n = 5)]
    attach_deadline: WallTime,
    /// The key derived from the attach token, never the token.
    #[cbor(n = 6)]
    attachment_digest: FixedBytes<32>,
}

impl Payload for LeaseWire {
    type Storage = Vec<u8>;
}

/// The lease file contract carries an issuance and its scope evidence, each
/// in a file of its own.
impl Carries<LeaseWire> for LeaseRecord {}
impl Carries<Established> for LeaseRecord {}

// Only a checked, independently owned issuance can advance or be published.
struct RetainedLease {
    record: LeaseWire,
}

impl TryFrom<&LeaseWire> for RetainedLease {
    type Error = LeaseCustodyError;

    fn try_from(wire: &LeaseWire) -> Result<Self, Self::Error> {
        Self::retain(wire, SessionStatus::try_clone)
    }
}

impl RetainedLease {
    fn retain(
        wire: &LeaseWire,
        acquire: impl FnOnce(&SessionStatus) -> Result<SessionStatus, TryReserveError>,
    ) -> Result<Self, LeaseCustodyError> {
        if wire.status.lease_id != wire.reference.lease_id {
            return Err(LeaseCustodyError::ReferenceMismatch);
        }
        wire.status.validate()?;
        Ok(Self {
            record: LeaseWire {
                owner: wire.owner.try_clone()?,
                status: acquire(&wire.status)?,
                ..*wire
            },
        })
    }
}

impl Payload for Established {
    type Storage = Vec<u8>;
}

impl RetainedLease {
    fn advance(&mut self, state: LeaseState) -> Result<(), LeaseCustodyError> {
        if !self.record.status.state.may_transition_to(&state) {
            return Err(LeaseCustodyError::TransitionConflict);
        }
        self.record.status.state = state;
        Ok(())
    }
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

impl Watch {
    #[must_use]
    pub fn hold(lease: LeaseReference, reader: OwnedFd) -> Self {
        Self {
            lease,
            watched: Watched::Hold {
                reader,
                data: false,
            },
        }
    }
}

/// A pending lease's hold, or an attached lease's native membership.
pub enum Watched {
    /// The read end of the hold's FIFO.
    Hold { reader: OwnedFd, data: bool },
    /// The `cgroup.events` of the workload's scope.
    Scope {
        scope: WorkloadScope,
        events: ScopeEvents,
    },
}

/// Exclusive helper-owned persistence for generation-bound leases.
pub struct LeaseCustody {
    governance: Arc<Governance>,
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
    /// Refuses a competing writer or any unreadable lease or scope record.
    pub fn open(
        governance: Arc<Governance>,
        records: TrustedDirectory,
        holds: TrustedDirectory,
        boot: BootId,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Result<Self, LeaseCustodyError> {
        let writer_lock = records.open_append(WRITER_LOCK)?;
        writer_lock.try_lock_exclusive_until_close()?;
        let custody = Self {
            governance,
            records,
            holds,
            boot,
            clock,
            entropy,
            durability: Mutex::new(Durability::default()),
            writer_lock,
        };
        // Reconciliation can release holds. Finish the read-only pass over
        // both record types before giving any caller that authority.
        for name in custody.records.file_names(NAME_PREFIX, RECORD_SUFFIX)? {
            custody.read(&name)?;
        }
        for name in custody.records.file_names(NAME_PREFIX, SCOPE_SUFFIX)? {
            custody
                .read_record(&name, |evidence: &Established| {
                    if scope_name(evidence.reference) != name {
                        return Err(LeaseCustodyError::ReferenceMismatch);
                    }
                    let issuance = custody.read(&record_name(evidence.reference))?;
                    ScopeWire {
                        issuance: &issuance,
                        evidence,
                    }
                    .check_owner()
                })?
                .ok_or(LeaseCustodyError::UnknownLease)?;
        }
        Ok(custody)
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
    /// Refuses a stopped keeper, a key already issued and an asker with no process identity;
    /// fails on entropy, the clock, encoding or files.
    pub fn issue(
        &self,
        client: &AuthenticatedClient,
        key: IdempotencyKey,
    ) -> Result<IssuedLease, LeaseCustodyError> {
        let mut durability = self.admit()?;
        let PlanBinding::LinuxProcess(process) = client.plan_binding() else {
            return Err(LeaseCustodyError::UnattestedHolder);
        };
        let lease = LeaseReference {
            lease_id: LeaseId::from(key),
            generation: Generation::INITIAL,
        };
        let mut session = [0_u8; 16];
        self.entropy.fill(&mut session)?;
        let token = AttachToken::try_generate(|bytes| self.entropy.fill(bytes))?;
        let status = SessionStatus {
            session_id: SessionId::from_random_bytes(session),
            lease_id: lease.lease_id,
            boot_id: self.boot,
            state: LeaseState::Pending,
            launch: LaunchOutcome::NotAttempted,
            exit: None,
        };
        // A clock before the epoch, or a deadline it cannot state, issues
        // nothing.
        let now = self.clock.wall_now();
        let recorded = |at| WallTime::try_from(at).map_err(|_| LeaseCustodyError::Clock);
        let issued_at = recorded(now)?;
        let attach_deadline = recorded(
            now.checked_add(LEASE_ATTACH_DEADLINE)
                .ok_or(LeaseCustodyError::Clock)?,
        )?;
        let retained = RetainedLease {
            record: LeaseWire {
                reference: lease,
                owner: client.recovery_principal(),
                issuer_process: process.boot_local_inode(),
                status,
                issued_at,
                attach_deadline,
                attachment_digest: credential_key(token.as_bytes()).into(),
            },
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
            token,
            status: retained.record.status,
            hold,
            watch,
        })
    }

    /// Authorize, consume, establish membership, and record it, under one
    /// mutation lock. Native actions run only after the token's consumption
    /// is durable. The host supplies policy and native admission, never the
    /// requesting stage. A lease past its deadline is recorded expired and
    /// refused before authorization is asked. Authorization can block, so
    /// the deadline is checked again before consumption.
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
        let mut durability = self.admit()?;
        let mut retained = self.owned(client, request.lease)?;
        if retained.record.status.boot_id != self.boot {
            return Err(LeaseCustodyError::EarlierBoot);
        }
        if !retained.record.status.state.unconsumed() {
            return Err(LeaseCustodyError::NotPending);
        }
        let digest = *retained.record.attachment_digest.as_array();
        if !credential_matches(request.token.as_bytes(), digest) {
            return Err(LeaseCustodyError::CredentialRefused);
        }
        self.check_scope(&retained)?;
        if retained.record.status.state != LeaseState::Pending
            || durability.unobserved(&retained).is_some()
        {
            return Err(LeaseCustodyError::NotPending);
        }
        self.require_timely(&mut durability, &mut retained)?;
        // A failed primary and side publication must still leave room for
        // the native result without another allocation after consumption.
        durability.reserve_evidence()?;
        authorize().map_err(LeaseCustodyError::Authorization)?;
        self.require_timely(&mut durability, &mut retained)?;
        retained.advance(LeaseState::Attaching)?;
        self.retain(&mut durability, &retained, Write::Replace)?;
        let scope = match establish() {
            Ok(scope) => scope,
            Err(error) => {
                let (class, errno) = native_cause(&error);
                let method_error =
                    sesame_platform_linux_bus::v1::systemd::UnitError::in_chain(&error)
                        .and_then(sesame_platform_linux_bus::v1::systemd::UnitError::refusal);
                tracing::error!(lease = %request.lease.lease_id, class, errno, method_error, "native attachment failed");
                let membership = MembershipFailure(PrivateCause::new(error));
                // Exactly the same evidence as a crash after consumption.
                // Native errors can contain private data and exceed the record limit.
                return Err(match self.reconcile(&mut durability, &mut retained) {
                    Ok(()) => LeaseCustodyError::Membership(membership),
                    Err(retention) => LeaseCustodyError::MembershipRetention {
                        membership,
                        retention: Box::new(retention),
                    },
                });
            }
        };
        if let Err(error) = Self::record_established(&mut retained, &scope, |record| {
            self.retain(&mut durability, record, Write::Replace)
        }) {
            if !durability.indeterminate
                && matches!(
                    error,
                    LeaseCustodyError::Files(_)
                        | LeaseCustodyError::Output(_)
                        | LeaseCustodyError::Storage(_)
                        | LeaseCustodyError::Encoding(_)
                )
            {
                let evidence = Established {
                    reference: retained.record.reference,
                    session: retained.record.status.session_id,
                    scope,
                };
                // A create-only record survives obstruction of the primary
                // name. Never acknowledge attachment or retry the native call.
                let saved = self.encode(&evidence).and_then(|bytes| {
                    Self::publication(
                        &mut durability,
                        self.records.create_file(&scope_name(request.lease), &bytes),
                    )
                });
                if let Err(cause) = saved {
                    tracing::error!(lease = %request.lease.lease_id, %cause, "cannot persist established membership evidence");
                    if durability.indeterminate {
                        return Err(cause);
                    }
                    durability
                        .unobserved
                        .push((retained.record.reference, Unobserved::Established(evidence)));
                }
            }
            return Err(error);
        }
        Ok(AttachResponse {
            lease: request.lease,
            status: retained.record.status,
        })
    }

    fn record_established(
        retained: &mut RetainedLease,
        scope: &WorkloadScope,
        mut publish: impl FnMut(&RetainedLease) -> Result<(), LeaseCustodyError>,
    ) -> Result<(), LeaseCustodyError> {
        let checked = retained
            .advance(LeaseState::Attached {
                scope: scope.try_clone()?,
            })
            .and_then(|()| retained.record.status.validate().map_err(Into::into));
        let result = checked.and_then(|()| publish(retained));
        if let Err(error) = result {
            tracing::error!(lease = %retained.record.reference.lease_id, ?scope, "established scope not recorded");
            // Repeat only an unpublished file operation. Never repeat establishment.
            if matches!(error, LeaseCustodyError::Files(ref cause)
                if !matches!(cause, CustodyError::PublishedNotDurable { .. }))
            {
                return publish(retained);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Every write end of `lease`'s hold is closed. Decided again under the
    /// lock: an unconsumed, unexpired lease of this boot is released and its hold
    /// removed; a lease already ended has its hold removed; an attached or
    /// consumed lease is unchanged. A suspended, unconsumed FIFO lease
    /// can still end on a confirmed last close after restart.
    ///
    /// # Errors
    /// An unknown or mismatched record; fails on encoding or files.
    pub fn hold_ended(&self, lease: LeaseReference) -> Result<SessionStatus, LeaseCustodyError> {
        let mut durability = self.decide()?;
        let mut retained = self.retained(lease)?;
        self.reconcile(&mut durability, &mut retained)?;
        if retained.record.status.state.unconsumed() {
            self.end(&mut durability, &mut retained, LeaseState::Released)?;
        }
        Ok(retained.record.status)
    }

    fn require_timely(
        &self,
        durability: &mut Durability,
        retained: &mut RetainedLease,
    ) -> Result<(), LeaseCustodyError> {
        if self.past_deadline(&retained.record) {
            self.end(durability, retained, LeaseState::Expired)?;
            return Err(LeaseCustodyError::Expired);
        }
        Ok(())
    }

    /// Whether the wall clock is past `record`'s attach deadline. A
    /// deadline this host's clock cannot represent is past: it admits no
    /// attach.
    fn past_deadline(&self, record: &LeaseWire) -> bool {
        record
            .attach_deadline
            .get()
            .is_none_or(|deadline| self.clock.wall_now() > deadline)
    }

    /// The workload's scope is observed empty. Decided again under the
    /// lock: only the exact observed scope can end the retained membership.
    ///
    /// # Errors
    /// An unknown or mismatched record; fails on encoding or files.
    pub fn membership_ended(
        &self,
        lease: LeaseReference,
        observed: &WorkloadScope,
    ) -> Result<SessionStatus, LeaseCustodyError> {
        let mut durability = self.decide()?;
        let mut retained = self.retained(lease)?;
        self.reconcile(&mut durability, &mut retained)?;
        if retained.record.status.state.scope() == Some(observed) {
            self.end(&mut durability, &mut retained, LeaseState::MembershipEnded)?;
        }
        Ok(retained.record.status)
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
        self.check_scope(&retained)?;
        if &retained.record.status != expected
            || next.session_id != expected.session_id
            || next.boot_id != expected.boot_id
            || (next.boot_id == self.boot && next.state == LeaseState::InvalidatedByBoot)
            || !expected.state.may_transition_to(&next.state)
            // Only attach can consume a credential or publish its native result.
            || matches!(next.state, LeaseState::Attaching)
            || matches!(expected.state, LeaseState::Attaching)
        {
            return Err(LeaseCustodyError::TransitionConflict);
        }
        if next.boot_id != self.boot && next.state != LeaseState::InvalidatedByBoot {
            return Err(LeaseCustodyError::EarlierBoot);
        }
        retained.record.status = next;
        self.retain(&mut durability, &retained, Write::Replace)?;
        self.cleanup(&mut durability, &retained)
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
        let mut durability = self.decide()?;
        let every = client.effective_uid().as_raw() == ADMINISTRATOR_UID;
        let mut leases = Vec::new();
        for name in self.records.file_names(NAME_PREFIX, RECORD_SUFFIX)? {
            let mut retained = self.read(&name)?;
            if every || retained.record.owner.admits(client).is_ok() {
                leases.try_reserve(1)?;
                self.reconcile(&mut durability, &mut retained)?;
                leases.push(LeaseSummary {
                    lease: retained.record.reference,
                    status: retained.record.status,
                    issued_at: retained.record.issued_at,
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
    /// logged and suspended with its exact membership retained.
    ///
    /// # Errors
    /// A record or hold that fails custody; fails on encoding or files.
    pub fn watches(&self, cgroupfs: BorrowedFd<'_>) -> Result<Vec<Watch>, LeaseCustodyError> {
        let mut watches = Vec::new();
        for name in self.records.file_names(NAME_PREFIX, RECORD_SUFFIX)? {
            let mut durability = self.decide()?;
            let mut retained = self.read(&name)?;
            // Contradictory evidence forbids FIFO decisions for this issuance.
            // Keep the helper available to report recovery and watch other leases.
            match self.reconcile(&mut durability, &mut retained) {
                Err(LeaseCustodyError::UnexpectedScope) => continue,
                result => result?,
            }
            drop(durability);
            watches.try_reserve(1)?;
            let lease = retained.record.reference;
            match retained.record.status.state.scope() {
                Some(
                    scope @ WorkloadScope::LinuxCgroup {
                        handle_type,
                        handle,
                        ..
                    },
                ) => {
                    let mut bytes = Vec::new();
                    bytes.try_reserve_exact(handle.as_ref().len())?;
                    bytes.extend_from_slice(handle.as_ref());
                    let retained_handle = ScopeHandle {
                        kind: *handle_type,
                        bytes,
                    };
                    let reopened = CgroupScope::recover(cgroupfs, &retained_handle)
                        .and_then(|scope| scope.events())
                        .and_then(|events| events.populated().map(|populated| (events, populated)));
                    match reopened {
                        Ok((events, true)) => watches.push(Watch {
                            lease,
                            watched: Watched::Scope {
                                scope: scope.try_clone()?,
                                events,
                            },
                        }),
                        Ok((_, false)) => {
                            self.membership_ended(lease, scope)?;
                        }
                        Err(error) => {
                            let (class, errno) = native_cause(&error);
                            tracing::error!(lease = %lease.lease_id, class, errno, "lease scope not reopened");
                            self.suspend_watch(
                                lease,
                                Some(scope),
                                SuspensionReason::ScopeUnavailable,
                            )?;
                        }
                    }
                }
                Some(scope @ WorkloadScope::DarwinTracked { .. }) => {
                    tracing::error!(lease = %lease.lease_id, "a Darwin scope in Linux lease custody");
                    self.suspend_watch(lease, Some(scope), SuspensionReason::UnsupportedScope)?;
                }
                None if retained.record.status.state.unconsumed() => {
                    // A read end opened while no writer is open reports no
                    // hangup until a writer opens (`fs/pipe.c:1170-1174`),
                    // so a holder that left while the keeper was down is
                    // found by reading.
                    if let Some(reader) = self.holds.reopen_hold(&hold_name(lease))? {
                        match held(&reader).map_err(LeaseCustodyError::Hold)? {
                            Hold::Open => watches.push(Watch::hold(lease, reader)),
                            Hold::Data => watches.push(Watch {
                                lease,
                                watched: Watched::Hold { reader, data: true },
                            }),
                            Hold::Closed => {
                                self.hold_ended(lease)?;
                            }
                        }
                    } else {
                        self.hold_ended(lease)?;
                    }
                }
                None => {}
            }
        }
        Ok(watches)
    }

    fn admit(&self) -> Result<MutexGuard<'_, Durability>, LeaseCustodyError> {
        let durability = self.decide()?;
        if durability.stopped {
            return Err(LeaseCustodyError::KeeperStopped);
        }
        Ok(durability)
    }

    /// The mutation lock, refused while an earlier write's durability is
    /// unknown.
    fn decide(&self) -> Result<MutexGuard<'_, Durability>, LeaseCustodyError> {
        let durability = self
            .durability
            .lock()
            .map_err(|_| LeaseCustodyError::LockPoisoned)?;
        if durability.indeterminate {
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
            .record
            .owner
            .admits(client)
            .map_err(LeaseCustodyError::ForeignPrincipal)?;
        Ok(retained)
    }

    /// The record of `lease`, verified to be that lease's.
    fn retained(&self, lease: LeaseReference) -> Result<RetainedLease, LeaseCustodyError> {
        let retained = self.read(&record_name(lease))?;
        if retained.record.reference != lease {
            return Err(LeaseCustodyError::ReferenceMismatch);
        }
        Ok(retained)
    }

    // Only durable consumption permits a native establishment. Contrary
    // evidence must survive expiry, FIFO closure and status updates.
    fn check_scope(&self, retained: &RetainedLease) -> Result<(), LeaseCustodyError> {
        if retained.record.status.boot_id == self.boot
            && retained.record.status.state.unconsumed()
            && self
                .records
                .exists(&scope_name(retained.record.reference))?
        {
            tracing::error!(lease = %retained.record.reference.lease_id, class = "unexpected scope evidence", "lease recovery required");
            return Err(LeaseCustodyError::UnexpectedScope);
        }
        Ok(())
    }

    /// The record in file `name`, lent to `admit`: what outlives the read
    /// is what `admit` retains of it. `None` where no such file exists.
    fn read_record<T: Decode, R>(
        &self,
        name: &str,
        admit: impl FnOnce(&T) -> Result<R, LeaseCustodyError>,
    ) -> Result<Option<R>, LeaseCustodyError>
    where
        LeaseRecord: Carries<T>,
    {
        let scope = self.governance.scope::<LeaseRecord>();
        self.records
            .read_file(name, scope.file_bytes())
            .map_err(|error| match error {
                CustodyError::TooLarge { .. } => {
                    LeaseCustodyError::Invalid(PrivateCause::new(error))
                }
                other => LeaseCustodyError::Files(other),
            })?
            .map(|bytes| {
                // A record that does not decode states its class and no more.
                scope.decode(&bytes, admit).map_err(|class| {
                    tracing::error!(?class, "lease record decoding failed");
                    LeaseCustodyError::Invalid(PrivateCause::new(class))
                })?
            })
            .transpose()
    }

    /// The record in file `name`, decoded and validated.
    fn read(&self, name: &str) -> Result<RetainedLease, LeaseCustodyError> {
        self.read_record(name, |wire: &LeaseWire| {
            if record_name(wire.reference) != name {
                return Err(LeaseCustodyError::ReferenceMismatch);
            }
            RetainedLease::try_from(wire)
        })?
        .ok_or(LeaseCustodyError::UnknownLease)
    }

    /// Record `state`, which ends the lease, then remove its hold.
    fn end(
        &self,
        durability: &mut Durability,
        retained: &mut RetainedLease,
        state: LeaseState,
    ) -> Result<(), LeaseCustodyError> {
        retained.advance(state)?;
        self.retain(durability, retained, Write::Replace)?;
        self.cleanup(durability, retained)
    }

    // Only a durable decision supersedes a failed observation. A crash
    // between publication and either unlink leaves idempotent cleanup.
    fn cleanup(
        &self,
        durability: &mut Durability,
        retained: &RetainedLease,
    ) -> Result<(), LeaseCustodyError> {
        let retained = &retained.record;
        let terminal = !retained.status.state.retains_mount();
        if terminal {
            self.holds.remove_hold(&hold_name(retained.reference))?;
        }
        if terminal
            || matches!(
                retained.status.state,
                LeaseState::Suspended { scope: Some(_), .. }
            )
        {
            self.records.remove_file(&scope_name(retained.reference))?;
        }
        durability
            .unobserved
            .retain(|(lease, _)| *lease != retained.reference);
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
        let retained = &retained.record;
        let bytes = self.encode(retained)?;
        let file = record_name(retained.reference);
        let written = match write {
            Write::Create => self.records.create_file(&file, &bytes),
            Write::Replace => self.records.replace_file(&file, &bytes),
        };
        Self::publication(durability, written)
    }

    fn publication(
        durability: &mut Durability,
        written: Result<(), CustodyError>,
    ) -> Result<(), LeaseCustodyError> {
        match written {
            Ok(()) => Ok(()),
            Err(CustodyError::AlreadyExists { .. }) => Err(LeaseCustodyError::LeaseExists),
            Err(error) => {
                if matches!(error, CustodyError::PublishedNotDurable { .. }) {
                    durability.indeterminate = true;
                }
                Err(error.into())
            }
        }
    }

    fn encode<T: Payload<Storage = Vec<u8>> + Encode>(
        &self,
        retained: &T,
    ) -> Result<Vec<u8>, LeaseCustodyError>
    where
        LeaseRecord: Carries<T>,
    {
        exact::encode_bounded(&self.governance.scope::<LeaseRecord>(), retained).map_err(|error| {
            match error {
                EncodeError::Codec(cause) => LeaseCustodyError::Encoding(cause),
                bound @ (EncodeError::TooLarge
                | EncodeError::Allocation(_)
                | EncodeError::Unavailable) => LeaseCustodyError::Output(bound),
            }
        })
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

fn scope_name(lease: LeaseReference) -> String {
    format!("{}{SCOPE_SUFFIX}", base_name(lease))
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
