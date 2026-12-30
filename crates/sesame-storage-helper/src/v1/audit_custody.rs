//! Checkpoint custody of each installation's audit history, owned only by
//! the privileged helper. The uid the connection was admitted as owns a
//! history; enrolling one is authorized under the audit enrollment right.
//! No request selects files, replaces an authority, or obtains private
//! custody material.
//!
//! Each history is stored where `sesame_types::v1::helper_audit_history`
//! places it, `<state>/audit/<uid>/<installation>`, where `<uid>` is the
//! uid the connection is admitted as. A request reads and
//! writes only under the directory of its own uid. An account holds at
//! most [`MAX_HISTORIES_PER_OWNER`] histories.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};
use sesame_profile::v1::audit::custody::{
    CustodyFiles, DirectoryCustodyError, FileCheckpointCustody, sealed_journal,
};
use sesame_profile::v1::audit::provisioned::{AuditIo, StepBudget, Steps};
use sesame_profile::v1::audit::writer::CheckpointCustody;
use sesame_storage_engine::v1::authentication::AuthorizationError as ClassifiedAuthorization;
use sesame_storage_protocol::v1::{AuditCustodyRequest, CustodyOperation, CustodyResult};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_types::v1::exact::DecodeError;
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditHash, InstallationUuid, PrivateCause};
use uuid::Uuid;

use super::authentication::context::AuthenticatedClient;
use super::authentication::engine::classified;
use super::authentication::{AuthorizationAsk, OperationAuthorization, OperationAuthorizer};

const MAX_OPEN_HISTORIES: usize = 128;
/// Maximum number of histories enrolled per account. The protocol has no
/// request that removes a history.
pub const MAX_HISTORIES_PER_OWNER: usize = 256;

/// The admission record of a history, in the history's directory: one
/// encoded [`Wire`].
const ENROLLMENT: &str = "enrollment.cbor";
/// The custody's files in the history's directory: its seed and its journal
/// of checkpoint records.
const FILES: CustodyFiles = CustodyFiles {
    seed: "custody.seed",
    journal: "checkpoints.log",
};
/// The checkpoint journal of the installation's history in the earlier
/// schema, in the same directory and under the same seed. It is digested,
/// never decoded, written or removed.
const SEALED_JOURNAL: &str = "checkpoints.jsonl";

impl From<DirectoryCustodyError> for CustodyServiceError {
    fn from(error: DirectoryCustodyError) -> Self {
        match error {
            DirectoryCustodyError::Files(error) => Self::Files(error),
            DirectoryCustodyError::SeedAbsent => Self::Authority("the custody seed is absent"),
            DirectoryCustodyError::SeedLength => {
                Self::Authority("the custody seed is not 32 bytes")
            }
            DirectoryCustodyError::Entropy => Self::Entropy,
            DirectoryCustodyError::Custody(error) => Self::Evidence(error),
        }
    }
}

/// Why custody refused or failed a request, one class each, so that each
/// is answered with its own reason.
#[derive(thiserror::Error)]
pub enum CustodyServiceError {
    /// The history's files failed custody's checks or their I/O.
    #[error("audit custody file operation failed")]
    Files(#[from] CustodyError),
    /// A genesis, checkpoint or acknowledgement does not verify, or a
    /// checkpoint is not the retained one's successor.
    #[error("audit custody evidence refused")]
    Evidence(#[from] sesame_types::v1::Error),
    /// The enrollment record does not encode or decode.
    #[error("invalid audit custody enrollment record")]
    Encoding(#[source] sesame_types::v1::PrivateCause),
    /// The request names the nil installation, or an enrollment whose
    /// genesis is another installation's.
    #[error(
        "audit custody: the request names the nil installation or another installation's genesis"
    )]
    WrongInstallation,
    /// No history of `installation` is enrolled.
    #[error(
        "audit custody: installation {installation} has no enrolled history; `sesame init` \
         enrolls it"
    )]
    NotEnrolled { installation: InstallationUuid },
    /// The enrollment record names a different owner uid or installation
    /// than the directory it is stored in.
    #[error("audit custody: the history is not this account's")]
    ForeignPrincipal,
    /// The helper holds as many open histories as it admits.
    #[error("audit custody holds {MAX_OPEN_HISTORIES} open histories, the most it admits")]
    Capacity,
    #[error("audit custody history storage unavailable")]
    Storage(#[from] std::collections::TryReserveError),
    /// The account has `MAX_HISTORIES_PER_OWNER` histories enrolled.
    #[error(
        "audit custody keeps {MAX_HISTORIES_PER_OWNER} histories of this account, the most it \
         keeps for one; an administrator removes those no installation uses"
    )]
    OwnerCapacity,
    /// A thread that held custody's state panicked.
    #[error("audit custody state is poisoned; the helper must be restarted")]
    Poisoned,
    #[error("synchronous audit custody requires a connection thread")]
    RuntimeContext,
    /// The custodian's stored authority does not match its enrollment, or
    /// its seed is absent or not 32 bytes.
    #[error("audit custody authority: {0}")]
    Authority(&'static str),
    /// An enrollment found what is not its to replace: another genesis
    /// held for the installation, an earlier history its genesis does not
    /// name, or an interrupted enrollment's files.
    #[error("audit custody enrollment: {0}")]
    Enrollment(&'static str),
    /// The platform's authority did not grant the audit enrollment right.
    #[error("audit custody enrollment authorization: {0}")]
    Authorization(ClassifiedAuthorization),
    /// The operating system's entropy is unavailable.
    #[error("audit custody: entropy unavailable")]
    Entropy,
}

impl std::fmt::Debug for CustodyServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// A record that does not decode: its class is the retained cause.
impl From<DecodeError> for CustodyServiceError {
    fn from(class: DecodeError) -> Self {
        Self::Encoding(PrivateCause::new(class))
    }
}

/// The admission record as it is stored: who owns the history, its origin,
/// and the key its custodian signs under.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
struct Wire {
    #[cbor(n = 0)]
    owner_uid: u32,
    #[cbor(n = 1)]
    genesis: AuditGenesis,
    #[cbor(n = 2)]
    custody_authority: FixedBytes<32>,
}

impl sesame_types::v1::exact::Payload for Wire {
    type Storage = Vec<u8>;
}

impl Contract for Wire {
    const BYTES: usize = 4096;
}

struct Enrollment {
    genesis: AuditGenesis,
    origin: sesame_types::v1::AuditDigest,
    custody_authority: [u8; 32],
}

impl TryFrom<&Wire> for Enrollment {
    type Error = CustodyServiceError;

    fn try_from(wire: &Wire) -> Result<Self, Self::Error> {
        let genesis = &wire.genesis;
        let origin = genesis.verify(
            genesis.log_id,
            genesis.installation_id,
            genesis.authority.as_array(),
        )?;
        Ok(Self {
            genesis: *genesis,
            origin,
            custody_authority: *wire.custody_authority.as_array(),
        })
    }
}

struct EnrolledHistory {
    genesis: AuditGenesis,
    custody: FileCheckpointCustody,
}

impl EnrolledHistory {
    /// What custody retains of the history: the answer to `Retained`, and
    /// to an enrollment once it holds.
    fn retained(
        &mut self,
        runtime: &tokio::runtime::Runtime,
        io: &impl AuditIo,
    ) -> Result<CustodyResult, CustodyServiceError> {
        Ok(CustodyResult::Retained {
            genesis: self.genesis,
            custody_authority: self.custody.authority().into(),
            checkpoint: runtime.block_on(self.custody.retained(io))?,
        })
    }
}

type HistoryKey = (u32, InstallationUuid);
type HistorySlot = Arc<Mutex<Option<EnrolledHistory>>>;

/// One helper-owned journal and exclusive descriptor lock per admitted
/// history, and the helper's one authority over who may enroll one.
pub struct AuditCustodian {
    owner: Arc<Governance>,
    runtime: tokio::runtime::Runtime,
    directory: TrustedDirectory,
    authorizer: Arc<dyn OperationAuthorizer>,
    histories: Mutex<HashMap<HistoryKey, HistorySlot>>,
    quota: Mutex<()>,
}

impl AuditCustodian {
    /// Open the fixed installed root-owned state directory, enrollment
    /// asked of `authorizer`, the authority the helper's storage
    /// operations are asked of. Creating the container does not enroll a
    /// history or reset an absent checkpoint.
    /// # Errors
    /// Rejects unsafe directory custody or failed directory synchronization.
    pub fn installed(
        owner: Arc<Governance>,
        authorizer: Arc<dyn OperationAuthorizer>,
    ) -> Result<Self, CustodyServiceError> {
        let state = TrustedDirectory::open(installed_state(), CustodyPolicy::ROOT_PRIVATE)?;
        Self::new(
            owner,
            state.create_directory(
                sesame_types::v1::HELPER_AUDIT_DIRECTORY,
                CustodyPolicy::ROOT_PRIVATE,
            )?,
            authorizer,
        )
    }

    fn new(
        owner: Arc<Governance>,
        directory: TrustedDirectory,
        authorizer: Arc<dyn OperationAuthorizer>,
    ) -> Result<Self, CustodyServiceError> {
        // Linux connection threads and XPC callbacks both enter synchronously.
        // Concurrent block_on callers share the timer driver.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(sesame_types::v1::Error::Io)?;
        Ok(Self {
            owner,
            runtime,
            directory,
            authorizer,
            histories: Mutex::new(HashMap::new()),
            quota: Mutex::new(()),
        })
    }

    /// Execute `request` for `principal`, the history's owner being the
    /// uid its admission retained.
    /// # Errors
    /// [`CustodyServiceError`]: each refusal and failure by its class.
    pub fn execute(
        &self,
        principal: &AuthenticatedClient,
        request: &AuditCustodyRequest,
    ) -> Result<CustodyResult, CustodyServiceError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(CustodyServiceError::RuntimeContext);
        }
        let installation_id = request.installation_id;
        if installation_id.as_uuid().is_nil() {
            return Err(CustodyServiceError::WrongInstallation);
        }
        let uid = principal.effective_uid().as_raw();
        let io = StepBudget(sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT);
        // Asked before a history is enrolled, so it opens none.
        if let CustodyOperation::Sealed { hash } = &request.operation {
            return self.sealed(&io, (uid, installation_id), *hash);
        }
        let enrollment = if let CustodyOperation::Enroll {
            genesis,
            initial,
            authorization,
        } = &request.operation
        {
            if genesis.installation_id != installation_id {
                return Err(CustodyServiceError::WrongInstallation);
            }
            self.authorize_enrollment(principal, installation_id, authorization)?;
            let writer = genesis.authority.as_array();
            let origin = genesis.verify(genesis.log_id, installation_id, writer)?;
            initial.verify(origin, writer, 0, origin)?;
            Some((genesis, initial))
        } else {
            None
        };
        let key = (uid, installation_id);
        let slot = self.slot(key)?;
        let mut held = slot.lock().map_err(|_| CustodyServiceError::Poisoned)?;
        let history = if let Some(history) = held.as_mut() {
            history
        } else {
            match self.open_or_enroll(&io, key, enrollment) {
                Ok(history) => held.insert(history),
                Err(error) => {
                    // Keep a pending slot if another connection is waiting on
                    // it. The last unsuccessful opener returns the reservation.
                    let mut histories = self
                        .histories
                        .lock()
                        .map_err(|_| CustodyServiceError::Poisoned)?;
                    if Arc::strong_count(&slot) == 2 {
                        histories.remove(&key);
                    }
                    return Err(error);
                }
            }
        };
        match &request.operation {
            CustodyOperation::Enroll { genesis, .. } if history.genesis != *genesis => {
                Err(CustodyServiceError::Enrollment(
                    "the installation's history is held under another genesis",
                ))
            }
            CustodyOperation::Enroll { .. } | CustodyOperation::Retained => {
                history.retained(&self.runtime, &io.step())
            }
            CustodyOperation::Historical { sequence } => Ok(CustodyResult::Acknowledged(
                self.runtime
                    .block_on(history.custody.acknowledge_sequence(&io, *sequence))?,
            )),
            CustodyOperation::Commit { expected, next } => Ok(CustodyResult::Acknowledged(
                self.runtime
                    .block_on(history.custody.commit(&io.step(), expected, next))?,
            )),
            CustodyOperation::Acknowledge { checkpoint } => Ok(CustodyResult::Acknowledged(
                self.runtime
                    .block_on(history.custody.acknowledge(&io, checkpoint))?,
            )),
            CustodyOperation::Sealed { hash } => self.sealed(&io, key, *hash),
        }
    }

    /// The digest of the earlier schema's journal held for this account and
    /// installation, absent where there is none. Nothing is created.
    fn sealed(
        &self,
        io: &impl Steps,
        (uid, installation): HistoryKey,
        hash: AuditHash,
    ) -> Result<CustodyResult, CustodyServiceError> {
        let directory = match Self::existing(&self.directory, &uid.to_string())? {
            Some(owner) => Self::existing(&owner, &installation.to_string())?,
            None => None,
        };
        let journal = match directory {
            Some(directory) => self.sealed_in(io, &Arc::new(directory), hash)?,
            None => None,
        };
        Ok(CustodyResult::Sealed {
            journal: journal.map(FixedBytes::new),
        })
    }

    fn sealed_in(
        &self,
        io: &impl Steps,
        directory: &Arc<TrustedDirectory>,
        hash: AuditHash,
    ) -> Result<Option<[u8; 32]>, CustodyServiceError> {
        Ok(self
            .runtime
            .block_on(sealed_journal(&io.step(), directory, SEALED_JOURNAL, hash))?)
    }

    /// The audit enrollment right, asked of the helper's authority about
    /// `principal` and naming `installation`.
    fn authorize_enrollment(
        &self,
        principal: &AuthenticatedClient,
        installation: InstallationUuid,
        evidence: &AuthorizationEvidence,
    ) -> Result<(), CustodyServiceError> {
        self.authorizer
            .authorize(OperationAuthorization {
                principal,
                asked: AuthorizationAsk::AuditEnrollment {
                    installation: installation.into(),
                },
                evidence,
            })
            .map_err(|error| CustodyServiceError::Authorization(classified(error)))
    }

    fn slot(&self, key: HistoryKey) -> Result<HistorySlot, CustodyServiceError> {
        let mut histories = self
            .histories
            .lock()
            .map_err(|_| CustodyServiceError::Poisoned)?;
        if !histories.contains_key(&key) {
            if histories.len() >= MAX_OPEN_HISTORIES {
                return Err(CustodyServiceError::Capacity);
            }
            histories.try_reserve(1)?;
        }
        Ok(Arc::clone(histories.entry(key).or_default()))
    }

    /// Opens the subdirectory `name` of `parent`. Returns `None` when it
    /// does not exist.
    fn existing(
        parent: &TrustedDirectory,
        name: &str,
    ) -> Result<Option<TrustedDirectory>, CustodyServiceError> {
        match parent.open_directory(name, parent.policy()) {
            Ok(directory) => Ok(Some(directory)),
            Err(CustodyError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Counts the entries of the account directory `owner` whose names
    /// parse as a UUID.
    fn enrolled_in(owner: &TrustedDirectory) -> Result<usize, CustodyServiceError> {
        Ok(owner
            .file_names("", "")?
            .iter()
            .filter(|name| Uuid::parse_str(name).is_ok())
            .count())
    }

    fn open_history(
        &self,
        io: &impl Steps,
        installation: InstallationUuid,
        uid: u32,
    ) -> Result<EnrolledHistory, CustodyServiceError> {
        let not_enrolled = CustodyServiceError::NotEnrolled { installation };
        let Some(owner) = Self::existing(&self.directory, &uid.to_string())? else {
            return Err(not_enrolled);
        };
        let Some(directory) = Self::existing(&owner, &installation.to_string())? else {
            return Err(not_enrolled);
        };
        let scope = self.owner.scope::<Wire>();
        let bytes = directory
            .read_file(ENROLLMENT, scope.file_bytes())?
            .ok_or(CustodyServiceError::NotEnrolled { installation })?;
        // The stored record is lent to its own admission: whose it is, then
        // what it attests.
        let enrollment = scope.decode(&bytes, |wire: &Wire| {
            if wire.owner_uid != uid || wire.genesis.installation_id != installation {
                return Err(CustodyServiceError::ForeignPrincipal);
            }
            Enrollment::try_from(wire)
        })??;
        let custody = self.runtime.block_on(FileCheckpointCustody::open_in(
            &self.owner,
            io,
            &Arc::new(directory),
            FILES,
            enrollment.origin,
            *enrollment.genesis.authority.as_array(),
        ))?;
        if custody.authority() != enrollment.custody_authority {
            return Err(CustodyServiceError::Authority(
                "the custody seed is not the enrolled authority's",
            ));
        }
        Ok(EnrolledHistory {
            genesis: enrollment.genesis,
            custody,
        })
    }

    /// Hold `genesis`'s history for `uid` from `initial`, answered with
    /// what is then retained. The same enrollment held already is answered
    /// so (a reply that was lost is asked again); another genesis held for
    /// the installation, or files an interrupted enrollment left, are
    /// refused and left as found.
    fn open_or_enroll(
        &self,
        io: &impl Steps,
        (uid, installation): HistoryKey,
        enrollment: Option<(&AuditGenesis, &AuditCheckpoint)>,
    ) -> Result<EnrolledHistory, CustodyServiceError> {
        match (self.open_history(io, installation, uid), enrollment) {
            (Err(CustodyServiceError::NotEnrolled { .. }), Some((genesis, initial))) => {
                self.create_enrollment(io, uid, genesis, initial)?;
                self.open_history(io, installation, uid)
            }
            (result, _) => result,
        }
    }

    /// Writes a new enrollment under the directory of `uid`. The custody
    /// seed and the initial checkpoint are durable before the admission
    /// record is published. Returns `OwnerCapacity` and writes nothing
    /// when `uid` has `MAX_HISTORIES_PER_OWNER` histories and this
    /// installation is not among them.
    ///
    /// Where the directory holds the installation's history in the earlier
    /// schema, `genesis` must name that journal by its digest, taken here
    /// from the file and not from the request, and the new journal is
    /// enrolled under the seed the earlier one was. The earlier files stay
    /// as they are.
    fn create_enrollment(
        &self,
        io: &impl Steps,
        uid: u32,
        genesis: &AuditGenesis,
        initial: &AuditCheckpoint,
    ) -> Result<(), CustodyServiceError> {
        let installation = genesis.installation_id.to_string();
        // Count and reserve a directory together. No checkpoint read, write
        // or timer driver runs under the quota lock.
        let quota = self
            .quota
            .lock()
            .map_err(|_| CustodyServiceError::Poisoned)?;
        let policy = self.directory.policy();
        let owner = match Self::existing(&self.directory, &uid.to_string())? {
            Some(owner) => {
                if !owner.exists(&installation)?
                    && Self::enrolled_in(&owner)? >= MAX_HISTORIES_PER_OWNER
                {
                    return Err(CustodyServiceError::OwnerCapacity);
                }
                owner
            }
            None => self.directory.create_directory(&uid.to_string(), policy)?,
        };
        let directory = Arc::new(owner.create_directory(&installation, policy)?);
        drop(quota);
        let enrollment_lock = directory.open_append("enrollment.lock")?;
        enrollment_lock.try_lock_exclusive_until_close()?;
        let sealed = self.sealed_in(io, &directory, genesis.hash)?;
        if sealed.is_some() && genesis.sealed != sealed.map(FixedBytes::new) {
            return Err(CustodyServiceError::Enrollment(
                "the genesis does not name the installation's earlier history, which custody holds",
            ));
        }
        // The earlier history's seed is not an interrupted enrollment's.
        let interrupted = [ENROLLMENT, FILES.journal]
            .into_iter()
            .chain(sealed.is_none().then_some(FILES.seed));
        for name in interrupted {
            if directory.exists(name)? {
                return Err(CustodyServiceError::Enrollment(
                    "an interrupted enrollment's files are present; an administrator removes them",
                ));
            }
        }
        let custody = self
            .runtime
            .block_on(FileCheckpointCustody::enroll_or_continue_in(
                &self.owner,
                io,
                &directory,
                FILES,
                *initial,
                *genesis.authority.as_array(),
            ))?;
        let enrollment = Wire {
            owner_uid: uid,
            custody_authority: custody.authority().into(),
            genesis: *genesis,
        };
        // Publish admission last, after both authority and initial checkpoint are durable.
        let bytes =
            sesame_types::v1::exact::encode_bounded(&self.owner.scope::<Wire>(), &enrollment)
                .map_err(|error| CustodyServiceError::Encoding(PrivateCause::new(error)))?;
        directory.create_file(ENROLLMENT, &bytes)?;
        drop(custody);
        Ok(())
    }
}

fn installed_state() -> &'static Path {
    #[cfg(target_os = "linux")]
    {
        Path::new(sesame_types::v1::LINUX_HELPER_STATE_DIR)
    }
    #[cfg(target_os = "macos")]
    {
        Path::new(sesame_types::v1::MACOS_HELPER_STATE_DIR)
    }
}

#[cfg(test)]
#[path = "audit_custody_tests.rs"]
mod tests;
