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
use std::collections::hash_map::Entry;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};
use sesame_profile::v1::audit::custody::{
    CustodyFiles, DirectoryCustodyError, FileCheckpointCustody,
};
use sesame_profile::v1::audit::writer::CheckpointCustody;
use sesame_storage_engine::v1::authentication::AuthorizationError as ClassifiedAuthorization;
use sesame_storage_protocol::v1::{AuditCustodyRequest, CustodyOperation, CustodyResult};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis};
use uuid::Uuid;

use super::authentication::context::AuthenticatedClient;
use super::authentication::engine::classified;
use super::authentication::{AuthorizationAsk, OperationAuthorization, OperationAuthorizer};

const MAX_ENROLLMENT_BYTES: u64 = 4096;
const MAX_OPEN_HISTORIES: usize = 128;
/// Maximum number of histories enrolled per account. The protocol has no
/// request that removes a history.
pub const MAX_HISTORIES_PER_OWNER: usize = 256;

/// The admission record of a history, in the history's directory.
const ENROLLMENT: &str = "enrollment.json";
/// The custody's files in the history's directory.
const FILES: CustodyFiles = CustodyFiles {
    seed: "custody.seed",
    journal: "checkpoints.jsonl",
};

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
#[derive(Debug, thiserror::Error)]
pub enum CustodyServiceError {
    /// The history's files failed custody's checks or their I/O.
    #[error("audit custody: {0}")]
    Files(#[from] CustodyError),
    /// A genesis, checkpoint or acknowledgement does not verify, or a
    /// checkpoint is not the retained one's successor.
    #[error("audit custody evidence: {0}")]
    Evidence(#[from] sesame_types::v1::Error),
    /// The enrollment record does not encode or decode.
    #[error("audit custody enrollment record: {0}")]
    Encoding(#[from] serde_json::Error),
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
    NotEnrolled { installation: Uuid },
    /// The enrollment record names a different owner uid or installation
    /// than the directory it is stored in.
    #[error("audit custody: the history is not this account's")]
    ForeignPrincipal,
    /// The helper holds as many open histories as it admits.
    #[error("audit custody holds {MAX_OPEN_HISTORIES} open histories, the most it admits")]
    Capacity,
    /// The account has `MAX_HISTORIES_PER_OWNER` histories enrolled.
    #[error(
        "audit custody keeps {MAX_HISTORIES_PER_OWNER} histories of this account, the most it \
         keeps for one; an administrator removes those no installation uses"
    )]
    OwnerCapacity,
    /// A thread that held custody's state panicked.
    #[error("audit custody state is poisoned; the helper must be restarted")]
    Poisoned,
    /// The custodian's stored authority does not match its enrollment, or
    /// its seed is absent or not 32 bytes.
    #[error("audit custody authority: {0}")]
    Authority(&'static str),
    /// An enrollment found what is not its to replace: another genesis
    /// held for the installation, or an interrupted enrollment's files.
    #[error("audit custody enrollment: {0}")]
    Enrollment(&'static str),
    /// The platform's authority did not grant the audit enrollment right.
    #[error("audit custody enrollment authorization: {0}")]
    Authorization(ClassifiedAuthorization),
    /// The operating system's entropy is unavailable.
    #[error("audit custody: entropy unavailable")]
    Entropy,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    owner_uid: u32,
    genesis: AuditGenesis,
    custody_authority: [u8; 32],
}

struct EnrolledHistory {
    enrollment: Enrollment,
    custody: FileCheckpointCustody,
}

impl EnrolledHistory {
    /// What custody retains of the history: the answer to `Retained`, and
    /// to an enrollment once it holds.
    fn retained(&mut self) -> Result<CustodyResult, CustodyServiceError> {
        Ok(CustodyResult::Retained {
            genesis: self.enrollment.genesis.clone(),
            custody_authority: self.enrollment.custody_authority,
            checkpoint: self.custody.retained()?,
        })
    }
}

/// One helper-owned journal and exclusive descriptor lock per admitted
/// history, and the helper's one authority over who may enroll one.
pub struct AuditCustodian {
    directory: TrustedDirectory,
    authorizer: Arc<dyn OperationAuthorizer>,
    histories: Mutex<HashMap<(u32, Uuid), EnrolledHistory>>,
}

impl AuditCustodian {
    /// Open the fixed installed root-owned state directory, enrollment
    /// asked of `authorizer`, the authority the helper's storage
    /// operations are asked of. Creating the container does not enroll a
    /// history or reset an absent checkpoint.
    /// # Errors
    /// Rejects unsafe directory custody or failed directory synchronization.
    pub fn installed(
        authorizer: Arc<dyn OperationAuthorizer>,
    ) -> Result<Self, CustodyServiceError> {
        let state = TrustedDirectory::open(installed_state(), CustodyPolicy::ROOT_PRIVATE)?;
        Ok(Self::new(
            state.create_directory(
                sesame_types::v1::HELPER_AUDIT_DIRECTORY,
                CustodyPolicy::ROOT_PRIVATE,
            )?,
            authorizer,
        ))
    }

    fn new(directory: TrustedDirectory, authorizer: Arc<dyn OperationAuthorizer>) -> Self {
        Self {
            directory,
            authorizer,
            histories: Mutex::new(HashMap::new()),
        }
    }

    /// Execute `request` for `principal`, the history's owner being the
    /// uid its admission retained.
    /// # Errors
    /// [`CustodyServiceError`]: each refusal and failure by its class.
    pub fn execute(
        &self,
        principal: &AuthenticatedClient,
        request: AuditCustodyRequest,
    ) -> Result<CustodyResult, CustodyServiceError> {
        let AuditCustodyRequest {
            installation_id,
            operation,
        } = request;
        if installation_id.is_nil() {
            return Err(CustodyServiceError::WrongInstallation);
        }
        let uid = principal.effective_uid().as_raw();
        match operation {
            CustodyOperation::Enroll {
                genesis,
                initial,
                authorization,
            } => {
                self.authorize_enrollment(principal, installation_id, &authorization)?;
                self.enroll(uid, installation_id, &genesis, &initial)
            }
            CustodyOperation::Retained => {
                self.with_history(uid, installation_id, EnrolledHistory::retained)
            }
            CustodyOperation::Historical { sequence } => {
                self.with_history(uid, installation_id, |history| {
                    Ok(CustodyResult::Acknowledged(
                        history.custody.acknowledge_sequence(sequence)?,
                    ))
                })
            }
            CustodyOperation::Commit { expected, next } => {
                self.with_history(uid, installation_id, |history| {
                    Ok(CustodyResult::Acknowledged(
                        history.custody.commit(&expected, &next)?,
                    ))
                })
            }
            CustodyOperation::Acknowledge { checkpoint } => {
                self.with_history(uid, installation_id, |history| {
                    Ok(CustodyResult::Acknowledged(
                        history.custody.acknowledge(&checkpoint)?,
                    ))
                })
            }
        }
    }

    /// The audit enrollment right, asked of the helper's authority about
    /// `principal` and naming `installation`.
    fn authorize_enrollment(
        &self,
        principal: &AuthenticatedClient,
        installation: Uuid,
        evidence: &AuthorizationEvidence,
    ) -> Result<(), CustodyServiceError> {
        self.authorizer
            .authorize(OperationAuthorization {
                principal,
                asked: AuthorizationAsk::AuditEnrollment { installation },
                evidence,
            })
            .map_err(|error| CustodyServiceError::Authorization(classified(error)))
    }

    /// `operation` on the enrolled history of `installation` that `uid`
    /// owns, under custody's lock.
    fn with_history(
        &self,
        uid: u32,
        installation: Uuid,
        operation: impl FnOnce(&mut EnrolledHistory) -> Result<CustodyResult, CustodyServiceError>,
    ) -> Result<CustodyResult, CustodyServiceError> {
        let mut histories = self
            .histories
            .lock()
            .map_err(|_| CustodyServiceError::Poisoned)?;
        operation(self.opened(&mut histories, installation, uid)?)
    }

    /// Returns the open history of `installation` owned by `uid`, opening
    /// it when it is not open.
    fn opened<'a>(
        &self,
        histories: &'a mut HashMap<(u32, Uuid), EnrolledHistory>,
        installation: Uuid,
        uid: u32,
    ) -> Result<&'a mut EnrolledHistory, CustodyServiceError> {
        let at_capacity = histories.len() >= MAX_OPEN_HISTORIES;
        match histories.entry((uid, installation)) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => {
                if at_capacity {
                    return Err(CustodyServiceError::Capacity);
                }
                Ok(entry.insert(self.open_history(installation, uid)?))
            }
        }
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
        installation: Uuid,
        uid: u32,
    ) -> Result<EnrolledHistory, CustodyServiceError> {
        let not_enrolled = CustodyServiceError::NotEnrolled { installation };
        let Some(owner) = Self::existing(&self.directory, &uid.to_string())? else {
            return Err(not_enrolled);
        };
        let Some(directory) = Self::existing(&owner, &installation.to_string())? else {
            return Err(not_enrolled);
        };
        let bytes = directory
            .read_file(ENROLLMENT, MAX_ENROLLMENT_BYTES)?
            .ok_or(CustodyServiceError::NotEnrolled { installation })?;
        let enrollment: Enrollment = serde_json::from_slice(&bytes)?;
        if enrollment.owner_uid != uid || enrollment.genesis.installation_id != installation {
            return Err(CustodyServiceError::ForeignPrincipal);
        }
        let origin = enrollment.genesis.verify(
            enrollment.genesis.log_id,
            installation,
            &enrollment.genesis.authority,
        )?;
        let custody = FileCheckpointCustody::open_in(
            &directory,
            FILES,
            origin,
            enrollment.genesis.authority,
        )?;
        if custody.authority() != enrollment.custody_authority {
            return Err(CustodyServiceError::Authority(
                "the custody seed is not the enrolled authority's",
            ));
        }
        Ok(EnrolledHistory {
            enrollment,
            custody,
        })
    }

    /// Hold `genesis`'s history for `uid` from `initial`, answered with
    /// what is then retained. The same enrollment held already is answered
    /// so (a reply that was lost is asked again); another genesis held for
    /// the installation, or files an interrupted enrollment left, are
    /// refused and left as found.
    fn enroll(
        &self,
        uid: u32,
        installation: Uuid,
        genesis: &AuditGenesis,
        initial: &AuditCheckpoint,
    ) -> Result<CustodyResult, CustodyServiceError> {
        if genesis.installation_id != installation {
            return Err(CustodyServiceError::WrongInstallation);
        }
        let origin = genesis.verify(genesis.log_id, installation, &genesis.authority)?;
        initial.verify(origin, &genesis.authority, 0, origin)?;
        let mut histories = self
            .histories
            .lock()
            .map_err(|_| CustodyServiceError::Poisoned)?;
        match self.opened(&mut histories, installation, uid) {
            Ok(history) if history.enrollment.genesis == *genesis => return history.retained(),
            Ok(_) => {
                return Err(CustodyServiceError::Enrollment(
                    "the installation's history is held under another genesis",
                ));
            }
            Err(CustodyServiceError::NotEnrolled { .. }) => {}
            Err(error) => return Err(error),
        }
        if histories.len() >= MAX_OPEN_HISTORIES {
            return Err(CustodyServiceError::Capacity);
        }
        self.create_enrollment(uid, genesis, initial)?;
        let history = histories
            .entry((uid, installation))
            .or_insert(self.open_history(installation, uid)?);
        history.retained()
    }

    /// Writes a new enrollment under the directory of `uid`. The custody
    /// seed and the initial checkpoint are durable before the admission
    /// record is published. Returns `OwnerCapacity` and writes nothing
    /// when `uid` has `MAX_HISTORIES_PER_OWNER` histories and this
    /// installation is not among them.
    fn create_enrollment(
        &self,
        uid: u32,
        genesis: &AuditGenesis,
        initial: &AuditCheckpoint,
    ) -> Result<(), CustodyServiceError> {
        let installation = genesis.installation_id.to_string();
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
        let directory = owner.create_directory(&installation, policy)?;
        let enrollment_lock = directory.open_append("enrollment.lock")?;
        enrollment_lock.try_lock_exclusive_until_close()?;
        for name in [ENROLLMENT, FILES.seed, FILES.journal] {
            if directory.exists(name)? {
                return Err(CustodyServiceError::Enrollment(
                    "an interrupted enrollment's files are present; an administrator removes them",
                ));
            }
        }
        let custody = FileCheckpointCustody::enroll_in(
            &directory,
            FILES,
            initial.clone(),
            genesis.authority,
        )?;
        let enrollment = Enrollment {
            owner_uid: uid,
            custody_authority: custody.authority(),
            genesis: genesis.clone(),
        };
        // Publish admission last, after both authority and initial checkpoint are durable.
        directory.create_file(ENROLLMENT, &serde_json::to_vec(&enrollment)?)?;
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
