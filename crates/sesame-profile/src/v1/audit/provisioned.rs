//! What an installation is provisioned with for its audit log, held in the
//! user's configuration directory under custody: the installation trust
//! (`AuditFile::Installation`), the history's genesis (`AuditFile::Genesis`)
//! and the writer's signing seed (`AuditFile::Seed`). The writer reads them
//! to record and a verifier to verify; neither takes them from the log or
//! from whoever answers a request.
//!
//! `sesame init` makes the seed and signs the genesis and the empty
//! checkpoint with it ([`provision`]); it asks the storage helper to hold
//! them, under the audit enrollment right an administrator grants, the
//! history's owner being the account the helper admits the request as;
//! the helper makes its own custody key and never hands it out; `sesame
//! init` records the trust ([`record_trust`]) as the helper's retained
//! history shows it. A file already provisioned is never made again: a
//! second run continues from it, and a file that is another
//! installation's is an error.

use serde::{Deserialize, Serialize};
use sesame_layout::v1::{AuditFile, Layout};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, AuditSigner, CustodyHolder, Error, Result,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::attestation::AuditAuthority;

/// The largest installation trust or genesis file read.
pub const MAX_TRUST_BYTES: u64 = 4096;

/// The installation's audit trust, as its custody's retained history
/// states it and `sesame init` records it: the log it vouches for, who
/// holds its checkpoints, and the custodian's public key, which is not the
/// writer's. The custodian recorded is the one the log is opened with:
/// one that is not reached is an error, never a reason to use another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationTrust {
    pub log_id: Uuid,
    pub installation_id: Uuid,
    pub custodian: CustodyHolder,
    pub custody_authority: [u8; 32],
}

impl InstallationTrust {
    /// Hold a custodian that answers under `authority` to the key this
    /// trust names.
    ///
    /// # Errors
    ///
    /// `authority` is another key.
    pub fn answered_under(&self, authority: [u8; 32]) -> Result<()> {
        if authority == self.custody_authority {
            Ok(())
        } else {
            Err(Error::Other(
                "the audit custody answers under another key than the one this installation's \
                 trust names"
                    .into(),
            ))
        }
    }
}

/// The files of a custody the account keeps itself, in the audit files'
/// directory.
pub const ACCOUNT_CUSTODY: super::custody::CustodyFiles = super::custody::CustodyFiles {
    seed: AuditFile::CustodySeed.file_name(),
    journal: AuditFile::Checkpoints.file_name(),
};

/// What the helper's custody is asked to hold: the history's genesis and
/// its empty checkpoint, both signed by the writer. Public attestations
/// only: no key, and no owner, which is the account the helper admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEnrollment {
    pub genesis: AuditGenesis,
    pub initial: AuditCheckpoint,
}

/// Provision this account's writer for `installation_id`, its history
/// hashed under `hash`: the signing seed and the genesis, each made only
/// when absent (a second run, or a racing one, continues from what is
/// there), and the enrollment the helper's custody is asked to hold.
///
/// # Errors
///
/// A file fails custody or is malformed, entropy is unavailable, or the
/// published genesis is another installation's, another key's, or under
/// another algorithm.
pub fn provision(
    directory: &TrustedDirectory,
    hash: AuditHash,
    installation_id: Uuid,
) -> Result<AuditEnrollment> {
    let authority = AuditAuthority::from_seed(provisioned_seed(directory)?);
    let genesis = if let Some(genesis) = genesis(directory)? {
        genesis
    } else {
        let made = AuditGenesis::create(hash, Uuid::new_v4(), installation_id, &authority)?;
        match create(directory, AuditFile::Genesis, &json(&made)?) {
            Ok(()) => made,
            Err(CreateError::Exists) => genesis(directory)?
                .ok_or_else(|| Error::Other("the audit genesis appeared and is gone".into()))?,
            Err(CreateError::Failed(error)) => return Err(error),
        }
    };
    genesis.verify(genesis.log_id, installation_id, &authority.public_key())?;
    if genesis.hash != hash {
        return Err(Error::Other(format!(
            "the audit genesis is under {:?}; the configuration hashes under {hash:?}",
            genesis.hash
        )));
    }
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority)?;
    Ok(AuditEnrollment { genesis, initial })
}

/// Record `trust` once it names the history `enrollment` provisioned and
/// the custodian's key is not the writer's. The caller takes it from the
/// helper's retained history, verified (`remote::RemoteCustody`).
///
/// # Errors
///
/// The trust names another history, its custody key is the writer's, a
/// trust is already recorded, or the file fails custody.
pub fn record_trust(
    directory: &TrustedDirectory,
    enrollment: &AuditEnrollment,
    trust: InstallationTrust,
) -> Result<()> {
    if trust.log_id != enrollment.genesis.log_id
        || trust.installation_id != enrollment.genesis.installation_id
    {
        return Err(Error::Other(format!(
            "the custodian's trust is for log {} of installation {}; this history is log {} of \
             installation {}",
            trust.log_id,
            trust.installation_id,
            enrollment.genesis.log_id,
            enrollment.genesis.installation_id
        )));
    }
    if trust.custody_authority == enrollment.genesis.authority {
        return Err(Error::Other(
            "the custodian's trust names the writer's own key as the custodian's".into(),
        ));
    }
    match create(directory, AuditFile::Installation, &json(&trust)?) {
        Ok(()) => Ok(()),
        Err(CreateError::Exists) => Err(Error::Other(
            "an audit installation trust is already recorded; it is not replaced".into(),
        )),
        Err(CreateError::Failed(error)) => Err(error),
    }
}

/// Record that the storage helper now holds the history `held` records:
/// the same log of the same installation, under the helper's key
/// `custody_authority`. The recorded trust is replaced; the caller has
/// the helper's retained history verified against every checkpoint the
/// account's custody held.
///
/// # Errors
///
/// `held` is not account custody, the helper's key is the writer's or the
/// account custodian's, or the file fails custody.
pub fn record_helper_custody(
    directory: &TrustedDirectory,
    held: InstallationTrust,
    writer_authority: [u8; 32],
    custody_authority: [u8; 32],
) -> Result<InstallationTrust> {
    if held.custodian != CustodyHolder::Account {
        return Err(Error::Other(
            "the audit trust does not record custody the account keeps".into(),
        ));
    }
    if custody_authority == writer_authority || custody_authority == held.custody_authority {
        return Err(Error::Other(
            "the helper's custody key is the writer's or the account custodian's".into(),
        ));
    }
    let trust = InstallationTrust {
        custodian: CustodyHolder::Helper,
        custody_authority,
        ..held
    };
    directory
        .replace_file(AuditFile::Installation.file_name(), &json(&trust)?)
        .map_err(|error| {
            Error::Other(format!(
                "{} is not replaced: {error}",
                AuditFile::Installation.file_name()
            ))
        })?;
    Ok(trust)
}

/// The signing seed, made from the operating system's entropy when
/// absent.
fn provisioned_seed(directory: &TrustedDirectory) -> Result<Zeroizing<[u8; 32]>> {
    if let Some(seed) = seed(directory)? {
        return Ok(seed);
    }
    let mut made = Zeroizing::new([0_u8; 32]);
    getrandom::fill(made.as_mut()).map_err(|error| {
        Error::Other(format!(
            "entropy for the audit signing seed is unavailable: {error}"
        ))
    })?;
    match create(directory, AuditFile::Seed, made.as_ref()) {
        Ok(()) => Ok(made),
        Err(CreateError::Exists) => seed(directory)?
            .ok_or_else(|| Error::Other("the audit signing seed appeared and is gone".into())),
        Err(CreateError::Failed(error)) => Err(error),
    }
}

/// Why a file was not created.
enum CreateError {
    /// Another run created it first.
    Exists,
    Failed(Error),
}

/// Create `file` with `contents`, refusing an existing one.
fn create(
    directory: &TrustedDirectory,
    file: AuditFile,
    contents: &[u8],
) -> std::result::Result<(), CreateError> {
    match directory.create_file(file.file_name(), contents) {
        Ok(()) => Ok(()),
        Err(CustodyError::AlreadyExists { .. }) => Err(CreateError::Exists),
        Err(error) => Err(CreateError::Failed(Error::Other(format!(
            "{} is not created: {error}",
            file.file_name()
        )))),
    }
}

fn json(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|error| Error::Other(format!("an audit file does not encode: {error}")))
}

/// The user's configuration directory, held as the audit files' custody
/// states: this user's alone, `0700`, its files `0600`.
///
/// # Errors
///
/// The layout places no configuration directory, or the directory or one
/// above it fails custody.
pub fn directory(layout: &Layout) -> Result<TrustedDirectory> {
    let path = layout.config_dir().map_err(|error| {
        Error::Other(format!(
            "the configuration directory is not placed: {error}"
        ))
    })?;
    TrustedDirectory::open(&path, CustodyPolicy::user_private())
        .map_err(|error| Error::Other(format!("the audit files' directory is not held: {error}")))
}

/// The installation trust, or `None` where none is recorded.
///
/// # Errors
///
/// The file fails custody or is not an installation trust.
pub fn trust(directory: &TrustedDirectory) -> Result<Option<InstallationTrust>> {
    read(directory, AuditFile::Installation, MAX_TRUST_BYTES)?
        .map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|error| {
                Error::Other(format!(
                    "the audit installation trust is not readable: {error}"
                ))
            })
        })
        .transpose()
}

/// The history's genesis as published, or `None` where none is.
///
/// # Errors
///
/// The file fails custody or is not a genesis.
pub fn genesis(directory: &TrustedDirectory) -> Result<Option<AuditGenesis>> {
    read(directory, AuditFile::Genesis, MAX_TRUST_BYTES)?
        .map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|error| {
                Error::Other(format!("the audit genesis is not readable: {error}"))
            })
        })
        .transpose()
}

/// The writer's signing seed, or `None` where none is recorded.
///
/// # Errors
///
/// The file fails custody or is not 32 bytes.
pub fn seed(directory: &TrustedDirectory) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let Some(bytes) = read(directory, AuditFile::Seed, 32)?.map(Zeroizing::new) else {
        return Ok(None);
    };
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        Error::Other(format!(
            "the audit signing seed is {} bytes; a seed is 32",
            bytes.len()
        ))
    })?;
    Ok(Some(Zeroizing::new(seed)))
}

fn read(directory: &TrustedDirectory, file: AuditFile, bound: u64) -> Result<Option<Vec<u8>>> {
    directory
        .read_file(file.file_name(), bound)
        .map_err(|error| Error::Other(format!("{} is not read: {error}", file.file_name())))
}
