//! The audit log's checkpoint custody as its writer and its verifiers ask
//! it: held by the storage helper and asked over the helper's connection.
//! Neither the writer (the profile daemon) nor a verifier (`sesame audit
//! verify`) holds the custodian's signing key or its checkpoint journal.

use sesame_layout::v1::Layout;
use sesame_storage_protocol::v1::{
    self as helper, AuditCustodyRequest, CallError, ClientHello, CustodyOperation, CustodyResult,
    HelperCapability, HelperError, HelperErrorCode, MAX_MESSAGE_SIZE,
};
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, CustodyAcknowledgement, Error, Result};
use uuid::Uuid;

use super::writer::{CheckpointCustody, HistoricalCheckpointCustody};

/// Custody of one installation's audit checkpoints, at the helper.
pub struct RemoteCustody {
    installation: Uuid,
    genesis: AuditGenesis,
    authority: [u8; 32],
    /// Where the helper is reached, for a connection made again.
    helper: Helper,
    connection: Option<Connection>,
}

impl RemoteCustody {
    /// Custody of `installation`'s history as the helper retains it: its
    /// genesis and checkpoint held to `audit_authority`, the signing
    /// authority the installation was provisioned with.
    ///
    /// # Errors
    ///
    /// As [`Self::enrolled`], and a history the helper has not enrolled.
    pub fn installed(
        layout: &Layout,
        installation: Uuid,
        audit_authority: [u8; 32],
    ) -> Result<Self> {
        Self::enrolled(layout, installation, audit_authority)?.ok_or_else(|| {
            Error::Other(format!(
                "the storage helper has not enrolled the audit history of installation \
                 {installation}; `sesame init` enrolls it"
            ))
        })
    }

    /// [`Self::installed`], or `None` when the helper has enrolled no
    /// history of `installation` (its `PRECONDITION_UNMET`, which custody
    /// answers for that alone).
    ///
    /// # Errors
    ///
    /// When the helper is not reached or is of another protocol, retains
    /// a history signed by another authority, or is itself that
    /// authority.
    pub fn enrolled(
        layout: &Layout,
        installation: Uuid,
        audit_authority: [u8; 32],
    ) -> Result<Option<Self>> {
        let helper = Helper::of(layout)?;
        let mut connection = helper.connect()?;
        negotiate(&mut connection)?;
        let Asked::Answered(result) =
            request(&mut connection, installation, CustodyOperation::Retained)?
        else {
            return Ok(None);
        };
        let CustodyResult::Retained {
            genesis,
            custody_authority,
            checkpoint,
        } = *result
        else {
            return Err(Error::Other(format!(
                "the storage helper answers the retained audit history of installation \
                 {installation} with an acknowledgement"
            )));
        };
        let origin = genesis.verify(genesis.log_id, installation, &audit_authority)?;
        if custody_authority == audit_authority {
            return Err(Error::Other(
                "the audit signing authority and the custody authority are one key; custody is \
                 independent only under a key of its own"
                    .into(),
            ));
        }
        checkpoint.verify(
            origin,
            &audit_authority,
            checkpoint.sequence,
            checkpoint.head,
        )?;
        Ok(Some(Self {
            installation,
            genesis,
            authority: custody_authority,
            helper,
            connection: Some(connection),
        }))
    }

    /// Custody of `installation`'s history at the helper, enrolled there by
    /// `enroll` first where the helper has not enrolled it. `enroll` is not
    /// called for a history the helper already holds.
    ///
    /// # Errors
    ///
    /// The [`Self::enrolled`] and [`Self::installed`] errors, and
    /// `enroll`'s.
    pub fn enrolled_by(
        layout: &Layout,
        installation: Uuid,
        audit_authority: [u8; 32],
        enroll: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        if let Some(custody) = Self::enrolled(layout, installation, audit_authority)? {
            return Ok(custody);
        }
        enroll()?;
        Self::installed(layout, installation, audit_authority)
    }

    /// The history's origin as the helper retains it.
    #[must_use]
    pub const fn genesis(&self) -> &AuditGenesis {
        &self.genesis
    }

    /// The custodian's public key.
    #[must_use]
    pub const fn authority(&self) -> [u8; 32] {
        self.authority
    }

    /// The custodian's acknowledgement of `checkpoint`, which it already
    /// retains: custody does not advance.
    fn acknowledge(&mut self, checkpoint: &AuditCheckpoint) -> Result<CustodyAcknowledgement> {
        checkpoint.verify(
            self.genesis.digest(),
            &self.genesis.authority,
            checkpoint.sequence,
            checkpoint.head,
        )?;
        match self.call(CustodyOperation::Acknowledge {
            checkpoint: checkpoint.clone(),
        })? {
            CustodyResult::Acknowledged(acknowledgement) => {
                acknowledgement.verify(&self.authority, checkpoint)?;
                Ok(acknowledgement)
            }
            CustodyResult::Retained { .. } => Err(Error::Other(format!(
                "the storage helper answers the acknowledgement of the audit checkpoint at \
                 sequence {} with its retained checkpoint",
                checkpoint.sequence
            ))),
        }
    }

    /// Ask the helper one custody operation, on the connection held or on
    /// one made again. A failed exchange lets go of its connection.
    fn call(&mut self, operation: CustodyOperation) -> Result<CustodyResult> {
        let connection = match &mut self.connection {
            Some(connection) => connection,
            vacant => {
                let mut connection = self.helper.connect()?;
                negotiate(&mut connection)?;
                vacant.insert(connection)
            }
        };
        match request(connection, self.installation, operation) {
            Ok(Asked::Answered(result)) => Ok(*result),
            Ok(Asked::NotEnrolled) => Err(Error::Other(format!(
                "the storage helper no longer holds the audit history of installation {} it \
                 retained",
                self.installation
            ))),
            Err(error) => {
                self.connection = None;
                Err(error)
            }
        }
    }
}

impl HistoricalCheckpointCustody for RemoteCustody {
    fn historical(&mut self, sequence: u64) -> Result<CustodyAcknowledgement> {
        match self.call(CustodyOperation::Historical { sequence })? {
            CustodyResult::Acknowledged(proof) => {
                let checkpoint = &proof.checkpoint;
                checkpoint.verify(
                    self.genesis.digest(),
                    &self.genesis.authority,
                    sequence,
                    checkpoint.head,
                )?;
                proof.verify(&self.authority, checkpoint)?;
                Ok(proof)
            }
            CustodyResult::Retained { .. } => Err(Error::Other(format!(
                "the storage helper answers the audit checkpoint at sequence {sequence} with its \
                 retained checkpoint"
            ))),
        }
    }
}

impl CheckpointCustody for RemoteCustody {
    fn retained(&mut self) -> Result<AuditCheckpoint> {
        match self.call(CustodyOperation::Retained)? {
            CustodyResult::Retained {
                genesis,
                custody_authority,
                checkpoint,
            } if genesis == self.genesis && custody_authority == self.authority => {
                checkpoint.verify(
                    self.genesis.digest(),
                    &self.genesis.authority,
                    checkpoint.sequence,
                    checkpoint.head,
                )?;
                self.acknowledge(&checkpoint)?;
                Ok(checkpoint)
            }
            CustodyResult::Retained { .. } => Err(Error::Other(
                "the storage helper's audit custody is no longer the one this daemon opened: \
                 its genesis or authority differs"
                    .into(),
            )),
            CustodyResult::Acknowledged(_) => Err(Error::Other(
                "the storage helper answers the retained audit checkpoint with an \
                 acknowledgement"
                    .into(),
            )),
        }
    }

    fn commit(
        &mut self,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        match self.call(CustodyOperation::Commit {
            expected: expected.clone(),
            next: next.clone(),
        })? {
            CustodyResult::Acknowledged(acknowledgement) => {
                acknowledgement.verify(&self.authority, next)?;
                Ok(acknowledgement)
            }
            CustodyResult::Retained { .. } => Err(Error::Other(format!(
                "the storage helper answers the commit of the audit checkpoint at sequence {} \
                 with its retained checkpoint",
                next.sequence
            ))),
        }
    }
}

/// Whether the storage helper is installed on this host: its socket
/// exists (it is socket-activated, so the socket is there from the
/// helper's installation on), or on macOS its executable does. An
/// installed helper that does not answer is an error of the request made
/// of it, never an absent helper.
///
/// # Errors
///
/// The layout places no helper, or the presence cannot be determined.
pub fn helper_installed(layout: &Layout) -> Result<bool> {
    Helper::of(layout)?.installed()
}

#[cfg(target_os = "linux")]
type Connection = sesame_platform_linux::v1::seqpacket::Connection;
#[cfg(target_os = "macos")]
type Connection = sesame_platform_macos::v1::xpc::LibXpcClient;

/// Where the helper is reached.
#[cfg(target_os = "linux")]
struct Helper {
    socket: std::path::PathBuf,
}

/// Where the helper is reached: its Mach service, which the platform
/// names.
#[cfg(target_os = "macos")]
struct Helper;

#[cfg(target_os = "linux")]
impl Helper {
    fn of(layout: &Layout) -> Result<Self> {
        layout
            .storage_helper_socket()
            .map(|socket| Self {
                socket: socket.to_path_buf(),
            })
            .ok_or_else(|| Error::Other("the layout places no storage helper socket".into()))
    }

    fn installed(&self) -> Result<bool> {
        self.socket.try_exists().map_err(|error| {
            Error::Other(format!(
                "whether the storage helper's socket {} exists is not determined: {error}",
                self.socket.display()
            ))
        })
    }

    /// The helper's listener is root's, each record is the protocol's size
    /// at most, and each exchange is bounded by
    /// `AUDIT_CUSTODY_EXCHANGE_TIMEOUT`.
    fn connect(&self) -> Result<Connection> {
        sesame_platform_linux::v1::seqpacket::connect_to_root(
            &self.socket,
            sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT,
            MAX_MESSAGE_SIZE,
        )
        .map_err(|error| {
            Error::Other(format!(
                "the storage helper is not reached at {}: {error}",
                self.socket.display()
            ))
        })
    }
}

#[cfg(target_os = "macos")]
impl Helper {
    fn of(_layout: &Layout) -> Result<Self> {
        Ok(Self)
    }

    fn installed(&self) -> Result<bool> {
        let executable = std::path::Path::new(sesame_types::v1::MACOS_HELPER_INSTALL_PATH);
        executable.try_exists().map_err(|error| {
            Error::Other(format!(
                "whether the storage helper {} exists is not determined: {error}",
                executable.display()
            ))
        })
    }

    fn connect(&self) -> Result<Connection> {
        Connection::installed(MAX_MESSAGE_SIZE)
            .map_err(|error| Error::Other(format!("the storage helper is not reached: {error}")))
    }
}

/// The helper's hello is of this build's protocol and offers audit
/// custody.
fn negotiate(connection: &mut Connection) -> Result<()> {
    let request_id = Uuid::new_v4().to_string();
    let failed = |error: &dyn std::fmt::Display| {
        Error::Other(format!(
            "the storage helper does not serve audit custody to this build: {error}"
        ))
    };
    helper::call(
        |record| exchange(connection, record),
        &request_id,
        ClientHello::current(env!("CARGO_PKG_VERSION")),
    )
    .map_err(|error| failed(&error))?
    .serves(&[HelperCapability::AuditCustody])
    .map_err(|error| failed(&error))
}

/// What custody answered. The answer is boxed: it carries a genesis and a
/// checkpoint, and the refusal nothing.
enum Asked {
    Answered(Box<CustodyResult>),
    /// No history of the installation is enrolled.
    NotEnrolled,
}

/// Ask `operation` of `installation_id`'s custody. A history not enrolled
/// is its own answer; any other request the custodian refuses is the
/// helper's error, with its code and reason.
fn request(
    connection: &mut Connection,
    installation_id: Uuid,
    operation: CustodyOperation,
) -> Result<Asked> {
    match helper::call(
        |record| exchange(connection, record),
        &Uuid::new_v4().to_string(),
        AuditCustodyRequest {
            installation_id,
            operation,
        },
    ) {
        Ok(result) => Ok(Asked::Answered(Box::new(result))),
        Err(CallError::Helper(HelperError {
            code: HelperErrorCode::PreconditionUnmet,
            ..
        })) => Ok(Asked::NotEnrolled),
        Err(error) => Err(Error::Other(format!(
            "audit custody is not answered: {error}"
        ))),
    }
}

/// One record out and one back. The record's bound is the protocol's,
/// held by `helper::call` on every platform and by the connection.
fn exchange(connection: &mut Connection, bytes: &[u8]) -> Result<Vec<u8>> {
    connection
        .exchange(bytes)
        .map_err(|error| Error::Other(format!("audit custody exchange: {error}")))
}
