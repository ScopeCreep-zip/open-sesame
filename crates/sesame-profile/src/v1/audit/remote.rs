//! The audit log's checkpoint custody as its writer and its verifiers ask
//! it: held by the storage helper and asked over the helper's connection.
//! Neither the writer (the profile daemon) nor a verifier (`sesame audit
//! verify`) holds the custodian's signing key or its checkpoint journal.

use std::sync::Arc;

use sesame_layout::v1::Layout;
use sesame_storage_protocol::v1::{
    self as helper, AuditCustodyRequest, CallError, CustodyOperation, CustodyResult,
    HelperCapability, HelperError, HelperErrorCode, MAX_MESSAGE_SIZE,
};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, ConnectionMeter, CustodyAcknowledgement, Error, Result,
};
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
    /// The count of the connection, for whoever reports it.
    meter: Arc<ConnectionMeter>,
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
        let meter = Arc::new(ConnectionMeter::default());
        let mut connection = None;
        let asked = request(
            |record| {
                exchange_held_or_anew(
                    &mut connection,
                    &meter,
                    || helper.open(),
                    |connection| exchange(connection, record),
                )
            },
            installation,
            CustodyOperation::Retained,
        );
        let Asked::Answered(result) = asked.map_err(|error| not_answered(&error))? else {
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
            connection,
            meter,
        }))
    }

    /// The count of this custody's connection to the helper.
    #[must_use]
    pub fn meter(&self) -> Arc<ConnectionMeter> {
        Arc::clone(&self.meter)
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

    /// Ask the helper one custody operation. Its record is exchanged as
    /// [`exchange_held_or_anew`] exchanges one: this custody lasts its
    /// daemon's life, and the helper closes a connection that asks nothing
    /// for its idle bound.
    fn call(&mut self, operation: CustodyOperation) -> Result<CustodyResult> {
        let (helper, meter, held) = (&self.helper, &self.meter, &mut self.connection);
        let asked = request(
            |record| {
                exchange_held_or_anew(
                    held,
                    meter,
                    || helper.open(),
                    |connection| exchange(connection, record),
                )
            },
            self.installation,
            operation,
        );
        match asked {
            Ok(Asked::Answered(result)) => Ok(*result),
            Ok(Asked::NotEnrolled) => Err(Error::Other(format!(
                "the storage helper no longer holds the audit history of installation {} it \
                 retained",
                self.installation
            ))),
            // A reply that is no answer of its request, or the helper's
            // refusal of one: what the connection carries next is not
            // known, and it is let go of.
            Err(error) => {
                self.connection = None;
                self.meter.released();
                Err(not_answered(&error))
            }
        }
    }
}

/// Exchange one record on the connection held, or on a new one where none
/// is held.
///
/// A record the helper had closed the held connection before is exchanged
/// once more, on a new connection: the same bytes, so the same request.
/// The helper closes a connection idle for its bound, and every connection
/// when it restarts. The kernel refuses a send to a closed connection
/// before it queues the record, so nothing of that request was delivered
/// and custody is asked once.
///
/// The connection that carried a reply is held. Any other failure, and a
/// new connection that is itself closed before the record, is an error and
/// holds none: a request that may have been delivered is not sent again.
///
/// `meter` counts each connection opened, each found closed, and each
/// exchange with how long it took.
fn exchange_held_or_anew<C, T>(
    held: &mut Option<C>,
    meter: &ConnectionMeter,
    open: impl FnOnce() -> Result<C>,
    mut exchange: impl FnMut(&mut C) -> std::result::Result<T, Unanswered>,
) -> std::result::Result<T, Unanswered> {
    let mut timed = |connection: &mut C| {
        let sent_at = std::time::Instant::now();
        (exchange(connection), sent_at.elapsed())
    };
    if let Some(mut connection) = held.take() {
        match timed(&mut connection) {
            (Err(Unanswered::ClosedBeforeSend), _) => {
                meter.closed_by_peer();
                tracing::info!(
                    "the storage helper closed the audit custody connection; connecting again"
                );
            }
            (replied, took) => return holding(held, meter, connection, replied, took),
        }
    }
    let mut connection = open().map_err(Unanswered::NotOpened)?;
    meter.opened();
    let (replied, took) = timed(&mut connection);
    holding(held, meter, connection, replied, took)
}

/// `replied`, counted, with `connection` held when it carried a reply.
fn holding<C, T>(
    held: &mut Option<C>,
    meter: &ConnectionMeter,
    connection: C,
    replied: std::result::Result<T, Unanswered>,
    took: std::time::Duration,
) -> std::result::Result<T, Unanswered> {
    if replied.is_ok() {
        meter.completed(took);
        *held = Some(connection);
    } else {
        meter.failed();
        meter.released();
    }
    replied
}

fn not_answered(error: &CallError<Unanswered>) -> Error {
    Error::Other(format!("audit custody is not answered: {error}"))
}

/// Why an exchange has no reply.
#[derive(Debug)]
enum Unanswered {
    /// The helper had closed the connection before the request was sent.
    /// Nothing was delivered.
    #[cfg_attr(
        all(target_os = "macos", not(test)),
        expect(
            dead_code,
            reason = "only the Linux connection tells a send its service had closed apart"
        )
    )]
    ClosedBeforeSend,
    /// No connection was opened to send the request on. Nothing was
    /// delivered.
    NotOpened(Error),
    /// Any other failure, as the connection states it. The request may
    /// have been delivered.
    Failed(String),
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClosedBeforeSend => f.write_str(
                "audit custody exchange: the storage helper had closed the connection before \
                 the request was sent",
            ),
            Self::NotOpened(cause) => write!(f, "{cause}"),
            Self::Failed(cause) => write!(f, "audit custody exchange: {cause}"),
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

impl Helper {
    /// A connection the helper admitted and negotiated audit custody on.
    fn open(&self) -> Result<Connection> {
        let mut connection = self.connect()?;
        negotiate(&mut connection)?;
        Ok(connection)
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
    helper::negotiate(
        |record| exchange(connection, record),
        &request_id,
        env!("CARGO_PKG_VERSION"),
        &[HelperCapability::AuditCustody],
    )
    .map(drop)
    .map_err(|error| failed(&error))
}

/// What custody answered. The answer is boxed: it carries a genesis and a
/// checkpoint, and the refusal nothing.
enum Asked {
    Answered(Box<CustodyResult>),
    /// No history of the installation is enrolled.
    NotEnrolled,
}

/// Ask `operation` of `installation_id`'s custody: its record carried out
/// and its reply back by `exchange`. A history not enrolled is its own
/// answer; any other request the custodian refuses is the helper's error,
/// with its code and reason.
fn request(
    exchange: impl FnOnce(&[u8]) -> std::result::Result<Vec<u8>, Unanswered>,
    installation_id: Uuid,
    operation: CustodyOperation,
) -> std::result::Result<Asked, CallError<Unanswered>> {
    match helper::call(
        exchange,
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
        Err(error) => Err(error),
    }
}

/// One record out and one back. The record's bound is the protocol's,
/// held by `helper::call` on every platform and by the connection.
fn exchange(connection: &mut Connection, bytes: &[u8]) -> std::result::Result<Vec<u8>, Unanswered> {
    connection.exchange(bytes).map_err(|error| {
        #[cfg(target_os = "linux")]
        if matches!(
            error,
            sesame_platform_linux::v1::seqpacket::ClientError::ClosedBeforeSend
        ) {
            return Unanswered::ClosedBeforeSend;
        }
        Unanswered::Failed(error.to_string())
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// A connection that is told apart by its number.
    #[derive(Debug, PartialEq, Eq)]
    struct Numbered(u32);

    fn failed() -> Unanswered {
        Unanswered::Failed("receiving reply timed out".into())
    }

    /// The helper closes the custody connection at its idle bound, and the
    /// daemon's next audit record is committed all the same: the record
    /// the closed connection refused is exchanged once more on a new
    /// connection, which is then the one held.
    #[test]
    fn a_record_the_held_connection_was_closed_before_is_exchanged_once_on_a_new_connection() {
        let mut held = Some(Numbered(1));
        let meter = ConnectionMeter::default();
        let opened = Cell::new(0);
        let mut asked_on = Vec::new();
        let answer = exchange_held_or_anew(
            &mut held,
            &meter,
            || {
                opened.set(opened.get() + 1);
                Ok(Numbered(2))
            },
            |connection| {
                asked_on.push(connection.0);
                match connection.0 {
                    1 => Err(Unanswered::ClosedBeforeSend),
                    _ => Ok("answer"),
                }
            },
        );
        assert_eq!(answer.unwrap(), "answer");
        assert_eq!(asked_on, [1, 2]);
        assert_eq!(opened.get(), 1);
        assert_eq!(held, Some(Numbered(2)));
        let measured = meter.measured();
        assert_eq!(
            (
                measured.held,
                measured.opened,
                measured.closed_by_peer,
                measured.completed,
                measured.failed
            ),
            (true, 1, 1, 1, 0)
        );
    }

    /// A held connection that answers is asked alone and stays held.
    #[test]
    fn a_held_connection_that_answers_is_kept_and_none_is_opened() {
        let mut held = Some(Numbered(1));
        let answer = exchange_held_or_anew(
            &mut held,
            &ConnectionMeter::default(),
            || panic!("no connection is opened"),
            |_| Ok("answer"),
        );
        assert_eq!(answer.unwrap(), "answer");
        assert_eq!(held, Some(Numbered(1)));
    }

    /// A record that may have been delivered is not sent again: custody
    /// would be asked twice.
    #[test]
    fn a_record_that_may_have_been_delivered_is_not_sent_again() {
        let mut held = Some(Numbered(1));
        let mut asked = 0;
        let meter = ConnectionMeter::default();
        let answer: std::result::Result<&str, Unanswered> = exchange_held_or_anew(
            &mut held,
            &meter,
            || panic!("no connection is opened"),
            |_| {
                asked += 1;
                Err(failed())
            },
        );
        let measured = meter.measured();
        assert_eq!(
            (measured.held, measured.failed, measured.completed),
            (false, 1, 0)
        );
        assert_eq!(
            answer.unwrap_err().to_string(),
            "audit custody exchange: receiving reply timed out"
        );
        assert_eq!(asked, 1);
        assert_eq!(held, None);
    }

    /// A new connection closed before the record is an error: the record
    /// is sent on one new connection and no more. A connection that does
    /// not open is the error of its opening.
    #[test]
    fn a_new_connection_closed_before_the_record_or_not_opened_is_an_error() {
        let mut held = Some(Numbered(1));
        let opened = Cell::new(0);
        let mut asked = 0;
        let answer: std::result::Result<&str, Unanswered> = exchange_held_or_anew(
            &mut held,
            &ConnectionMeter::default(),
            || {
                opened.set(opened.get() + 1);
                Ok(Numbered(2))
            },
            |_| {
                asked += 1;
                Err(Unanswered::ClosedBeforeSend)
            },
        );
        assert_eq!(
            answer.unwrap_err().to_string(),
            "audit custody exchange: the storage helper had closed the connection before the \
             request was sent"
        );
        assert_eq!((asked, opened.get()), (2, 1));
        assert_eq!(held, None);

        let mut none: Option<Numbered> = None;
        let unopened: std::result::Result<&str, Unanswered> = exchange_held_or_anew(
            &mut none,
            &ConnectionMeter::default(),
            || Err(Error::Other("the storage helper is not reached".into())),
            |_| panic!("nothing is sent"),
        );
        assert!(
            matches!(unopened, Err(Unanswered::NotOpened(_))),
            "{unopened:?}"
        );
        assert_eq!(none, None);
    }

    /// With none held, one connection is opened and asked once.
    #[test]
    fn with_no_connection_held_one_is_opened_asked_and_held() {
        let mut held = None;
        let answer = exchange_held_or_anew(
            &mut held,
            &ConnectionMeter::default(),
            || Ok(Numbered(7)),
            |_| Ok("answer"),
        );
        assert_eq!(answer.unwrap(), "answer");
        assert_eq!(held, Some(Numbered(7)));
    }
}
