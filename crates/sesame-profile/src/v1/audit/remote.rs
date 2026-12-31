//! The audit log's checkpoint custody as its writer and its verifiers ask
//! it: held by the storage helper and asked over the helper's connection.
//! Neither the writer (the profile daemon) nor a verifier (`sesame audit
//! verify`) holds the custodian's signing key or its checkpoint journal.

use std::sync::Arc;

use sesame_layout::v1::Layout;
use sesame_storage_protocol::v1::{
    self as helper, AuditCustodyRequest, CallError, CustodyOperation, CustodyResult, HelperError,
    HelperErrorCode, MAX_MESSAGE_SIZE,
};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, ConnectionMeter, CustodyAcknowledgement, Error,
    GuardedRecord, HelperCapability, InstallationUuid, Result,
};
use uuid::Uuid;

use super::provisioned::{ExchangeClock, Steps};
use super::writer::{CheckpointCustody, HistoricalCheckpointCustody};
use helper::{AsyncCallError, BlockingExchange};

type Failure = AsyncCallError<Unanswered>;

/// Custody of one installation's audit checkpoints, at the helper.
pub struct RemoteCustody {
    installation: InstallationUuid,
    genesis: AuditGenesis,
    authority: [u8; 32],
    channel: Channel,
}

struct Channel {
    owner: Arc<Governance>,
    /// Where the helper is reached, for a connection made again.
    helper: Arc<Helper>,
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
    pub async fn installed(
        owner: &Arc<Governance>,
        io: &impl ExchangeClock,
        layout: &Layout,
        installation: InstallationUuid,
        audit_authority: [u8; 32],
    ) -> Result<Self> {
        Self::enrolled(owner, io, layout, installation, audit_authority)
            .await?
            .ok_or_else(|| {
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
    pub async fn enrolled(
        owner: &Arc<Governance>,
        io: &impl ExchangeClock,
        layout: &Layout,
        installation: InstallationUuid,
        audit_authority: [u8; 32],
    ) -> Result<Option<Self>> {
        let mut channel = Channel::of(owner, layout)?;
        let asked = channel
            .request(io, installation, CustodyOperation::Retained)
            .await;
        let Asked::Answered(result) = asked.map_err(not_answered)? else {
            return Ok(None);
        };
        let CustodyResult::Retained {
            genesis,
            custody_authority,
            checkpoint,
        } = *result
        else {
            return Err(another_answer("the retained audit history", &result));
        };
        let origin = genesis.verify(genesis.log_id, installation, &audit_authority)?;
        let custody_authority = *custody_authority.as_array();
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
            channel,
        }))
    }

    /// The digest under `hash` of the checkpoint journal the helper holds of
    /// `installation`'s history in an earlier schema, or `None` where it
    /// holds none. A new genesis names it
    /// (`provisioned::EarlierHistory::resolve`).
    ///
    /// # Errors
    ///
    /// The helper is not reached, is of another protocol or refuses.
    pub async fn sealed(
        owner: &Arc<Governance>,
        io: &impl ExchangeClock,
        layout: &Layout,
        installation: InstallationUuid,
        hash: AuditHash,
    ) -> Result<Option<[u8; 32]>> {
        let asked = Channel::of(owner, layout)?
            .request(io, installation, CustodyOperation::Sealed { hash })
            .await;
        let Asked::Answered(result) = asked.map_err(not_answered)? else {
            return Err(Error::Other(
                "the storage helper answers the earlier audit history as one not enrolled".into(),
            ));
        };
        match *result {
            CustodyResult::Sealed { journal } => Ok(journal.map(|digest| *digest.as_array())),
            other => Err(another_answer("the earlier audit history", &other)),
        }
    }

    /// The count of this custody's connection to the helper.
    #[must_use]
    pub fn meter(&self) -> Arc<ConnectionMeter> {
        Arc::clone(&self.channel.meter)
    }

    /// Custody of `installation`'s history at the helper, enrolled there by
    /// `enroll` first where the helper has not enrolled it. `enroll` is not
    /// called for a history the helper already holds.
    ///
    /// # Errors
    ///
    /// The [`Self::enrolled`] and [`Self::installed`] errors, and
    /// `enroll`'s.
    pub async fn enrolled_by(
        owner: &Arc<Governance>,
        io: &impl Steps<Io: ExchangeClock>,
        layout: &Layout,
        installation: InstallationUuid,
        audit_authority: [u8; 32],
        enroll: impl AsyncFnOnce() -> Result<()>,
    ) -> Result<Self> {
        if let Some(custody) =
            Self::enrolled(owner, &io.step(), layout, installation, audit_authority).await?
        {
            return Ok(custody);
        }
        enroll().await?;
        Self::installed(owner, &io.step(), layout, installation, audit_authority).await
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
    async fn acknowledge(
        &mut self,
        io: &impl ExchangeClock,
        checkpoint: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        checkpoint.verify(
            self.genesis.digest(),
            self.genesis.authority.as_array(),
            checkpoint.sequence,
            checkpoint.head,
        )?;
        match self
            .call(
                io,
                CustodyOperation::Acknowledge {
                    checkpoint: *checkpoint,
                },
            )
            .await?
        {
            CustodyResult::Acknowledged(acknowledgement) => {
                acknowledgement.verify(&self.authority, checkpoint)?;
                Ok(acknowledgement)
            }
            other => Err(another_answer(
                "a retained checkpoint's acknowledgement",
                &other,
            )),
        }
    }

    /// Ask the helper one custody operation. Its record is exchanged as
    /// [`exchange_held_or_anew`] exchanges one: this custody lasts its
    /// daemon's life, and the helper closes a connection that asks nothing
    /// for its idle bound.
    async fn call(
        &mut self,
        io: &impl ExchangeClock,
        operation: CustodyOperation,
    ) -> Result<CustodyResult> {
        match self.channel.request(io, self.installation, operation).await {
            Ok(Asked::Answered(result)) => Ok(*result),
            Ok(Asked::NotEnrolled) => Err(Error::Other(format!(
                "the storage helper no longer holds the audit history of installation {} it \
                 retained",
                self.installation
            ))),
            // A reply that is no answer of its request, or the helper's
            // refusal of one: what the connection carries next is not
            // known, and it is let go of.
            Err(error @ (Failure::BeforeSend(_) | Failure::Call(CallError::RequestTooLarge))) => {
                Err(not_answered(error))
            }
            Err(error) => {
                if self.channel.connection.take().is_some() {
                    self.channel.meter.released();
                }
                Err(not_answered(error))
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
async fn exchange_held_or_anew<C, T>(
    held: &mut Option<C>,
    meter: &ConnectionMeter,
    open: impl AsyncFnOnce() -> std::result::Result<C, Failure>,
    mut exchange: impl AsyncFnMut(&mut Option<C>) -> std::result::Result<T, Failure>,
) -> std::result::Result<T, Failure> {
    let mut open = Some(open);
    loop {
        if held.is_none() {
            let connect = open
                .take()
                .ok_or(CallError::Exchange(Unanswered::ClosedBeforeSend))?;
            *held = Some(connect().await?);
            meter.opened();
        }
        let sent_at = std::time::Instant::now();
        let mut attempt = Attempt {
            meter,
            active: true,
        };
        let reply = exchange(held).await;
        attempt.active = false;
        match reply {
            Err(AsyncCallError::Call(CallError::Exchange(Unanswered::ClosedBeforeSend)))
                if open.is_some() =>
            {
                *held = None;
                meter.closed_by_peer();
                tracing::info!(
                    "the storage helper closed the audit custody connection; connecting again"
                );
            }
            Ok(answer) => {
                meter.completed(sent_at.elapsed());
                return Ok(answer);
            }
            Err(error @ (Failure::BeforeSend(_) | Failure::Call(CallError::RequestTooLarge)))
                if held.is_some() =>
            {
                return Err(error);
            }
            Err(error) => {
                *held = None;
                meter.failed();
                meter.released();
                return Err(error);
            }
        }
    }
}

struct Attempt<'a> {
    meter: &'a ConnectionMeter,
    active: bool,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.active {
            self.meter.failed();
            self.meter.released();
        }
    }
}

/// A reply of another kind than `asked` is answered with.
fn another_answer(asked: &str, answer: &CustodyResult) -> Error {
    Error::Other(format!(
        "the storage helper answers {asked} with {}",
        answer.kind()
    ))
}

fn not_answered(error: Failure) -> Error {
    Error::audit_custody("audit custody is not answered")(error)
}

/// Why an exchange has no reply.
#[derive(Debug, thiserror::Error)]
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
    #[error(
        "audit custody exchange: the storage helper had closed the connection before the request was sent"
    )]
    ClosedBeforeSend,
    /// No connection was opened to send the request on. Nothing was
    /// delivered.
    #[error("audit custody connection could not be opened")]
    NotOpened(#[source] Error),
    /// Any other failure, as the connection states it. The request may
    /// have been delivered.
    #[error("audit custody delivery is uncertain")]
    Failed(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl<I: ExchangeClock> HistoricalCheckpointCustody<I> for RemoteCustody {
    async fn historical(&mut self, io: &I, sequence: u64) -> Result<CustodyAcknowledgement> {
        match self
            .call(io, CustodyOperation::Historical { sequence })
            .await?
        {
            CustodyResult::Acknowledged(proof) => {
                let checkpoint = &proof.checkpoint;
                checkpoint.verify(
                    self.genesis.digest(),
                    self.genesis.authority.as_array(),
                    sequence,
                    checkpoint.head,
                )?;
                proof.verify(&self.authority, checkpoint)?;
                Ok(proof)
            }
            other => Err(another_answer("a historical audit checkpoint", &other)),
        }
    }
}

impl<I: ExchangeClock> CheckpointCustody<I> for RemoteCustody {
    async fn retained(&mut self, io: &I) -> Result<AuditCheckpoint> {
        match self.call(io, CustodyOperation::Retained).await? {
            CustodyResult::Retained {
                genesis,
                custody_authority,
                checkpoint,
            } if genesis == self.genesis && *custody_authority.as_array() == self.authority => {
                checkpoint.verify(
                    self.genesis.digest(),
                    self.genesis.authority.as_array(),
                    checkpoint.sequence,
                    checkpoint.head,
                )?;
                self.acknowledge(io, &checkpoint).await?;
                Ok(checkpoint)
            }
            CustodyResult::Retained { .. } => Err(Error::Other(
                "the storage helper's audit custody is no longer the one this daemon opened: \
                 its genesis or authority differs"
                    .into(),
            )),
            other => Err(another_answer("the retained audit checkpoint", &other)),
        }
    }

    async fn commit(
        &mut self,
        io: &I,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        match self
            .call(
                io,
                CustodyOperation::Commit {
                    expected: *expected,
                    next: *next,
                },
            )
            .await?
        {
            CustodyResult::Acknowledged(acknowledgement) => {
                acknowledgement.verify(&self.authority, next)?;
                Ok(acknowledgement)
            }
            other => Err(another_answer("an audit checkpoint's commit", &other)),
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
struct Connection(sesame_platform_linux::v1::seqpacket::Connection);
#[cfg(target_os = "macos")]
struct Connection(sesame_platform_macos::v1::xpc::LibXpcClient);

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

    /// The helper's listener is root's, each record is the protocol's size
    /// at most, and each exchange is bounded by
    /// `AUDIT_CUSTODY_EXCHANGE_TIMEOUT`.
    fn connect(&self) -> Result<Connection> {
        sesame_platform_linux::v1::seqpacket::connect_to_root(
            &self.socket,
            sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT,
            MAX_MESSAGE_SIZE,
        )
        .map(Connection)
        .map_err(Error::audit_custody("the storage helper is not reached"))
    }
}

#[cfg(target_os = "macos")]
impl Helper {
    fn of(_layout: &Layout) -> Result<Self> {
        Ok(Self)
    }

    fn connect(&self) -> Result<Connection> {
        sesame_platform_macos::v1::xpc::LibXpcClient::installed(MAX_MESSAGE_SIZE)
            .map(Connection)
            .map_err(Error::audit_custody("the storage helper is not reached"))
    }
}

impl Helper {
    fn installed(&self) -> Result<bool> {
        #[cfg(target_os = "linux")]
        let endpoint = &self.socket;
        #[cfg(target_os = "macos")]
        let endpoint = std::path::Path::new(sesame_types::v1::MACOS_HELPER_INSTALL_PATH);
        endpoint.try_exists().map_err(Error::audit_custody(
            "could not determine whether the storage helper is installed",
        ))
    }

    /// A connection the helper admitted and negotiated audit custody on.
    async fn open(
        self: Arc<Self>,
        owner: &Governance,
        io: sesame_storage_tokio::v1::TokioIo<CustodyErrors>,
    ) -> std::result::Result<Connection, Failure> {
        let mut connection = Some(
            helper::BlockingIo::connect(io, move || self.connect().map_err(Unanswered::NotOpened))
                .await
                .map_err(|error| match error {
                    helper::ConnectError::Stopped(stop) => Failure::BeforeSend(stop),
                    helper::ConnectError::Open(error) => CallError::Exchange(error).into(),
                    helper::ConnectError::Worker(error) => {
                        opening_failed(Error::audit_custody(
                            "audit custody connection worker failed",
                        )(error))
                    }
                })?,
        );
        rpc(owner, connection.as_ref())
            .negotiate_blocking(
                io,
                &mut connection,
                &Uuid::new_v4().to_string(),
                env!("CARGO_PKG_VERSION"),
                HelperCapability::AuditCustody.into(),
            )
            .await
            .map_err(|error| match error {
                helper::NegotiationFailure::Call(
                    Failure::BeforeSend(stop) | Failure::AfterSend(stop),
                ) => Failure::BeforeSend(stop),
                other => opening_failed(Error::audit_custody(
                    "the storage helper does not serve audit custody to this build",
                )(other)),
            })?;
        connection
            .ok_or_else(|| opening_failed(Error::Other("negotiated connection retired".into())))
    }
}

fn opening_failed(error: Error) -> Failure {
    CallError::Exchange(Unanswered::NotOpened(error)).into()
}

fn rpc<'a>(owner: &'a Governance, connection: Option<&Connection>) -> helper::HelperRpc<'a> {
    connection.map_or_else(|| helper::HelperRpc::new(owner), |socket| socket.rpc(owner))
}

#[derive(Clone, Copy)]
struct CustodyErrors;

impl sesame_storage_tokio::v1::ExchangeErrors<Unanswered> for CustodyErrors {
    fn retired(self) -> Unanswered {
        Unanswered::Failed(Box::new(std::io::Error::from(
            std::io::ErrorKind::NotConnected,
        )))
    }
    fn worker(self, error: tokio::task::JoinError) -> Unanswered {
        Unanswered::Failed(Box::new(error))
    }
}

/// What custody answered. The answer is boxed: it carries a genesis and a
/// checkpoint, and the refusal nothing.
enum Asked {
    Answered(Box<CustodyResult>),
    /// No history of the installation is enrolled.
    NotEnrolled,
}

impl Channel {
    /// The channel to the helper `layout` places, no connection opened yet.
    fn of(owner: &Arc<Governance>, layout: &Layout) -> Result<Self> {
        Ok(Self {
            owner: Arc::clone(owner),
            helper: Arc::new(Helper::of(layout)?),
            connection: None,
            meter: Arc::new(ConnectionMeter::default()),
        })
    }

    /// Negotiate on each new connection. Keep the original encoded operation
    /// across the single reconnect allowed after a refused send.
    async fn request(
        &mut self,
        io: &impl ExchangeClock,
        installation_id: InstallationUuid,
        operation: CustodyOperation,
    ) -> std::result::Result<Asked, Failure> {
        let scheduler = sesame_storage_tokio::v1::TokioIo::new(io.expires(), CustodyErrors);
        let scope = rpc(&self.owner, self.connection.as_ref());
        match scope
            .call_async(
                || io.deadline(),
                async |record| {
                    let record = Arc::new(record);
                    exchange_held_or_anew(
                        &mut self.connection,
                        &self.meter,
                        async || Arc::clone(&self.helper).open(&self.owner, scheduler).await,
                        async |connection| {
                            helper::HelperRpc::exchange_blocking(
                                scheduler,
                                connection,
                                Arc::clone(&record),
                            )
                            .await
                        },
                    )
                    .await
                },
                &Uuid::new_v4().to_string(),
                AuditCustodyRequest {
                    installation_id,
                    operation,
                },
            )
            .await
        {
            // Custody's answer is public and of fixed width: it is copied out
            // of the reply, which is released here.
            Ok(result) => Ok(Asked::Answered(Box::new(*result))),
            Err(AsyncCallError::Call(CallError::Helper(HelperError {
                code: HelperErrorCode::PreconditionUnmet,
            }))) => Ok(Asked::NotEnrolled),
            Err(error) => Err(error),
        }
    }
}

impl BlockingExchange for Connection {
    type Error = Unanswered;

    #[cfg(target_os = "linux")]
    fn send_capacity(&self) -> usize {
        self.0.capacity()
    }

    fn exchange(&mut self, bytes: &[u8]) -> std::result::Result<GuardedRecord, Unanswered> {
        #[cfg(target_os = "linux")]
        let failure = Unanswered::from;
        #[cfg(target_os = "macos")]
        let failure = |error: sesame_platform_macos::v1::xpc::XpcTransportError| {
            Unanswered::Failed(Box::new(error))
        };
        self.0.exchange(bytes).map_err(failure)
    }
}

#[cfg(target_os = "linux")]
impl From<sesame_platform_linux::v1::seqpacket::ClientError> for Unanswered {
    fn from(error: sesame_platform_linux::v1::seqpacket::ClientError) -> Self {
        use sesame_platform_linux::v1::seqpacket::ClientError;
        match error {
            ClientError::ClosedBeforeSend => Self::ClosedBeforeSend,
            ClientError::Closed
            | ClientError::RetiredDeliveryUnknown
            | ClientError::Interrupted { .. }
            | ClientError::Timeout { .. }
            | ClientError::NotAdmitted { .. }
            | ClientError::NotAnAdmission
            | ClientError::ForeignListener { .. }
            | ClientError::Unavailable { .. }
            | ClientError::Unbounded { .. }
            | ClientError::Descriptors { .. }
            | ClientError::OverCapacity { .. }
            | ClientError::Framing { .. } => Self::Failed(Box::new(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// A connection that is told apart by its number.
    #[derive(Debug, PartialEq, Eq)]
    struct Numbered(u32);

    fn failed() -> Unanswered {
        Unanswered::Failed(Box::new(std::io::Error::from(std::io::ErrorKind::TimedOut)))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unreadable_helper_location_preserves_the_filesystem_cause() {
        let helper = Helper {
            socket: "/dev/null/helper.sock".into(),
        };
        let failure = helper.installed().unwrap_err();
        let native = std::error::Error::source(&failure)
            .unwrap()
            .downcast_ref::<sesame_types::v1::PrivateCause>()
            .unwrap()
            .inspect::<std::io::Error>()
            .unwrap();
        assert_eq!(native.kind(), std::io::ErrorKind::NotADirectory);
        assert_eq!(
            failure.to_string(),
            "could not determine whether the storage helper is installed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn neither_peer_eof_nor_retirement_authorizes_replay() {
        use sesame_platform_linux::v1::seqpacket::ClientError;
        for failure in [ClientError::Closed, ClientError::RetiredDeliveryUnknown] {
            assert!(matches!(Unanswered::from(failure), Unanswered::Failed(_)));
        }
        assert!(matches!(
            Unanswered::from(ClientError::ClosedBeforeSend),
            Unanswered::ClosedBeforeSend
        ));
    }

    /// The helper closes the custody connection at its idle bound, and the
    /// daemon's next audit record is committed all the same: the record
    /// the closed connection refused is exchanged once more on a new
    /// connection, which is then the one held.
    #[tokio::test]
    async fn a_record_the_held_connection_was_closed_before_is_exchanged_once_on_a_new_connection()
    {
        let mut held = Some(Numbered(1));
        let meter = ConnectionMeter::default();
        let opened = Cell::new(0);
        let mut asked_on = Vec::new();
        let answer = exchange_held_or_anew(
            &mut held,
            &meter,
            async || {
                opened.set(opened.get() + 1);
                Ok(Numbered(2))
            },
            async |slot| {
                let connection = slot.as_ref().unwrap();
                asked_on.push(connection.0);
                match connection.0 {
                    1 => Err(CallError::Exchange(Unanswered::ClosedBeforeSend).into()),
                    _ => Ok("answer"),
                }
            },
        )
        .await;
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
                measured.completed(),
                measured.failed
            ),
            (true, 1, 1, 1, 0)
        );
    }

    /// A held connection that answers is asked alone and stays held.
    #[tokio::test]
    async fn a_held_connection_that_answers_is_kept_and_none_is_opened() {
        let mut held = Some(Numbered(1));
        let answer = exchange_held_or_anew(
            &mut held,
            &ConnectionMeter::default(),
            async || panic!("no connection is opened"),
            async |_| Ok("answer"),
        )
        .await;
        assert_eq!(answer.unwrap(), "answer");
        assert_eq!(held, Some(Numbered(1)));
    }

    /// A record that may have been delivered is not sent again: custody
    /// would be asked twice.
    #[tokio::test]
    async fn a_record_that_may_have_been_delivered_is_not_sent_again() {
        use std::error::Error as _;

        let mut held = Some(Numbered(1));
        let mut asked = 0;
        let meter = ConnectionMeter::default();
        let answer: std::result::Result<&str, Failure> = exchange_held_or_anew(
            &mut held,
            &meter,
            async || panic!("no connection is opened"),
            async |_| {
                asked += 1;
                Err(CallError::Exchange(failed()).into())
            },
        )
        .await;
        let measured = meter.measured();
        assert_eq!(
            (measured.held, measured.failed, measured.completed()),
            (false, 1, 0)
        );
        let failure = not_answered(answer.unwrap_err());
        assert_eq!(failure.to_string(), "audit custody is not answered");
        assert_eq!(
            sesame_types::v1::Diagnostic(&failure).to_string(),
            failure.to_string()
        );
        let private = failure.source().unwrap();
        assert!(private.is::<sesame_types::v1::PrivateCause>());
        assert!(private.source().is_none());
        let call = private
            .downcast_ref::<sesame_types::v1::PrivateCause>()
            .unwrap()
            .inspect::<Failure>()
            .unwrap()
            .source()
            .unwrap();
        assert_eq!(call.to_string(), "helper exchange failed");
        let transport = call.source().unwrap();
        assert_eq!(transport.to_string(), "audit custody delivery is uncertain");
        let native = transport
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap();
        assert_eq!(native.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(asked, 1);
        assert_eq!(held, None);
    }

    /// A new connection closed before the record is an error: the record
    /// is sent on one new connection and no more. A connection that does
    /// not open is the error of its opening.
    #[tokio::test]
    async fn a_new_connection_closed_before_the_record_or_not_opened_is_an_error() {
        let mut held = Some(Numbered(1));
        let opened = Cell::new(0);
        let mut asked = 0;
        let answer: std::result::Result<&str, Failure> = exchange_held_or_anew(
            &mut held,
            &ConnectionMeter::default(),
            async || {
                opened.set(opened.get() + 1);
                Ok(Numbered(2))
            },
            async |_| {
                asked += 1;
                Err(CallError::Exchange(Unanswered::ClosedBeforeSend).into())
            },
        )
        .await;
        assert!(matches!(
            answer,
            Err(Failure::Call(CallError::Exchange(
                Unanswered::ClosedBeforeSend
            )))
        ));
        assert_eq!((asked, opened.get()), (2, 1));
        assert_eq!(held, None);

        let mut none: Option<Numbered> = None;
        let unopened: std::result::Result<&str, Failure> = exchange_held_or_anew(
            &mut none,
            &ConnectionMeter::default(),
            async || {
                Err(opening_failed(Error::Other(
                    "the storage helper is not reached".into(),
                )))
            },
            async |_| panic!("nothing is sent"),
        )
        .await;
        assert!(
            matches!(
                unopened,
                Err(Failure::Call(CallError::Exchange(Unanswered::NotOpened(_))))
            ),
            "{unopened:?}"
        );
        assert_eq!(none, None);
    }

    /// With none held, one connection is opened and asked once.
    #[tokio::test]
    async fn with_no_connection_held_one_is_opened_asked_and_held() {
        let mut held = None;
        let answer = exchange_held_or_anew(
            &mut held,
            &ConnectionMeter::default(),
            async || Ok(Numbered(7)),
            async |_| Ok("answer"),
        )
        .await;
        assert_eq!(answer.unwrap(), "answer");
        assert_eq!(held, Some(Numbered(7)));
    }
}
