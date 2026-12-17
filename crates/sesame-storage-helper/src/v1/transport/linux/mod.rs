//! Linux persistent helper service.
//!
//! systemd socket activation hands this process one `AF_UNIX`
//! `SOCK_SEQPACKET` listener (`ListenSequentialPacket=`, `Accept=no`,
//! `PassPIDFD=yes`, `AcceptFileDescriptors=no`). Startup:
//!
//! ```text
//! adopt activation fd 3, consume LISTEN_* (LISTEN_PID, LISTEN_PIDFDID)
//! → validate listener: AF_UNIX, SEQPACKET, listening, CLOEXEC, exact
//!   path, root custody; hold it to SO_PASSPIDFD=1 SO_PASSRIGHTS=0
//!   SO_PASSCRED=0 SO_PASSSEC=0, set here where the service manager
//!   predates the unit settings that state them
//! → the authorization runtime: a multi-threaded runtime, one system bus
//!   connection on it, polkit's authority on that connection
//! → open the journal under root custody (lifetime writer lock)
//! → recover incomplete operations (never replans)
//! → accept loop
//! ```
//!
//! Per connection, before any byte is read:
//!
//! ```text
//! accept4(SOCK_CLOEXEC)
//! → the connection held to the listener's options
//! → SO_PEERCRED, SO_PEERGROUPS, SO_PEERPIDFD, PIDFD_GET_INFO cross-check,
//!   pidfs identity (platform_linux::peer::credentials)
//! → immutable AuthenticatedClient
//! → platform_linux::seqpacket::ADMITTED, the admission record, sent: the
//!   connecting end sends nothing before it reads it, so every request is
//!   sent to a socket that is already held
//! → per record: exactly one SCM_PIDFD naming the admitted process
//!   (platform_linux::peer::record) → AuthenticatedFrame → Session
//! ```
//!
//! There is no fallback: no stdio, `pkexec`, `sudo`, stream framing, or
//! PID-number identity.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sesame_platform_linux::v1::boot;
use sesame_platform_linux::v1::peer::PeerError;
use sesame_platform_linux::v1::peer::credentials::{self, PeerIdentity};
use sesame_platform_linux::v1::peer::listener::{self, ListenerError};
use sesame_platform_linux::v1::peer::record::{self, Received, RecordError};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};
use sesame_storage_backend::v1::BackendError;

use super::SystemAccounts;
use sesame_storage_protocol::v1::{MAX_MESSAGE_SIZE, PROTOCOL_VERSION};
use sesame_types::v1::{
    HelperMeasured, HelperProtection, JOURNAL_FILENAME, LINUX_HELPER_FD_NAME,
    LINUX_HELPER_RUNTIME_DIR, LINUX_HELPER_SOCKET_PATH, LINUX_HELPER_STATE_DIR, ListenerMeasured,
    PRODUCT_DOMAIN,
};

use super::frame::AuthenticatedFrame;
use crate::v1::audit_custody::{AuditCustodian, CustodyServiceError};
use crate::v1::authentication::OperationAuthorizer;
use crate::v1::authentication::context::{
    AdmissionEvidenceError, AuthenticatedClient, PidfsProcessIdentity,
};
use crate::v1::authentication::engine::EngineAuthorizer;
use crate::v1::authentication::linux::{LinuxOperationAuthorizer, SystemAuthority};
use crate::v1::leases::keeper::{Keeper, KeeperError};
use crate::v1::leases::{LeaseCustody, LeaseCustodyError};
use attachment::{LinuxAttachment, Units};
use sesame_platform_linux::v1::membership::{self, MembershipError};
use sesame_platform_linux::v1::systemd::{SystemManager, UnitError};

mod attachment;
mod services;
use crate::v1::session::{Session, WorkspaceHelperService};
use services::LinuxServices;
use sesame_layout::v1::Layout;
use sesame_platform_linux::v1::{dbus, polkit};
use sesame_storage_engine::v1::coordinator::{Coordinator, CoordinatorError};
use sesame_storage_engine::v1::journal::{FileJournal, JournalIdentity, JournalOpenError};
use sesame_storage_engine::v1::recovery::StartupResult;
use sesame_storage_engine::v1::traits::{OsEntropy, SystemClock};
use sesame_storage_linux::v1::backend::{LinuxAction, LinuxBackend, LinuxCondition};
use sesame_storage_types::v1::authorization::principal::{GroupId, UserId};
use sesame_storage_types::v1::ids::BootId;

// pidfs inode equality is a process identity only with 64-bit inodes
// (`fs/pidfs.c`); `platform_linux::peer` is compiled only for these
// targets.
#[cfg(not(all(
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
compile_error!("the workspace helper requires 64-bit Linux on x86_64 or aarch64");

/// Concurrent admitted connections. Excess connections are closed
/// before admission.
const MAX_CONNECTIONS: u64 = 32;

/// The listener's count of its connections since the helper started. The
/// slots are every account's, as their limit is, and are stated to none.
/// What a hello states ([`ListenerMeasured`]) is counted per account, and
/// an account is stated its own alone: another unprivileged user learns
/// nothing of an account's connections from the helper.
#[derive(Debug, Default)]
struct Listener {
    /// Connections served now: the slots taken of [`MAX_CONNECTIONS`].
    serving: AtomicU64,
    accounts: Mutex<BTreeMap<u32, AccountConnections>>,
}

/// One account's admitted connections: those served now, and what the
/// others came to.
#[derive(Debug, Default, Clone, Copy)]
struct AccountConnections {
    serving: u64,
    admitted: u64,
    idle_closed: u64,
    failed: u64,
}

impl Listener {
    /// Count `event` for the account of `uid`. A table another thread left
    /// poisoned is counted in as it stands.
    fn count(&self, uid: u32, event: impl FnOnce(&mut AccountConnections)) {
        let mut accounts = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
        event(accounts.entry(uid).or_default());
    }

    /// The listener as the account of `uid` is stated it.
    fn measured(&self, uid: u32) -> ListenerMeasured {
        let own = self
            .accounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&uid)
            .copied()
            .unwrap_or_default();
        ListenerMeasured {
            connections: own.serving,
            limit: MAX_CONNECTIONS,
            idle_bound_secs: IDLE_TIMEOUT.as_secs(),
            admitted: own.admitted,
            idle_closed: own.idle_closed,
            failed: own.failed,
        }
    }
}

/// A connection idle at least this long between records is closed: a
/// connection holds one of [`MAX_CONNECTIONS`] slots and a thread, which
/// a peer that asks nothing does not keep. It is the socket's receive
/// timeout, which the kernel counts for each receive
/// (`net/core/sock.c` `sock_set_timeout`, `net/core/datagram.c`
/// `__skb_wait_for_more_packets`): a receive a signal interrupts is made
/// again with the whole timeout, and the close has been seen tens of
/// seconds past the bound. A client that keeps a connection across
/// requests finds it closed at its next one
/// (`sesame_platform_linux::v1::seqpacket::ClientError::ClosedBeforeSend`)
/// and connects again.
const IDLE_TIMEOUT: Duration = Duration::from_mins(5);

/// How a served connection ended without a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// Its peer closed it.
    ByPeer,
    /// Its peer sent nothing for the idle bound, and the helper closed it.
    Idle,
}

/// A response that cannot be delivered within this time closes the
/// connection.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Back-off after a transient `accept` resource failure.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Fatal service failure; systemd restarts the unit.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("audit custody startup: {0}")]
    AuditCustody(#[from] CustodyServiceError),
    #[error("socket activation: {0}")]
    Listener(#[from] ListenerError),
    #[error("authorization runtime: {0}")]
    Runtime(#[source] io::Error),
    #[error("system bus location: {0}")]
    SystemBusLocation(#[from] sesame_layout::v1::Error),
    #[error("system bus: {0}")]
    SystemBus(#[source] sesame_types::v1::Error),
    #[error("polkit: {0}")]
    Polkit(#[from] polkit::AuthorityError),
    #[error("storage backend: {0}")]
    Backend(#[from] BackendError),
    #[error("journal: {0}")]
    Journal(#[from] JournalOpenError),
    #[error("startup recovery: {0}")]
    Recovery(#[from] CoordinatorError),
    #[error("accept: {0}")]
    Accept(#[source] io::Error),
    #[error("boot identity: {0}")]
    Boot(#[from] boot::BootIdError),
    #[error("the kernel's boot identity is the nil UUID")]
    NilBoot,
    #[error("lease custody's directories: {0}")]
    LeaseDirectories(#[source] CustodyError),
    #[error("lease custody: {0}")]
    LeaseCustody(#[from] LeaseCustodyError),
    #[error("lease keeper: {0}")]
    Keeper(#[from] KeeperError),
    #[error("the system's service manager: {0}")]
    Units(#[from] UnitError),
    #[error("the cgroup filesystem: {0}")]
    Cgroupfs(#[source] MembershipError),
}

/// The directory, under the helper's state and under its runtime
/// directory, that holds lease records and lease holds.
const LEASE_DIRECTORY: &str = "leases";

/// Why a connection was closed before or during service.
#[derive(Debug, thiserror::Error)]
enum ConnectionError {
    #[error("connection not held to the listener's options: {0}")]
    Options(#[from] ListenerError),
    #[error("admission rejected: {0}")]
    Admission(#[from] PeerError),
    #[error("admission evidence rejected: {0}")]
    Evidence(#[from] AdmissionEvidenceError),
    #[error("setting socket timeout: {0}")]
    Timeout(#[source] io::Error),
    #[error("sizing reply send buffer: {0}")]
    SendBuffer(#[source] io::Error),
    #[error("reply send buffer of {granted} bytes carries no reply (bounded by net.core.wmem_max)")]
    ReplyCapacity { granted: usize },
    #[error("record rejected: {0}")]
    Record(#[from] RecordError),
}

/// The adopted, not yet validated, activation listener.
#[derive(Debug)]
pub struct Activation {
    listener: OwnedFd,
}

/// Adopt the activation descriptor and consume the activation
/// environment.
///
/// # Safety
///
/// Must be called once, while the process is single-threaded, before
/// any other code owns descriptor 3.
///
/// # Errors
///
/// Missing or inconsistent activation state.
#[expect(
    unsafe_code,
    reason = "takes descriptor 3 and the activation environment while single-threaded"
)]
pub unsafe fn activate() -> Result<Activation, ServiceError> {
    // SAFETY: forwarded from this function's contract.
    let listener = unsafe { listener::take_activated_listener(LINUX_HELPER_FD_NAME) }?;
    Ok(Activation { listener })
}

/// Validate the listener, compose the service, recover, and serve until
/// a fatal error.
///
/// # Errors
///
/// Custody, journal, recovery, or accept failures.
pub fn run(activation: Activation) -> Result<(), ServiceError> {
    let Activation { listener } = activation;
    let held = listener::validate(listener.as_fd(), Path::new(LINUX_HELPER_SOCKET_PATH))?;

    // Owned for the service's life: its workers drive the bus connection
    // while a connection's thread waits on polkit.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .thread_name("workspace-authorization")
        .build()
        .map_err(ServiceError::Runtime)?;
    let system_bus = Layout::from_process().system_bus_socket()?;
    let (authority, manager) = runtime.block_on(async {
        let connection = dbus::connect_system_bus(&system_bus)
            .await
            .map_err(ServiceError::SystemBus)?;
        let authority = polkit::Authority::on(&connection).await?;
        let manager = SystemManager::connect(&connection).await?;
        Ok::<_, ServiceError>((authority, manager))
    })?;
    let unenforced = unenforced_of(&held, manager.version());
    if !unenforced.is_empty() {
        tracing::warn!(
            unenforced = %sesame_types::v1::names(&unenforced),
            detail = %sesame_types::v1::describe(&unenforced),
            "helper protections not enforced"
        );
    }
    let authorizer: Arc<dyn OperationAuthorizer> = Arc::new(LinuxOperationAuthorizer::new(
        SystemAuthority::new(authority, runtime.handle().clone()),
    ));
    let coordinator = Arc::new(compose(Arc::clone(&authorizer))?);
    for (operation_id, result) in coordinator.recover_on_startup()? {
        match result {
            StartupResult::Completed(_) => {
                tracing::info!(%operation_id, "recovered operation completed");
            }
            StartupResult::AwaitingAuthorization => {
                tracing::info!(%operation_id, "recovered operation awaits authorization");
            }
            StartupResult::Failed(error) => {
                tracing::error!(%operation_id, %error, "recovery failed");
            }
        }
    }
    let service: Arc<dyn WorkspaceHelperService> = coordinator;
    let audit = Arc::new(AuditCustodian::installed(Arc::clone(&authorizer))?);
    let boot =
        BootId::new(uuid::Uuid::from_bytes(boot::boot_id()?)).map_err(|_| ServiceError::NilBoot)?;
    let cgroupfs = membership::open_cgroupfs().map_err(ServiceError::Cgroupfs)?;
    let keeper = Keeper::start(Arc::new(open_leases(boot)?), cgroupfs.as_fd())?;
    let native = Native {
        keeper,
        units: Arc::new(Units {
            manager,
            runtime: runtime.handle().clone(),
            cgroupfs,
            boot,
        }),
        authorizer,
        unenforced,
        listener: Arc::new(Listener::default()),
    };
    serve(&listener, &service, &audit, &native)
}

/// The helper protections that are not in effect, in the kind's own order:
/// `listener-options` where the service manager, of major version
/// `manager`, did not set the listener's options, and `descriptor-refusal`
/// where the kernel has no option that refuses a descriptor at its sender.
/// Stated in every hello and to every service the helper starts.
///
/// The manager set the options only where it is of the version whose
/// socket units state them and it left none for the helper to set. The
/// listener alone does not say: it outlives the helper's process, so a
/// helper started again finds the options its last run set, under a
/// manager that set none.
fn unenforced_of(held: &listener::HeldOptions, manager: u32) -> Vec<HelperProtection> {
    use sesame_platform_linux::v1::systemd::SOCKET_PEER_OPTIONS_VERSION;
    let mut unenforced = Vec::new();
    if manager < SOCKET_PEER_OPTIONS_VERSION || !held.set.is_empty() {
        unenforced.push(HelperProtection::ListenerOptions);
    }
    if held.unsupported.contains(&listener::SO_PASSRIGHTS) {
        unenforced.push(HelperProtection::DescriptorRefusal);
    }
    unenforced
}

/// What a connection's native services are built on: the lease keeper,
/// the system's service manager with the runtime its calls run on, the
/// helper's one authority, the helper protections not in effect, and the
/// listener's count, which every hello states.
#[derive(Clone)]
struct Native {
    keeper: Arc<Keeper>,
    units: Arc<Units>,
    authorizer: Arc<dyn OperationAuthorizer>,
    unenforced: Vec<HelperProtection>,
    listener: Arc<Listener>,
}

/// Lease custody: records under the helper's state, holds under its
/// runtime directory (a reboot empties it), on this boot, with the
/// system's clock and entropy.
fn open_leases(boot: BootId) -> Result<LeaseCustody, ServiceError> {
    let records = TrustedDirectory::open(
        Path::new(LINUX_HELPER_STATE_DIR),
        CustodyPolicy::ROOT_PRIVATE,
    )
    .and_then(|state| state.create_directory(LEASE_DIRECTORY, CustodyPolicy::ROOT_PRIVATE))
    .map_err(ServiceError::LeaseDirectories)?;
    // The runtime directory is the socket's, made by its unit, and not
    // private; holds go in a private directory under it.
    let holds = TrustedDirectory::open_parent(
        Path::new(LINUX_HELPER_RUNTIME_DIR),
        CustodyPolicy::ROOT_PRIVATE,
    )
    .and_then(|runtime| runtime.create_directory(LEASE_DIRECTORY, CustodyPolicy::ROOT_PRIVATE))
    .map_err(ServiceError::LeaseDirectories)?;
    Ok(LeaseCustody::open(
        records,
        holds,
        boot,
        Arc::new(SystemClock),
        Arc::new(OsEntropy),
    )?)
}

/// Production composition: canonical backend over the system's accounts,
/// root-custody journal, the helper's authority (polkit's), this build's
/// protocol.
fn compose(
    authorizer: Arc<dyn OperationAuthorizer>,
) -> Result<Coordinator<LinuxBackend<SystemAccounts>>, ServiceError> {
    let journal = FileJournal::<LinuxAction, LinuxCondition>::open(
        Path::new(LINUX_HELPER_STATE_DIR),
        CustodyPolicy::ROOT_PRIVATE,
        JOURNAL_FILENAME,
        &JournalIdentity {
            product_domain: PRODUCT_DOMAIN.to_owned(),
            helper_version: env!("CARGO_PKG_VERSION").to_owned(),
        },
    )?;
    Ok(Coordinator::new(
        Arc::new(LinuxBackend::canonical(SystemAccounts)?),
        Arc::new(SystemClock),
        Box::new(OsEntropy),
        Arc::new(journal),
        Arc::new(EngineAuthorizer(authorizer)),
        PROTOCOL_VERSION,
    ))
}

/// Accept connections forever, one thread per admitted connection.
///
/// systemd creates activated listeners `SOCK_NONBLOCK`
/// (`src/core/socket.c`), and the open file description is shared with
/// PID 1, so its status flags are left untouched: the loop waits for
/// readiness with `poll` and treats `EAGAIN` as a lost race. Accepted
/// sockets do not inherit `O_NONBLOCK` from `accept4` and are blocking.
fn serve(
    listener: &OwnedFd,
    service: &Arc<dyn WorkspaceHelperService>,
    audit: &Arc<AuditCustodian>,
    native: &Native,
) -> Result<(), ServiceError> {
    let counted = &native.listener;
    loop {
        let mut ready = [rustix::event::PollFd::new(
            listener,
            rustix::event::PollFlags::IN,
        )];
        match rustix::event::poll(&mut ready, None) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(errno) => return Err(ServiceError::Accept(errno.into())),
        }
        let stream = match rustix::net::accept_with(listener, rustix::net::SocketFlags::CLOEXEC) {
            Ok(stream) => stream,
            Err(
                rustix::io::Errno::AGAIN | rustix::io::Errno::INTR | rustix::io::Errno::CONNABORTED,
            ) => continue,
            Err(
                errno @ (rustix::io::Errno::MFILE
                | rustix::io::Errno::NFILE
                | rustix::io::Errno::NOBUFS
                | rustix::io::Errno::NOMEM),
            ) => {
                tracing::warn!(%errno, "accept resource exhaustion; backing off");
                std::thread::sleep(ACCEPT_BACKOFF);
                continue;
            }
            Err(errno) => return Err(ServiceError::Accept(errno.into())),
        };
        let Some(slot) = ConnectionSlot::acquire(counted) else {
            tracing::warn!("connection limit reached; closing new connection before admission");
            continue;
        };
        let service = Arc::clone(service);
        let audit = Arc::clone(audit);
        let native = native.clone();
        let spawned = std::thread::Builder::new()
            .name("workspace-connection".to_owned())
            .spawn(move || {
                let _slot = slot;
                match serve_connection(&stream, service, Some(audit), Some(native), IDLE_TIMEOUT) {
                    Ok(Ended::ByPeer) => {}
                    Ok(Ended::Idle) => {
                        tracing::info!(idle = ?IDLE_TIMEOUT, "idle connection closed");
                    }
                    Err(error) => tracing::warn!(%error, "connection closed"),
                }
            });
        if let Err(error) = spawned {
            // The closure, its stream, and its slot were dropped.
            tracing::error!(%error, "cannot spawn connection thread");
        }
    }
}

/// The least reply capacity a connection is served with: room for a
/// negotiation's reply and for the bounded error that stands in for a
/// reply over the capacity.
const MIN_REPLY_CAPACITY: usize = 4096;

/// Size the accepted socket's send buffer for the protocol's largest
/// record and return the largest reply the kernel then carries on it.
///
/// The buffer is asked for with `SO_SNDBUF`, which takes no privilege and
/// which the kernel clamps to `net.core.wmem_max`: the helper's unit
/// grants no `CAP_NET_ADMIN`, so nothing is forced. The capacity is the
/// granted buffer less a record's overhead (`unix_dgram_sendmsg` rejects
/// `len > sk_sndbuf - 32`, `net/unix/af_unix.c`), and never more than
/// the protocol's largest record. A request is bounded the same way at
/// the connecting end (`seqpacket::connect`).
///
/// # Errors
///
/// The socket option fails, or the granted buffer carries less than
/// [`MIN_REPLY_CAPACITY`].
fn reply_capacity(stream: &OwnedFd) -> Result<usize, ConnectionError> {
    rustix::net::sockopt::set_socket_send_buffer_size(stream, MAX_MESSAGE_SIZE)
        .map_err(|errno| ConnectionError::SendBuffer(errno.into()))?;
    let granted = rustix::net::sockopt::socket_send_buffer_size(stream)
        .map_err(|errno| ConnectionError::SendBuffer(errno.into()))?;
    let capacity = granted
        .saturating_sub(sesame_platform_linux::v1::seqpacket::RECORD_OVERHEAD)
        .min(MAX_MESSAGE_SIZE);
    if capacity < MIN_REPLY_CAPACITY {
        return Err(ConnectionError::ReplyCapacity { granted });
    }
    Ok(capacity)
}

/// Admit one connection and serve its records until its peer closes it or
/// sends nothing for `idle`.
fn serve_connection(
    stream: &OwnedFd,
    service: Arc<dyn WorkspaceHelperService>,
    audit: Option<Arc<AuditCustodian>>,
    native: Option<Native>,
    idle: Duration,
) -> Result<Ended, ConnectionError> {
    // Before any byte is read: the connection held to the listener's
    // options, which one queued before the listener was held lacks, and
    // the identity captured.
    let options = listener::hold_options(stream.as_fd())?;
    if !options.set.is_empty() {
        tracing::debug!(options = ?options.set, "connection queued before the listener was held");
    }
    let identity = credentials::capture(stream.as_fd())?;
    let client = admitted_client(&identity)?;
    tracing::info!(identity = %client.audit(), "connection admitted");
    // From here the connection is an account's: what it comes to is
    // counted for that account.
    let uid = identity.effective_uid();
    let counted = native.as_ref().map(|native| Arc::clone(&native.listener));
    let count = |event: fn(&mut AccountConnections)| {
        if let Some(listener) = &counted {
            listener.count(uid, event);
        }
    };
    count(|account| {
        account.admitted += 1;
        account.serving += 1;
    });
    let ended = serve_admitted(stream, service, audit, native, &identity, client, idle);
    count(|account| account.serving = account.serving.saturating_sub(1));
    match &ended {
        Ok(Ended::ByPeer) => {}
        Ok(Ended::Idle) => count(|account| account.idle_closed += 1),
        Err(_) => count(|account| account.failed += 1),
    }
    ended
}

/// Serve the records of an admitted connection, whose peer is `identity`
/// and `client`, until its peer closes it or sends nothing for `idle`.
fn serve_admitted(
    stream: &OwnedFd,
    service: Arc<dyn WorkspaceHelperService>,
    audit: Option<Arc<AuditCustodian>>,
    native: Option<Native>,
    identity: &PeerIdentity,
    client: AuthenticatedClient,
    idle: Duration,
) -> Result<Ended, ConnectionError> {
    rustix::net::sockopt::set_socket_timeout(
        stream,
        rustix::net::sockopt::Timeout::Recv,
        Some(idle),
    )
    .map_err(|errno| ConnectionError::Timeout(errno.into()))?;
    rustix::net::sockopt::set_socket_timeout(
        stream,
        rustix::net::sockopt::Timeout::Send,
        Some(SEND_TIMEOUT),
    )
    .map_err(|errno| ConnectionError::Timeout(errno.into()))?;
    let capacity = reply_capacity(stream)?;

    let mut session = Session::new(service, client).with_reply_capacity(capacity);
    if let Some(audit) = audit {
        session = session.with_audit_custody(audit);
    }
    if let Some(Native {
        keeper,
        units,
        authorizer,
        unenforced,
        listener,
    }) = native
    {
        let manager = units.manager.version();
        let uid = identity.effective_uid();
        session = session
            .with_unenforced(unenforced.clone())
            .with_measures(Arc::new(move || HelperMeasured {
                listener: listener.measured(uid),
                service_manager: services::measured(manager, uid),
            }));
        let attachment =
            LinuxAttachment::new(identity.clone(), Arc::clone(&keeper), Arc::clone(&units));
        let services = LinuxServices::new(identity.clone(), units, authorizer, unenforced);
        session = session
            .with_leases(keeper)
            .with_attachment(Arc::new(attachment))
            .with_services(Arc::new(services));
    }
    // The connection is held and its peer known: admit it. A record its
    // peer sent before this one was sent to a socket that was not held,
    // carries no pidfd where the peer sent it after the accept, and is
    // refused below.
    record::send(
        stream.as_fd(),
        sesame_platform_linux::v1::seqpacket::ADMITTED,
    )?;
    let mut buffer = vec![0_u8; MAX_MESSAGE_SIZE];
    loop {
        let frame = match record::receive(stream.as_fd(), &mut buffer, identity)? {
            Received::Closed => return Ok(Ended::ByPeer),
            Received::Idle => return Ok(Ended::Idle),
            Received::Record(record) => {
                AuthenticatedFrame::from_authenticated(record.as_bytes().to_vec())
            }
        };
        let reply = session.handle(&frame);
        match &reply.hold {
            Some(hold) => {
                record::send_with_descriptor(stream.as_fd(), &reply.record, hold.as_fd())?;
            }
            None => record::send(stream.as_fd(), &reply.record)?,
        }
    }
}

/// Kernel evidence → immutable principal.
fn admitted_client(identity: &PeerIdentity) -> Result<AuthenticatedClient, AdmissionEvidenceError> {
    Ok(AuthenticatedClient::from_linux_admission(
        UserId::new(identity.effective_uid()),
        GroupId::new(identity.effective_gid()),
        identity
            .supplementary_groups()
            .iter()
            .copied()
            .map(GroupId::new)
            .collect(),
        PidfsProcessIdentity::from_pidfs_inode(identity.pidfs_inode())?,
        identity.process(),
    ))
}

/// One counted connection slot; released on drop.
struct ConnectionSlot {
    listener: Arc<Listener>,
}

impl ConnectionSlot {
    fn acquire(listener: &Arc<Listener>) -> Option<Self> {
        listener
            .serving
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < MAX_CONNECTIONS).then_some(current + 1)
            })
            .ok()
            .map(|_| Self {
                listener: Arc::clone(listener),
            })
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.listener.serving.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use sesame_storage_protocol::v1::{
        ApplyRequest, ApplyResponse, AuthorizeRecoveryRequest, CancelRequest, CancelResponse,
        ClientHello, HelperOperation, HelperRequest, HelperResponse, HelperResult, InspectRequest,
        InspectResponse, PROTOCOL_VERSION, PrepareRequest, PrepareResponse,
        RecoveryAuthorizedResponse, StatusRequest, StatusResponse, VerifyRequest, VerifyResponse,
    };
    use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
    use sesame_storage_types::v1::state::StorageAvailability;

    use super::*;
    use crate::v1::authentication::context::PlatformPrincipal;
    use crate::v1::testing::state;

    struct RecordingService {
        principals: Mutex<Vec<AuthenticatedClient>>,
    }

    impl RecordingService {
        fn seen(&self, client: &AuthenticatedClient) {
            self.principals.lock().unwrap().push(client.clone());
        }
    }

    impl WorkspaceHelperService for RecordingService {
        fn inspect(
            &self,
            client: &AuthenticatedClient,
            _: InspectRequest,
        ) -> Result<InspectResponse, CoordinatorError> {
            self.seen(client);
            Ok(InspectResponse {
                state: state(StorageAvailability::Available),
            })
        }
        fn prepare(
            &self,
            _: &AuthenticatedClient,
            _: PrepareRequest,
        ) -> Result<PrepareResponse, CoordinatorError> {
            Err(CoordinatorError::MutationBusy)
        }
        fn apply(
            &self,
            _: &AuthenticatedClient,
            _: ApplyRequest,
        ) -> Result<ApplyResponse, CoordinatorError> {
            Err(CoordinatorError::MutationBusy)
        }
        fn status(
            &self,
            _: &AuthenticatedClient,
            _: StatusRequest,
        ) -> Result<StatusResponse, CoordinatorError> {
            Err(CoordinatorError::UnknownOperation)
        }
        fn verify(
            &self,
            _: &AuthenticatedClient,
            _: VerifyRequest,
        ) -> Result<VerifyResponse, CoordinatorError> {
            Err(CoordinatorError::UnknownOperation)
        }
        fn cancel(
            &self,
            _: &AuthenticatedClient,
            _: CancelRequest,
        ) -> Result<CancelResponse, CoordinatorError> {
            Err(CoordinatorError::UnknownOperation)
        }
        fn authorize_recovery(
            &self,
            _: &AuthenticatedClient,
            _: AuthorizeRecoveryRequest,
        ) -> Result<RecoveryAuthorizedResponse, CoordinatorError> {
            Err(CoordinatorError::UnknownOperation)
        }
    }

    /// A connected pair with the kernel's default options, as a
    /// connection queued before the listener was held has them.
    fn default_pair() -> (OwnedFd, OwnedFd) {
        rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    /// A connected pair whose server end is held to the listener's
    /// options, as a connection accepted from a held listener has them.
    fn connected_pair() -> (OwnedFd, OwnedFd) {
        let (server, client) = default_pair();
        listener::hold_options(server.as_fd()).unwrap();
        (server, client)
    }

    fn request(operation: HelperOperation) -> Vec<u8> {
        serde_json::to_vec(&HelperRequest {
            request_id: "r".into(),
            operation,
        })
        .unwrap()
    }

    /// The next record the helper sent `client`; empty when it closed.
    fn received(client: &OwnedFd) -> Vec<u8> {
        let mut buffer = vec![0_u8; MAX_MESSAGE_SIZE];
        let received =
            rustix::net::recv(client, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
        buffer.truncate(received.0);
        buffer
    }

    /// Read the helper's admission, as the connecting end does before it
    /// sends anything.
    fn admitted(client: &OwnedFd) {
        assert_eq!(
            received(client),
            sesame_platform_linux::v1::seqpacket::ADMITTED
        );
    }

    fn exchange(client: &OwnedFd, operation: HelperOperation) -> HelperResponse {
        record::send(client.as_fd(), &request(operation)).unwrap();
        serde_json::from_slice(&received(client)).unwrap()
    }

    #[test]
    fn admitted_connection_negotiates_and_dispatches_with_kernel_identity() {
        let (server, client) = connected_pair();
        let service = Arc::new(RecordingService {
            principals: Mutex::new(Vec::new()),
        });
        let dyn_service: Arc<dyn WorkspaceHelperService> = Arc::clone(&service) as Arc<_>;
        let handle = std::thread::spawn(move || {
            serve_connection(&server, dyn_service, None, None, IDLE_TIMEOUT)
        });

        admitted(&client);
        let negotiated = exchange(
            &client,
            HelperOperation::Negotiate(ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "test".into(),
            }),
        );
        assert!(matches!(negotiated.result, HelperResult::Negotiated(_)));
        let inspected = exchange(
            &client,
            HelperOperation::Inspect(InspectRequest {
                spec: WorkspaceStorageSpec::default_for_user(
                    sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
                ),
            }),
        );
        assert!(matches!(inspected.result, HelperResult::Inspected(_)));
        drop(client);
        assert_eq!(handle.join().unwrap().unwrap(), Ended::ByPeer);

        let principals = service.principals.lock().unwrap();
        assert_eq!(principals.len(), 1);
        assert_eq!(
            principals[0].effective_uid(),
            UserId::new(sesame_platform_unix::v1::process::effective_uid())
        );
        assert_eq!(
            principals[0].effective_gid(),
            GroupId::new(rustix::process::getegid().as_raw())
        );
    }

    /// A connection the service manager handed over with the kernel's
    /// default options, as every one is under a manager that states none,
    /// is held by the helper and admitted. A peer that waits for the
    /// admission is served: its request is sent to a held socket.
    #[test]
    fn a_connection_with_the_kernels_options_is_held_admitted_and_served() {
        let (server, client) = default_pair();
        let service = Arc::new(RecordingService {
            principals: Mutex::new(Vec::new()),
        });
        let dyn_service: Arc<dyn WorkspaceHelperService> = Arc::clone(&service) as Arc<_>;
        let handle = std::thread::spawn(move || {
            serve_connection(&server, dyn_service, None, None, IDLE_TIMEOUT)
        });
        admitted(&client);
        let negotiated = exchange(
            &client,
            HelperOperation::Negotiate(ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "test".into(),
            }),
        );
        assert!(matches!(negotiated.result, HelperResult::Negotiated(_)));
        drop(client);
        assert_eq!(handle.join().unwrap().unwrap(), Ended::ByPeer);
    }

    /// A connection whose peer asks nothing for the idle bound is closed
    /// by the helper, as an idle close and no rejected record. Its peer
    /// served a request before the bound, and its next send finds the
    /// connection closed, with nothing delivered.
    #[test]
    fn a_connection_idle_for_the_bound_is_closed_and_its_peers_next_send_is_refused() {
        let (server, client) = connected_pair();
        let service = Arc::new(RecordingService {
            principals: Mutex::new(Vec::new()),
        });
        let dyn_service: Arc<dyn WorkspaceHelperService> = Arc::clone(&service) as Arc<_>;
        let idle = Duration::from_millis(100);
        let handle =
            std::thread::spawn(move || serve_connection(&server, dyn_service, None, None, idle));
        admitted(&client);
        let negotiated = exchange(
            &client,
            HelperOperation::Negotiate(ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "test".into(),
            }),
        );
        assert!(matches!(negotiated.result, HelperResult::Negotiated(_)));
        // The serving thread owns the helper's end and closes it as it
        // ends.
        assert_eq!(handle.join().unwrap().unwrap(), Ended::Idle);
        let refused = record::send(
            client.as_fd(),
            &request(HelperOperation::Negotiate(ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "test".into(),
            })),
        );
        assert!(
            matches!(
                &refused,
                Err(RecordError::Send(error)) if error.kind() == io::ErrorKind::BrokenPipe
            ),
            "{refused:?}"
        );
    }

    /// A peer that sends before it is admitted sent to a socket that was
    /// not held: its record carries no pidfd. The helper admits the
    /// connection, refuses that record, dispatches nothing from it and
    /// closes.
    #[test]
    fn a_record_sent_before_the_admission_is_refused_and_nothing_is_dispatched() {
        let (server, client) = default_pair();
        record::send(
            client.as_fd(),
            &request(HelperOperation::Inspect(InspectRequest {
                spec: WorkspaceStorageSpec::default_for_user(
                    sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
                ),
            })),
        )
        .unwrap();
        let service = Arc::new(RecordingService {
            principals: Mutex::new(Vec::new()),
        });
        let dyn_service: Arc<dyn WorkspaceHelperService> = Arc::clone(&service) as Arc<_>;
        let outcome = serve_connection(&server, dyn_service, None, None, IDLE_TIMEOUT);
        assert!(
            matches!(
                outcome,
                Err(ConnectionError::Record(RecordError::Control(_)))
            ),
            "{outcome:?}"
        );
        drop(server);
        admitted(&client);
        assert!(received(&client).is_empty(), "the helper closed");
        assert!(service.principals.lock().unwrap().is_empty());
    }

    /// The reply capacity takes no privilege, is what the granted send
    /// buffer admits, and is the kernel's own bound: a record of that size
    /// is carried whole, and one byte more is refused by the kernel.
    #[test]
    fn a_replys_bound_is_what_the_send_buffer_admits_without_privilege() {
        use sesame_platform_linux::v1::seqpacket::RECORD_OVERHEAD;

        let (server, client) = connected_pair();
        let capacity = reply_capacity(&server).unwrap();
        let granted = rustix::net::sockopt::socket_send_buffer_size(&server).unwrap();
        assert_eq!(capacity, (granted - RECORD_OVERHEAD).min(MAX_MESSAGE_SIZE));
        assert!(capacity >= MIN_REPLY_CAPACITY);

        record::send(server.as_fd(), &vec![7_u8; capacity]).unwrap();
        let mut buffer = vec![0_u8; MAX_MESSAGE_SIZE];
        let received =
            rustix::net::recv(&client, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
        assert_eq!(received.0, capacity);
        if capacity < MAX_MESSAGE_SIZE {
            assert!(record::send(server.as_fd(), &vec![7_u8; capacity + 1]).is_err());
        }
    }

    /// The helper states `listener-options` where it set an option its
    /// service manager left, and under a manager that predates the unit
    /// settings whatever the listener carries: a helper started again
    /// under systemd 255 finds the options its last run set. It states
    /// `descriptor-refusal` where the kernel has no option to refuse one,
    /// and nothing where a manager that states the options handed the
    /// listener over held.
    #[test]
    fn the_helper_states_what_its_listener_and_manager_show_is_not_in_effect() {
        use HelperProtection::{DescriptorRefusal, ListenerOptions};
        use sesame_platform_linux::v1::systemd::SOCKET_PEER_OPTIONS_VERSION as STATES;
        let held = |set: &[&'static str], unsupported: &[&'static str]| listener::HeldOptions {
            set: set.to_vec(),
            unsupported: unsupported.to_vec(),
        };
        assert!(unenforced_of(&held(&[], &[]), STATES).is_empty());
        assert_eq!(unenforced_of(&held(&[], &[]), 255), [ListenerOptions]);
        assert_eq!(
            unenforced_of(&held(&["SO_PASSPIDFD"], &[]), 255),
            [ListenerOptions]
        );
        assert_eq!(
            unenforced_of(&held(&["SO_PASSPIDFD"], &[]), STATES),
            [ListenerOptions]
        );
        assert_eq!(
            unenforced_of(&held(&[], &[listener::SO_PASSRIGHTS]), STATES),
            [DescriptorRefusal]
        );
        assert_eq!(
            unenforced_of(&held(&["SO_PASSPIDFD"], &[listener::SO_PASSRIGHTS]), 255),
            [ListenerOptions, DescriptorRefusal]
        );
    }

    #[test]
    fn connection_slots_are_bounded_and_released() {
        let listener = Arc::new(Listener::default());
        let slots: Vec<ConnectionSlot> = (0..MAX_CONNECTIONS)
            .map(|_| ConnectionSlot::acquire(&listener).unwrap())
            .collect();
        assert!(ConnectionSlot::acquire(&listener).is_none());
        drop(slots);
        assert_eq!(listener.serving.load(Ordering::Acquire), 0);
        assert!(ConnectionSlot::acquire(&listener).is_some());
    }

    /// An account is stated its own connections and what they came to,
    /// and nothing of another account's: another unprivileged user learns
    /// no account's use of the helper from a hello.
    #[test]
    fn an_account_is_stated_its_own_connections_and_no_other_accounts() {
        let listener = Listener::default();
        listener.count(1000, |account| {
            account.admitted += 3;
            account.serving += 1;
            account.idle_closed += 1;
            account.failed += 1;
        });
        assert_eq!(
            listener.measured(1000),
            ListenerMeasured {
                connections: 1,
                limit: MAX_CONNECTIONS,
                idle_bound_secs: IDLE_TIMEOUT.as_secs(),
                admitted: 3,
                idle_closed: 1,
                failed: 1,
            }
        );
        assert_eq!(
            listener.measured(1001),
            ListenerMeasured {
                connections: 0,
                limit: MAX_CONNECTIONS,
                idle_bound_secs: IDLE_TIMEOUT.as_secs(),
                admitted: 0,
                idle_closed: 0,
                failed: 0,
            }
        );
    }

    #[test]
    fn admission_maps_kernel_identity_exactly() {
        let (server, peer_guard) = connected_pair();
        let identity = credentials::capture(server.as_fd()).unwrap();
        drop(peer_guard);
        let client = admitted_client(&identity).unwrap();
        let expected = AuthenticatedClient::from_linux_admission(
            UserId::new(identity.effective_uid()),
            GroupId::new(identity.effective_gid()),
            identity
                .supplementary_groups()
                .iter()
                .copied()
                .map(GroupId::new)
                .collect(),
            PidfsProcessIdentity::from_pidfs_inode(identity.pidfs_inode()).unwrap(),
            identity.process(),
        );
        assert_eq!(client, expected);
        let PlatformPrincipal::Linux(principal) = client.platform() else {
            panic!("a Linux admission is a Linux principal");
        };
        assert_eq!(
            std::os::fd::AsRawFd::as_raw_fd(&principal.process_handle()),
            std::os::fd::AsRawFd::as_raw_fd(&identity.process_handle()),
            "the principal holds the admission's own descriptor"
        );
    }
}
