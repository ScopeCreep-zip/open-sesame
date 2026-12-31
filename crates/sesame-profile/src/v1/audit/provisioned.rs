//! What an installation is provisioned with for its audit log, held in the
//! user's configuration directory under custody: the installation trust
//! (`AuditFile::Installation`), the history's genesis (`AuditFile::Genesis`)
//! and the writer's signing seed (`AuditFile::Seed`). The writer reads them
//! to record and a verifier to verify; neither takes them from the log or
//! from whoever answers a request.
//!
//! `sesame init` makes the seed and signs the genesis and the empty
//! checkpoint with it ([`Provisioning::provision`]); it asks the storage helper to hold
//! them, under the audit enrollment right an administrator grants, the
//! history's owner being the account the helper admits the request as;
//! the helper makes its own custody key and never hands it out; `sesame
//! init` records the trust ([`Provisioning::record_trust`]) as the helper's retained
//! history shows it. A file already provisioned is never made again: a
//! second run continues from it, and a file that is another
//! installation's is an error.

use std::sync::Arc;

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};
use sesame_layout::v1::{AuditFile, Layout};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};
use sesame_types::v1::exact::driver::{Contract, Governance, Scope};
use sesame_types::v1::exact::{self, Decode, EncodeAsync, Payload};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, AuditLogId, AuditSigner, CustodyHolder, Error,
    InstallationUuid, PrivateCause, Result,
};
use zeroize::Zeroizing;

use super::attestation::AuditAuthority;

/// The binary schedules file operations under the same deadline as codec turns.
pub trait AuditIo: Clone {
    fn deadline(&self) -> impl Future<Output = ()>;

    fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> impl Future<Output = Result<T>>;
}

/// A native exchange requires an absolute instant in the transport's clock.
pub trait ExchangeClock: AuditIo {
    fn expires(&self) -> tokio::time::Instant;
}

/// A fixed operation can supply many steps without extending its grant.
pub trait Steps {
    type Io: AuditIo;
    fn step(&self) -> Self::Io;
}

impl<I: AuditIo> Steps for I {
    type Io = Self;
    fn step(&self) -> Self {
        self.clone()
    }
}

/// A replay policy cannot perform an operation until a step is pinned.
/// ```compile_fail,E0277
/// use sesame_profile::v1::audit::provisioned::{AuditIo, StepBudget};
/// fn perform(_: &impl AuditIo) {}
/// perform(&StepBudget(std::time::Duration::ZERO));
/// ```
#[derive(Clone, Copy)]
pub struct StepBudget(pub std::time::Duration);

impl Steps for StepBudget {
    type Io = RuntimeIo;
    fn step(&self) -> RuntimeIo {
        RuntimeIo::within(self.0)
    }
}

/// One absolute deadline for all codec turns of an audit operation.
#[derive(Clone, Copy)]
pub struct RuntimeIo {
    deadline: tokio::time::Instant,
}
impl RuntimeIo {
    /// Refuse a new step after the operation's absolute deadline.
    /// # Errors
    /// Returns the original stop class, including while holding a publication lock.
    pub fn check(&self) -> std::result::Result<(), sesame_types::v1::exact::driver::Stopped> {
        if tokio::time::Instant::now() >= self.expires() {
            Err(sesame_types::v1::exact::driver::Stopped::Deadline)
        } else {
            Ok(())
        }
    }

    /// Open the installation directory on the file executor.
    /// # Errors
    /// Rejects expired operations and unsafe or unavailable directories.
    pub async fn directory(&self, layout: &Layout) -> Result<Arc<TrustedDirectory>> {
        let layout = layout.clone();
        self.blocking(move || directory(&layout).map(Arc::new))
            .await
    }

    #[must_use]
    pub const fn until(deadline: tokio::time::Instant) -> Self {
        Self { deadline }
    }

    #[must_use]
    pub fn within(timeout: std::time::Duration) -> Self {
        let now = tokio::time::Instant::now();
        Self::until(now.checked_add(timeout).unwrap_or(now))
    }
}

impl ExchangeClock for RuntimeIo {
    fn expires(&self) -> tokio::time::Instant {
        self.deadline
    }
}

impl AuditIo for RuntimeIo {
    fn deadline(&self) -> impl Future<Output = ()> {
        sesame_storage_tokio::v1::deadline(self.expires())
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let io = *self;
        tokio::task::spawn_blocking(move || {
            io.check()
                .map_err(Error::audit_custody("audit file operation stopped"))?;
            work()
        })
        .await
        .map_err(Error::audit_custody("audit file worker interrupted"))?
    }
}

/// The same opened directory stays in custody across worker transfers.
pub struct Provisioning<'a, I> {
    pub owner: &'a Governance,
    pub directory: &'a Arc<TrustedDirectory>,
    pub io: I,
}

/// The installation's audit trust, as its custody's retained history
/// states it and `sesame init` records it: the log it vouches for, who
/// holds its checkpoints, and the custodian's public key, which is not the
/// writer's. The custodian recorded is the one the log is opened with:
/// one that is not reached is an error, never a reason to use another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct InstallationTrust {
    #[cbor(n = 0)]
    pub log_id: AuditLogId,
    #[cbor(n = 1)]
    pub installation_id: InstallationUuid,
    #[cbor(n = 2)]
    pub custodian: CustodyHolder,
    #[cbor(n = 3)]
    pub custody_authority: FixedBytes<32>,
}

impl Contract for InstallationTrust {
    const BYTES: usize = 4096;
}

impl Payload for InstallationTrust {
    type Storage = Vec<u8>;
}

impl InstallationTrust {
    /// Hold a custodian that answers under `authority` to the key this
    /// trust names.
    ///
    /// # Errors
    ///
    /// `authority` is another key.
    pub fn answered_under(&self, authority: [u8; 32]) -> Result<()> {
        if &authority == self.custody_authority.as_array() {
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

/// The account's own checkpoint journal of an earlier schema.
const SEALED_CHECKPOINTS: &str = match AuditFile::Checkpoints.sealed_name() {
    Some(name) => name,
    None => panic!("the checkpoint journal had another name"),
};

/// What this account's directory holds of an audit history kept in an
/// earlier schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlierHistory {
    /// None of its files.
    Absent,
    /// Its checkpoint journal, of this digest.
    Sealed([u8; 32]),
    /// Files of it and no checkpoint journal: the storage helper kept it.
    HeldElsewhere,
}

impl EarlierHistory {
    /// The one earlier history a new genesis names, `helper` being the
    /// digest of the journal the storage helper holds, where it holds one.
    ///
    /// # Errors
    ///
    /// The history's checkpoints are in neither custody, or in both: a new
    /// history would begin without naming what came before it, or naming
    /// half of it.
    pub fn resolve(self, helper: Option<[u8; 32]>) -> Result<Option<[u8; 32]>> {
        match (self, helper) {
            (Self::Absent, helper) => Ok(helper),
            (Self::Sealed(journal), None) | (Self::HeldElsewhere, Some(journal)) => {
                Ok(Some(journal))
            }
            (Self::HeldElsewhere, None) => Err(Error::Other(
                "an earlier audit history is here and its checkpoints are not: the storage \
                 helper that kept them is not installed or no longer holds them. Nothing is \
                 recorded over it; install the helper, or move the earlier files to an archive"
                    .into(),
            )),
            (Self::Sealed(_), Some(_)) => Err(Error::Other(
                "an earlier audit history has checkpoints both in this account and at the \
                 storage helper: its handover did not finish. Finish it with the earlier \
                 release's `sesame audit adopt-helper`"
                    .into(),
            )),
        }
    }
}

impl<I: AuditIo> Provisioning<'_, I> {
    /// What this directory holds of an earlier schema's history, its
    /// journal digested under `hash`.
    ///
    /// # Errors
    /// A file fails custody or its I/O, or the earlier release still
    /// records.
    pub async fn earlier(&self, hash: AuditHash) -> Result<EarlierHistory> {
        let journal =
            super::custody::sealed_journal(&self.io, self.directory, SEALED_CHECKPOINTS, hash)
                .await
                .map_err(|error| match error {
                    super::custody::DirectoryCustodyError::Custody(error) => error,
                    other => Error::audit_custody(
                        "the earlier audit history's checkpoints are not readable",
                    )(other),
                })?;
        if let Some(journal) = journal {
            return Ok(EarlierHistory::Sealed(journal));
        }
        let directory = Arc::clone(self.directory);
        self.io
            .blocking(move || {
                for name in AuditFile::ALL
                    .into_iter()
                    .filter_map(AuditFile::sealed_name)
                {
                    if directory.exists(name).map_err(Error::audit_custody(
                        "the earlier audit history's files are not readable",
                    ))? {
                        return Ok(EarlierHistory::HeldElsewhere);
                    }
                }
                Ok(EarlierHistory::Absent)
            })
            .await
    }

    /// Restore the writer without creating a missing signing key.
    ///
    /// # Errors
    /// The seed is absent, malformed, or unavailable under directory custody.
    pub async fn load_authority(&self) -> Result<AuditAuthority> {
        let directory = Arc::clone(self.directory);
        self.io
            .blocking(move || {
                seed(&directory)?
                    .map(AuditAuthority::from_seed)
                    .ok_or_else(|| {
                        Error::Other(
                            "the audit signing seed is not provisioned; run `sesame init`".into(),
                        )
                    })
            })
            .await
    }

    async fn snapshot(
        &self,
        file: AuditFile,
        limit: u64,
        detail: &'static str,
    ) -> Result<Option<Vec<u8>>> {
        let directory = Arc::clone(self.directory);
        self.io
            .blocking(move || {
                directory
                    .read_file(file.file_name(), limit)
                    .map_err(Error::audit_custody(detail))
            })
            .await
    }

    async fn read<T: Decode + Payload + Contract + Copy>(
        &self,
        scope: &Scope<'_, T>,
        file: AuditFile,
        detail: &'static str,
    ) -> Result<(Option<T>, Option<Vec<u8>>)> {
        let snapshot = self.snapshot(file, scope.file_bytes(), detail).await?;
        let Some(bytes) = &snapshot else {
            return Ok((None, None));
        };
        let value = scope
            .hold_async::<T>(bytes, self.io.deadline())
            .await
            .map_err(Error::audit_custody("audit file decoding stopped"))?
            .map_err(|class| Error::InvalidRecord {
                detail,
                cause: PrivateCause::new(class),
            })?;
        // These records are inline fields alone, so what is kept is the
        // copy of what the codec lent.
        Ok((Some(*value), snapshot))
    }

    /// # Errors
    /// Refuses unreadable, oversized or malformed genesis files.
    pub async fn load_genesis(&self) -> Result<Option<AuditGenesis>> {
        self.read(
            &self.owner.scope::<AuditGenesis>(),
            AuditFile::Genesis,
            "the audit genesis is not readable",
        )
        .await
        .map(|(value, _)| value)
    }

    async fn trust_snapshot(
        &self,
        scope: &Scope<'_, InstallationTrust>,
    ) -> Result<(Option<InstallationTrust>, Option<Vec<u8>>)> {
        self.read(
            scope,
            AuditFile::Installation,
            "the audit installation trust is not readable",
        )
        .await
    }

    /// # Errors
    /// Refuses unreadable, oversized or malformed trust files.
    pub async fn load_trust(&self) -> Result<Option<InstallationTrust>> {
        self.trust_snapshot(&self.owner.scope())
            .await
            .map(|(value, _)| value)
    }

    /// A provisioned file's whole contents: one record, with nothing before
    /// or after it.
    async fn encode<T>(&self, value: &T) -> Result<Vec<u8>>
    where
        T: Payload<Storage = Vec<u8>> + Contract + EncodeAsync,
    {
        exact::encode_bounded_async(&self.owner.scope::<T>(), value, self.io.deadline())
            .await
            .map_err(Error::audit_custody("audit file encoding stopped"))?
            .map_err(Error::audit_custody("an audit file does not encode"))
    }

    async fn publish(&self, file: AuditFile, bytes: Vec<u8>) -> Result<bool> {
        let directory = Arc::clone(self.directory);
        self.io
            .blocking(move || match create(&directory, file, &bytes) {
                Ok(()) => Ok(true),
                Err(CreateError::Exists) => Ok(false),
                Err(CreateError::Failed(error)) => Err(error),
            })
            .await
    }

    /// Provision this account's writer for `installation_id`, its history
    /// hashed under `hash`: the signing seed and the genesis, each made only
    /// when absent (a second run, or a racing one, continues from what is
    /// there), and the enrollment the helper's custody is asked to hold. The
    /// genesis names `sealed`, the earlier history this one follows
    /// ([`EarlierHistory::resolve`]).
    ///
    /// # Errors
    ///
    /// A file fails custody or is malformed, entropy is unavailable, or the
    /// published genesis is another installation's, another key's, under
    /// another algorithm, or names another earlier history than `sealed`.
    pub async fn provision(
        &self,
        hash: AuditHash,
        installation_id: InstallationUuid,
        sealed: Option<[u8; 32]>,
    ) -> Result<AuditEnrollment> {
        let directory = Arc::clone(self.directory);
        let authority = self
            .io
            .blocking(move || provisioned_seed(&directory).map(AuditAuthority::from_seed))
            .await?;
        let genesis = if let Some(genesis) = self.load_genesis().await? {
            genesis
        } else {
            let mut entropy = [0_u8; 16];
            getrandom::fill(&mut entropy).map_err(Error::audit_custody(
                "entropy for the audit history's identity is unavailable",
            ))?;
            let log = AuditLogId::from_random_bytes(entropy);
            let made = AuditGenesis::succeeding(hash, log, installation_id, sealed, &authority)?;
            if self
                .publish(AuditFile::Genesis, self.encode(&made).await?)
                .await?
            {
                made
            } else {
                self.load_genesis()
                    .await?
                    .ok_or_else(|| Error::Other("the audit genesis appeared and is gone".into()))?
            }
        };
        genesis.verify(genesis.log_id, installation_id, &authority.public_key())?;
        if genesis.hash != hash {
            return Err(Error::Other(format!(
                "the audit genesis is under {:?}; the configuration hashes under {hash:?}",
                genesis.hash
            )));
        }
        if genesis.sealed != sealed.map(FixedBytes::new) {
            return Err(Error::InvalidHistory(
                "the earlier audit history is not the one the audit genesis names: its \
                 checkpoint journal changed, or is gone, since the genesis was signed"
                    .into(),
            ));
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
    pub async fn record_trust(
        &self,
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
        if self
            .publish(AuditFile::Installation, self.encode(&trust).await?)
            .await?
        {
            Ok(())
        } else {
            Err(Error::Other(
                "an audit installation trust is already recorded; it is not replaced".into(),
            ))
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
    pub(super) async fn record_helper_custody(
        &self,
        held: InstallationTrust,
        writer_authority: [u8; 32],
        custody_authority: [u8; 32],
        retire: impl FnOnce(&TrustedDirectory) -> Result<()> + Send + 'static,
    ) -> Result<InstallationTrust> {
        if held.custodian != CustodyHolder::Account {
            return Err(Error::Other(
                "the audit trust does not record custody the account keeps".into(),
            ));
        }
        if custody_authority == writer_authority
            || &custody_authority == held.custody_authority.as_array()
        {
            return Err(Error::Other(
                "the helper's custody key is the writer's or the account custodian's".into(),
            ));
        }
        let trust = InstallationTrust {
            custodian: CustodyHolder::Helper,
            custody_authority: custody_authority.into(),
            ..held
        };
        let scope = self.owner.scope::<InstallationTrust>();
        let limit = scope.file_bytes();
        let (current, snapshot) = self.trust_snapshot(&scope).await?;
        if current != Some(held) {
            return Err(Error::Other("audit trust changed before handover".into()));
        }
        let bytes = self.encode(&trust).await?;
        let directory = Arc::clone(self.directory);
        self.io
            .blocking(move || {
                use sesame_platform_unix::v1::custody::ReconcileError;
                directory
                    .reconcile_file(AuditFile::Installation.file_name(), limit, |existing| {
                        if existing != snapshot.as_deref() {
                            return Err(Error::Other("audit trust changed during handover".into()));
                        }
                        Ok(Some(bytes))
                    })
                    .map_err(|error| match error {
                        ReconcileError::Decide(error) => error,
                        ReconcileError::Custody(error) => Error::audit_custody(
                            "the audit installation trust is not replaced",
                        )(error),
                    })?;
                retire(&directory)
            })
            .await?;
        Ok(trust)
    }
}

/// The signing seed, made from the operating system's entropy when
/// absent.
fn provisioned_seed(directory: &TrustedDirectory) -> Result<Zeroizing<[u8; 32]>> {
    if let Some(seed) = seed(directory)? {
        return Ok(seed);
    }
    let mut made = Zeroizing::new([0_u8; 32]);
    getrandom::fill(made.as_mut()).map_err(Error::audit_custody(
        "entropy for the audit signing seed is unavailable",
    ))?;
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
        Err(error) => Err(CreateError::Failed(Error::audit_custody(
            "the audit file is not created",
        )(error))),
    }
}

/// The user's configuration directory, held as the audit files' custody
/// states: this user's alone, `0700`, its files `0600`.
///
/// # Errors
///
/// The layout places no configuration directory, or the directory or one
/// above it fails custody.
pub fn directory(layout: &Layout) -> Result<TrustedDirectory> {
    let path = layout.config_dir().map_err(Error::audit_custody(
        "the configuration directory is not placed",
    ))?;
    TrustedDirectory::open(&path, CustodyPolicy::user_private()).map_err(Error::audit_custody(
        "the audit files' directory is not held",
    ))
}

/// The writer's signing seed, or `None` where none is recorded.
///
/// # Errors
///
/// The file fails custody or is not 32 bytes.
pub(super) fn seed(directory: &TrustedDirectory) -> Result<Option<Zeroizing<[u8; 32]>>> {
    super::custody::read_seed(directory, AuditFile::Seed.file_name()).map_err(Error::audit_custody(
        "the audit signing seed is not readable",
    ))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use sesame_types::v1::Diagnostic;
    use sesame_types::v1::exact::test_seams::finished as complete;
    use sesame_types::v1::exact::{DecodeError, EncodeError};
    use std::error::Error as _;
    use uuid::Uuid;

    fn installation() -> InstallationUuid {
        InstallationUuid::from_uuid(Uuid::new_v4())
    }

    fn log() -> AuditLogId {
        AuditLogId::new(Uuid::new_v4()).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn replay_renews_only_between_frames() {
        let duration = sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT;
        let replay = StepBudget(duration);
        let first = replay.step();
        let request = RuntimeIo::until(first.expires());
        tokio::time::advance(duration).await;
        assert!(first.step().check().is_err());
        assert!(request.step().check().is_err());
        assert_eq!(replay.step().expires(), first.expires() + duration);
        assert!(replay.step().check().is_ok());
    }

    #[tokio::test]
    async fn later_codec_turns_cannot_renew_the_file_deadline() {
        use sesame_types::v1::exact::driver::Stopped;
        let owner = Governance::start();
        let scope = owner.scope::<InstallationTrust>();
        let mut io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        assert_eq!(scope.run(io.deadline(), |_| 1).await, Ok(1));
        let caller = std::thread::current().id();
        let worker = io
            .blocking(|| Ok(std::thread::current().id()))
            .await
            .unwrap();
        assert_ne!(caller, worker);
        io.deadline = tokio::time::Instant::now();
        for _ in 0..2 {
            assert_eq!(
                scope.run(io.deadline(), |_| 2).await,
                Err(Stopped::Deadline)
            );
        }
        let error = io
            .blocking::<()>(|| panic!("expired work ran"))
            .await
            .unwrap_err();
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<PrivateCause>()
                .unwrap()
                .inspect::<Stopped>(),
            Some(&Stopped::Deadline)
        );
        assert_eq!(owner.active(), 0);
    }

    #[derive(Clone)]
    pub(in crate::v1::audit) struct Immediate {
        pub(in crate::v1::audit) expire: Option<std::rc::Rc<std::cell::Cell<usize>>>,
    }

    impl AuditIo for Immediate {
        fn deadline(&self) -> impl Future<Output = ()> {
            let expired = self.expire.as_ref().is_some_and(|remaining| {
                let turns = remaining.get();
                remaining.set(turns.saturating_sub(1));
                turns == 0
            });
            std::future::poll_fn(move |_| {
                if expired {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
        }

        fn blocking<T: Send + 'static>(
            &self,
            work: impl FnOnce() -> Result<T> + Send + 'static,
        ) -> impl Future<Output = Result<T>> {
            std::future::ready(work())
        }
    }

    #[test]
    fn stopped_provisioning_never_publishes_and_a_stale_handover_never_retires() {
        use sesame_types::v1::exact::driver::Stopped;
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let directory = Arc::new(root.held());
        let owner = Governance::start();
        let files = |turns: Option<usize>| Provisioning {
            owner: &owner,
            directory: &directory,
            io: Immediate {
                expire: turns.map(|n| std::rc::Rc::new(std::cell::Cell::new(n))),
            },
        };
        let id = installation();
        assert!(complete(files(None).load_authority()).is_err());
        assert!(!directory.exists(AuditFile::Seed.file_name()).unwrap());
        // The first codec call of a new history encodes its genesis.
        let error = complete(files(Some(0)).provision(AuditHash::Blake3, id, None)).unwrap_err();
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<PrivateCause>()
                .unwrap()
                .inspect::<Stopped>(),
            Some(&Stopped::Deadline)
        );
        assert_eq!(complete(files(None).load_genesis()).unwrap(), None);
        assert_eq!(owner.active(), 0);
        let active = files(None);
        let enrollment = complete(active.provision(AuditHash::Blake3, id, None)).unwrap();
        let writer = *enrollment.genesis.authority.as_array();
        assert_eq!(
            complete(active.load_authority()).unwrap().public_key(),
            writer
        );
        let held = InstallationTrust {
            log_id: enrollment.genesis.log_id,
            installation_id: id,
            custodian: CustodyHolder::Account,
            custody_authority: [1; 32].into(),
        };
        assert!(complete(files(Some(0)).record_trust(&enrollment, held)).is_err());
        assert_eq!(complete(active.load_trust()).unwrap(), None);
        complete(active.record_trust(&enrollment, held)).unwrap();
        assert!(complete(active.record_trust(&enrollment, held)).is_err());
        let stale = InstallationTrust {
            log_id: log(),
            ..held
        };
        for (attempt, expected) in [(files(None), stale), (files(Some(1)), held)] {
            assert!(
                complete(
                    attempt.record_helper_custody(expected, writer, [2; 32], |_| panic!(
                        "retired before publication"
                    ))
                )
                .is_err()
            );
            assert_eq!(complete(active.load_trust()).unwrap(), Some(held));
        }
        let adopted =
            complete(active.record_helper_custody(held, writer, [2; 32], |_| Ok(()))).unwrap();
        assert_eq!(adopted.custodian, CustodyHolder::Helper);
        assert_eq!(complete(active.load_trust()).unwrap(), Some(adopted));
    }

    /// An upgraded account: its new genesis names the journal it kept, a
    /// second run finds the same, and a journal that changed since, or is
    /// gone, stops it. The earlier files are left as they were.
    #[test]
    fn a_new_history_names_the_earlier_one_and_refuses_one_that_changed() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let directory = Arc::new(root.held());
        let owner = Governance::start();
        let files = Provisioning {
            owner: &owner,
            directory: &directory,
            io: Immediate { expire: None },
        };
        let hash = AuditHash::Blake3;
        let id = installation();
        let earlier = || complete(files.earlier(hash)).unwrap();
        assert_eq!(earlier(), EarlierHistory::Absent);
        // The records without their checkpoints: another custody kept them.
        directory.create_file("audit.jsonl", b"{}\n").unwrap();
        assert_eq!(earlier(), EarlierHistory::HeldElsewhere);
        directory
            .create_file(SEALED_CHECKPOINTS, b"{\"sequence\":0}\n")
            .unwrap();
        let mut digester = sesame_types::v1::Digester::new(hash);
        digester.update(b"{\"sequence\":0}\n");
        let journal = *digester.finish().as_bytes();
        assert_eq!(earlier(), EarlierHistory::Sealed(journal));

        let sealed = earlier().resolve(None).unwrap();
        let made = complete(files.provision(hash, id, sealed)).unwrap();
        assert_eq!(made.genesis.sealed, Some(journal.into()));
        assert_eq!(complete(files.provision(hash, id, sealed)).unwrap(), made);
        directory
            .replace_file(SEALED_CHECKPOINTS, b"{\"sequence\":1}\n")
            .unwrap();
        for changed in [earlier().resolve(None).unwrap(), None] {
            assert_ne!(changed, sealed);
            assert!(matches!(
                complete(files.provision(hash, id, changed)),
                Err(Error::InvalidHistory(_))
            ));
        }
        assert_eq!(
            directory.read_file("audit.jsonl", 64).unwrap().unwrap(),
            b"{}\n"
        );
    }

    /// Every case of the two custodies: one history is named, and one whose
    /// checkpoints are nowhere or in two places is an error.
    #[test]
    fn an_earlier_history_is_named_from_the_one_custody_that_holds_it() {
        use EarlierHistory::{Absent, HeldElsewhere, Sealed};
        let (account, helper) = ([1; 32], [2; 32]);
        assert_eq!(Absent.resolve(None).unwrap(), None);
        assert_eq!(Absent.resolve(Some(helper)).unwrap(), Some(helper));
        assert_eq!(Sealed(account).resolve(None).unwrap(), Some(account));
        assert_eq!(HeldElsewhere.resolve(Some(helper)).unwrap(), Some(helper));
        assert!(HeldElsewhere.resolve(None).is_err());
        assert!(Sealed(account).resolve(Some(helper)).is_err());
        assert!(Sealed(account).resolve(Some(account)).is_err());
    }

    #[test]
    fn trust_is_bounded_before_parsing_and_reopens_under_the_original_grant() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let directory = Arc::new(root.held());
        let owner = Governance::start();
        let files = Provisioning {
            owner: &owner,
            directory: &directory,
            io: Immediate { expire: None },
        };
        let scope = owner.scope::<InstallationTrust>();
        let original = InstallationTrust {
            log_id: AuditLogId::new(Uuid::from_u128(7)).unwrap(),
            installation_id: InstallationUuid::from_uuid(Uuid::from_u128(9)),
            custodian: CustodyHolder::Account,
            custody_authority: [7; 32].into(),
        };
        let uuid = |last: u8| [&[0x50][..], &[0; 15], &[last]].concat();
        // {0: log, 1: installation, 2: 1 (the account), 3: authority}
        let bytes = [
            &[0xa4, 0x00][..],
            &uuid(7),
            &[0x01],
            &uuid(9),
            &[0x02, 0x01, 0x03, 0x58, 0x20],
            &[7; 32],
        ]
        .concat();
        assert_eq!(complete(files.encode(&original)).unwrap(), bytes);
        let name = AuditFile::Installation.file_name();
        directory.create_file(name, &bytes).unwrap();
        // A file longer than the grant is refused by custody, unread.
        assert!(matches!(
            complete(files.trust_snapshot(&scope.within_transport(bytes.len() - 1))),
            Err(Error::AuditCustody { .. })
        ));
        assert_eq!(complete(files.load_trust()).unwrap(), Some(original));
        let refused = |contents: &[u8]| {
            directory.replace_file(name, contents).unwrap();
            let Err(Error::InvalidRecord { cause, .. }) = complete(files.load_trust()) else {
                panic!("an invalid trust was read");
            };
            *cause.inspect::<DecodeError>().unwrap()
        };
        // A byte after the record, a record cut short, a fifth field, the nil
        // history, a custodian of no kind and an authority of 31 bytes.
        assert_eq!(
            refused(&[&bytes[..], &[0x00]].concat()),
            DecodeError::Trailing
        );
        assert_eq!(refused(&bytes[..bytes.len() - 1]), DecodeError::Malformed);
        let mut extended = bytes.clone();
        extended[0] = 0xa5;
        extended.extend_from_slice(&[0x04, 0x00]);
        assert_eq!(refused(&extended), DecodeError::Malformed);
        let mut nil = bytes.clone();
        assert_eq!(nil[18], 0x07);
        nil[18] = 0x00;
        assert_eq!(refused(&nil), DecodeError::Malformed);
        let mut unknown = bytes.clone();
        assert_eq!(unknown[37..39], [0x02, 0x01]);
        unknown[38] = 0x02;
        assert_eq!(refused(&unknown), DecodeError::Malformed);
        let short = [&bytes[..39], &[0x03, 0x58, 0x1f], &[7; 31]].concat();
        assert_eq!(refused(&short), DecodeError::Malformed);
        directory.replace_file(name, &bytes).unwrap();
        assert_eq!(complete(files.load_trust()).unwrap(), Some(original));
    }

    #[test]
    fn provisioning_failures_keep_typed_private_causes() {
        #[derive(CBORBoundedEncodable)]
        struct Oversized(String);
        impl Contract for Oversized {
            const BYTES: usize = 4096;
        }
        impl Payload for Oversized {
            type Storage = Vec<u8>;
        }

        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let directory = Arc::new(root.held());
        directory
            .create_file(AuditFile::Seed.file_name(), b"private")
            .unwrap();
        let failed = seed(&directory).unwrap_err();
        let files = Provisioning {
            owner: &Governance::start(),
            directory: &directory,
            io: Immediate { expire: None },
        };
        let oversized = complete(files.encode(&Oversized("private".repeat(1024)))).unwrap_err();
        for error in [&failed, &oversized] {
            assert!(matches!(error, Error::AuditCustody { .. }));
            assert!(error.source().unwrap().is::<PrivateCause>());
            assert_eq!(Diagnostic(error).to_string(), error.to_string());
            assert!(!format!("{error:?} {error}").contains("private"));
        }
        assert!(
            failed
                .source()
                .unwrap()
                .downcast_ref::<PrivateCause>()
                .unwrap()
                .inspect::<super::super::custody::DirectoryCustodyError>()
                .is_some()
        );
        assert!(matches!(
            oversized
                .source()
                .unwrap()
                .downcast_ref::<PrivateCause>()
                .unwrap()
                .inspect::<EncodeError>(),
            Some(EncodeError::TooLarge)
        ));
    }
}
