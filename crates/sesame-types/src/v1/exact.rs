//! Complete values. The enclosing protocol selects the type and frame.
//!
//! The one module that names the binary codec's operations: governed,
//! deterministic CBOR. Every call is made within a [`driver::Scope`], accounted
//! to the binary's group and held to its contract's ceiling.

mod bytes;
pub mod driver;
pub mod duration;
pub mod identifier;

pub use bytes::{
    AnyPath, IdentifierBytes, InvalidLength, NativePath, path_symbols, path_symbols_from,
};
/// An integer from 1 on: zero is refused by its one constructor and on the wire.
pub type Positive = dcbor::deranged::RangedU64<1, { u64::MAX }>;

use super::GuardedRecord;
use super::log_frame::Frame;
use dcbor::bounded::decode::{self, DecodeError as Refusal, project};
use dcbor::bounded::encoding::{Schema, TransferableSchema};
use dcbor::bounded::governance::{
    Decodable, DetachedDecoded, GovernedPermit, Inspected, OperationBudget, Plan,
};
use dcbor::bounded::{BoundedError, Ceilings, LimitRefusal, ResourceBound};
use std::future::Future;
use std::pin::pin;

mod private {
    pub trait Sealed {}
    impl Sealed for Vec<u8> {}
    impl Sealed for super::GuardedRecord {}
}

/// The only two storage policies for a complete, classified payload.
///
/// ```compile_fail,E0277
/// struct Unreviewed;
/// impl sesame_types::v1::exact::Storage for Unreviewed {}
/// ```
pub trait Storage: private::Sealed {}
impl Storage for Vec<u8> {}
impl Storage for GuardedRecord {}

/// A payload's defining crate selects its storage. A transport cannot
/// reclassify a foreign payload to get access to ordinary buffers.
/// Classification is independent of whether the domain value itself has
/// a codec binding or projects a separate durable representation.
pub trait Payload {
    type Storage: Storage;
}

/// Representation capability only. Every output path separately checks custody.
pub trait Encode: Schema {}
impl<T: Schema + ?Sized> Encode for T {}

/// [`Encode`] for a task: every part of the value is lent across threads with
/// the call that encodes it.
pub trait EncodeAsync: TransferableSchema {}
impl<T: TransferableSchema> EncodeAsync for T {}

/// A representation this process may construct or inspect. A constructed value
/// is lent by its owner and never leaves it: what outlives the call is
/// acquired from the borrow.
pub trait Decode: Decodable + project::Project {}
impl<T: Decodable + project::Project> Decode for T {}

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    #[error("invalid encoded value")]
    Codec(#[source] super::PrivateCause),
    #[error("encoded payload allocation failed")]
    Allocation(#[from] std::collections::TryReserveError),
    #[error("codec storage unavailable")]
    Unavailable,
    #[error("encoded payload exceeds its frame limit")]
    TooLarge,
}

impl EncodeError {
    #[must_use]
    pub const fn codec_class(&self) -> DecodeError {
        match self {
            Self::Allocation(_) | Self::Unavailable | Self::TooLarge => DecodeError::LocalResource,
            Self::Codec(_) => DecodeError::Malformed,
        }
    }
}

impl From<BoundedError<LimitRefusal>> for EncodeError {
    fn from(error: BoundedError<LimitRefusal>) -> Self {
        match error {
            BoundedError::Refused(_) | BoundedError::Allocation { .. } => Self::Unavailable,
            BoundedError::Overflow => Self::TooLarge,
            // The value is outside the profile, or the plan's own caller is.
            BoundedError::OutOfRange
            | BoundedError::DuplicateKey
            | BoundedError::DepthLimit
            | BoundedError::OutputSize { .. }
            | BoundedError::PlanMismatch => Self::Codec(super::PrivateCause::new(error)),
        }
    }
}

/// Encode `value` once and lend its plan to `place`, which reserves the
/// destination and writes it. The plan's length is exact and its bytes cannot
/// change, and it erases them when it is released.
///
/// The value is this process's own, already in its memory, so its encoding
/// needs no work ceiling: its length is held to the contract before anything
/// is reserved for it.
fn planned<T: Encode + ?Sized, R>(
    scope: &driver::Scope<'_, impl driver::Contract>,
    value: &T,
    place: impl FnOnce(Plan<'_>) -> Result<R, EncodeError>,
) -> Result<R, EncodeError> {
    let mut serialization = scope.serialization(Ceilings::UNLIMITED);
    let plan = serialization.prepare(value)?;
    if plan.len() > scope.bytes() {
        return Err(EncodeError::TooLarge);
    }
    place(plan)
}

/// Measure a value before reserving its frame.
///
/// # Errors
/// Refuses a value longer than the contract or outside the codec's profile.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::exact::{driver::Scope, encoded_len};
/// fn unclassified(scope: &Scope<'_, u32>) { let _ = encoded_len(scope, &42_u32); }
/// ```
pub fn encoded_len<T: Payload + Encode + driver::Contract>(
    scope: &driver::Scope<'_, T>,
    value: &T,
) -> Result<usize, EncodeError> {
    planned(scope, value, |plan| Ok(plan.len()))
}

/// Write one value into caller-owned storage and return only its used prefix.
/// On error the caller must discard the entire destination.
///
/// # Errors
/// The value cannot be encoded or the destination is too short.
pub fn encode_into<'a, T: Payload<Storage = Vec<u8>> + Encode + driver::Contract>(
    scope: &driver::Scope<'_, T>,
    value: &T,
    destination: &'a mut [u8],
) -> Result<&'a [u8], EncodeError> {
    let used = planned(scope, value, |plan| {
        let used = plan.len();
        plan.write(destination.get_mut(..used).ok_or(EncodeError::TooLarge)?)?;
        Ok(used)
    })?;
    Ok(&destination[..used])
}

/// Encode a public value into one allocation of its exact length.
/// Mixed message enums require a checked projection at the application boundary.
///
/// # Errors
/// Allocation or encoding failed.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{SecretsRequest, exact};
/// fn wrong(scope: &exact::driver::Scope<'_, impl exact::driver::Carries<SecretsRequest>>) {
///     let _ = exact::encode_bounded(scope, &SecretsRequest::SecretsState);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{Reply, exact};
/// fn wrong(scope: &exact::driver::Scope<'_, impl exact::driver::Carries<Reply>>, reply: &Reply) {
///     let _ = exact::encode_bounded(scope, reply);
/// }
/// ```
pub fn encode_bounded<T: Payload<Storage = Vec<u8>> + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
) -> Result<Vec<u8>, EncodeError> {
    planned(scope, value, plain)
}

/// The plan's bytes in one allocation of their exact length.
fn plain(plan: Plan<'_>) -> Result<Vec<u8>, EncodeError> {
    let mut bytes = zeroed(plan.len())?;
    plan.write(&mut bytes)?;
    Ok(bytes)
}

/// One allocation of `len` zeros, for a public encoding to be written over.
fn zeroed(len: usize) -> Result<Vec<u8>, std::collections::TryReserveError> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

/// Encode a public record as one stored record of a chained log: the frame is
/// reserved once at the plan's exact length and the payload is written in
/// place, so what is linked, persisted and receipted is one set of bytes.
///
/// # Errors
/// The value is longer than its contract or outside the codec's profile, or
/// the frame's reservation was refused.
pub fn encode_frame<T: Payload<Storage = Vec<u8>> + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
) -> Result<Frame, EncodeError> {
    planned(scope, value, |plan| {
        Frame::fill(plan.len(), scope.file_bytes(), |payload| {
            Ok(plan.write(payload)?)
        })
    })
}

/// A payload no log admits is longer than its contract, or empty.
impl From<super::log_frame::Invalid> for EncodeError {
    fn from(_: super::log_frame::Invalid) -> Self {
        Self::TooLarge
    }
}

/// Encode one complete guarded message within its transport ceiling.
///
/// # Errors
/// Frame admission, allocation or encoding failed.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::exact::{self, driver::{Scope, Carries}};
/// fn wrong(scope: &Scope<'_, impl Carries<u32>>) {
///     let _ = exact::encode_guarded_bounded(scope, &42_u32);
/// }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_types::v1::{AuditGenesis, exact};
/// fn wrong(value: &AuditGenesis) {
///     let owner = exact::driver::Governance::start();
///     let _ = exact::encode_guarded_bounded(&owner.scope::<AuditGenesis>(), value);
/// }
/// ```
pub fn encode_guarded_bounded<T: Payload<Storage = GuardedRecord> + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
) -> Result<GuardedRecord, EncodeError> {
    planned(scope, value, |plan| guarded(plan, &[]))
}

/// A message whose variants differ in custody. Its defining crate decides which
/// of them hold a secret; an envelope is what it encloses.
pub trait Classified {
    /// Whether this message's encoding needs storage that is erased.
    fn is_sensitive(&self) -> bool;
}

impl<T: Classified + ?Sized> Classified for &T {
    fn is_sensitive(&self) -> bool {
        T::is_sensitive(self)
    }
}

/// A message's encoding in the storage its variant needs, held until the
/// transport has taken it.
#[derive(Debug)]
pub enum Encoded {
    Plain(Vec<u8>),
    Guarded(GuardedRecord),
}

impl Encoded {
    /// The destination of `len` bytes, erased on release when `sensitive`.
    fn reserve(sensitive: bool, len: usize) -> Result<Self, std::collections::TryReserveError> {
        if sensitive {
            GuardedRecord::zeroed(len).map(Self::Guarded)
        } else {
            zeroed(len).map(Self::Plain)
        }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Plain(bytes) => bytes,
            Self::Guarded(record) => record.bytes_mut(),
        }
    }
}

impl AsRef<[u8]> for Encoded {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Plain(bytes) => bytes,
            Self::Guarded(record) => record.as_ref(),
        }
    }
}

/// Encode a message of mixed custody within its transport ceiling. Its own
/// classification selects the storage, never the caller.
///
/// # Errors
/// Frame admission, allocation or encoding failed.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::exact::{self, driver::{Carries, Scope}};
/// fn unclassified(scope: &Scope<'_, impl Carries<u32>>) {
///     let _ = exact::encode_classified(scope, &42_u32);
/// }
/// ```
pub fn encode_classified<T: Classified + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
) -> Result<Encoded, EncodeError> {
    planned(scope, value, |plan| {
        let mut encoded = Encoded::reserve(value.is_sensitive(), plan.len())?;
        plan.write(encoded.bytes_mut())?;
        Ok(encoded)
    })
}

/// [`planned`] for a task: the encoding is stepped, yielding between slices,
/// and never waits on another operation while it holds a worker. `reserve`
/// makes the destination of the plan's length and `body` lends the part of it
/// the plan fills.
///
/// A codec handle holds its working state inline, kilobytes of it. Each
/// stepped call boxes that state once, so the task awaiting it stays small
/// however many of them its branches name.
async fn stepped<T: TransferableSchema, D>(
    scope: &driver::Scope<'_, impl driver::Contract>,
    value: &T,
    deadline: impl Future<Output = ()>,
    reserve: impl FnOnce(usize) -> Result<D, EncodeError>,
    body: impl FnOnce(&mut D) -> &mut [u8],
) -> Result<Result<D, EncodeError>, driver::Stopped> {
    Box::pin(async move {
        let mut deadline = pin!(deadline);
        let mut serialization = scope.serialization(Ceilings::UNLIMITED);
        let mut preparing = serialization.start_prepare(value);
        let prepared = scope.resumed(move || preparing.resume(), deadline.as_mut());
        let plan = match prepared.await? {
            Ok(plan) => plan,
            Err(error) => return Ok(Err(error.into())),
        };
        if plan.len() > scope.bytes() {
            return Ok(Err(EncodeError::TooLarge));
        }
        let mut destination = match reserve(plan.len()) {
            Ok(destination) => destination,
            Err(error) => return Ok(Err(error)),
        };
        let mut writing = plan.start_write(body(&mut destination));
        let written = scope.resumed(move || writing.resume(), deadline).await?;
        Ok(written.map(|()| destination).map_err(EncodeError::from))
    })
    .await
}

/// [`encode_classified`] for a task.
///
/// # Errors
/// `Stopped` when `deadline` completes first; then as [`encode_classified`].
/// Whatever was encoded is erased and released on every one of them, and when
/// the future is dropped.
pub async fn encode_classified_async<T: Classified + TransferableSchema>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
    deadline: impl Future<Output = ()>,
) -> Result<Result<Encoded, EncodeError>, driver::Stopped> {
    let reserve = |len| Ok(Encoded::reserve(value.is_sensitive(), len)?);
    stepped(scope, value, deadline, reserve, Encoded::bytes_mut).await
}

/// [`encode_bounded`] for a task.
///
/// # Errors
/// `Stopped` when `deadline` completes first; then as [`encode_bounded`].
pub async fn encode_bounded_async<T: Payload<Storage = Vec<u8>> + TransferableSchema>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
    deadline: impl Future<Output = ()>,
) -> Result<Result<Vec<u8>, EncodeError>, driver::Stopped> {
    let reserve = |len| Ok(zeroed(len)?);
    stepped(scope, value, deadline, reserve, Vec::as_mut_slice).await
}

/// [`encode_frame`] for a task.
///
/// # Errors
/// `Stopped` when `deadline` completes first; then as [`encode_frame`].
pub async fn encode_frame_async<T: Payload<Storage = Vec<u8>> + TransferableSchema>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
    deadline: impl Future<Output = ()>,
) -> Result<Result<Frame, EncodeError>, driver::Stopped> {
    let reserve = |len| Frame::zeroed(len, scope.file_bytes());
    stepped(scope, value, deadline, reserve, Frame::payload_mut).await
}

/// [`encode_guarded_bounded`] for a task.
///
/// # Errors
/// `Stopped` when `deadline` completes first; then as
/// [`encode_guarded_bounded`].
pub async fn encode_guarded_async<T: Payload<Storage = GuardedRecord> + TransferableSchema>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
    deadline: impl Future<Output = ()>,
) -> Result<Result<GuardedRecord, EncodeError>, driver::Stopped> {
    let reserve = |len| Ok(GuardedRecord::zeroed(len)?);
    stepped(scope, value, deadline, reserve, GuardedRecord::bytes_mut).await
}

/// [`encode_framed`] for a task.
///
/// # Errors
/// `Stopped` when `deadline` completes first; then as [`encode_framed`].
pub async fn encode_framed_async<
    T: Payload<Storage = GuardedRecord> + TransferableSchema + driver::Contract,
    const N: usize,
>(
    scope: &driver::Scope<'_, T>,
    value: &T,
    header: impl FnOnce(usize) -> Result<[u8; N], EncodeError>,
    deadline: impl Future<Output = ()>,
) -> Result<Result<GuardedRecord, EncodeError>, driver::Stopped> {
    let reserve = |len: usize| {
        let header = header(len)?;
        let total = N.checked_add(len).ok_or(EncodeError::TooLarge)?;
        let mut record = GuardedRecord::zeroed(total)?;
        record.bytes_mut()[..N].copy_from_slice(&header);
        Ok(record)
    };
    stepped(scope, value, deadline, reserve, |record| {
        &mut record.bytes_mut()[N..]
    })
    .await
}

/// A contract whose owner commits to values of `T` under it: what a digest
/// of a plan, of evidence or of an ordering is taken over. The contract's
/// ceiling bounds the transcript, apart from any frame that later carries
/// the value.
pub trait Commits<T: ?Sized>: driver::Contract {}

/// The BLAKE3 digest of `value`'s one encoding: deterministic, so equal
/// values have equal digests and nothing else does. The encoding is written
/// once into storage that is erased when the digest is taken, whatever the
/// value's classification.
///
/// # Errors
/// The value is longer than its contract or outside the codec's profile, or
/// the transcript's storage was refused. Nothing is committed to.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::exact::{self, driver::Scope};
/// fn uncommitted(scope: &Scope<'_, sesame_types::v1::AuditGenesis>) {
///     let _ = exact::commitment(scope, &42_u32);
/// }
/// ```
pub fn commitment<T: Encode + ?Sized>(
    scope: &driver::Scope<'_, impl Commits<T>>,
    value: &T,
) -> Result<[u8; 32], EncodeError> {
    let transcript = planned(scope, value, |plan| guarded(plan, &[]))?;
    Ok(*blake3::hash(transcript.as_ref()).as_bytes())
}

/// Frame a guarded payload without publishing a writable payload slice.
/// The header is computed only after the body fits its contract.
///
/// # Errors
/// Refuses an invalid header, excessive length or allocation failure.
pub fn encode_framed<
    T: Payload<Storage = GuardedRecord> + Encode + driver::Contract,
    const N: usize,
>(
    scope: &driver::Scope<'_, T>,
    value: &T,
    header: impl FnOnce(usize) -> Result<[u8; N], EncodeError>,
) -> Result<GuardedRecord, EncodeError> {
    planned(scope, value, |plan| {
        let header = header(plan.len())?;
        guarded(plan, &header)
    })
}

/// `header`, then the plan's bytes, in one record that owns the destination
/// before either is written.
fn guarded(plan: Plan<'_>, header: &[u8]) -> Result<GuardedRecord, EncodeError> {
    let total = header
        .len()
        .checked_add(plan.len())
        .ok_or(EncodeError::TooLarge)?;
    GuardedRecord::fill_exact(total, |bytes| {
        let (start, body) = bytes.split_at_mut(header.len());
        start.copy_from_slice(header);
        Ok(plan.write(body)?)
    })
}

/// Format-independent refusal. Only the contract owner knows whether a
/// syntactically valid value selects an unsupported schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("invalid encoded value")]
    Malformed,
    #[error("trailing bytes")]
    Trailing,
    #[error("unsupported schema")]
    Unsupported,
    #[error("nesting limit exceeded")]
    DepthLimit,
    #[error("local resources unavailable")]
    LocalResource,
}

/// The codec's own error names what the peer sent, a code point among it, so
/// only its class crosses.
impl From<Refusal<LimitRefusal>> for DecodeError {
    fn from(refusal: Refusal<LimitRefusal>) -> Self {
        match refusal {
            // Storage, a deadline or a cancellation: never the peer's fault.
            Refusal::Resource(_) => Self::LocalResource,
            Refusal::Invalid(dcbor::Error::UnusedData(_)) => Self::Trailing,
            Refusal::Invalid(dcbor::Error::DepthLimit) | Refusal::DepthLimit { .. } => {
                Self::DepthLimit
            }
            Refusal::Invalid(_) | Refusal::UnprovenText => Self::Malformed,
        }
    }
}

/// The most a sound input of a contract's length can cost, by the codec's own
/// bound: the contract declares one number, its bytes.
fn admitting(bound: ResourceBound) -> Ceilings {
    Ceilings {
        work: bound.work(),
        requested: bound.allocated,
        live: bound.peak,
    }
}

type Bound = Result<ResourceBound, BoundedError<LimitRefusal>>;

fn unbounded(error: BoundedError<LimitRefusal>) -> DecodeError {
    Refusal::from(error).into()
}

/// The ceilings of constructing a `P` from `len` bytes.
fn construction<P: Decode>(len: u64) -> Bound {
    decode::decode_borrowed_bound::<P, OperationBudget, _>(len)
}

/// The ceilings of parsing `len` bytes and checking them against `P`'s rule.
fn inspection<P: Decode>(len: u64) -> Bound {
    let wire = <P as decode::construction::in_place::InPlace<OperationBudget>>::WIRE;
    decode::decode_bound_with::<OperationBudget, _>(len, wire)?
        .checked_then(project::check_bound::<GovernedPermit, (), _>(
            len,
            wire.max_depth,
        )?)
        .ok_or(BoundedError::Overflow)
}

impl<T: driver::Contract> driver::Scope<'_, T> {
    /// Check a complete payload as a `P` without constructing it. The result
    /// lends `P`'s view, its text and bytes in `bytes`, and is itself encoded
    /// as those same bytes, so what was checked is what is forwarded.
    ///
    /// # Errors
    /// Oversized, invalid, truncated or suffixed input, or local exhaustion.
    pub fn inspect<'input, P: Decode>(
        &self,
        bytes: &'input [u8],
    ) -> Result<Inspected<'input, P>, DecodeError>
    where
        T: driver::Carries<P>,
    {
        let (bytes, ceilings) = self.bounded(bytes, inspection::<P>)?;
        Ok(self.serialization(ceilings).inspect(bytes)?)
    }

    /// [`Self::inspect`] for a task: stepped, yielding between slices.
    ///
    /// # Errors
    /// `Stopped` when `deadline` completes first; then as [`Self::inspect`].
    pub async fn inspect_async<'input, P: Decode>(
        &self,
        bytes: &'input [u8],
        deadline: impl Future<Output = ()>,
    ) -> Result<Result<Inspected<'input, P>, DecodeError>, driver::Stopped>
    where
        T: driver::Carries<P>,
    {
        let (bytes, ceilings) = match self.bounded(bytes, inspection::<P>) {
            Ok(bounded) => bounded,
            Err(error) => return Ok(Err(error)),
        };
        Box::pin(async move {
            let mut serialization = self.serialization(ceilings);
            let mut inspecting = serialization.start_inspect::<P>(bytes);
            let inspected = self.resumed(move || inspecting.resume(), deadline).await?;
            Ok(inspected.map_err(DecodeError::from))
        })
        .await
    }

    /// `bytes` within this contract, and what `bound` lets an input of the
    /// contract's length cost.
    fn bounded<'input>(
        &self,
        bytes: &'input [u8],
        bound: impl FnOnce(u64) -> Bound,
    ) -> Result<(&'input [u8], Ceilings), DecodeError> {
        let bytes = self.admit(bytes).ok_or(DecodeError::Malformed)?;
        let bound = bound(self.file_bytes()).map_err(unbounded)?;
        Ok((bytes, admitting(bound)))
    }

    /// Construct a complete payload and lend it. The callback can retain
    /// independent fields but cannot take the decoded value from its owner.
    ///
    /// # Errors
    /// Oversized, invalid, truncated or suffixed input, or local exhaustion,
    /// a protected field's storage included.
    pub fn decode<P: Decode, R>(
        &self,
        bytes: &[u8],
        consume: impl FnOnce(&P) -> R,
    ) -> Result<R, DecodeError>
    where
        T: driver::Carries<P>,
    {
        let (bytes, ceilings) = self.bounded(bytes, construction::<P>)?;
        let mut serialization = self.serialization(ceilings);
        let decoded = serialization.decode_borrowed::<P>(bytes)?;
        Ok(consume(decoded.value()))
    }

    /// Construct a complete payload and keep it with its accounting owner:
    /// what a holder lends for as long as it lives, after the frame it came
    /// from is released. The codec copies each field from the frame into the
    /// storage that field declares and keeps no copy of the frame, so a
    /// secret is held in protected memory alone.
    ///
    /// # Errors
    /// As for [`Self::decode`].
    pub fn hold<P: Decode>(&self, bytes: &[u8]) -> Result<Held<P>, DecodeError>
    where
        T: driver::Carries<P>,
    {
        let (bytes, ceilings) = self.bounded(bytes, construction::<P>)?;
        let mut serialization = self.serialization(ceilings);
        Ok(Held(serialization.decode_detached::<P>(bytes)?))
    }

    /// [`Self::hold`] for a task: stepped, yielding between slices.
    ///
    /// # Errors
    /// `Stopped` when `deadline` completes first; then as [`Self::hold`].
    /// Whatever was constructed is erased and released on every one of them,
    /// and when the future is dropped.
    pub async fn hold_async<P: Decode>(
        &self,
        bytes: &[u8],
        deadline: impl Future<Output = ()>,
    ) -> Result<Result<Held<P>, DecodeError>, driver::Stopped>
    where
        T: driver::Carries<P>,
    {
        let (bytes, ceilings) = match self.bounded(bytes, construction::<P>) {
            Ok(bounded) => bounded,
            Err(error) => return Ok(Err(error)),
        };
        Box::pin(async move {
            let mut serialization = self.serialization(ceilings);
            let mut decoding = serialization.start_decode_detached::<P>(bytes);
            let decoded = self.resumed(move || decoding.resume(), deadline).await?;
            Ok(decoded.map(Held).map_err(DecodeError::from))
        })
        .await
    }
}

/// A constructed value `W` and the owner it is accounted to. It lends the
/// value, or the part `P` of it a holder was narrowed to, and never gives
/// either up: dropping the holder reclaims every field of the whole value,
/// erasing what the codec copied.
///
/// ```compile_fail,E0599
/// fn taken(held: sesame_types::v1::exact::Held<u64>) -> u64 { held.into_inner() }
/// ```
pub struct Held<W: Decode, P: ?Sized = W>(DetachedDecoded<W, P>);

impl<W: Decode, P: ?Sized> Held<W, P> {
    /// Lend only the part `choose` returns: a reply's response without its
    /// envelope. The whole value stays held and is released with the holder.
    ///
    /// # Errors
    /// The holder unchanged, where `choose` returns `None`: its caller reads
    /// from it why the part is absent.
    ///
    /// A part is one the value owns:
    ///
    /// ```compile_fail
    /// use sesame_types::v1::exact::Held;
    /// fn swap(held: Held<u64>, other: &u64) -> Held<u64> {
    ///     held.narrow(|_| Some(other)).unwrap()
    /// }
    /// ```
    pub fn narrow<Q: ?Sized>(
        self,
        choose: impl FnOnce(&P) -> Option<&Q>,
    ) -> Result<Held<W, Q>, Self> {
        self.0.try_map(choose).map(Held).map_err(Held)
    }
}

impl<W: Decode, P: ?Sized> std::ops::Deref for Held<W, P> {
    type Target = P;

    fn deref(&self) -> &P {
        self.0.value()
    }
}

impl<W: Decode, P: ?Sized + std::fmt::Debug> std::fmt::Debug for Held<W, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(any(test, feature = "test-seams"))]
pub mod test_seams;

#[cfg(test)]
mod tests {
    use super::test_seams::{finished, polled};
    use super::*;
    use crate::v1::{GuardedText, SensitiveBytes};
    use dcbor::ByteString;

    impl Payload for ByteString {
        type Storage = Vec<u8>;
    }

    impl driver::Contract for ByteString {
        const BYTES: usize = 2;
    }

    impl driver::Contract for GuardedText {
        const BYTES: usize = 2;
    }

    struct Envelope;
    impl driver::Contract for Envelope {
        const BYTES: usize = 64;
    }
    impl driver::Carries<ByteString> for Envelope {}
    impl driver::Carries<GuardedText> for Envelope {}
    impl driver::Carries<SensitiveBytes> for Envelope {}
    impl driver::Carries<Vec<u64>> for Envelope {}
    impl driver::Carries<String> for Envelope {}
    impl Commits<[u64]> for Envelope {}
    impl Commits<GuardedText> for Envelope {}

    fn bytes(content: &[u8]) -> ByteString {
        ByteString::new(content)
    }

    #[test]
    fn public_encoding_obeys_the_inclusive_limit() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        let value = bytes(b"ab");
        let encoded = encode_bounded(&scope.within_transport(3), &value).unwrap();
        assert_eq!(encoded, b"\x42ab");
        for limit in 0..3 {
            let error = encode_bounded(&scope.within_transport(limit), &value).unwrap_err();
            assert!(matches!(error, EncodeError::TooLarge));
            assert_eq!(error.codec_class(), DecodeError::LocalResource);
        }
    }

    #[test]
    fn encoding_writes_only_the_used_prefix_of_a_caller_s_storage() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<ByteString>();
        assert_eq!(encoded_len(&scope, &bytes(b"a")).unwrap(), 2);
        let mut destination = [0xff; 3];
        assert_eq!(
            encode_into(&scope, &bytes(b"a"), &mut destination).unwrap(),
            b"\x41a"
        );
        assert_eq!(destination, [0x41, b'a', 0xff]);
        // Past the contract, though the destination has room for it.
        for error in [
            encoded_len(&scope, &bytes(b"ab")).unwrap_err(),
            encode_into(&scope, &bytes(b"ab"), &mut destination).unwrap_err(),
            encode_into(&scope, &bytes(b"a"), &mut destination[..1]).unwrap_err(),
        ] {
            assert!(matches!(error, EncodeError::TooLarge));
            assert_eq!(
                crate::v1::Diagnostic(&error).to_string(),
                "encoded payload exceeds its frame limit"
            );
        }
        assert_eq!(destination, [0x41, b'a', 0xff]);
    }

    #[test]
    fn a_guarded_payload_is_framed_after_its_body_fits() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<GuardedText>();
        let secret = GuardedText::try_from("a").unwrap();
        let framed = encode_framed(&scope, &secret, |length| {
            assert_eq!(length, 2);
            Ok([9])
        })
        .unwrap();
        assert_eq!(framed.as_ref(), b"\x09\x41a");
        let guarded = encode_guarded_bounded(&owner.scope::<Envelope>(), &secret).unwrap();
        assert_eq!(guarded.as_ref(), b"\x41a");
        let excess = GuardedText::try_from("ab").unwrap();
        assert!(matches!(
            encode_framed(&scope, &excess, |_| -> Result<[u8; 1], _> {
                panic!("oversized body reached framing")
            }),
            Err(EncodeError::TooLarge)
        ));
        assert!(matches!(
            encode_framed(&scope, &secret, |_| Err::<[u8; 1], _>(
                EncodeError::TooLarge
            )),
            Err(EncodeError::TooLarge)
        ));
    }

    #[test]
    fn a_payload_is_lent_only_once_it_is_complete() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        let wire = b"\x82\x01\x18\x18";
        let sum = scope.decode(wire, |values: &Vec<u64>| values.iter().sum::<u64>());
        assert_eq!(sum, Ok(25));
        for (invalid, class) in [
            (&wire[..3], DecodeError::Malformed),
            (b"\x82\x01\x18\x18\x00", DecodeError::Trailing),
            // Not the shortest form of 1; not an array; nested too deep.
            (b"\x82\x18\x01\x01", DecodeError::Malformed),
            (b"\x01", DecodeError::Malformed),
            (b"\x81\x81\x01", DecodeError::DepthLimit),
            (b"", DecodeError::Malformed),
        ] {
            assert_eq!(
                scope.decode(invalid, |_: &Vec<u64>| panic!("lent {invalid:02x?}")),
                Err::<(), _>(class),
                "{invalid:02x?}"
            );
            assert_eq!(scope.inspect::<Vec<u64>>(invalid).err(), Some(class));
        }
        let narrowed = scope.within_transport(wire.len() - 1);
        assert_eq!(
            narrowed.decode(wire, |_: &Vec<u64>| panic!("oversized input lent")),
            Err::<(), _>(DecodeError::Malformed)
        );
        assert_eq!(
            narrowed.inspect::<Vec<u64>>(wire).err(),
            Some(DecodeError::Malformed)
        );
    }

    /// A commitment is the digest of the one encoding: of a borrowed slice
    /// as it stands, of a secret without publishing it, and of nothing past
    /// the contract's ceiling.
    #[test]
    fn a_commitment_is_the_digest_of_the_one_encoding() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        // `[1, 24]`.
        let digest = commitment(&scope, &[1_u64, 24][..]).unwrap();
        assert_eq!(digest, *blake3::hash(b"\x82\x01\x18\x18").as_bytes());
        assert_ne!(digest, commitment(&scope, &[24_u64, 1][..]).unwrap());
        let secret = GuardedText::try_from("a").unwrap();
        assert_eq!(
            commitment(&scope, &secret).unwrap(),
            *blake3::hash(b"\x41a").as_bytes()
        );
        let exact = scope.within_transport(4);
        assert_eq!(commitment(&exact, &[1_u64, 24][..]).unwrap(), digest);
        assert!(matches!(
            commitment(&scope.within_transport(3), &[1_u64, 24][..]),
            Err(EncodeError::TooLarge)
        ));
    }

    impl driver::Carries<super::super::Reply> for Envelope {}

    /// Every stepped encoder writes what its one-call form does, refuses what
    /// it refuses, and encodes nothing past its deadline.
    #[test]
    fn stepped_encoding_agrees_with_one_call() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        let public = bytes(b"ab");
        let secret = GuardedText::try_from("a").unwrap();
        let narrow = scope.within_transport(1);
        let never = std::future::pending::<()>;
        let plain = finished(encode_bounded_async(&scope, &public, never()));
        assert_eq!(plain.unwrap().unwrap(), b"\x42ab");
        let refused = finished(encode_bounded_async(&narrow, &public, never()));
        assert!(matches!(refused, Ok(Err(EncodeError::TooLarge))));
        // The record's header, its payload and the zeros to eight bytes.
        let stored = finished(encode_frame_async(&scope, &public, never()));
        let stored = stored.unwrap().unwrap();
        assert_eq!(stored.stored(), b"\x03\0\0\0\0\0\0\x05\x42ab\0\0\0\0\0");
        assert_eq!(
            stored.stored(),
            encode_frame(&scope, &public).unwrap().stored()
        );
        let refused = finished(encode_frame_async(&narrow, &public, never()));
        assert!(matches!(refused, Ok(Err(EncodeError::TooLarge))));
        let guarded = finished(encode_guarded_async(&scope, &secret, never()));
        assert_eq!(guarded.unwrap().unwrap().as_ref(), b"\x41a");
        let whole = owner.scope::<GuardedText>();
        let framed = finished(encode_framed_async(
            &whole,
            &secret,
            |length| Ok([9, u8::try_from(length).unwrap()]),
            never(),
        ));
        assert_eq!(framed.unwrap().unwrap().as_ref(), b"\x09\x02\x41a");
        let refused = finished(encode_framed_async(
            &whole,
            &secret,
            |_| Err::<[u8; 1], _>(EncodeError::TooLarge),
            never(),
        ));
        assert!(matches!(refused, Ok(Err(EncodeError::TooLarge))));
        let expired = encode_bounded_async(&scope, &public, std::future::ready(()));
        assert!(matches!(finished(expired), Err(driver::Stopped::Deadline)));
        assert_eq!(owner.active(), 0);
    }

    /// The variant selects the storage, never the caller, and the stepped
    /// calls agree with the calls that run to completion.
    #[test]
    fn a_message_is_stored_as_its_variant_needs_in_one_call_and_in_steps() {
        use super::super::Reply;
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        let secret = GuardedText::try_from("private").unwrap();
        for (reply, wire, sensitive) in [
            (
                Reply::SnippetAdd { success: true },
                &b"\x82\x18\x21\xa1\x00\xf5"[..],
                false,
            ),
            (
                Reply::SnippetExpand {
                    expanded: Some(secret),
                },
                b"\x82\x18\x20\xa1\x00\x47private",
                true,
            ),
        ] {
            let (_, stepped) = polled(encode_classified_async(
                &scope,
                &reply,
                std::future::pending(),
            ));
            for encoded in [
                encode_classified(&scope, &reply).unwrap(),
                stepped.unwrap().unwrap(),
            ] {
                assert_eq!(encoded.as_ref(), wire);
                assert_eq!(matches!(encoded, Encoded::Guarded(_)), sensitive);
                assert!(!format!("{encoded:?} {reply:?}").contains("private"));
            }
            let narrow = scope.within_transport(wire.len() - 1);
            let (_, refused) = polled(encode_classified_async(
                &narrow,
                &reply,
                std::future::pending(),
            ));
            assert!(matches!(refused, Ok(Err(EncodeError::TooLarge))));

            let (_, held) = polled(scope.hold_async::<Reply>(wire, std::future::pending()));
            assert_eq!(held.unwrap().unwrap().kind(), reply.kind());
            let (_, seen) = polled(scope.inspect_async::<Reply>(wire, std::future::pending()));
            assert_eq!(seen.unwrap().unwrap().encoded().as_ptr(), wire.as_ptr());
            let (_, cut) =
                polled(scope.hold_async::<Reply>(&wire[..wire.len() - 1], std::future::pending()));
            assert_eq!(cut.unwrap().err(), Some(DecodeError::Malformed));

            // Nothing is admitted once the deadline has come.
            let expired = polled(scope.hold_async::<Reply>(wire, std::future::ready(())));
            assert!(matches!(expired, (1, Err(driver::Stopped::Deadline))));
        }
        assert_eq!(owner.active(), 0);
    }

    /// A long value yields its worker between slices.
    #[test]
    fn a_long_value_is_decoded_over_several_polls() {
        struct Long;
        impl driver::Contract for Long {
            const BYTES: usize = 1 << 16;
        }
        impl driver::Carries<ByteString> for Long {}
        let owner = driver::Governance::start();
        let mut wire = vec![0x59, 0x80, 0x00];
        wire.resize(3 + 0x8000, 7);
        let (polls, held) = polled(
            owner
                .scope::<Long>()
                .hold_async::<ByteString>(&wire, std::future::pending()),
        );
        assert_eq!(held.unwrap().unwrap().data(), &wire[3..]);
        assert!(polls > 1, "32 KiB were decoded in one poll");
    }

    /// A held value outlives its frame, and narrows to a part it owns or
    /// comes back whole.
    #[test]
    fn a_held_value_lends_a_part_and_keeps_the_whole() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        let held = {
            let frame = vec![0x82, 0x01, 0x18, 0x18];
            scope.hold::<Vec<u64>>(&frame).unwrap()
        };
        assert_eq!(*held, [1, 24]);
        let whole = held.narrow(|values| values.get(2)).unwrap_err();
        assert_eq!(*whole, [1, 24]);
        let last: Held<Vec<u64>, u64> = whole.narrow(|values| values.last()).unwrap();
        assert_eq!(*last, 24);
        assert_eq!(format!("{last:?}"), "24");
        assert_eq!(
            scope.hold::<Vec<u64>>(b"\x82\x01").err(),
            Some(DecodeError::Malformed)
        );
    }

    #[test]
    fn an_inspection_borrows_the_frame_and_acquires_nothing() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        let frame = b"\x47private";
        let inspected = scope.inspect::<SensitiveBytes>(frame).unwrap();
        assert_eq!(inspected.encoded().as_ptr(), frame.as_ptr());
        assert!(!format!("{inspected:?}").contains("private"));
        // A text the codec would have to normalize is refused, never composed.
        assert_eq!(
            scope.inspect::<String>(b"\x63e\xcc\x81").err(),
            Some(DecodeError::Malformed)
        );
    }

    #[test]
    fn a_local_refusal_is_never_the_peer_s() {
        let refusals = [
            BoundedError::Refused(LimitRefusal::Storage),
            BoundedError::Refused(LimitRefusal::Deadline),
            BoundedError::Allocation { bytes: 1 },
        ];
        for refusal in refusals {
            assert!(matches!(
                EncodeError::from(refusal.clone()),
                EncodeError::Unavailable
            ));
            assert_eq!(
                DecodeError::from(Refusal::Resource(refusal)),
                DecodeError::LocalResource
            );
        }
        let error = EncodeError::from(BoundedError::DuplicateKey);
        assert!(matches!(error, EncodeError::Codec(_)));
        assert_eq!(error.codec_class(), DecodeError::Malformed);
        assert_eq!(error.to_string(), "invalid encoded value");
    }
}
