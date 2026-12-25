//! The messages of the bus.
//!
//! Three kinds of message, each its own type, each carried by its own call
//! of the transport:
//!
//! - a [`Request`] is asked of the one end that serves it and is answered
//!   once, by a [`Reply`] or by a refusal with a reason;
//! - an [`Event`] is published on its topic to every subscriber, and is
//!   not answered.
//!
//! The type states which a message is and which daemon serves it. No
//! envelope field and no table beside the types does.
//!
//! Every enum is externally tagged (serde's default): postcard encodes the
//! variant index and then every field positionally, so each field is
//! always present and a message is decoded only by binaries built from the
//! same source.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

use super::auth::{AuthCombineMode, AuthFactorId};
use super::config::{ConfigConsumerStatus, ConfigRevision};
use super::connection::Connections;
use super::constants::Timestamp;
use super::daemon::{Daemon, DaemonAnnouncement};
use super::default_apps::ResolvedApps;
use super::denial::{LaunchOutcome, SecretDenialReason, UnlockRejectedReason};
use super::ids::{
    AgentId, AppId, ClipboardEntryId, CompositorWorkspaceId, DaemonId, MonitorId, ProfileId,
    WindowId,
};
use super::lifecycle::{TransitionFailure, TransitionIntent, TransitionResult};
use super::oci::OciReference;
use super::overlay::OverlayRequest;
use super::profile::TrustProfileName;
use super::rpc::{
    AppStanding, ClipboardEntry, ForgetTarget, HintEntry, InputLayerInfo, LaunchExecuteRequest,
    LaunchResult, ProfileSummary, SnippetInfo, UsageResult, VaultsObserved,
};
use super::sandbox::DaemonEnforcement;
use super::security::{
    AgentType, AttestationType, CapabilitySet, InstallationId, OrganizationNamespace,
    SensitivityClass,
};
use super::sensitive::{GuardedText, SensitiveBytes};
use super::window::Window;

mod acquisition;
mod audit;
mod borrowed;
#[cfg(test)]
mod carriers;
mod reasons;
mod rotation;
pub use acquisition::{FactorMetadata, VaultLocks};
pub use audit::{SecretAction, SecretOutcome};
pub use borrowed::{BorrowedEvent, BorrowedReply, BorrowedRequest, RequestFrame};
pub use reasons::{
    AgentDisconnect, AuthorizationDenial, DaemonStop, DelegationRevocation, FederationTermination,
    KeyRevocation, ProfileFailure,
};
pub use rotation::{RotationFailure, Unrotated};

/// Immutable evidence of the storage selected by the message's variant.
/// Only the schema can construct either projection.
#[derive(Serialize)]
#[serde(transparent)]
pub struct PublicMessage<'a, M>(&'a M);

impl<M> super::exact::Payload for PublicMessage<'_, M> {
    type Storage = Vec<u8>;
}

#[derive(Serialize)]
#[serde(transparent)]
pub struct PrivateMessage<'a, M>(&'a M);

impl<M> super::exact::Payload for PrivateMessage<'_, M> {
    type Storage = crate::v1::GuardedRecord;
}

/// A classification borrows the exact message it covers. It cannot be
/// detached and applied to a different message.
pub enum MessageStorage<'a, M> {
    Public(PublicMessage<'a, M>),
    Guarded(PrivateMessage<'a, M>),
}

macro_rules! message_storage {
    ($($message:ty),+) => {$(
        impl $message {
            #[must_use]
            pub fn storage(&self) -> MessageStorage<'_, Self> {
                if self.is_sensitive() {
                    MessageStorage::Guarded(PrivateMessage(self))
                } else {
                    MessageStorage::Public(PublicMessage(self))
                }
            }
        }
    )+};
}

message_storage!(Request, Reply, Event, RequestFrame<'_>);

mod sealed {
    pub trait Family {}
}

/// A request family with one fixed destination. Only families in [`Request`]
/// can accept delivery.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{Daemon, RequestBody, SensitiveBytes, Serves};
/// struct Impostor;
/// impl Serves for Impostor {
///     const SERVER: Daemon = Daemon::Secrets;
///     type Body<B, T> = Self;
///     fn of<B, T>(_: &RequestBody<B, T>) -> Option<&Self> { None }
///     fn acquire<E: From<std::collections::TryReserveError>>(
///         _: &Self, _: impl FnOnce(&[u8]) -> Result<SensitiveBytes, E>,
///     ) -> Result<Self, E> { Ok(Self) }
///     fn name(&self) -> &'static str { "Impostor" }
/// }
/// ```
pub trait Serves: sealed::Family + Sized {
    /// The only daemon serving this family.
    const SERVER: Daemon;

    /// This family's fields in the storage of the incoming request.
    type Body<B, T>;

    /// Project this family's fields without acquiring or consuming the envelope.
    fn of<B, T>(request: &RequestBody<B, T>) -> Option<&Self::Body<B, T>>;

    /// Construct independent handler storage from the selected family.
    ///
    /// # Errors
    /// Propagates a local storage refusal.
    fn acquire<E: From<std::collections::TryReserveError>>(
        body: &Self::Body<&[u8], &str>,
        copy: impl FnOnce(&[u8]) -> Result<SensitiveBytes, E>,
    ) -> Result<Self, E>;

    /// The operation name without its fields.
    fn name(&self) -> &'static str;
}

#[macro_use]
mod served_by;

macro_rules! request_families {
    ($(#[$meta:meta])* $($variant:ident($family:ident $(<$storage:ident>)?) = $code:literal => $daemon:ident),+ $(,)?) => {
        $(#[$meta])*
        #[derive(Serialize, Deserialize)]
        #[repr(u8)]
        #[serde(deny_unknown_fields)]
        pub enum RequestBody<B, T> {
            $($variant($family $(<$storage>)?) = $code,)+
            /// A request every daemon serves of itself, asked of `daemon`.
            Daemon { daemon: Daemon, request: DaemonRequest } = DAEMON_REQUEST_CODE,
        }

        /// A request that can leave the transport frame.
        pub type Request = RequestBody<SensitiveBytes, GuardedText>;

        // An infallible copy would bypass field admission. A second applicable
        // marker makes inference ambiguous if any family implements Clone.
        const _: () = {
            trait Unique<Marker> {
                const CHECK: () = ();
            }
            impl<T> Unique<()> for T {}
            impl<T: Clone> Unique<u8> for T {}
            let () = <Request as Unique<_>>::CHECK;
            let () = <DaemonRequest as Unique<_>>::CHECK;
            $(let () = <$family as Unique<_>>::CHECK;)+
        };

        impl<B, T> RequestBody<B, T> {
            /// Whether the serialized request needs wipe-guarded storage.
            #[must_use]
            pub const fn is_sensitive(&self) -> bool {
                match self {
                    $(Self::$variant(request) => request.is_sensitive(),)+
                    Self::Daemon { request, .. } => request.is_sensitive(),
                }
            }

            /// The daemon that serves this request.
            #[must_use]
            pub const fn server(&self) -> Daemon {
                match self {
                    $(Self::$variant(_) => <$family as Serves>::SERVER,)+
                    Self::Daemon { daemon, .. } => *daemon,
                }
            }

            /// The operation name without its fields.
            #[must_use]
            pub const fn name(&self) -> &'static str {
                match self {
                    $(Self::$variant(request) => request.name(),)+
                    Self::Daemon { request, .. } => request.name(),
                }
            }
        }

        impl fmt::Debug for Request {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$variant(request) => request.fmt(f),)+
                    Self::Daemon { daemon, request } => f.debug_struct("Daemon")
                        .field("daemon", daemon).field("request", request).finish(),
                }
            }
        }

        $(
            impl From<$family> for Request {
                fn from(request: $family) -> Self { Self::$variant(request) }
            }

            impl sealed::Family for $family {}
            impl Serves for $family {
                const SERVER: Daemon = Daemon::$daemon;

                type Body<B, T> = $family $(<$storage>)?;

                fn of<B, T>(request: &RequestBody<B, T>) -> Option<&Self::Body<B, T>> {
                    match request {
                        RequestBody::$variant(own) => Some(own),
                        _ => None,
                    }
                }

                fn acquire<E: From<std::collections::TryReserveError>>(
                    body: &Self::Body<&[u8], &str>,
                    copy: impl FnOnce(&[u8]) -> Result<SensitiveBytes, E>,
                ) -> Result<Self, E> {
                    request_families!(@own body, copy $(, $storage)?)
                }

                fn name(&self) -> &'static str { Self::name(self) }
            }
        )+
    };
    (@own $request:ident, $copy:ident, B) => { $request.acquire_with($copy) };
    (@own $request:ident, $copy:ident, T) => {{
        let _ = $copy;
        $request.acquire_with(|text| GuardedText::try_from(text).map_err(E::from))
    }};
    (@own $request:ident, $copy:ident) => {{
        let _ = $copy;
        Self::try_from($request).map_err(E::from)
    }};
}

served_by! {
    /// A request asked of one daemon and answered once. A secret in a
    /// [`SecretsRequest`] has one holder, so requests move without cloning.
    /// Wire variants (field 0 is the family body): 0 `Secrets`, 1 `Hub`,
    /// 2 `WindowManager`, 3 `Launcher`, 4 `Clipboard`, 5 `Input`, 6 `Snippets`,
    /// 7 `Daemon` (0 `daemon`, 1 `request`).
    Secrets(SecretsBody<B>) = 0 => Secrets,
    Hub(HubRequest) = 1 => Profile,
    WindowManager(WindowManagerRequest) = 2 => Wm,
    Launcher(LauncherRequest) = 3 => Launcher,
    Clipboard(ClipboardRequest) = 4 => Clipboard,
    Input(InputRequest) = 5 => Input,
    Snippets(SnippetsBody<T>) = 6 => Snippets,
}

/// The requests the secrets daemon serves. Every request that names a
/// vault is scoped by trust profile name.
///
/// Not `Clone`: two of its requests hold a secret ([`SensitiveBytes`]),
/// which is moved to its one reader.
/// Wire variants: 0 `SecretGet` (0 `profile`, 1 `key`), 1 `SecretSet` (0 `profile`,
/// 1 `key`, 2 `value` bytes), 2 `SecretDelete` (0 `profile`, 1 `key`), 3 `SecretList`
/// (0 `profile`), 4 `FactorSubmit` (0 `factor_id`, 1 `key_material` bytes, 2 `profile`,
/// 3 `audit_metadata`), 5 `VaultAuthQuery` (0 `profile`), 6 `Lock` (0 `profile`),
/// 7 `SecretsState`, 8 `TransitionExecute` (0 `intent`), 9 `TransitionExecutionLookup` (0 `intent`).
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum SecretsBody<B = SensitiveBytes> {
    SecretGet {
        profile: TrustProfileName,
        // A proposed key is user input. The daemon checks its domain after
        // authorization so an invalid key cannot change denial precedence.
        #[serde(with = "super::exact::opaque")]
        key: String,
    } = 0,
    SecretSet {
        profile: TrustProfileName,
        #[serde(with = "super::exact::opaque")]
        key: String,
        /// Secret value bytes, in the clear inside the session's own
        /// encryption.
        value: B,
    } = 1,
    SecretDelete {
        profile: TrustProfileName,
        #[serde(with = "super::exact::opaque")]
        key: String,
    } = 2,
    SecretList {
        profile: TrustProfileName,
    } = 3,

    // -- Unlock and lock --
    /// Submit a single authentication factor for vault unlock: the one
    /// unlock request. Supports partial multi-factor unlock; answered by
    /// [`Reply::Factor`], or [`Reply::UnlockRejected`] when the vault is
    /// already unlocked.
    FactorSubmit {
        /// Which factor is being submitted.
        factor_id: AuthFactorId,
        /// The factor's contribution: pre-derived master key (for any/policy
        /// mode) or factor piece (for all mode).
        key_material: B,
        /// Target profile.
        profile: TrustProfileName,
        /// Distinct audit keys in a fallibly reserved, sorted table.
        audit_metadata: FactorMetadata,
    } = 4,
    /// Query what factors a vault requires for unlock.
    VaultAuthQuery {
        profile: TrustProfileName,
    } = 5,
    Lock {
        /// Target profile. None = lock all vaults.
        profile: Option<TrustProfileName>,
    } = 6,

    // -- State reconciliation --
    /// The hub asks for the secrets daemon's authoritative state.
    SecretsState = 7,
    /// The hub has the secrets daemon execute a transition the hub
    /// admitted. Answered with [`Reply::ProfileTransition`]. Served for no
    /// asker but the hub.
    TransitionExecute {
        intent: TransitionIntent,
    } = 8,
    /// The hub asks what the secrets daemon retains of a transition's
    /// execution. Executes nothing.
    TransitionExecutionLookup {
        intent: TransitionIntent,
    } = 9,
}

/// The secrets daemon owns its protected fields after admission.
///
/// ```compile_fail,E0599
/// use sesame_types::v1::SecretsRequest;
/// let request = SecretsRequest::SecretsState;
/// let duplicate = request.clone();
/// ```
pub type SecretsRequest = SecretsBody<SensitiveBytes>;

/// The requests the hub serves itself: the profile daemon.
/// Wire variants: 0 `ProfileTransition` (0 `intent`), 1 `ProfileTransitionLookup`
/// (0 `intent`), 2 `ProfileReceiptLookup` (0 `intent`), 3 `ProfileList`,
/// 4 `SetDefaultProfile` (0 `profile_name`), 5 `Status`, 6 `KeyRotation`.
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum HubRequest {
    // -- Profile activation --
    /// Activate or deactivate a profile, as the intent's `desired` states.
    ProfileTransition {
        intent: TransitionIntent,
    } = 0,
    ProfileTransitionLookup {
        intent: TransitionIntent,
    } = 1,
    /// Retrieve historical audit evidence for the exact immutable operation.
    ProfileReceiptLookup {
        intent: TransitionIntent,
    } = 2,
    ProfileList = 3,
    SetDefaultProfile {
        profile_name: TrustProfileName,
    } = 4,

    // -- Status --
    Status = 5,

    // -- Keys --
    /// Rotate every registered principal's key now.
    KeyRotation = 6,
}

/// The requests the window manager daemon serves.
/// Wire variants: 0 `WmListWindows`, 1 `WmActivateWindow` (0 `window_id`),
/// 2 `WmHints`, 3 `WmActivateOverlay` (0 `activation`).
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum WindowManagerRequest {
    WmListWindows = 0,
    WmActivateWindow {
        #[serde(with = "super::exact::identifier")]
        window_id: String,
    } = 1,
    /// The rows the picker's `?` shows: every open window, then every
    /// application a statically assigned key launches.
    WmHints = 2,
    /// Show the overlay as `activation` states: the window switcher or the
    /// launcher, forward or backward.
    WmActivateOverlay {
        activation: OverlayRequest,
    } = 3,
}

/// The requests the launcher daemon serves.
/// Wire variants: 0 `LaunchQuery` (0 `query`, 1 `max_results`, 2 `profile`, 3 `window_app_ids`),
/// 1 `LaunchChoice` (0 `app_id`, 1 `query`, 2 `profile`), 2 `LaunchUsage` (0 `profile`, 1 `query`),
/// 3 `LaunchForget` (0 `profile`, 1 `target`), 4 `LaunchExecute` (0 `request`),
/// 5 `KeyringUnlock` (0 `profile`), 6 `LaunchDefaultApps` (0 `launch_names`).
/// Queries are opaque UTF-8. Application and launch names are identifiers.
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LauncherRequest {
    LaunchQuery {
        #[serde(with = "super::exact::opaque")]
        query: String,
        max_results: u32,
        /// Trust profile context for scoped frecency and launch environment.
        profile: Option<TrustProfileName>,
        /// The app ids of the requester's windows the query is matched
        /// against: each answered with the usage standing of the one
        /// application it resolves to.
        #[serde(with = "super::exact::identifier::list")]
        window_app_ids: Vec<String>,
    } = 0,
    /// The application of window app id `app_id` was chosen from a search
    /// for `query`: recorded as a use and as a choice for the query under
    /// `profile` (the default profile when `None`), as a launch from the
    /// search is. Recorded for the window manager only.
    LaunchChoice {
        #[serde(with = "super::exact::identifier")]
        app_id: String,
        #[serde(with = "super::exact::opaque")]
        query: String,
        profile: Option<TrustProfileName>,
    } = 1,
    /// The recorded usage of `profile` (the default profile when `None`),
    /// each application's standing for `query` when one is given.
    LaunchUsage {
        profile: Option<TrustProfileName>,
        #[serde(with = "super::exact::opaque::optional")]
        query: Option<String>,
    } = 2,
    /// Forget `target` in the usage of `profile` (the default profile when
    /// `None`).
    LaunchForget {
        profile: Option<TrustProfileName>,
        target: ForgetTarget,
    } = 3,
    LaunchExecute {
        request: LaunchExecuteRequest,
    } = 4,
    /// Submit `profile`'s platform keyring factor. Asked by the window
    /// manager, whose sandbox grants no D-Bus bus: the launcher reads the
    /// KEK from the platform credential store, unwraps the master key, and
    /// submits it to the secrets daemon, so neither enters the window
    /// manager. The answer is the secrets daemon's own ([`Reply::Factor`],
    /// [`Reply::UnlockRejected`]), relayed, or
    /// [`Reply::KeyringUnlockFailed`].
    KeyringUnlock {
        profile: TrustProfileName,
    } = 5,
    /// Which application each `AppRole` resolves to on this desktop, from
    /// the desktop's own default-application records as they are now, and
    /// which application each of `launch_names` (the requester's launch
    /// names) resolves to in the launcher's catalog.
    LaunchDefaultApps {
        #[serde(with = "super::exact::identifier::list")]
        launch_names: Vec<String>,
    } = 6,
}

/// The requests the clipboard daemon serves.
/// Wire variants: 0 `ClipboardHistory` (0 `profile`, 1 `limit`),
/// 1 `ClipboardClear` (0 `profile`), 2 `ClipboardGet` (0 `entry_id`).
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ClipboardRequest {
    ClipboardHistory {
        profile: TrustProfileName,
        limit: u32,
    } = 0,
    ClipboardClear {
        profile: TrustProfileName,
    } = 1,
    ClipboardGet {
        entry_id: ClipboardEntryId,
    } = 2,
}

/// The requests the input daemon serves.
/// Wire variants: 0 `InputLayersList`, 1 `InputStatus`.
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum InputRequest {
    InputLayersList = 0,
    InputStatus = 1,
}

/// The requests the snippets daemon serves.
/// Wire variants: 0 `SnippetList` (0 `profile`), 1 `SnippetExpand` (0 `profile`,
/// 1 `trigger`), 2 `SnippetAdd` (0 `profile`, 1 `trigger`, 2 `template` as opaque bytes).
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum SnippetsBody<T = GuardedText> {
    SnippetList {
        profile: TrustProfileName,
    } = 0,
    SnippetExpand {
        profile: TrustProfileName,
        #[serde(with = "super::exact::identifier")]
        trigger: String,
    } = 1,
    SnippetAdd {
        profile: TrustProfileName,
        #[serde(with = "super::exact::identifier")]
        trigger: String,
        template: T,
    } = 2,
}

/// The snippets daemon keeps the guarded template after the frame is released.
pub type SnippetsRequest = SnippetsBody<GuardedText>;

/// The requests every daemon serves of itself ([`Request::Daemon`]).
/// Wire variant: 0 `ConfigStatus`.
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum DaemonRequest {
    /// The daemon's configuration observation and application state.
    /// Answered with [`Reply::ConfigStatus`] naming the same daemon.
    ConfigStatus = 0,
}

/// Historical proof or the reason it could not be supplied.
/// Wire variants: 0 `Found` (0 `receipt`), 1 `Refused` (0 `failure`).
#[expect(
    clippy::large_enum_variant,
    reason = "the inline signed proof needs no second allocation on receipt"
)]
#[derive(Debug, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ReceiptResult {
    Found { receipt: super::AuditReceipt } = 0,
    Refused { failure: TransitionFailure } = 1,
}

impl From<Result<super::AuditReceipt, TransitionFailure>> for ReceiptResult {
    fn from(result: Result<super::AuditReceipt, TransitionFailure>) -> Self {
        match result {
            Ok(receipt) => Self::Found { receipt },
            Err(failure) => Self::Refused { failure },
        }
    }
}

impl TransitionIntent {
    /// Borrow the correlated evidence. The profile verifier must still check
    /// both authorities and the exact intent and executor inside the record.
    ///
    /// # Errors
    /// Refuses unrelated replies and propagates a correlated lookup failure.
    pub fn receipt_in<'a>(
        &self,
        reply: &'a Reply,
    ) -> Result<&'a super::AuditReceipt, TransitionFailure> {
        let Reply::ProfileReceipt {
            operation_id,
            result,
        } = reply
        else {
            return Err(TransitionFailure::Conflict);
        };
        if *operation_id != self.operation_id {
            return Err(TransitionFailure::Conflict);
        }
        match result {
            ReceiptResult::Found { receipt } => Ok(receipt),
            ReceiptResult::Refused { failure } => Err(failure.clone()),
        }
    }
}

/// Wire keys: 0 `daemon_id` (session identity), 1 `uptime_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonUptime {
    pub daemon_id: DaemonId,
    pub uptime_ms: u64,
}

/// Wire keys: 0 `daemon` (service identity), 1 `enforcement`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcementReport {
    pub daemon: Daemon,
    pub enforcement: DaemonEnforcement,
}

/// The answer to a [`Request`]. A request refused outright (not this
/// asker's to ask, not served, not answered in time) has no reply: the
/// session tells its asker the refusal and its reason.
///
/// Not `Clone`: [`Reply::SecretGet`] holds a secret.
/// Wire variants (fields numbered from zero in each row):
/// - 0 `SecretGet` (0 `key`, 1 `value` bytes, 2 `denial`), 1 `SecretSet` (0 `success`, 1 `denial`),
///   2 `SecretDelete` (0 `success`, 1 `denial`), 3 `SecretList` (0 `keys`, 1 `denial`).
/// - 4 `ProfileTransition` (0 `operation_id`, 1 `result`), 5 `ProfileReceipt` (0 `operation_id`,
///   1 `result`), 6 `ProfileList` (0 `profiles`), 7 `SetDefaultProfile` (0 `success`).
/// - 8 `Status` (0 `default_profile`, 1 `daemon_uptimes_ms`, 2 `vaults`, 3 `enforcement`,
///   4 `connections`).
/// - 9 `UnlockRejected` (0 `reason`, 1 `profile`), 10 `Lock` (0 `success`, 1 `profiles_locked`),
///   11 `Factor` (0 `accepted`, 1 `unlock_complete`, 2 `remaining_factors`,
///   3 `remaining_additional`, 4 `profile`, 5 `error`), 12 `VaultAuth` (0 `profile`,
///   1 `enrolled_factors`, 2 `auth_policy`, 3 `partial_in_progress`, 4 `received_factors`),
///   13 `VaultAuthFailed` (0 `profile`, 1 `error`).
/// - 14 `SecretsState` (0 `active_profiles`, 1 `lock_state`), 15 `WmListWindows` (0 `windows`),
///   16 `WmActivateWindow` (0 `success`), 17 `WmHints` (0 `hints`), 18 `WmActivateOverlay`.
/// - 19 `LaunchQuery` (0 `results`, 1 `matched`, 2 `total`, 3 `standings`), 20 `LaunchChoice`
///   (0 `recorded`), 21 `LaunchUsage` (0 `profile`, 1 `usage`), 22 `LaunchForget` (0 `profile`,
///   1 `forgotten`), 23 `LaunchExecute` (0 `outcome`), 24 `KeyringUnlockFailed` (0 `profile`,
///   1 `reason`), 25 `LaunchDefaultApps` (0 `resolved`).
/// - 26 `ClipboardHistory` (0 `entries`), 27 `ClipboardClear` (0 `success`), 28 `ClipboardGet`
///   (0 `content`, 1 `content_type`), 29 `InputLayersList` (0 `layers`), 30 `InputStatus`
///   (0 `active_layer`, 1 `grabbed_devices`, 2 `remapping_active`).
/// - 31 `SnippetList` (0 `snippets`), 32 `SnippetExpand` (0 `expanded`), 33 `SnippetAdd`
///   (0 `success`), 34 `KeyRotation` (0 `error`, absent on success), 35 `ConfigStatus` (0 `daemon`, 1 `status`).
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ReplyBody<B = SensitiveBytes, T = GuardedText> {
    // -- Secrets --
    SecretGet {
        /// Empty on denial; the caller checks correlation on success.
        #[serde(with = "super::exact::identifier::answer_key")]
        key: String,
        value: B,
        /// `None` = success, `Some` = denied.
        denial: Option<SecretDenialReason>,
    } = 0,
    SecretSet {
        success: bool,
        denial: Option<SecretDenialReason>,
    } = 1,
    SecretDelete {
        success: bool,
        denial: Option<SecretDenialReason>,
    } = 2,
    SecretList {
        #[serde(with = "super::exact::identifier::keys")]
        keys: Vec<String>,
        denial: Option<SecretDenialReason>,
    } = 3,

    // -- Profile activation --
    ProfileTransition {
        operation_id: Uuid,
        result: TransitionResult,
    } = 4,
    /// Historical evidence; never conveys live authorization.
    ProfileReceipt {
        operation_id: Uuid,
        result: ReceiptResult,
    } = 5,
    ProfileList {
        profiles: Vec<ProfileSummary>,
    } = 6,
    SetDefaultProfile {
        success: bool,
    } = 7,

    // -- Status --
    Status {
        default_profile: TrustProfileName,
        daemon_uptimes_ms: Vec<DaemonUptime>,
        /// What the hub knows of the secrets daemon's vaults: its last
        /// account with its age, or that none is known.
        vaults: VaultsObserved,
        /// The enforcement of the profile daemon and of every daemon in
        /// session with the hub now, as each announced it
        /// ([`Event::DaemonStarted`]), in `Daemon::ALL` order. A daemon
        /// absent from it is not in session.
        enforcement: Vec<EnforcementReport>,
        /// The connections the profile daemon measures: each daemon's
        /// session with the hub, and the audit log's connections.
        connections: Connections,
    } = 8,

    // -- Unlock and lock --
    /// The unlock's preconditions were not met: distinct from an unlock
    /// that was tried and failed, so a wrong factor is never confused with
    /// an already unlocked vault.
    UnlockRejected {
        reason: UnlockRejectedReason,
        profile: Option<TrustProfileName>,
    } = 9,
    Lock {
        success: bool,
        /// Which profiles were locked.
        profiles_locked: Vec<TrustProfileName>,
    } = 10,
    Factor {
        /// Whether this factor was accepted.
        accepted: bool,
        /// If accepted and all factors satisfied: the vault is unlocked.
        unlock_complete: bool,
        /// Which factors are still needed (empty if `unlock_complete`).
        remaining_factors: Vec<AuthFactorId>,
        /// How many additional factors are still needed.
        remaining_additional: u32,
        /// Target profile.
        profile: TrustProfileName,
        /// Closed refusal when the submission was rejected.
        error: Option<super::FactorFailure>,
    } = 11,
    VaultAuth {
        profile: TrustProfileName,
        /// Which factors are enrolled.
        enrolled_factors: Vec<AuthFactorId>,
        /// The vault's auth policy.
        auth_policy: AuthCombineMode,
        /// Whether a partial unlock is in progress.
        partial_in_progress: bool,
        /// If partial in progress, which factors have been received.
        received_factors: Vec<AuthFactorId>,
    } = 12,
    /// The vault's authentication requirements could not be read. Carries
    /// no policy.
    VaultAuthFailed {
        profile: TrustProfileName,
        error: super::EnrollmentFailure,
    } = 13,

    // -- State reconciliation --
    SecretsState {
        active_profiles: Vec<TrustProfileName>,
        /// Per-profile lock state; an error when the inventory could not
        /// be read.
        lock_state: super::VaultInventory,
    } = 14,

    // -- Window manager --
    WmListWindows {
        windows: Vec<Window>,
    } = 15,
    WmActivateWindow {
        success: bool,
    } = 16,
    WmHints {
        hints: Vec<HintEntry>,
    } = 17,
    /// The window manager took the overlay activation.
    WmActivateOverlay = 18,

    // -- Launcher --
    LaunchQuery {
        /// The best matches, best first, up to the query's `max_results`.
        results: Vec<LaunchResult>,
        /// Every listed entry the query matched, `max_results` aside.
        matched: u32,
        /// Every listed entry searched.
        total: u32,
        /// The standing of each asked window app id that resolves to one
        /// application; an id resolving to none, or to several, has none.
        standings: Vec<AppStanding>,
    } = 19,
    /// Whether the choice was recorded: `false` when its app id resolves
    /// to no application or to several, or the record failed.
    LaunchChoice {
        recorded: bool,
    } = 20,
    /// The profile's usage, the applications chosen for the query first,
    /// then by frecency; or why it could not be read.
    LaunchUsage {
        profile: TrustProfileName,
        usage: UsageResult,
    } = 21,
    /// The deletion count, a refusal before deletion, or an uncertain outcome.
    LaunchForget {
        profile: TrustProfileName,
        forgotten: super::ForgetResult,
    } = 22,
    LaunchExecute {
        outcome: LaunchOutcome,
    } = 23,
    /// A submission with an unconfirmed answer may already have taken effect.
    KeyringUnlockFailed {
        profile: TrustProfileName,
        reason: super::KeyringFailure,
    } = 24,
    LaunchDefaultApps {
        resolved: ResolvedApps,
    } = 25,

    // -- Clipboard --
    ClipboardHistory {
        entries: Vec<ClipboardEntry<T>>,
    } = 26,
    ClipboardClear {
        success: bool,
    } = 27,
    ClipboardGet {
        content: Option<T>,
        #[serde(with = "super::exact::opaque::optional")]
        content_type: Option<String>,
    } = 28,

    // -- Input --
    InputLayersList {
        layers: Vec<InputLayerInfo>,
    } = 29,
    InputStatus {
        #[serde(with = "super::exact::identifier")]
        active_layer: String,
        #[serde(with = "super::exact::opaque::list")]
        grabbed_devices: Vec<String>,
        remapping_active: bool,
    } = 30,

    // -- Snippets --
    SnippetList {
        snippets: Vec<SnippetInfo<T>>,
    } = 31,
    SnippetExpand {
        expanded: Option<T>,
    } = 32,
    SnippetAdd {
        success: bool,
    } = 33,

    // -- Keys --
    KeyRotation {
        error: Option<RotationFailure>,
    } = 34,

    // -- Every daemon --
    /// `daemon` is the daemon that answers, which is the daemon asked.
    ConfigStatus {
        daemon: Daemon,
        status: ConfigConsumerStatus,
    } = 35,
}

/// A reply whose secret value can outlive its frame.
pub type Reply = ReplyBody<SensitiveBytes, GuardedText>;

/// An event with custody of its private text.
pub type Event = EventBody<GuardedText>;

/// An announcement, published on its topic ([`Event::name`]) to every
/// subscriber. Not answered.
/// Wire variants:
/// - 0 `WindowFocused` (0 `window_id`, 1 `app_id`, 2 `workspace_id`), 1 `WindowMoved`
///   (0 `window_id`, 1 `from_workspace`, 2 `to_workspace`), 2 `WorkspaceSwitched`
///   (0 `from`, 1 `to`, 2 `monitor_id`), 3 `LayoutChanged` (0 `workspace_id`, 1 `layout_name`),
///   4 `WmOverlayShown`, 5 `WmOverlayDismissed`.
/// - 6 `ProfileActivationBegun` (0 `target`, 1 `trigger`), 7 `ProfileActivated` (0 `target`,
///   1 `duration_ms`), 8 `ProfileDeactivationBegun` (0 `target`), 9 `ProfileDeactivated`
///   (0 `target`, 1 `duration_ms`), 10 `ProfileActivationFailed` (0 `target`, 1 `reason`),
///   11 `ProfileDeactivationFailed` (0 `target`, 1 `reason`), 12 `DefaultProfileChanged`
///   (0 `previous`, 1 `current`), 13 `ContextChanged` (0 `changed_signals`).
/// - 14 `ClipboardChanged` (0 `entry_id`, 1 `sensitivity`, 2 `content_type`, 3 `profile_id`),
///   15 `ClipboardEntryExpired` (0 `entry_id`), 16 `ClipboardScopeSealed` (0 `profile_id`).
/// - 17 `HotkeyFired` (0 `sequence`, 1 `layer`, 2 `action`), 18 `LayerChanged` (0 `from`, 1 `to`,
///   2 `trigger_app`), 19 `MacroTriggered` (0 `macro_id`, 1 `expansion_preview`).
/// - 20 `SecretResolved` (0 `secret_ref`, 1 `ttl_remaining_s`), 21 `SecretExpired` (0 `secret_ref`),
///   22 `SsoSessionExpired` (0 `profile_id`, 1 `provider`), 23 `VaultUnlocked` (0 `profile`),
///   24 `VaultsLocked` (0 `profiles`), 25 `SecretOperationAudit` (0 `action`, 1 `profile`, 2 `key`,
///   3 `requester`, 4 `requester_name`, 5 `outcome`).
/// - 26 `AppLaunched` (0 `app_id`, 1 `launch_action`, 2 `profile_id`), 27 `QuerySubmitted`
///   (0 `query`, 1 `result_count`, 2 `latency_ms`), 28 `DaemonStarted` (0 `daemon_id`,
///   1 `announcement`), 29 `DaemonStopped` (0 `daemon_id`, 1 `reason`), 30 `KeyRotationPending`
///   (0 `daemon_name`, 1 `new_pubkey` bytes, 2 `grace_period_s`), 31 `KeyRotationComplete`
///   (0 `daemon_name`), 32 `ConfigReloaded` (0 `daemon_id`, 1 `revision`), 33 `PolicyApplied`
///   (0 `source`, 1 `locked_keys`).
/// - 34 `AgentConnected` (0 `agent_id`, 1 `agent_type`, 2 `attestations`), 35 `AgentDisconnected`
///   (0 `agent_id`, 1 `reason`), 36 `InstallationCreated` (0 `id`, 1 `org`, 2 `machine_binding_present`).
/// - 37 `AuthorizationRequired` (0 `request_id`, 1 `operation`, 2 `missing_attestations`,
///   3 `expires_at`), 38 `AuthorizationGrant` (0 `request_id`, 1 `delegator`, 2 `scope`,
///   3 `ttl_seconds`, 4 `point_of_use_filter`), 39 `AuthorizationDenied` (0 `request_id`, 1 `reason`),
///   40 `AuthorizationTimeout` (0 `request_id`), 41 `DelegationRevoked` (0 `delegation_id`,
///   1 `revoker`, 2 `reason`), 42 `HeartbeatRenewed` (0 `delegation_id`, 1 `renewal_source`,
///   2 `next_deadline`).
/// - 43 `FederationSessionEstablished` (0 `session_id`, 1 `remote_installation`),
///   44 `FederationSessionTerminated` (0 `session_id`, 1 `reason`), 45 `PostureEvaluated`
///   (0 `secure_boot`, 1 `disk_encrypted`, 2 `screen_locked`, 3 `composite`).
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum EventBody<T = GuardedText> {
    // -- Window manager --
    WindowFocused {
        window_id: WindowId,
        app_id: AppId,
        workspace_id: CompositorWorkspaceId,
    } = 0,
    WindowMoved {
        window_id: WindowId,
        from_workspace: CompositorWorkspaceId,
        to_workspace: CompositorWorkspaceId,
    } = 1,
    WorkspaceSwitched {
        from: CompositorWorkspaceId,
        to: CompositorWorkspaceId,
        monitor_id: MonitorId,
    } = 2,
    LayoutChanged {
        workspace_id: CompositorWorkspaceId,
        #[serde(with = "super::exact::identifier")]
        layout_name: String,
    } = 3,
    WmOverlayShown = 4,
    WmOverlayDismissed = 5,

    // -- Profile --
    ProfileActivationBegun {
        target: ProfileId,
        #[serde(with = "super::exact::identifier")]
        trigger: String,
    } = 6,
    ProfileActivated {
        target: ProfileId,
        duration_ms: u32,
    } = 7,
    ProfileDeactivationBegun {
        target: ProfileId,
    } = 8,
    ProfileDeactivated {
        target: ProfileId,
        duration_ms: u32,
    } = 9,
    ProfileActivationFailed {
        target: ProfileId,
        reason: ProfileFailure,
    } = 10,
    /// A profile deactivation did not complete: the secrets daemon
    /// rejected it, or did not confirm it and the hub reconciles with its
    /// state.
    ProfileDeactivationFailed {
        target: ProfileId,
        reason: ProfileFailure,
    } = 11,
    DefaultProfileChanged {
        previous: ProfileId,
        current: ProfileId,
    } = 12,
    ContextChanged {
        #[serde(with = "super::exact::identifier::list")]
        changed_signals: Vec<String>,
    } = 13,

    // -- Clipboard --
    ClipboardChanged {
        entry_id: ClipboardEntryId,
        sensitivity: SensitivityClass,
        #[serde(with = "super::exact::opaque")]
        content_type: String,
        profile_id: ProfileId,
    } = 14,
    ClipboardEntryExpired {
        entry_id: ClipboardEntryId,
    } = 15,
    ClipboardScopeSealed {
        profile_id: ProfileId,
    } = 16,

    // -- Input --
    HotkeyFired {
        #[serde(with = "super::exact::opaque")]
        sequence: String,
        #[serde(with = "super::exact::identifier")]
        layer: String,
        #[serde(with = "super::exact::identifier")]
        action: String,
    } = 17,
    LayerChanged {
        #[serde(with = "super::exact::identifier")]
        from: String,
        #[serde(with = "super::exact::identifier")]
        to: String,
        trigger_app: Option<AppId>,
    } = 18,
    MacroTriggered {
        #[serde(with = "super::exact::identifier")]
        macro_id: String,
        expansion_preview: T,
    } = 19,

    // -- Secrets --
    SecretResolved {
        #[serde(with = "super::exact::identifier")]
        secret_ref: String,
        ttl_remaining_s: u32,
    } = 20,
    SecretExpired {
        #[serde(with = "super::exact::identifier")]
        secret_ref: String,
    } = 21,
    SsoSessionExpired {
        profile_id: ProfileId,
        #[serde(with = "super::exact::identifier")]
        provider: String,
    } = 22,
    /// `profile`'s vault was unlocked.
    VaultUnlocked {
        profile: TrustProfileName,
    } = 23,
    /// The vaults of `profiles` were locked; empty means every vault.
    VaultsLocked {
        profiles: Vec<TrustProfileName>,
    } = 24,
    /// A secret operation was attempted or completed. Published by the
    /// secrets daemon after each secret request, for the hub's audit log.
    /// Never includes the secret value: metadata only.
    SecretOperationAudit {
        action: SecretAction,
        /// Trust profile the operation targeted.
        profile: TrustProfileName,
        /// Secret key name (None for list operations).
        #[serde(with = "super::exact::identifier::audit_key")]
        key: Option<String>,
        /// `DaemonId` of the requester.
        requester: DaemonId,
        /// The requester's name as the hub stated it (if known).
        #[serde(with = "super::exact::identifier::optional")]
        requester_name: Option<String>,
        outcome: SecretOutcome,
    } = 25,

    // -- Launcher --
    AppLaunched {
        app_id: AppId,
        #[serde(with = "super::exact::identifier")]
        launch_action: String,
        profile_id: ProfileId,
    } = 26,
    QuerySubmitted {
        #[serde(with = "super::exact::opaque")]
        query: String,
        result_count: u32,
        latency_ms: u32,
    } = 27,

    // -- System --
    DaemonStarted {
        daemon_id: DaemonId,
        announcement: DaemonAnnouncement,
    } = 28,
    DaemonStopped {
        daemon_id: DaemonId,
        reason: DaemonStop,
    } = 29,
    /// The hub announces a new public key for a principal, which reads its
    /// new keypair and dials again within the grace period.
    KeyRotationPending {
        /// The principal whose key is being rotated.
        #[serde(with = "super::exact::identifier")]
        daemon_name: String,
        /// New X25519 public key (exactly 32 bytes).
        #[serde(deserialize_with = "crate::v1::exact::fixed::tuple")]
        new_pubkey: [u8; 32],
        /// Grace period in seconds before the old key is revoked.
        grace_period_s: u32,
    } = 30,
    /// The registry holds the principal's new key alone.
    KeyRotationComplete {
        #[serde(with = "super::exact::identifier")]
        daemon_name: String,
    } = 31,
    ConfigReloaded {
        daemon_id: DaemonId,
        revision: ConfigRevision,
    } = 32,
    PolicyApplied {
        #[serde(with = "super::exact::identifier")]
        source: String,
        #[serde(with = "super::exact::identifier::list")]
        locked_keys: Vec<String>,
    } = 33,

    // -- Agent lifecycle --
    AgentConnected {
        agent_id: AgentId,
        agent_type: AgentType,
        attestations: Vec<AttestationType>,
    } = 34,
    AgentDisconnected {
        agent_id: AgentId,
        reason: AgentDisconnect,
    } = 35,

    // -- Namespace lifecycle --
    InstallationCreated {
        id: InstallationId,
        org: Option<OrganizationNamespace>,
        machine_binding_present: bool,
    } = 36,

    // -- Authorization broker (defined, not exercised) --
    AuthorizationRequired {
        request_id: Uuid,
        #[serde(with = "super::exact::identifier")]
        operation: String,
        missing_attestations: Vec<AttestationType>,
        expires_at: Timestamp,
    } = 37,
    AuthorizationGrant {
        request_id: Uuid,
        delegator: AgentId,
        scope: CapabilitySet,
        ttl_seconds: u32,
        point_of_use_filter: Option<OciReference>,
    } = 38,
    AuthorizationDenied {
        request_id: Uuid,
        reason: AuthorizationDenial,
    } = 39,
    AuthorizationTimeout {
        request_id: Uuid,
    } = 40,
    DelegationRevoked {
        delegation_id: Uuid,
        revoker: AgentId,
        reason: DelegationRevocation,
    } = 41,
    HeartbeatRenewed {
        delegation_id: Uuid,
        renewal_source: AgentId,
        next_deadline: Timestamp,
    } = 42,

    // -- Federation (defined, not exercised) --
    FederationSessionEstablished {
        session_id: Uuid,
        remote_installation: InstallationId,
    } = 43,
    FederationSessionTerminated {
        session_id: Uuid,
        reason: FederationTermination,
    } = 44,

    // -- Device posture --
    PostureEvaluated {
        secure_boot: Option<bool>,
        disk_encrypted: Option<bool>,
        screen_locked: Option<bool>,
        composite: super::PerMille,
    } = 45,
}

#[macro_use]
mod named_and_redacted;

macro_rules! message_fields {
    (
        $message:ident $(<$($storage:ident),+>)? $(from $borrowed:ident)?
        sensitive {
            $( $sens_variant:ident { $($sens_field:ident $( => $redact:tt)?),* } ),* $(,)?
        }
        transparent {
            $( $name:ident $({ $($field:ident),* })? ),* $(,)?
        }
    ) => {
        message_fields!(@ownership $message $(<$($storage),+>)? $(from $borrowed)?
            [$( $sens_variant { $($sens_field $( => $redact)?),* } ),*]
            [$( $name $({ $($field),* })? ),*]
        );

        impl fmt::Debug for $message {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(
                        Self::$sens_variant { $($sens_field),* } => {
                            let mut s = f.debug_struct(stringify!($sens_variant));
                            $(
                                message_fields!(@field s, $sens_field $( => $redact)?);
                            )*
                            s.finish()
                        }
                    )*
                    $(
                        Self::$name $({ $($field),* })? => {
                            let mut s = f.debug_struct(stringify!($name));
                            $( $(s.field(stringify!($field), $field);)* )?
                            s.finish()
                        }
                    )*
                }
            }
        }
    };
    (@ownership $message:ident [] $transparent:tt) => {
        impl TryFrom<&$message> for $message {
            type Error = std::collections::TryReserveError;

            fn try_from(body: &$message) -> Result<Self, Self::Error> {
                message_fields!(@convert body, $message, unused, unused, [] $transparent)
            }
        }
    };
    (@ownership $message:ident<B> $sensitive:tt $transparent:tt) => {
        message_fields!(@private $message, [u8], SensitiveBytes, $sensitive $transparent);
    };
    (@ownership $message:ident<T> from $borrowed:ident $sensitive:tt $transparent:tt) => {
        impl<'frame> $borrowed<'frame> {
            /// Acquire a preview only after publisher authorization.
            ///
            /// # Errors
            /// Returns the first metadata or preview reservation refusal.
            pub fn protect(
                &self,
                copy: impl FnOnce(&'frame str) -> Result<GuardedText, std::collections::TryReserveError>,
            ) -> Result<$message<GuardedText>, std::collections::TryReserveError> {
                message_fields!(@convert self, $message, copy, copy, $sensitive $transparent)
            }
        }

        impl TryFrom<&$borrowed<'_>> for $message<GuardedText> {
            type Error = std::collections::TryReserveError;

            fn try_from(event: &$borrowed<'_>) -> Result<Self, Self::Error> {
                event.protect(GuardedText::try_from)
            }
        }
    };
    (@ownership $message:ident<T> $sensitive:tt $transparent:tt) => {
        message_fields!(@private $message, str, GuardedText, $sensitive $transparent);
    };
    (@private $message:ident, $source:ty, $owned:ty, $sensitive:tt $transparent:tt) => {
        impl $message<&$source> {
            fn acquire_with<E: From<std::collections::TryReserveError>>(
                &self,
                copy: impl FnOnce(&$source) -> Result<$owned, E>,
            ) -> Result<$message<$owned>, E> {
                message_fields!(@convert self, $message, copy, copy, $sensitive $transparent)
            }
        }
    };
    (@ownership $message:ident<$binary:ident, $utf8:ident> from $borrowed:ident $sensitive:tt $transparent:tt) => {
        impl<'frame> $borrowed<'frame> {
            /// Transfer only a fully admitted message into local storage.
            ///
            /// # Errors
            /// A failed reservation or copy discards every earlier guarded field.
            pub fn protect<E: From<std::collections::TryReserveError>>(
                &self,
                bytes: impl FnOnce(&'frame [u8]) -> Result<SensitiveBytes, E>,
                mut text: impl FnMut(&'frame str) -> Result<GuardedText, E>,
            ) -> Result<$message<SensitiveBytes, GuardedText>, E> {
                message_fields!(@convert self, $message, bytes, text, $sensitive $transparent)
            }
        }
    };
    (@convert $value:ident, $message:ident, $bytes:ident, $text:ident,
        [$( $variant:ident { $($field:ident $( => $redact:tt)?),* } ),*]
        [$( $plain:ident $({ $($other:ident),* })? ),*]
    ) => {
                Ok(match $value {
                    $(Self::$variant { $($field),* } => $message::$variant {
                        $($field: message_fields!(@own $bytes, $text, $field $( => $redact)?)),*
                    },)*
                    $(Self::$plain $({ $($other),* })? => $message::$plain $({
                        $($other: acquisition::Field::retain($other)?),*
                    })?,)*
                })
    };
    (@own $bytes:ident, $text:ident, $field:ident => REDACTED) => { $bytes(*$field)? };
    (@own $bytes:ident, $text:ident, $field:ident => BORROWED) => { $text(*$field)? };
    (@own $bytes:ident, $text:ident, $field:ident => OPTIONAL) => { $field.map($text).transpose()? };
    (@own $bytes:ident, $text:ident, $field:ident => PREVIEWS) => {{
        let mut owned = super::reserved($field.len())?;
        for row in $field {
            owned.push(row.try_map_preview(&mut $text)?);
        }
        owned
    }};
    (@own $bytes:ident, $text:ident, $field:ident) => { acquisition::Field::retain($field)? };
    (@field $s:expr, $field:ident => REDACTED) => {
        $s.field(stringify!($field), &format_args!("[REDACTED; {} bytes]", $field.len()));
    };
    (@field $s:expr, $field:ident => $private:ident) => {
        let _ = $field;
        $s.field(stringify!($field), &"[REDACTED]");
    };
    (@field $s:expr, $field:ident) => {
        $s.field(stringify!($field), $field);
    };
}

named_and_redacted! {
    SecretsBody<B>
    sensitive {
        SecretSet { profile, key, value => REDACTED },
        FactorSubmit { factor_id, key_material => REDACTED, profile, audit_metadata },
    }
    transparent {
        SecretGet { profile, key },
        SecretDelete { profile, key },
        SecretList { profile },
        VaultAuthQuery { profile },
        Lock { profile },
        SecretsState,
        TransitionExecute { intent },
        TransitionExecutionLookup { intent },
    }
}

named_and_redacted! {
    HubRequest
    sensitive {}
    transparent {
        ProfileTransition { intent },
        ProfileTransitionLookup { intent },
        ProfileReceiptLookup { intent },
        ProfileList,
        SetDefaultProfile { profile_name },
        Status,
        KeyRotation,
    }
}

named_and_redacted! {
    WindowManagerRequest
    sensitive {}
    transparent {
        WmListWindows,
        WmActivateWindow { window_id },
        WmHints,
        WmActivateOverlay { activation },
    }
}

named_and_redacted! {
    LauncherRequest
    sensitive {}
    transparent {
        LaunchQuery { query, max_results, profile, window_app_ids },
        LaunchChoice { app_id, query, profile },
        LaunchUsage { profile, query },
        LaunchForget { profile, target },
        LaunchExecute { request },
        KeyringUnlock { profile },
        LaunchDefaultApps { launch_names },
    }
}

named_and_redacted! {
    ClipboardRequest
    sensitive {}
    transparent {
        ClipboardHistory { profile, limit },
        ClipboardClear { profile },
        ClipboardGet { entry_id },
    }
}

named_and_redacted! {
    InputRequest
    sensitive {}
    transparent {
        InputLayersList,
        InputStatus,
    }
}

named_and_redacted! {
    SnippetsBody<T>
    sensitive {
        SnippetAdd { profile, trigger, template => BORROWED },
    }
    transparent {
        SnippetList { profile },
        SnippetExpand { profile, trigger },
    }
}

named_and_redacted! {
    DaemonRequest
    sensitive {}
    transparent {
        ConfigStatus,
    }
}

named_and_redacted! {
    ReplyBody<B, T> from BorrowedReply
    sensitive {
        SecretGet { key, value => REDACTED, denial },
        ClipboardGet { content => OPTIONAL, content_type },
        ClipboardHistory { entries => PREVIEWS },
        SnippetList { snippets => PREVIEWS },
        SnippetExpand { expanded => OPTIONAL },
    }
    transparent {
        SecretSet { success, denial },
        SecretDelete { success, denial },
        SecretList { keys, denial },
        ProfileTransition { operation_id, result },
        ProfileReceipt { operation_id, result },
        ProfileList { profiles },
        SetDefaultProfile { success },
        Status { default_profile, daemon_uptimes_ms, vaults, enforcement, connections },
        UnlockRejected { reason, profile },
        Lock { success, profiles_locked },
        Factor { accepted, unlock_complete, remaining_factors, remaining_additional, profile, error },
        VaultAuth { profile, enrolled_factors, auth_policy, partial_in_progress, received_factors },
        VaultAuthFailed { profile, error },
        SecretsState { active_profiles, lock_state },
        WmListWindows { windows },
        WmActivateWindow { success },
        WmHints { hints },
        WmActivateOverlay,
        LaunchQuery { results, matched, total, standings },
        LaunchChoice { recorded },
        LaunchUsage { profile, usage },
        LaunchForget { profile, forgotten },
        LaunchExecute { outcome },
        KeyringUnlockFailed { profile, reason },
        LaunchDefaultApps { resolved },
        ClipboardClear { success },
        InputLayersList { layers },
        InputStatus { active_layer, grabbed_devices, remapping_active },
        SnippetAdd { success },
        KeyRotation { error },
        ConfigStatus { daemon, status },
    }
}

named_and_redacted! {
    EventBody<T> from BorrowedEvent
    sensitive {
        MacroTriggered { macro_id, expansion_preview => BORROWED },
    }
    transparent {
        WindowFocused { window_id, app_id, workspace_id },
        WindowMoved { window_id, from_workspace, to_workspace },
        WorkspaceSwitched { from, to, monitor_id },
        LayoutChanged { workspace_id, layout_name },
        WmOverlayShown,
        WmOverlayDismissed,
        ProfileActivationBegun { target, trigger },
        ProfileActivated { target, duration_ms },
        ProfileDeactivationBegun { target },
        ProfileDeactivated { target, duration_ms },
        ProfileActivationFailed { target, reason },
        ProfileDeactivationFailed { target, reason },
        DefaultProfileChanged { previous, current },
        ContextChanged { changed_signals },
        ClipboardChanged { entry_id, sensitivity, content_type, profile_id },
        ClipboardEntryExpired { entry_id },
        ClipboardScopeSealed { profile_id },
        HotkeyFired { sequence, layer, action },
        LayerChanged { from, to, trigger_app },
        SecretResolved { secret_ref, ttl_remaining_s },
        SecretExpired { secret_ref },
        SsoSessionExpired { profile_id, provider },
        VaultUnlocked { profile },
        VaultsLocked { profiles },
        SecretOperationAudit { action, profile, key, requester, requester_name, outcome },
        AppLaunched { app_id, launch_action, profile_id },
        QuerySubmitted { query, result_count, latency_ms },
        DaemonStarted { daemon_id, announcement },
        DaemonStopped { daemon_id, reason },
        KeyRotationPending { daemon_name, new_pubkey, grace_period_s },
        KeyRotationComplete { daemon_name },
        ConfigReloaded { daemon_id, revision },
        PolicyApplied { source, locked_keys },
        AgentConnected { agent_id, agent_type, attestations },
        AgentDisconnected { agent_id, reason },
        InstallationCreated { id, org, machine_binding_present },
        AuthorizationRequired { request_id, operation, missing_attestations, expires_at },
        AuthorizationGrant { request_id, delegator, scope, ttl_seconds, point_of_use_filter },
        AuthorizationDenied { request_id, reason },
        AuthorizationTimeout { request_id },
        DelegationRevoked { delegation_id, revoker, reason },
        HeartbeatRenewed { delegation_id, renewal_source, next_deadline },
        FederationSessionEstablished { session_id, remote_installation },
        FederationSessionTerminated { session_id, reason },
        PostureEvaluated { secure_boot, disk_encrypted, screen_locked, composite },
    }
}
