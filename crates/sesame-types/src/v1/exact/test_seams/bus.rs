//! One literal per variant of every bus message, in the order of their
//! numbers. A variant added without one is refused as a number past the last.
//! Only empty synthetic secrets enter these tables.

use super::{Decode, Encode, codec, complete, inspect_cases, refuses, vector};
use crate::v1::{
    ClipboardOperation as Clip, ClipboardRequest, Daemon, DaemonOperation, DaemonRequest,
    DaemonUptime, Event, EventKind as E, HubOperation as Hub, HubRequest, InputOperation,
    InputRequest, LauncherOperation as Launch, LauncherRequest, ReceiptResult, Reply,
    ReplyKind as R, Request, RequestRoute, SecretsOperation as Sec, SecretsRequest,
    SnippetsOperation as Snip, SnippetsRequest, TransitionFailure, WindowManagerOperation as Wm,
    WindowManagerRequest,
};

/// A UUID, a profile name, an empty byte string and an empty array.
const ID: &[u8] = b"\x500123456789abcdef";
const P: &[u8] = b"\x61p";
const NO_BYTES: &[u8] = b"\x40";
const NONE: &[u8] = b"\x80";
const TRUE: &[u8] = b"\xf5";
/// 32 bytes under their two-byte head.
const DIGEST: &[u8] = b"\x58\x200123456789abcdef0123456789abcdef";

/// A map of fewer than 24 fields, each a key and its encoded value.
fn map(fields: &[(u8, &[u8])]) -> Vec<u8> {
    let mut wire = vec![0xa0 | u8::try_from(fields.len()).unwrap()];
    for (key, value) in fields {
        wire.push(*key);
        wire.extend_from_slice(value);
    }
    wire
}

/// Variant `number` holding `payload`.
fn of(number: u8, payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![0x82];
    if number >= 24 {
        wire.push(0x18);
    }
    wire.push(number);
    wire.extend_from_slice(payload);
    wire
}

/// Variant `number` holding named `fields`.
fn with(number: u8, fields: &[(u8, &[u8])]) -> Vec<u8> {
    of(number, &map(fields))
}

fn intent() -> Vec<u8> {
    map(&[(0, ID), (1, ID), (2, P), (3, ID), (4, &[0])])
}

#[track_caller]
fn table<T: Encode + Decode, K: PartialEq + std::fmt::Debug>(
    cases: &[(Vec<u8>, K)],
    kind: impl Fn(&T) -> K,
) {
    let cases: Vec<(&[u8], &K)> = cases.iter().map(|(wire, kind)| (&wire[..], kind)).collect();
    inspect_cases(&cases, |decoded: &T, expected| {
        assert_eq!(kind(decoded), **expected);
    });
}

#[test]
fn every_secrets_request() {
    let intent = intent();
    table(
        &[
            (with(0, &[(0, P), (1, b"\x41k")]), Sec::SecretGet),
            (
                with(1, &[(0, P), (1, b"\x41k"), (2, NO_BYTES)]),
                Sec::SecretSet,
            ),
            (with(2, &[(0, P), (1, b"\x41k")]), Sec::SecretDelete),
            (with(3, &[(0, P)]), Sec::SecretList),
            (
                with(
                    4,
                    &[(0, &[0]), (1, NO_BYTES), (2, P), (3, b"\xa1\x41z\x41x")],
                ),
                Sec::FactorSubmit,
            ),
            (with(5, &[(0, P)]), Sec::VaultAuthQuery),
            (with(6, &[]), Sec::Lock),
            (vec![7], Sec::SecretsState),
            (with(8, &[(0, &intent)]), Sec::TransitionExecute),
            (with(9, &[(0, &intent)]), Sec::TransitionExecutionLookup),
        ],
        SecretsRequest::kind,
    );
}

#[test]
fn every_hub_request() {
    let intent = intent();
    table(
        &[
            (with(0, &[(0, &intent)]), Hub::ProfileTransition),
            (with(1, &[(0, &intent)]), Hub::ProfileTransitionLookup),
            (with(2, &[(0, &intent)]), Hub::ProfileReceiptLookup),
            (vec![3], Hub::ProfileList),
            (with(4, &[(0, P)]), Hub::SetDefaultProfile),
            (vec![5], Hub::Status),
            (vec![6], Hub::KeyRotation),
        ],
        HubRequest::kind,
    );
}

#[test]
fn every_window_manager_request() {
    table(
        &[
            (vec![0], Wm::WmListWindows),
            (with(1, &[(0, b"\x41w")]), Wm::WmActivateWindow),
            (vec![2], Wm::WmHints),
            (with(3, &[(0, &[2])]), Wm::WmActivateOverlay),
        ],
        WindowManagerRequest::kind,
    );
}

#[test]
fn every_launcher_request() {
    let target = with(0, &[(0, b"\x41a")]);
    table(
        &[
            (
                with(0, &[(0, NO_BYTES), (1, &[7]), (3, NONE)]),
                Launch::LaunchQuery,
            ),
            (
                with(1, &[(0, b"\x41a"), (1, NO_BYTES)]),
                Launch::LaunchChoice,
            ),
            (with(2, &[]), Launch::LaunchUsage),
            (with(3, &[(1, &[0])]), Launch::LaunchForget),
            (
                with(4, &[(0, &target), (2, NONE), (3, NONE), (4, NONE)]),
                Launch::LaunchExecute,
            ),
            (with(5, &[(0, P)]), Launch::KeyringUnlock),
            (with(6, &[(0, NONE)]), Launch::LaunchDefaultApps),
        ],
        LauncherRequest::kind,
    );
}

#[test]
fn every_clipboard_input_snippet_and_daemon_request() {
    table(
        &[
            (with(0, &[(0, P), (1, &[7])]), Clip::ClipboardHistory),
            (with(1, &[(0, P)]), Clip::ClipboardClear),
            (with(2, &[(0, ID)]), Clip::ClipboardGet),
        ],
        ClipboardRequest::kind,
    );
    table(
        &[
            (vec![0], InputOperation::InputLayersList),
            (vec![1], InputOperation::InputStatus),
        ],
        InputRequest::kind,
    );
    table(
        &[
            (with(0, &[(0, P)]), Snip::SnippetList),
            (with(1, &[(0, P), (1, b"\x41t")]), Snip::SnippetExpand),
            (
                with(2, &[(0, P), (1, b"\x41t"), (2, NO_BYTES)]),
                Snip::SnippetAdd,
            ),
        ],
        SnippetsRequest::kind,
    );
    table(
        &[(vec![0], DaemonOperation::ConfigStatus)],
        DaemonRequest::kind,
    );
}

/// The family's number encloses the family's own literal, and the route read
/// in the frame is the constructed request's.
#[test]
fn every_family_is_routed_to_its_daemon() {
    let cases = [
        (of(0, &[7]), RequestRoute::Secrets(Sec::SecretsState)),
        (of(1, &[5]), RequestRoute::Hub(Hub::Status)),
        (of(2, &[2]), RequestRoute::WindowManager(Wm::WmHints)),
        (
            of(3, &with(2, &[])),
            RequestRoute::Launcher(Launch::LaunchUsage),
        ),
        (
            of(4, &with(1, &[(0, P)])),
            RequestRoute::Clipboard(Clip::ClipboardClear),
        ),
        (
            of(5, &[0]),
            RequestRoute::Input(InputOperation::InputLayersList),
        ),
        (
            of(6, &with(0, &[(0, P)])),
            RequestRoute::Snippets(Snip::SnippetList),
        ),
        (
            with(7, &[(0, &[1]), (1, &[0])]),
            RequestRoute::Daemon {
                daemon: Daemon::Secrets,
                request: DaemonOperation::ConfigStatus,
            },
        ),
    ];
    table(&cases, Request::route);
    for ((wire, route), server) in cases.iter().zip([
        Daemon::Secrets,
        Daemon::Profile,
        Daemon::Wm,
        Daemon::Launcher,
        Daemon::Clipboard,
        Daemon::Input,
        Daemon::Snippets,
        Daemon::Secrets,
    ]) {
        let mut codec = codec();
        let inspected = codec.inspect::<Request>(wire).unwrap();
        assert_eq!(inspected.view().route(), *route);
        assert_eq!(route.server(), server);
    }
}

/// A receipt's own bytes are pinned beside its verifier (`sesame-profile`,
/// `tests/v1/receipt.rs`). Here a refusal and a receipt without the record
/// its acknowledgement covers are told apart from one.
#[test]
fn a_receipt_is_found_or_refused() {
    complete(&of(1, &[2]), |result: &ReceiptResult| {
        assert_eq!(
            *result,
            ReceiptResult::Refused(TransitionFailure::InvalidIntent)
        );
    });
    refuses::<ReceiptResult>(&of(0, &map(&[(0, NO_BYTES)])));
    refuses::<ReceiptResult>(&of(0, &[2]));
    refuses::<ReceiptResult>(&of(1, &[4]));
}

#[test]
fn an_uptime_is_a_sessions_and_an_integer() {
    vector(
        &DaemonUptime {
            daemon_id: crate::v1::DaemonId::from_uuid(uuid::Uuid::nil()),
            uptime_ms: 128,
        },
        &[&b"\xa2\x00\x50"[..], &[0; 16], &[0x01, 0x18, 0x80]].concat(),
    );
}

#[test]
fn every_reply() {
    let connections = map(&[(0, NONE), (1, &[0])]);
    let resolved = map(&[(0, NONE), (1, NONE)]);
    let status = map(&[(2, b"\xa2\x00\x00\x01\x00"), (3, &[0])]);
    let account = map(&[
        (0, P),
        (1, NONE),
        (2, b"\x82\x01\xa1\x00\x00"),
        (3, NONE),
        (4, &connections),
    ]);
    table(
        &[
            // Denied: the vault is locked.
            (of(0, &[0x82, 1, 0]), R::SecretGet),
            (of(1, &[0]), R::SecretSet),
            (of(2, &[0]), R::SecretDelete),
            (of(3, b"\x82\x00\x80"), R::SecretList),
            (
                with(4, &[(0, ID), (1, &[0x82, 0, 0])]),
                R::ProfileTransition,
            ),
            (with(5, &[(0, ID), (1, &[0x82, 1, 0])]), R::ProfileReceipt),
            (with(6, &[(0, NONE)]), R::ProfileList),
            (with(7, &[(0, TRUE)]), R::SetDefaultProfile),
            (of(8, &account), R::Status),
            (with(9, &[(0, &[0])]), R::UnlockRejected),
            (with(10, &[(0, TRUE), (1, NONE)]), R::Lock),
            (with(11, &[(0, P), (1, &[0])]), R::Factor),
            (with(12, &[(0, P), (1, NONE), (2, &[0])]), R::VaultAuth),
            (with(13, &[(0, P), (1, &[0])]), R::VaultAuthFailed),
            (with(14, &[(0, NONE), (1, &[0x82, 1, 0])]), R::SecretsState),
            (with(15, &[(0, NONE)]), R::WmListWindows),
            (with(16, &[(0, TRUE)]), R::WmActivateWindow),
            (with(17, &[(0, NONE)]), R::WmHints),
            (vec![18], R::WmActivateOverlay),
            (
                with(19, &[(0, NONE), (1, &[0]), (2, &[0]), (3, NONE)]),
                R::LaunchQuery,
            ),
            (with(20, &[(0, TRUE)]), R::LaunchChoice),
            (with(21, &[(0, P), (1, &[1])]), R::LaunchUsage),
            (with(22, &[(0, P), (1, &[0x82, 0, 7])]), R::LaunchForget),
            (with(23, &[(0, &[0x82, 3, 0x82, 0, 5])]), R::LaunchExecute),
            (with(24, &[(0, P), (1, &[0])]), R::KeyringUnlockFailed),
            (with(25, &[(0, &resolved)]), R::LaunchDefaultApps),
            (with(26, &[(0, NONE)]), R::ClipboardHistory),
            (with(27, &[(0, TRUE)]), R::ClipboardClear),
            (with(28, &[]), R::ClipboardGet),
            (with(29, &[(0, NONE)]), R::InputLayersList),
            (
                with(30, &[(0, b"\x41l"), (1, NONE), (2, TRUE)]),
                R::InputStatus,
            ),
            (with(31, &[(0, NONE)]), R::SnippetList),
            (with(32, &[]), R::SnippetExpand),
            (with(33, &[(0, TRUE)]), R::SnippetAdd),
            (with(34, &[]), R::KeyRotation),
            (with(35, &[(0, &[1]), (1, &status)]), R::ConfigStatus),
        ],
        Reply::kind,
    );
}

/// The announcement, installation and instant several events carry.
fn nested() -> [Vec<u8>; 3] {
    let process = map(&[(0, &[0]), (1, &[0]), (3, &[0]), (4, &[0]), (5, &[0])]);
    [
        map(&[
            (0, ID),
            (1, &[0x61, b'1']),
            (2, &[0]),
            (3, &[1]),
            (4, &process),
        ]),
        map(&[(0, ID), (2, ID)]),
        map(&[(0, &[7])]),
    ]
}

/// The events of the window manager, the profiles, the clipboard, the input
/// and the secrets daemons: numbers 0 to 27.
fn desktop() -> Vec<(Vec<u8>, E)> {
    vec![
        (
            with(0, &[(0, ID), (1, b"\x41a"), (2, ID)]),
            E::WindowFocused,
        ),
        (with(1, &[(0, ID), (1, ID), (2, ID)]), E::WindowMoved),
        (with(2, &[(0, ID), (1, ID), (2, ID)]), E::WorkspaceSwitched),
        (with(3, &[(0, ID), (1, b"\x41l")]), E::LayoutChanged),
        (vec![4], E::WmOverlayShown),
        (vec![5], E::WmOverlayDismissed),
        (
            with(6, &[(0, ID), (1, b"\x41t")]),
            E::ProfileActivationBegun,
        ),
        (with(7, &[(0, ID), (1, &[5])]), E::ProfileActivated),
        (with(8, &[(0, ID)]), E::ProfileDeactivationBegun),
        (with(9, &[(0, ID), (1, &[5])]), E::ProfileDeactivated),
        (with(10, &[(0, ID), (1, &[0])]), E::ProfileActivationFailed),
        (
            with(11, &[(0, ID), (1, &[2])]),
            E::ProfileDeactivationFailed,
        ),
        (with(12, &[(0, ID), (1, ID)]), E::DefaultProfileChanged),
        (with(13, &[(0, NONE)]), E::ContextChanged),
        (
            with(14, &[(0, ID), (1, &[0]), (2, NO_BYTES), (3, ID)]),
            E::ClipboardChanged,
        ),
        (with(15, &[(0, ID)]), E::ClipboardEntryExpired),
        (with(16, &[(0, ID)]), E::ClipboardScopeSealed),
        (
            with(17, &[(0, NO_BYTES), (1, b"\x41l"), (2, b"\x41a")]),
            E::HotkeyFired,
        ),
        (with(18, &[(0, b"\x41a"), (1, b"\x41b")]), E::LayerChanged),
        (with(19, &[(0, b"\x41m"), (1, NO_BYTES)]), E::MacroTriggered),
        (with(20, &[(0, b"\x41k"), (1, &[7])]), E::SecretResolved),
        (with(21, &[(0, b"\x41k")]), E::SecretExpired),
        (with(22, &[(0, ID), (1, b"\x41s")]), E::SsoSessionExpired),
        (with(23, &[(0, P)]), E::VaultUnlocked),
        (with(24, &[(0, NONE)]), E::VaultsLocked),
        // The user's listing, which names no key.
        (
            with(25, &[(0, &[3]), (1, P), (3, ID), (4, &[1]), (5, &[0])]),
            E::SecretOperationAudit,
        ),
        (
            with(26, &[(0, b"\x41a"), (1, b"\x41x"), (2, ID)]),
            E::AppLaunched,
        ),
        (
            with(27, &[(0, NO_BYTES), (1, &[0]), (2, &[1])]),
            E::QuerySubmitted,
        ),
    ]
}

#[test]
fn every_event() {
    let [announcement, installation, instant] = nested();
    let mut cases = desktop();
    cases.extend([
        (with(28, &[(0, ID), (1, &announcement)]), E::DaemonStarted),
        (with(29, &[(0, ID), (1, &[0])]), E::DaemonStopped),
        (
            with(30, &[(0, &[0x82, 0, 2]), (1, DIGEST), (2, &[7])]),
            E::KeyRotationPending,
        ),
        (with(31, &[(0, &[1])]), E::KeyRotationComplete),
        (with(32, &[(0, ID), (1, DIGEST)]), E::ConfigReloaded),
        (with(33, &[(0, b"\x41s"), (1, NONE)]), E::PolicyApplied),
        (
            with(34, &[(0, ID), (1, &[0]), (2, NONE)]),
            E::AgentConnected,
        ),
        (with(35, &[(0, ID), (1, &[1])]), E::AgentDisconnected),
        (
            with(36, &[(0, &installation), (2, TRUE)]),
            E::InstallationCreated,
        ),
        (
            with(37, &[(0, ID), (1, b"\x61x"), (2, NONE), (3, &instant)]),
            E::AuthorizationRequired,
        ),
        (
            with(38, &[(0, ID), (1, ID), (2, b"\xa0"), (3, &[7])]),
            E::AuthorizationGrant,
        ),
        (with(39, &[(0, ID), (1, &[1])]), E::AuthorizationDenied),
        (with(40, &[(0, ID)]), E::AuthorizationTimeout),
        (
            with(41, &[(0, ID), (1, ID), (2, &[0])]),
            E::DelegationRevoked,
        ),
        (
            with(42, &[(0, ID), (1, ID), (2, &instant)]),
            E::HeartbeatRenewed,
        ),
        (
            with(43, &[(0, ID), (1, &installation)]),
            E::FederationSessionEstablished,
        ),
        (
            with(44, &[(0, ID), (1, &[1])]),
            E::FederationSessionTerminated,
        ),
        (with(45, &[(3, &[7])]), E::PostureEvaluated),
    ]);
    table(&cases, Event::kind);
    for (wire, kind) in &cases {
        let mut codec = codec();
        assert_eq!(codec.inspect::<Event>(wire).unwrap().view().kind(), *kind);
    }
}
