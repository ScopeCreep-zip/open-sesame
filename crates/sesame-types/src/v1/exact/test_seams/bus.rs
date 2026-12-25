//! Independent positional fixtures. Only empty synthetic secrets enter these tables.

use super::{archive, check_cases, decode};
use crate::v1::{
    ClipboardRequest, ConfigApplication, DaemonRequest, EventBody, ForgetResult, ForgetTarget,
    HelperReport, HubRequest, InputRequest, LaunchDenial, LaunchFailure, LaunchFault,
    LaunchOutcome, LaunchTarget, LaunchUnconfirmed, LauncherRequest, ReceiptResult, ReplyBody,
    RequestBody, RotationFailure, SecretDenialReason, SecretsBody, SnippetsBody, TransitionStatus,
    UsageResult, VaultInventory, VaultsObserved, WindowManagerRequest,
};

const ID: &[u8] = b"\x100123456789abcdef";
const REVISION: &[u8] = b"0123456789abcdef0123456789abcdef";
const INSTALLATION: &[u8] = b"\x100123456789abcdef\x00\x10fedcba9876543210\x00";
const INTENT: &[u8] = b"\x100123456789abcdef\x10fedcba9876543210\x01p\x10abcdefghijklmnop\x00\x00";

// Match exhaustively so adding a variant also requires a complete literal.
macro_rules! variants {
    ($test:ident, $ty:ty, $($pattern:pat => $bytes:expr),+ $(,)?) => {
        #[test]
        fn $test() {
            fn label(value: $ty) -> &'static str {
                match value {
                    $($pattern => stringify!($pattern)),+
                }
            }
            check_cases(
                &[$(($bytes, stringify!($pattern))),+],
                |bytes| decode::<$ty>(bytes).map(label),
                |bytes| archive::decode::<$ty>(bytes).map(label),
                |actual, &expected| assert_eq!(actual, expected),
            );
        }
    };
}

variants!(request, RequestBody<&[u8], &str>,
    RequestBody::Secrets(_) => &[0, 7],
    RequestBody::Hub(_) => &[1, 5],
    RequestBody::WindowManager(_) => &[2, 2],
    RequestBody::Launcher(_) => &[3, 6, 0],
    RequestBody::Clipboard(_) => &[4, 1, 1, b'p'],
    RequestBody::Input(_) => &[5, 0],
    RequestBody::Snippets(_) => &[6, 0, 1, b'p'],
    RequestBody::Daemon { .. } => &[7, 1, 0],
);

variants!(secrets, SecretsBody<&[u8]>,
    SecretsBody::SecretGet { .. } => &[0, 1, b'p', 1, b'k'],
    SecretsBody::SecretSet { .. } => &[1, 1, b'p', 1, b'k', 0],
    SecretsBody::SecretDelete { .. } => &[2, 1, b'p', 1, b'k'],
    SecretsBody::SecretList { .. } => &[3, 1, b'p'],
    SecretsBody::FactorSubmit { .. } => &[4, 1, 0, 1, b'p', 0],
    SecretsBody::VaultAuthQuery { .. } => &[5, 1, b'p'],
    SecretsBody::Lock { .. } => &[6, 0],
    SecretsBody::SecretsState => &[7],
    SecretsBody::TransitionExecute { .. } => &[&[8], INTENT].concat(),
    SecretsBody::TransitionExecutionLookup { .. } => &[&[9], INTENT].concat(),
);

variants!(hub, HubRequest,
    HubRequest::ProfileTransition { .. } => &[&[0], INTENT].concat(),
    HubRequest::ProfileTransitionLookup { .. } => &[&[1], INTENT].concat(),
    HubRequest::ProfileReceiptLookup { .. } => &[&[2], INTENT].concat(),
    HubRequest::ProfileList => &[3],
    HubRequest::SetDefaultProfile { .. } => &[4, 1, b'p'],
    HubRequest::Status => &[5],
    HubRequest::KeyRotation => &[6],
);

variants!(window_manager, WindowManagerRequest,
    WindowManagerRequest::WmListWindows => &[0],
    WindowManagerRequest::WmActivateWindow { .. } => &[1, 1, b'w'],
    WindowManagerRequest::WmHints => &[2],
    WindowManagerRequest::WmActivateOverlay { .. } => &[3, 2],
);

variants!(launcher, LauncherRequest,
    LauncherRequest::LaunchQuery { .. } => &[0, 0, 7, 0, 0],
    LauncherRequest::LaunchChoice { .. } => &[1, 1, b'a', 0, 0],
    LauncherRequest::LaunchUsage { .. } => &[2, 0, 0],
    LauncherRequest::LaunchForget { .. } => &[3, 0, 0],
    LauncherRequest::LaunchExecute { .. } => &[4, 0, 1, b'a', 0, 0, 0, 0, 0, 0],
    LauncherRequest::KeyringUnlock { .. } => &[5, 1, b'p'],
    LauncherRequest::LaunchDefaultApps { .. } => &[6, 0],
);

variants!(clipboard, ClipboardRequest,
    ClipboardRequest::ClipboardHistory { .. } => &[0, 1, b'p', 7],
    ClipboardRequest::ClipboardClear { .. } => &[1, 1, b'p'],
    ClipboardRequest::ClipboardGet { .. } => &[&[2], ID].concat(),
);

variants!(input, InputRequest,
    InputRequest::InputLayersList => &[0],
    InputRequest::InputStatus => &[1],
);

variants!(snippets, SnippetsBody<&str>,
    SnippetsBody::SnippetList { .. } => &[0, 1, b'p'],
    SnippetsBody::SnippetExpand { .. } => &[1, 1, b'p', 1, b't'],
    SnippetsBody::SnippetAdd { .. } => &[2, 1, b'p', 1, b't', 0],
);

variants!(daemon, DaemonRequest, DaemonRequest::ConfigStatus => &[0]);

// The receipt retains its LF, followed by two digests, the sequence and
// the two independent signatures. Admission does not verify the signatures.
variants!(receipt, ReceiptResult,
    ReceiptResult::Found { .. } => &[b"\0\x03{}\n".as_slice(), &[0; 131], &[0; 64]].concat(),
    ReceiptResult::Refused { .. } => &[1, 2],
);

#[test]
fn nested_records_refuse_unknown_fields() {
    use crate::v1::{Geometry, OciReference, Padding, Timestamp, Window};
    fn closed<T: super::DecodeOwned>(fields: &str) {
        let valid = format!("{{{fields}}}");
        assert!(archive::decode::<T>(valid.as_bytes()).is_ok());
        for document in [
            format!(r#"{{"extra":0,{fields}}}"#),
            format!(r#"{{{fields},"extra":0}}"#),
        ] {
            assert!(archive::decode::<T>(document.as_bytes()).is_err());
        }
    }
    closed::<Geometry>(r#""x":0,"y":0,"width":1,"height":1"#);
    closed::<Padding>(r#""top":0,"right":0,"bottom":0,"left":0"#);
    closed::<Timestamp>(r#""monotonic_ns":7,"wall_ms":null"#);
    closed::<OciReference>(
        r#""registry":"r","principal":"p","scope":"s","revision":"v","provenance":null"#,
    );
    closed::<Window>(
        r#""id":"00000000-0000-0000-0000-000000000001","app_id":"a","title":"title","is_focused":false"#,
    );
}

#[test]
fn window_titles_preserve_the_original_utf8() {
    use crate::v1::Window;
    let frame = [ID, b"\x01a\x03e\xcc\x81", &[0, 0, 0, 1, 0, 0, 0]].concat();
    let window = super::decode::<Window>(&frame).unwrap();
    assert_eq!(window.title, "e\u{301}");
    assert!(window.is_focused);
    let invalid = [ID, b"\x01a\x01\xff", &[0, 0, 0, 1, 0, 0, 0]].concat();
    assert!(super::decode::<Window>(&invalid).is_err());
}

#[test]
fn reference_components_share_the_identifier_rule() {
    use crate::v1::OciReference;
    let valid = b"\x01r\x01p\x03e\xcc\x81\x01v\x01\x01x";
    assert_eq!(
        super::decode::<OciReference>(valid).unwrap(),
        OciReference::parse("r/p/e\u{301}:v@x").unwrap()
    );
    for position in [1, 3, 5, 7, 10] {
        let mut bytes = *b"\x01r\x01p\x01s\x01v\x01\x01x";
        bytes[position] = b'\n';
        assert!(super::decode::<OciReference>(&bytes).is_err());
    }
    assert!(OciReference::parse("r/p/s:v@\n").is_err());
}

variants!(reply, ReplyBody<&[u8], &str>,
    ReplyBody::SecretGet { .. } => &[0, 1, b'k', 0, 0],
    ReplyBody::SecretSet { .. } => &[1, 1, 0],
    ReplyBody::SecretDelete { .. } => &[2, 1, 0],
    ReplyBody::SecretList { .. } => &[3, 0, 0],
    ReplyBody::ProfileTransition { .. } => &[&[4], ID, &[0, 0]].concat(),
    ReplyBody::ProfileReceipt { .. } => &[&[5], ID, &[1, 0]].concat(),
    ReplyBody::ProfileList { .. } => &[6, 0],
    ReplyBody::SetDefaultProfile { .. } => &[7, 1],
    ReplyBody::Status { .. } => &[8, 1, b'p', 0, 1, 0, 0, 0, 1, 0],
    ReplyBody::UnlockRejected { .. } => &[9, 0, 0],
    ReplyBody::Lock { .. } => &[10, 1, 0],
    ReplyBody::Factor { .. } => &[11, 1, 1, 0, 0, 1, b'p', 0],
    ReplyBody::VaultAuth { .. } => &[12, 1, b'p', 0, 0, 0, 0],
    ReplyBody::VaultAuthFailed { .. } => &[13, 1, b'p', 0],
    ReplyBody::SecretsState { .. } => &[14, 0, 0, 0],
    ReplyBody::WmListWindows { .. } => &[15, 0],
    ReplyBody::WmActivateWindow { .. } => &[16, 1],
    ReplyBody::WmHints { .. } => &[17, 0],
    ReplyBody::WmActivateOverlay => &[18],
    ReplyBody::LaunchQuery { .. } => &[19, 0, 0, 0, 0],
    ReplyBody::LaunchChoice { .. } => &[20, 1],
    ReplyBody::LaunchUsage { .. } => &[21, 1, b'p', 1],
    ReplyBody::LaunchForget { .. } => &[22, 1, b'p', 0, 7],
    ReplyBody::LaunchExecute { .. } => &[23, 3, 0, 5],
    ReplyBody::KeyringUnlockFailed { .. } => &[24, 1, b'p', 0],
    ReplyBody::LaunchDefaultApps { .. } => &[25, 0, 0],
    ReplyBody::ClipboardHistory { .. } => &[26, 0],
    ReplyBody::ClipboardClear { .. } => &[27, 1],
    ReplyBody::ClipboardGet { .. } => &[28, 0, 0],
    ReplyBody::InputLayersList { .. } => &[29, 0],
    ReplyBody::InputStatus { .. } => &[30, 1, b'l', 0, 1],
    ReplyBody::SnippetList { .. } => &[31, 0],
    ReplyBody::SnippetExpand { .. } => &[32, 0],
    ReplyBody::SnippetAdd { .. } => &[33, 1],
    ReplyBody::KeyRotation { .. } => &[34, 0],
    ReplyBody::ConfigStatus { .. } => &[35, 1, 0, 0, 0, 0, 0],
);

variants!(event, EventBody<&str>,
    EventBody::WindowFocused { .. } => &[&[0], ID, b"\x01a", ID].concat(),
    EventBody::WindowMoved { .. } => &[&[1], ID, ID, ID].concat(),
    EventBody::WorkspaceSwitched { .. } => &[&[2], ID, ID, ID].concat(),
    EventBody::LayoutChanged { .. } => &[&[3], ID, b"\x01l"].concat(),
    EventBody::WmOverlayShown => &[4],
    EventBody::WmOverlayDismissed => &[5],
    EventBody::ProfileActivationBegun { .. } => &[&[6], ID, b"\x01t"].concat(),
    EventBody::ProfileActivated { .. } => &[&[7], ID, &[5]].concat(),
    EventBody::ProfileDeactivationBegun { .. } => &[&[8], ID].concat(),
    EventBody::ProfileDeactivated { .. } => &[&[9], ID, &[5]].concat(),
    EventBody::ProfileActivationFailed { .. } => &[&[10], ID, &[0]].concat(),
    EventBody::ProfileDeactivationFailed { .. } => &[&[11], ID, &[2]].concat(),
    EventBody::DefaultProfileChanged { .. } => &[&[12], ID, ID].concat(),
    EventBody::ContextChanged { .. } => &[13, 0],
    EventBody::ClipboardChanged { .. } => &[&[14], ID, &[0, 0], ID].concat(),
    EventBody::ClipboardEntryExpired { .. } => &[&[15], ID].concat(),
    EventBody::ClipboardScopeSealed { .. } => &[&[16], ID].concat(),
    EventBody::HotkeyFired { .. } => &[17, 0, 1, b'l', 1, b'a'],
    EventBody::LayerChanged { .. } => &[18, 1, b'a', 1, b'b', 0],
    EventBody::MacroTriggered { .. } => &[19, 1, b'm', 0],
    EventBody::SecretResolved { .. } => &[20, 1, b'k', 7],
    EventBody::SecretExpired { .. } => &[21, 1, b'k'],
    EventBody::SsoSessionExpired { .. } => &[&[22], ID, b"\x01s"].concat(),
    EventBody::VaultUnlocked { .. } => &[23, 1, b'p'],
    EventBody::VaultsLocked { .. } => &[24, 0],
    EventBody::SecretOperationAudit { .. } => &[&[25, 0, 1, b'p', 0], ID, &[0, 0]].concat(),
    EventBody::AppLaunched { .. } => &[&[26, 1, b'a', 1, b'x'], ID].concat(),
    EventBody::QuerySubmitted { .. } => &[27, 0, 0, 1],
    EventBody::DaemonStarted { .. } => &[&[28], ID, ID, &[1, b'1', 0, 1, 0, 0, 0, 0, 0, 0]].concat(),
    EventBody::DaemonStopped { .. } => &[&[29], ID, &[0]].concat(),
    EventBody::KeyRotationPending { .. } => &[&[30, 1, b'd'], REVISION, &[7]].concat(),
    EventBody::KeyRotationComplete { .. } => &[31, 1, b'd'],
    EventBody::ConfigReloaded { .. } => &[&[32], ID, REVISION].concat(),
    EventBody::PolicyApplied { .. } => &[33, 1, b's', 0],
    EventBody::AgentConnected { .. } => &[&[34], ID, &[0, 0]].concat(),
    EventBody::AgentDisconnected { .. } => &[&[35], ID, &[1]].concat(),
    EventBody::InstallationCreated { .. } => &[&[36], INSTALLATION, &[0, 0]].concat(),
    EventBody::AuthorizationRequired { .. } => &[&[37], ID, &[1, b'x', 0, 7, 0]].concat(),
    EventBody::AuthorizationGrant { .. } => &[&[38], ID, ID, &[0, 7, 0]].concat(),
    EventBody::AuthorizationDenied { .. } => &[&[39], ID, &[1]].concat(),
    EventBody::AuthorizationTimeout { .. } => &[&[40], ID].concat(),
    EventBody::DelegationRevoked { .. } => &[&[41], ID, ID, &[0]].concat(),
    EventBody::HeartbeatRenewed { .. } => &[&[42], ID, ID, &[7, 0]].concat(),
    EventBody::FederationSessionEstablished { .. } => &[&[43], ID, INSTALLATION].concat(),
    EventBody::FederationSessionTerminated { .. } => &[&[44], ID, &[1]].concat(),
    EventBody::PostureEvaluated { .. } => &[45, 0, 0, 0, 7],
);

variants!(application, ConfigApplication,
    ConfigApplication::Pending => &[0],
    ConfigApplication::Applying { .. } => &[&[1], REVISION, ID].concat(),
    ConfigApplication::Applied { .. } => &[&[2], REVISION].concat(),
    ConfigApplication::Rejected { .. } => &[&[3], REVISION, &[8]].concat(),
    ConfigApplication::RestartRequired { .. } => &[&[4], REVISION, &[1, 3]].concat(),
);

variants!(status, TransitionStatus,
    TransitionStatus::Unknown => &[0],
    TransitionStatus::Interrupted { .. } => &[&[1], INTENT, ID].concat(),
    TransitionStatus::Executed(_) => &[&[2], INTENT, ID, &[0, 0]].concat(),
);

variants!(inventory, VaultInventory,
    VaultInventory::Known(_) => &[0, 0],
    VaultInventory::Unavailable(_) => &[1, 3],
);
variants!(observed, VaultsObserved,
    VaultsObserved::Observed { .. } => &[0, 7, 0, 0, 0, 1, 2],
    VaultsObserved::Unknown { .. } => &[1, 6],
);
variants!(rotation_failure, RotationFailure,
    RotationFailure::InProgress => &[0],
    RotationFailure::NotIssued { .. } => &[1, 64],
    RotationFailure::Storage => &[2],
);
variants!(usage_result, UsageResult,
    UsageResult::Entries(_) => &[0, 0],
    UsageResult::InvalidProfile => &[1],
    UsageResult::Unavailable => &[2],
);
variants!(forget_result, ForgetResult,
    ForgetResult::Forgotten(_) => &[0, 7],
    ForgetResult::InvalidProfile => &[1],
    ForgetResult::Unresolved => &[2],
    ForgetResult::Unavailable => &[3],
    ForgetResult::Unconfirmed => &[4],
);
variants!(forget, ForgetTarget,
    ForgetTarget::All => &[0],
    ForgetTarget::App { .. } => b"\x01\x01a\x01\x03e\xcc\x81",
);
variants!(target, LaunchTarget,
    LaunchTarget::Entry { .. } => b"\x00\x01a",
    LaunchTarget::Action { .. } => b"\x01\x01a\x01x",
);
variants!(secret_denial, SecretDenialReason,
    SecretDenialReason::Locked => &[0],
    SecretDenialReason::ProfileNotActive => &[1],
    SecretDenialReason::AccessDenied => &[2],
    SecretDenialReason::RateLimited => &[3],
    SecretDenialReason::NotFound => &[4],
    SecretDenialReason::VaultError(_) => &[5, 17],
    SecretDenialReason::PolicyUnavailable(_) => &[6, 5],
);
variants!(launch_denial, LaunchDenial,
    LaunchDenial::VaultsLocked { .. } => &[0, 0],
    LaunchDenial::SecretNotFound { .. } => &[1, 1],
    LaunchDenial::RateLimited => &[2],
    LaunchDenial::ProfileNotFound { .. } => b"\x03\x01p",
    LaunchDenial::LaunchProfileNotFound { .. } => b"\x04\x01p\x01l",
    LaunchDenial::EntryNotFound => &[5],
    LaunchDenial::EntryAmbiguous { .. } => &[6, 0],
    LaunchDenial::ProtectedVariable { .. } => b"\x07\x04PATH",
    LaunchDenial::NotShownIn { .. } => &[8, 0],
    LaunchDenial::TryExecMissing { .. } => b"\x09\x01x",
    LaunchDenial::ActionNotFound { .. } => b"\x0a\x01a",
    LaunchDenial::ExecInvalid { .. } => &[11, 1, 0],
    LaunchDenial::UriInvalid { .. } => &[12, 1, b'u', 0],
    LaunchDenial::ProgramNotFound { .. } => b"\x0d\x01x",
    LaunchDenial::ProgramNotExecutable { .. } => b"\x0e\x02/x",
    LaunchDenial::TerminalUnavailable => &[15],
    LaunchDenial::ServiceManagerUnavailable { .. } => &[16, 1],
);
variants!(helper_report, HelperReport,
    HelperReport::Storage => &[0],
    HelperReport::SpecTooLarge => &[1],
    HelperReport::SpecInvalid => &[2],
    HelperReport::SpecVersion => &[3],
    HelperReport::SpecRead => &[4],
    HelperReport::MissingProgram => &[5],
    HelperReport::Environment => &[6],
    HelperReport::ExecutionTable => &[7],
    HelperReport::Execution { .. } => b"\x08\x02/x",
    HelperReport::ReportTooLarge => &[9],
    HelperReport::ProgramNotFound { .. } => b"\x0a\x01x",
    HelperReport::ProgramNotExecutable { .. } => b"\x0b\x02/x",
);
variants!(launch_fault, LaunchFault,
    LaunchFault::AtCapacity => &[0],
    LaunchFault::Configuration => &[1],
    LaunchFault::Deadline => &[2],
    LaunchFault::Storage => &[3],
    LaunchFault::SpecTooLarge => &[4],
    LaunchFault::SpecInvalid => &[5],
    LaunchFault::SpecVersion => &[6],
    LaunchFault::SpecRead => &[7],
    LaunchFault::MissingProgram => &[8],
    LaunchFault::Environment => &[9],
    LaunchFault::ExecutionTable => &[10],
    LaunchFault::Execution { .. } => b"\x0b\x02/x",
    LaunchFault::ReportSocket => &[12],
    LaunchFault::ReportTooLarge => &[13],
    LaunchFault::NotSent => &[14],
    LaunchFault::Refused => &[15],
    LaunchFault::SecretRead => &[16],
    LaunchFault::SecretEncoding => &[17],
    LaunchFault::Activation => &[18],
    LaunchFault::WorkingDirectory => &[19],
    LaunchFault::WrapperStop { .. } => b"\x14\x09a.service\x01\x07",
);
variants!(launch_unconfirmed, LaunchUnconfirmed,
    LaunchUnconfirmed::Unanswered => &[0],
    LaunchUnconfirmed::UnexpectedReply => &[1],
    LaunchUnconfirmed::Activation => &[2],
    LaunchUnconfirmed::ActivationTimeout => &[3],
    LaunchUnconfirmed::Stopped { .. } => b"\x04\x09a.service\x02",
    LaunchUnconfirmed::StopUnknown { .. } => b"\x05\x09a.service\x07\x01",
);
variants!(launch_failure, LaunchFailure,
    LaunchFailure::Denied(_) => &[0, 5],
    LaunchFailure::Failed(_) => &[1, 14],
    LaunchFailure::Unconfirmed(_) => &[2, 3],
);
variants!(launch_outcome, LaunchOutcome,
    LaunchOutcome::Launched { .. } => &[0, 0],
    LaunchOutcome::PartiallyLaunched { .. } => &[1, 0, 1, 0],
    LaunchOutcome::Activated { .. } => b"\x02\x03a.b",
    LaunchOutcome::NotLaunched(_) => &[3, 0, 5],
);
