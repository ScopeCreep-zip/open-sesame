//! The numbers of closed enums whose owners hold no table of their own. A
//! variant without fields is its bare number.

use super::wire_cases;
use crate::v1::{TransitionFailure, TransitionResult, TransitionStatus, TransitionUncertainty};

macro_rules! units {
    ($test:ident, $ty:ident, $($code:literal => $variant:ident),+ $(,)?) => {
        #[test]
        fn $test() {
            use crate::v1::$ty;
            wire_cases(&[$((&[$code][..], $ty::$variant)),+]);
        }
    };
}

units!(interaction, AuthorizationInteraction, 0 => Refused, 1 => Allowed);
units!(overlay, OverlayRequest, 0 => Forward, 1 => Backward, 2 => Launcher, 3 => LauncherBackward);
units!(inventory_failure, InventoryFailure, 0 => Layout, 1 => Io, 2 => InvalidName, 3 => NotFile);
units!(account_failure, AccountFailure, 0 => Uninitialized, 1 => Awaiting, 2 => Restarted,
    3 => Disconnected, 4 => Unanswered, 5 => WrongReply, 6 => Expired);
units!(process_state, ProcessState, 0 => Running, 1 => Ended, 2 => Unobserved);
units!(unlock_rejection, UnlockRejectedReason, 0 => AlreadyUnlocked);
units!(exec_error, ExecError, 0 => Missing, 1 => PathEncoding, 2 => Empty,
    3 => Assignment, 4 => Nul, 5 => UnmatchedQuote);
units!(uri_error, FileUriError, 0 => AnotherHost, 1 => NoAbsolutePath,
    2 => MalformedEscape, 3 => ForbiddenCharacter, 4 => NotUtf8);
units!(manager_failure, ManagerFailure, 0 => NoSession, 1 => NoProcessInfo, 2 => Connection);
units!(stop_failure, StopFailure, 0 => Manager, 1 => Deadline);
units!(report_failure, ReportFailure, 0 => Deadline, 1 => Manager, 2 => Socket,
    3 => Send, 4 => Wrapper, 5 => Observation, 6 => Malformed, 7 => Read,
    8 => TooLarge, 9 => Storage);
units!(kdf, KdfAlgorithm, 0 => Argon2id, 1 => Pbkdf2Sha256);
units!(hkdf, HkdfAlgorithm, 0 => Blake3, 1 => HkdfSha256);
units!(cipher, NoiseCipher, 0 => ChaChaPoly, 1 => AesGcm);
units!(noise_hash, NoiseHash, 0 => Blake2s, 1 => Sha256);
units!(audit_hash, AuditHash, 0 => Blake3, 1 => Sha256);
units!(crypto_profile, CryptoProfile, 0 => LeadingEdge, 1 => GovernanceCompatible, 2 => Custom);
units!(conflicts, ConflictPolicy, 0 => Strict, 1 => Warn, 2 => Last);
units!(factor, AuthFactorId, 0 => Password, 1 => SshAgent, 2 => PlatformKeyring,
    3 => Fido2, 4 => Tpm, 5 => Fingerprint, 6 => Yubikey);
units!(app_role, AppRole, 0 => WebBrowser, 1 => Files, 2 => Mail, 3 => Music,
    4 => Video, 5 => Photos, 6 => Calendar, 7 => Terminal, 8 => TextEditor,
    9 => AppStore, 10 => Settings, 11 => SystemMonitor);
units!(sensitivity, SensitivityClass, 0 => Public, 1 => Confidential, 2 => Secret, 3 => TopSecret);
units!(clearance, SecurityLevel, 0 => Open, 1 => Internal, 2 => ProfileScoped, 3 => SecretsOnly);
units!(attestation_type, AttestationType, 0 => UCred, 1 => NoiseIK, 2 => MasterPassword,
    3 => SecurityKey, 4 => ProcessAttestation, 5 => Delegation, 6 => DeviceAttestation,
    7 => RemoteAttestation, 8 => HeartbeatRenewal);
units!(machine_binding, MachineBindingType, 0 => MachineId, 1 => TpmBound);
units!(attestation_method, AttestationMethod, 0 => MasterPassword, 1 => SecurityKey,
    2 => ProcessAttestation, 3 => Delegation, 4 => DeviceAttestation);
units!(bus_capability, BusCapability, 0 => Wm, 1 => WindowSwitcher, 2 => Launcher,
    3 => FuzzySearch, 4 => Clipboard, 5 => History, 6 => Input, 7 => Snippets,
    8 => Expansion, 9 => Secrets, 10 => SandboxProbe);
units!(daemon_capability, DaemonCapability, 0 => BusClient, 1 => BusServer,
    2 => ConfigRead, 3 => ConfigWrite, 4 => Notify, 5 => SshAgent, 6 => SystemBus,
    7 => Wayland, 8 => SelectionReceive, 9 => Overlay, 10 => Cache, 11 => MruStack,
    12 => Sqlite, 13 => PrivateDirs, 14 => AtomicFiles, 15 => AuditLog, 16 => Custody);
units!(trust, TrustLevel, 0 => None, 1 => Low, 2 => Medium, 3 => High, 4 => Hardware);
units!(network, NetworkTrust, 0 => Local, 1 => Encrypted, 2 => Onion, 3 => PublicInternet);
units!(sandbox, SandboxProtection, 0 => Filesystem, 1 => Reparenting, 2 => Truncation,
    3 => Tcp, 4 => DeviceIoctl, 5 => Scopes, 6 => IoUringOperations, 7 => PathnameSockets, 8 => Udp);
units!(unit, UnitProtection, 0 => System, 1 => Home, 2 => SessionBus, 3 => Network);
units!(process, ProcessProtection, 0 => Untraceable);
units!(helper, HelperProtection, 0 => Serving, 1 => ListenerOptions, 2 => DescriptorRefusal);
units!(peer, PeerAttestation, 0 => PeerPidfd, 1 => Pidfs, 2 => PidfdInformation, 3 => DescriptorRefusal);
units!(landlock, LandlockEnforcement, 0 => FullyEnforced, 1 => PartiallyEnforced, 2 => NotEnforced);
units!(architecture, Architecture, 0 => X86_64, 1 => Aarch64);
units!(ring_refusal, RingRefusal, 0 => Unsupported, 1 => Absent, 2 => Forbidden, 3 => Lacking);

#[test]
fn transport_io() {
    use crate::v1::{RingRefusal, TransportIo};
    // [1, {0: 2}]
    wire_cases(&[
        (&[0x00][..], TransportIo::Ring),
        (
            &[0x82, 0x01, 0xa1, 0x00, 0x02],
            TransportIo::Blocking {
                refusal: RingRefusal::Forbidden,
            },
        ),
    ]);
}

#[test]
fn user_namespace() {
    use crate::v1::UserNamespace as N;
    // [1, {0: 7}]
    wire_cases(&[
        (&[0x00][..], N::Initial),
        (&[0x82, 0x01, 0xa1, 0x00, 0x07], N::Private { mapped: 7 }),
        (&[0x02], N::Unread),
        (&[0x03], N::Unsupported),
    ]);
}

#[test]
fn transition_result() {
    wire_cases(&[
        (
            &[0x82, 0x00, 0x00][..],
            TransitionResult::Reported(TransitionStatus::Unknown),
        ),
        (
            &[0x82, 0x01, 0x00],
            TransitionResult::Refused(TransitionFailure::Conflict),
        ),
        (
            &[0x82, 0x02, 0x02],
            TransitionResult::Uncertain(TransitionUncertainty::Unknown),
        ),
    ]);
}
