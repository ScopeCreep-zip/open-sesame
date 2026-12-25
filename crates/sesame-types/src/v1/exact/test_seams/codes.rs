use super::{unit_cases, wire_cases};
use crate::v1::{
    AgentType, AuthCombineMode, AuthFactorId, AuthPolicy, Capability, CapabilitySet, LocalAgentId,
    TransitionFailure, TransitionResult, TransitionStatus, TransitionUncertainty,
};

macro_rules! units {
    ($test:ident, $ty:ident, $($code:literal => $variant:ident),+ $(,)?) => {
        #[test]
        fn $test() {
            use crate::v1::$ty;
            unit_cases(&[$((&[$code], $ty::$variant)),+], |value| match value {
                $($ty::$variant)|+ => value as u8,
            });
        }
    };
}

units!(interaction, AuthorizationInteraction, 0 => Refused, 1 => Allowed);
units!(overlay, OverlayRequest, 0 => Forward, 1 => Backward, 2 => Launcher, 3 => LauncherBackward);
units!(reconciliation, ReconcileStatus, 0 => Pending, 1 => Accepted, 2 => Rejected, 3 => Unreadable);
units!(watch, WatchStatus, 0 => Native, 1 => Pending, 2 => Unavailable, 3 => Layout, 4 => Registration);
units!(application_failure, ApplicationFailure, 0 => ResourceLost, 1 => Preparation,
    2 => Observation, 3 => Superseded, 4 => Abandoned, 5 => RendererPending,
    6 => RendererUnavailable, 7 => RendererUnconfirmed, 8 => ShortcutsEnded);
units!(restart, RestartField, 0 => Sandbox, 1 => Ipc, 2 => Crypto, 3 => Installation);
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
units!(custody, CustodyHolder, 0 => Helper, 1 => Account);
units!(conflicts, ConflictPolicy, 0 => Strict, 1 => Warn, 2 => Last);
units!(factor, AuthFactorId, 0 => Password, 1 => SshAgent, 2 => PlatformKeyring,
    3 => Fido2, 4 => Tpm, 5 => Fingerprint, 6 => Yubikey);
units!(app_role, AppRole, 0 => WebBrowser, 1 => Files, 2 => Mail, 3 => Music,
    4 => Video, 5 => Photos, 6 => Calendar, 7 => Terminal, 8 => TextEditor,
    9 => AppStore, 10 => Settings, 11 => SystemMonitor);
units!(daemon, Daemon, 0 => Profile, 1 => Secrets, 2 => Wm, 3 => Launcher,
    4 => Clipboard, 5 => Input, 6 => Snippets);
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
units!(availability, ProfileAvailability, 0 => Active, 1 => Inactive);
units!(outcome, TransitionOutcome, 0 => Applied, 1 => Rejected);
units!(uncertainty, TransitionUncertainty, 0 => Unanswered, 1 => NoTimeToConfirm,
    2 => Unknown, 3 => Interrupted);
units!(failure, TransitionFailure, 0 => Conflict, 1 => Unauthorized,
    2 => InvalidIntent, 3 => PersistenceUnavailable);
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
fn confinement() {
    use crate::v1::{
        Architecture, Confinement, DaemonCapabilities, DaemonCapability, KernelEnforcement,
        LandlockEnforcement, SandboxEnforcement, SandboxProtection,
    };
    wire_cases(&[
        (
            &[0, 1, 1, 4, 1, 1, 8, 1, 5, 31],
            Confinement::Sandboxed(SandboxEnforcement {
                architecture: Architecture::Aarch64,
                capabilities: DaemonCapabilities::new([DaemonCapability::Notify]).unwrap(),
                kernel: KernelEnforcement {
                    landlock: LandlockEnforcement::PartiallyEnforced,
                    unenforced: vec![SandboxProtection::Udp],
                },
                required: vec![SandboxProtection::Scopes],
                allowed_calls: 31,
            }),
        ),
        (&[1], Confinement::UnitOnly),
        (&[2], Confinement::Unsupported),
    ]);
}

#[test]
fn transport_io() {
    use crate::v1::{RingRefusal, TransportIo};
    wire_cases(&[
        (&[0], TransportIo::Ring),
        (
            &[1, 2],
            TransportIo::Blocking {
                refusal: RingRefusal::Forbidden,
            },
        ),
    ]);
}

#[test]
fn user_namespace() {
    use crate::v1::UserNamespace as N;
    wire_cases(&[
        (&[0], N::Initial),
        (&[1, 7], N::Private { mapped: 7 }),
        (&[2], N::Unread),
        (&[3], N::Unsupported),
    ]);
}

#[test]
fn principal() {
    use crate::v1::{Daemon, Principal};
    wire_cases(&[
        (&[0, 1], Principal::Daemon(Daemon::Secrets)),
        (&[1], Principal::User),
    ]);
}

#[test]
fn attestation() {
    use crate::v1::{
        AgentId, Attestation as A, AttestationType, InstallationId, MachineBinding,
        MachineBindingType,
    };
    use uuid::Uuid;

    let id = Uuid::from_bytes(*b"0123456789abcdef");
    wire_cases(&[
        (
            &[0, 7, 8, 9],
            A::UCred {
                pid: 7,
                uid: 8,
                gid: 9,
            },
        ),
        (
            b"\x010123456789abcdef0123456789abcdef\x07",
            A::NoiseIK {
                public_key: *b"0123456789abcdef0123456789abcdef",
                registry_generation: 7,
            },
        ),
        (&[2, 7], A::MasterPassword { verified_at: 7 }),
        (
            &[3, 2, 0xaa, 0xbb, 9],
            A::SecurityKey {
                credential_id: vec![0xaa, 0xbb].try_into().unwrap(),
                verified_at: 9,
            },
        ),
        (
            b"\x04\x070123456789abcdef0123456789abcdef\x08",
            A::ProcessAttestation {
                pid: 7,
                exe_hash: *b"0123456789abcdef0123456789abcdef",
                uid: 8,
            },
        ),
        (
            b"\x05\x100123456789abcdef\x00\x03",
            A::Delegation {
                delegator: AgentId::from_uuid(id),
                scope: CapabilitySet::empty(),
                chain_depth: 3,
            },
        ),
        (
            b"\x060123456789abcdef0123456789abcdef\x01\x07",
            A::DeviceAttestation {
                binding: MachineBinding {
                    binding_hash: *b"0123456789abcdef0123456789abcdef",
                    binding_type: MachineBindingType::TpmBound,
                },
                verified_at: 7,
            },
        ),
        (
            b"\x07\x100123456789abcdef\x00\x10fedcba9876543210\x00\x02\x09",
            A::RemoteAttestation {
                remote_installation: InstallationId {
                    id,
                    org_ns: None,
                    namespace: Uuid::from_bytes(*b"fedcba9876543210"),
                    machine_binding: None,
                },
                remote_device_attestation: Box::new(A::MasterPassword { verified_at: 9 }),
            },
        ),
        (
            &[8, 2, 2, 7, 9],
            A::HeartbeatRenewal {
                original_attestation_type: AttestationType::MasterPassword,
                renewal_attestation: Box::new(A::MasterPassword { verified_at: 7 }),
                renewed_at: 9,
            },
        ),
    ]);
}

#[test]
fn organization_domain() {
    use crate::v1::OrganizationNamespace;
    let bytes = b"\x0fexample.invalid\x100123456789abcdef";
    let org = super::decode::<OrganizationNamespace>(bytes).unwrap();
    assert_eq!(org.domain, "example.invalid");
    assert!(super::decode::<OrganizationNamespace>(b"\x03a/b\x100123456789abcdef").is_err());
}

#[test]
fn transition_result() {
    wire_cases(&[
        (
            &[0, 0],
            TransitionResult::Reported(TransitionStatus::Unknown),
        ),
        (
            &[1, 0],
            TransitionResult::Refused(TransitionFailure::Conflict),
        ),
        (
            &[2, 2],
            TransitionResult::Uncertain(TransitionUncertainty::Unknown),
        ),
    ]);
}

#[test]
fn authentication_policy() {
    wire_cases(&[
        (&[0], AuthCombineMode::Any),
        (&[1], AuthCombineMode::All),
        (
            &[2, 2, 1, 3, 1],
            AuthCombineMode::Policy(AuthPolicy {
                required: vec![AuthFactorId::SshAgent, AuthFactorId::Fido2],
                additional_required: 1,
            }),
        ),
    ]);
}

#[test]
fn agent_type() {
    wire_cases(&[
        (&[0], AgentType::Human),
        (
            b"\x01\x03e\xcc\x81",
            AgentType::AI {
                model_family: "e\u{301}".into(),
            },
        ),
        (
            b"\x02\x09a.service",
            AgentType::Service {
                unit: "a.service".into(),
            },
        ),
        (
            b"\x030123456789abcdef0123456789abcdef",
            AgentType::Extension {
                manifest_hash: *b"0123456789abcdef0123456789abcdef",
            },
        ),
    ]);
    for bytes in [b"\x01\x00".as_slice(), b"\x01\x01\n", b"\x02\x07a.scope"] {
        assert!(super::decode::<AgentType>(bytes).is_err());
    }
}

#[test]
fn local_agent() {
    wire_cases(&[
        (&[0, 7], LocalAgentId::UnixUid(7)),
        (
            &[1, 7, 2, 0xff, 0xab],
            LocalAgentId::ProcessIdentity {
                uid: 7,
                process_name: vec![0xff, 0xab].try_into().unwrap(),
            },
        ),
        (
            b"\x02\x09a.service",
            LocalAgentId::SystemdUnit("a.service".into()),
        ),
        (
            b"\x030123456789abcdef0123456789abcdef",
            LocalAgentId::WasmHash(*b"0123456789abcdef0123456789abcdef"),
        ),
    ]);
    for bytes in [b"\x01\x07\x00".as_slice(), b"\x02\x07a.scope"] {
        assert!(super::decode::<LocalAgentId>(bytes).is_err());
    }
}

#[test]
fn capability() {
    use Capability as C;
    wire_cases(&[
        (&[0], C::Admin),
        (&[1, 0], C::SecretRead { key_pattern: None }),
        (
            b"\x02\x01\x01*",
            C::SecretWrite {
                key_pattern: Some("*".into()),
            },
        ),
        (
            b"\x03\x01\x01a",
            C::SecretDelete {
                key_pattern: Some("a".into()),
            },
        ),
        (&[4], C::SecretList),
        (&[5], C::ProfileActivate),
        (&[6], C::ProfileDeactivate),
        (&[7], C::ProfileList),
        (&[8], C::ProfileSetDefault),
        (&[9], C::StatusRead),
        (&[10], C::AuditRead),
        (&[11], C::ConfigReload),
        (&[12], C::Unlock),
        (&[13], C::Lock),
        (
            &[14, 2, 0],
            C::Delegate {
                max_depth: 2,
                scope: CapabilitySet::empty(),
            },
        ),
        (&[15], C::ExtensionInstall),
        (&[16], C::ExtensionManage),
    ]);
    for code in 1..=3 {
        assert!(super::decode::<C>(&[code, 1, 0]).is_err());
        assert!(super::decode::<C>(&[code, 1, 1, b'\n']).is_err());
    }
}
