//! Shared types, error types, and message schema for the PDS bus.
//!
//! The canonical type system shared across all PDS crates: identifiers,
//! bus messages, the daemons, security vocabulary, product identity, and
//! the audit attestations the writer, its custodian and verifiers exchange.
//! No platform dependencies. The one in-workspace dependency is
//! `sesame-memory`, which backs the protected `SensitiveBytes`.

// Every type has one path: this module. Its defining module is private.
// `keysym` and `secret_env` are public namespaces whose items are named
// through them (`keysym::TAB`, `secret_env::env_var_name`).
mod attestation;
mod audit_custody;
mod auth;
mod config;
mod connection;
mod constants;
mod credential;
mod crypto;
mod daemon;
mod default_apps;
mod denial;
mod error;
mod events;
mod exit;
mod future;
mod ids;
pub mod keysym;
mod lifecycle;
mod oci;
mod overlay;
mod product_identity;
mod profile;
mod rpc;
mod sandbox;
pub mod secret_env;
mod security;
mod sensitive;
mod shortcut;
mod uri;
mod window;

pub use attestation::*;
pub use audit_custody::*;
pub use auth::*;
pub use config::*;
pub use connection::*;
pub use constants::*;
pub use credential::*;
pub use crypto::*;
pub use daemon::*;
pub use default_apps::*;
pub use denial::*;
pub use error::*;
pub use events::*;
pub use exit::*;
pub use future::*;
pub use ids::*;
pub use lifecycle::*;
pub use oci::*;
pub use overlay::*;
pub use product_identity::*;
pub use profile::*;
pub use rpc::*;
pub use sandbox::*;
pub use security::*;
pub use sensitive::*;
pub use shortcut::*;
pub use uri::*;
pub use window::*;

/// Initialize the secure memory subsystem. **Must be called before seccomp
/// sandbox is applied** in every daemon process.
///
/// Probes for `memfd_secret(2)` (syscall 447) and caches the result.
/// Logs the security posture:
/// - `INFO` with `backend=memfd_secret` when direct-map removal is active
/// - `ERROR` with `SECURITY DEGRADED` when falling back to `mmap(MAP_ANONYMOUS)`
///
/// The degraded state means secret pages are readable via `/proc/pid/mem`
/// and the deployment does not meet IL5/IL6/STIG/PCI-DSS requirements.
pub fn init_secure_memory() {
    sesame_memory::v1::init();
}

/// Log what this process's secure allocations hold and the most they have
/// held (`sesame_memory::v1::report_usage`). A daemon reports it as it
/// ends: the peak is the locked memory the daemon needed.
pub fn report_secure_memory() {
    sesame_memory::v1::report_usage();
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use uuid::Uuid;

    #[test]
    fn an_app_is_named_by_its_id_or_its_last_segment_ignoring_case() {
        assert_eq!(app_name("com.mitchellh.ghostty"), "ghostty");
        assert_eq!(app_name("firefox"), "firefox");
        let id = "com.mitchellh.Ghostty";
        assert!(app_is_named(id, "com.mitchellh.ghostty"));
        assert!(app_is_named(id, "GHOSTTY"));
        assert!(!app_is_named(id, "firefox"));
        assert!(
            !app_is_named(id, "org.example.ghostty"),
            "another id sharing the name is another app"
        );
        assert!(
            !app_is_named("firefox", "org.mozilla.firefox"),
            "a name is never a longer id"
        );
    }

    #[test]
    fn file_uris_and_paths_round_trip() {
        use std::path::Path;
        let local = |uri: &str| file_uri_to_path(uri).unwrap();
        assert_eq!(
            path_to_file_uri(Path::new("/home/a/notes 1.md")).as_deref(),
            Some("file:///home/a/notes%201.md")
        );
        assert_eq!(
            path_to_file_uri(Path::new("/tmp/ä#")).as_deref(),
            Some("file:///tmp/%C3%A4%23")
        );
        assert_eq!(
            path_to_file_uri(Path::new("notes.md")),
            None,
            "a relative path has no file URI"
        );
        assert_eq!(local("file:///c%20d.png").as_deref(), Some("/c d.png"));
        assert_eq!(
            local("FILE://localhost/etc/hosts").as_deref(),
            Some("/etc/hosts")
        );
        assert_eq!(local("file:/etc/hosts").as_deref(), Some("/etc/hosts"));
        assert_eq!(
            local("file:///tmp/a%23b?query#fragment").as_deref(),
            Some("/tmp/a#b"),
            "the query and fragment are not the path; an escaped # is"
        );
        for not_file in ["https://example.invalid/x", "/plain/path", "mailto:a@b"] {
            assert_eq!(local(not_file), None, "{not_file}");
        }
        for (invalid, why) in [
            ("file://other-host/x", FileUriError::AnotherHost),
            ("file://localhost", FileUriError::NoAbsolutePath),
            ("file:relative", FileUriError::NoAbsolutePath),
            ("file:///bad%zz", FileUriError::MalformedEscape),
            ("file:///cut%2", FileUriError::MalformedEscape),
            ("file:///sign%+1", FileUriError::MalformedEscape),
            ("file:///nul%00", FileUriError::ForbiddenCharacter),
            ("file:///nul\0literal", FileUriError::ForbiddenCharacter),
            ("file:///a%2Fb", FileUriError::ForbiddenCharacter),
            ("file:///latin%E9", FileUriError::NotUtf8),
        ] {
            assert_eq!(file_uri_to_path(invalid), Err(why), "{invalid}");
        }
        assert_eq!(
            path_to_file_uri(Path::new("/home/a/docs/./b/../a:b")).as_deref(),
            Some("file:///home/a/docs/a:b"),
            "'.' and '..' resolve by name"
        );
        let path = "/srv/x:y/α β?#";
        let uri = path_to_file_uri(Path::new(path)).unwrap();
        assert_eq!(local(&uri).as_deref(), Some(path));
    }

    // -- SecretRef debug redaction --

    #[test]
    fn secret_ref_debug_does_not_leak_values() {
        let r = SecretRef::Keyring {
            secret: "work/token".into(),
        };
        let dbg = format!("{r:?}");
        assert!(dbg.contains("keyring:work/token"));
        // The ref path is safe to log; the resolved VALUE never appears in this type.
    }

    // -- Sensitivity ordering --

    #[test]
    fn sensitivity_ordering() {
        assert!(SensitivityClass::Public < SensitivityClass::Confidential);
        assert!(SensitivityClass::Confidential < SensitivityClass::Secret);
        assert!(SensitivityClass::Secret < SensitivityClass::TopSecret);
    }

    // -- SecurityLevel ordering --

    #[test]
    fn security_level_ordering() {
        assert!(SecurityLevel::Open < SecurityLevel::Internal);
        assert!(SecurityLevel::Internal < SecurityLevel::ProfileScoped);
        assert!(SecurityLevel::ProfileScoped < SecurityLevel::SecretsOnly);
    }

    // -- Serialization round-trip property tests --

    proptest! {
        #[test]
        fn profile_id_roundtrip_postcard(n in any::<u128>()) {
            let id = ProfileId::from_uuid(Uuid::from_u128(n));
            let bytes = postcard::to_allocvec(&id).unwrap();
            let decoded: ProfileId = postcard::from_bytes(&bytes).unwrap();
            prop_assert_eq!(id, decoded);
        }

        #[test]
        fn window_id_roundtrip_json(n in any::<u128>()) {
            let id = WindowId::from_uuid(Uuid::from_u128(n));
            let json = serde_json::to_string(&id).unwrap();
            let decoded: WindowId = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(id, decoded);
        }

        #[test]
        fn app_id_roundtrip_json(s in "[a-z]{1,5}(\\.[a-z]{1,5}){0,3}") {
            let id = AppId::new(s);
            let json = serde_json::to_string(&id).unwrap();
            let decoded: AppId = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(id, decoded);
        }

        #[test]
        fn sensitivity_roundtrip_json(idx in 0u8..4) {
            let class = match idx {
                0 => SensitivityClass::Public,
                1 => SensitivityClass::Confidential,
                2 => SensitivityClass::Secret,
                _ => SensitivityClass::TopSecret,
            };
            let json = serde_json::to_string(&class).unwrap();
            let decoded: SensitivityClass = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(class, decoded);
        }

        #[test]
        fn trust_profile_name_roundtrip_postcard_prop(s in "[a-zA-Z][a-zA-Z0-9_-]{0,63}") {
            let name = TrustProfileName::try_from(s).unwrap();
            let bytes = postcard::to_allocvec(&name).unwrap();
            let decoded: TrustProfileName = postcard::from_bytes(&bytes).unwrap();
            prop_assert_eq!(name, decoded);
        }

        #[test]
        fn geometry_roundtrip_postcard(x in any::<i32>(), y in any::<i32>(), w in any::<u32>(), h in any::<u32>()) {
            let geo = Geometry { x, y, width: w, height: h };
            let bytes = postcard::to_allocvec(&geo).unwrap();
            let decoded: Geometry = postcard::from_bytes(&bytes).unwrap();
            prop_assert_eq!(geo, decoded);
        }
    }

    // -- TrustProfileName validation --

    #[test]
    fn trust_profile_name_valid() {
        for name in [
            "default",
            "work",
            "corporate-aws",
            "my_profile",
            "a",
            "A1-b_2",
        ] {
            assert!(
                TrustProfileName::try_from(name).is_ok(),
                "expected '{name}' to be valid"
            );
        }
    }

    #[test]
    fn trust_profile_name_rejects_empty() {
        assert!(TrustProfileName::try_from("").is_err());
    }

    #[test]
    fn trust_profile_name_rejects_path_traversal() {
        assert!(TrustProfileName::try_from(".").is_err());
        assert!(TrustProfileName::try_from("..").is_err());
        assert!(TrustProfileName::try_from("../../etc/passwd").is_err());
    }

    #[test]
    fn trust_profile_name_rejects_slashes() {
        assert!(TrustProfileName::try_from("foo/bar").is_err());
        assert!(TrustProfileName::try_from("foo\\bar").is_err());
    }

    #[test]
    fn trust_profile_name_rejects_spaces_and_special() {
        assert!(TrustProfileName::try_from("foo bar").is_err());
        assert!(TrustProfileName::try_from("foo\0bar").is_err());
        assert!(TrustProfileName::try_from("-leading").is_err());
        assert!(TrustProfileName::try_from("_leading").is_err());
    }

    #[test]
    fn trust_profile_name_rejects_over_64() {
        let long = "a".repeat(65);
        assert!(TrustProfileName::try_from(long).is_err());
    }

    #[test]
    fn trust_profile_name_roundtrip_json() {
        let name = TrustProfileName::try_from("corporate-aws").unwrap();
        let json = serde_json::to_string(&name).unwrap();
        assert_eq!(json, "\"corporate-aws\"");
        let decoded: TrustProfileName = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, name);
    }

    #[test]
    fn trust_profile_name_roundtrip_postcard() {
        let name = TrustProfileName::try_from("my-profile").unwrap();
        let bytes = postcard::to_allocvec(&name).unwrap();
        let decoded: TrustProfileName = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, name);
    }

    #[test]
    fn trust_profile_name_json_rejects_invalid() {
        let result: std::result::Result<TrustProfileName, _> =
            serde_json::from_str("\"../../etc\"");
        assert!(result.is_err());
    }

    #[test]
    fn trust_profile_name_deref_to_str() {
        let name = TrustProfileName::try_from("work").unwrap();
        let s: &str = &name;
        assert_eq!(s, "work");
    }

    #[test]
    fn trust_profile_name_display() {
        let name = TrustProfileName::try_from("work").unwrap();
        assert_eq!(format!("{name}"), "work");
    }

    // -- validate_secret_key --

    #[test]
    fn secret_key_valid() {
        assert!(validate_secret_key("api-key").is_ok());
        assert!(validate_secret_key("a").is_ok());
        assert!(validate_secret_key(&"x".repeat(256)).is_ok());
    }

    #[test]
    fn secret_key_rejects_empty() {
        assert!(validate_secret_key("").is_err());
    }

    #[test]
    fn secret_key_rejects_too_long() {
        assert!(validate_secret_key(&"x".repeat(257)).is_err());
    }

    #[test]
    fn secret_key_rejects_path_traversal() {
        assert!(validate_secret_key("..").is_err());
        assert!(validate_secret_key("foo/../bar").is_err());
    }

    #[test]
    fn secret_key_rejects_separators() {
        assert!(validate_secret_key("foo/bar").is_err());
        assert!(validate_secret_key("foo\\bar").is_err());
    }

    #[test]
    fn secret_key_rejects_null_bytes() {
        assert!(validate_secret_key("foo\0bar").is_err());
        assert!(validate_secret_key("\0").is_err());
    }

    // -- ConflictPolicy --

    #[test]
    fn conflict_policy_default_is_strict() {
        assert_eq!(ConflictPolicy::default(), ConflictPolicy::Strict);
    }

    #[test]
    fn conflict_policy_roundtrip_json() {
        for policy in [
            ConflictPolicy::Strict,
            ConflictPolicy::Warn,
            ConflictPolicy::Last,
        ] {
            let json = serde_json::to_string(&policy).unwrap();
            let decoded: ConflictPolicy = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, policy);
        }
    }

    // -- LaunchProfile --

    #[test]
    fn launch_profile_single() {
        let name = TrustProfileName::try_from("work").unwrap();
        let lp = LaunchProfile::single(name.clone());
        assert_eq!(lp.trust_profiles.len(), 1);
        assert_eq!(lp.trust_profiles[0], name);
        assert_eq!(lp.conflict_policy, ConflictPolicy::Strict);
    }

    // -- SensitiveBytes --

    /// `bytes` held as a secret, on a host whose limit has room for a
    /// test's secrets.
    fn sensitive(bytes: &[u8]) -> SensitiveBytes {
        SensitiveBytes::try_from_slice(bytes).expect("the limit has room")
    }

    #[test]
    fn sensitive_bytes_debug_redacts() {
        let sb = sensitive(b"super_secret");
        let debug = format!("{sb:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("super_secret"));
        assert!(debug.contains("12 bytes"));
    }

    #[test]
    fn sensitive_bytes_accessors() {
        let sb = sensitive(&[1, 2, 3]);
        assert_eq!(sb.as_bytes(), &[1, 2, 3]);
        assert_eq!(sb.len(), 3);
        assert!(!sb.is_empty());

        let empty = sensitive(&[]);
        assert!(empty.is_empty());
    }

    /// Secrets are equal when their bytes are, wherever a difference lies
    /// and whatever their lengths.
    #[test]
    fn sensitive_bytes_are_equal_when_their_bytes_are() {
        let secret = || sensitive(&[1, 2, 3]);
        assert_eq!(secret(), secret());
        assert!(
            secret() != sensitive(&[9, 2, 3]),
            "differing in the first byte"
        );
        assert!(
            secret() != sensitive(&[1, 2, 9]),
            "differing in the last byte"
        );
        assert!(secret() != sensitive(&[1, 2]), "a prefix");
        assert!(secret() != sensitive(&[1, 2, 3, 0]), "an extension");
        assert_eq!(sensitive(&[]), sensitive(&[]));
        assert_ne!(sensitive(&[]), secret());
    }

    /// A secret moved to a new holder reads the same bytes: it has no
    /// `Clone`, so a second holder is given it by move.
    #[test]
    fn a_secret_is_moved_not_copied() {
        let first = sensitive(&[1, 2, 3]);
        let second = first;
        assert_eq!(second.as_bytes(), &[1, 2, 3]);
    }

    #[test]
    fn sensitive_bytes_postcard_round_trip() {
        let original = sensitive(b"test secret value");
        let encoded = postcard::to_stdvec(&original).unwrap();
        let decoded: SensitiveBytes = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.as_bytes(), b"test secret value");
        assert_eq!(decoded.len(), 17);
    }

    #[test]
    fn sensitive_bytes_postcard_round_trip_empty() {
        let original = sensitive(&[]);
        let encoded = postcard::to_stdvec(&original).unwrap();
        let decoded: SensitiveBytes = postcard::from_bytes(&encoded).unwrap();
        assert!(decoded.is_empty());
        assert_eq!(decoded.as_bytes(), b"");
    }

    #[test]
    fn sensitive_bytes_postcard_round_trip_binary() {
        // All byte values 0x00..0xFF to verify no encoding issues.
        let data: Vec<u8> = (0..=255).collect();
        let original = sensitive(&data);
        let encoded = postcard::to_stdvec(&original).unwrap();
        let decoded: SensitiveBytes = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.as_bytes(), &data);
    }

    #[test]
    fn sensitive_bytes_postcard_encoding_is_a_byte_string() {
        // Serialize writes a length-prefixed byte string, the encoding
        // the deserializer's `visit_bytes` zero-copy path reads.
        let data = b"wire compat test".to_vec();
        let sb = sensitive(&data);
        let sb_encoded = postcard::to_stdvec(&sb).unwrap();
        let vec_encoded = postcard::to_stdvec(&data).unwrap();
        assert_eq!(
            sb_encoded, vec_encoded,
            "SensitiveBytes and Vec<u8> must produce identical postcard encoding"
        );
    }

    #[test]
    fn sensitive_bytes_from_slice() {
        let sb = sensitive(b"from-slice-test");
        assert_eq!(sb.as_bytes(), b"from-slice-test");
        assert_eq!(sb.len(), 15);
    }

    #[test]
    fn sensitive_bytes_from_slice_empty() {
        let sb = sensitive(b"");
        assert!(sb.is_empty());
        assert_eq!(sb.as_bytes(), b"");
    }

    #[test]
    fn sensitive_bytes_from_protected_round_trip() {
        // Simulate the SecureBytes → SensitiveBytes zero-copy path.
        let alloc =
            sesame_memory::v1::ProtectedAlloc::from_slice(b"transfer-test").expect("alloc failed");
        let sb = SensitiveBytes::from_protected(alloc, 13);
        assert_eq!(sb.as_bytes(), b"transfer-test");
        assert_eq!(sb.len(), 13);
    }

    #[test]
    fn sensitive_bytes_from_protected_postcard_round_trip() {
        // Verify that from_protected produces a SensitiveBytes that serializes
        // correctly over postcard (the IPC wire format).
        let alloc =
            sesame_memory::v1::ProtectedAlloc::from_slice(b"wire-test").expect("alloc failed");
        let sb = SensitiveBytes::from_protected(alloc, 9);
        let encoded = postcard::to_stdvec(&sb).unwrap();
        let decoded: SensitiveBytes = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.as_bytes(), b"wire-test");
    }

    // -- Bus message Debug redaction --

    #[test]
    fn a_requests_and_a_replys_debug_redact_their_secrets() {
        let factor = Request::from(SecretsRequest::FactorSubmit {
            factor_id: AuthFactorId::Password,
            key_material: sensitive(b"hunter2"),
            profile: TrustProfileName::try_from("myprofile").unwrap(),
            audit_metadata: std::collections::BTreeMap::new(),
        });
        assert_eq!(factor.name(), "FactorSubmit");
        let debug = format!("{factor:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("hunter2"));
        assert!(debug.contains("myprofile"), "the profile stays visible");

        let get_resp = Reply::SecretGet {
            key: "api-key".into(),
            value: sensitive(b"secret123"),
            denial: None,
        };
        let debug = format!("{get_resp:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("secret123"));
        assert!(debug.contains("api-key")); // key name is NOT redacted

        let set = Request::from(SecretsRequest::SecretSet {
            profile: TrustProfileName::try_from("work").unwrap(),
            key: "db-pass".into(),
            value: sensitive(b"p@ssw0rd"),
        });
        assert_eq!(set.name(), "SecretSet");
        let debug = format!("{set:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("p@ssw0rd"));
        assert!(debug.contains("db-pass"));
        assert!(debug.contains("work"));
    }

    #[test]
    fn an_event_round_trips_as_its_own_variant_and_names_it() {
        let announcement = DaemonAnnouncement {
            incarnation: Uuid::from_u128(7),
            version: "0.1.0".into(),
            capabilities: vec!["wm".into(), "tiling".into()],
            confinement: Confinement::UnitOnly,
            process: ProcessEnforcement {
                transport_io: TransportIo::Ring,
                user_namespace: UserNamespace::Private { mapped: 1 },
                custody_home: Some("/home/alice".into()),
                unit_unenforced: vec![],
                process_unenforced: vec![],
                helper_unenforced: vec![HelperProtection::ListenerOptions],
            },
        };
        let event = Event::DaemonStarted {
            daemon_id: DaemonId::from_uuid(Uuid::from_u128(42)),
            announcement: announcement.clone(),
        };
        assert_eq!(event.name(), "DaemonStarted");
        let json = serde_json::to_string(&event).unwrap();
        let decoded: Event = serde_json::from_str(&json).unwrap();
        assert!(
            matches!(decoded, Event::DaemonStarted { announcement: a, .. } if a == announcement)
        );
    }

    // -- A request is its server's --

    #[test]
    fn every_request_names_the_one_daemon_that_serves_it() {
        let work = || TrustProfileName::try_from("work").unwrap();
        for (request, server) in [
            (
                Request::from(SecretsRequest::SecretList { profile: work() }),
                Daemon::Secrets,
            ),
            (Request::from(HubRequest::Status), Daemon::Profile),
            (Request::from(WindowManagerRequest::WmHints), Daemon::Wm),
            (
                Request::from(LauncherRequest::KeyringUnlock { profile: work() }),
                Daemon::Launcher,
            ),
            (
                Request::from(ClipboardRequest::ClipboardClear { profile: work() }),
                Daemon::Clipboard,
            ),
            (Request::from(InputRequest::InputStatus), Daemon::Input),
            (
                Request::from(SnippetsRequest::SnippetList { profile: work() }),
                Daemon::Snippets,
            ),
        ] {
            assert_eq!(request.server(), server, "{request:?}");
        }
        for daemon in Daemon::ALL {
            let asked = Request::Daemon {
                daemon,
                request: DaemonRequest::ConfigStatus,
            };
            assert_eq!(asked.server(), daemon);
            assert_eq!(asked.name(), "ConfigStatus");
        }
    }

    #[test]
    fn a_request_is_decoded_as_its_own_servers_and_as_no_reply() {
        let status = serde_json::to_string(&Request::from(InputRequest::InputStatus)).unwrap();
        assert_eq!(status, r#"{"Input":"InputStatus"}"#);
        assert!(matches!(
            serde_json::from_str::<Request>(&status).unwrap(),
            Request::Input(InputRequest::InputStatus)
        ));
        // The same request stated as another server's is no request.
        assert!(serde_json::from_str::<Request>(r#"{"Clipboard":"InputStatus"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#""InputStatus""#).is_err());
        // A request does not decode as the reply of the same name.
        let list = serde_json::to_string(&Request::from(SecretsRequest::SecretList {
            profile: TrustProfileName::try_from("work").unwrap(),
        }))
        .unwrap();
        assert!(serde_json::from_str::<Reply>(&list).is_err());
    }

    #[test]
    fn an_overlay_activation_round_trips_in_its_request() {
        for activation in OverlayRequest::ALL {
            let request = Request::from(WindowManagerRequest::WmActivateOverlay { activation });
            let wire = postcard::to_allocvec(&request).unwrap();
            match postcard::from_bytes::<Request>(&wire).unwrap() {
                Request::WindowManager(WindowManagerRequest::WmActivateOverlay {
                    activation: decoded,
                }) => assert_eq!(decoded, activation),
                other => panic!("wrong variant: {other:?}"),
            }
        }
    }

    #[test]
    fn a_transition_request_round_trips_with_its_intent() {
        let intent = TransitionIntent {
            operation_id: Uuid::from_u128(7),
            target: ProfileId::from_uuid(Uuid::from_u128(8)),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::from_uuid(Uuid::from_u128(9)),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        intent.validate().unwrap();
        let request = Request::from(HubRequest::ProfileTransition {
            intent: intent.clone(),
        });
        let wire = postcard::to_allocvec(&request).unwrap();
        match postcard::from_bytes::<Request>(&wire).unwrap() {
            Request::Hub(HubRequest::ProfileTransition { intent: decoded }) => {
                assert_eq!(decoded, intent);
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let reply = Reply::ProfileTransition {
            operation_id: intent.operation_id,
            result: Err(TransitionFailure::Conflict),
        };
        let wire = postcard::to_allocvec(&reply).unwrap();
        match postcard::from_bytes::<Reply>(&wire).unwrap() {
            Reply::ProfileTransition {
                operation_id,
                result,
            } => {
                assert_eq!(operation_id, intent.operation_id);
                assert_eq!(result, Err(TransitionFailure::Conflict));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// A sandboxed daemon's enforcement.
    fn sandboxed() -> SandboxEnforcement {
        SandboxEnforcement {
            architecture: "x86_64".into(),
            capabilities: vec!["BusClient".into(), "Notify".into()],
            kernel: KernelEnforcement {
                landlock: LandlockEnforcement::PartiallyEnforced,
                unenforced: vec![SandboxProtection::Udp],
            },
            required: vec![SandboxProtection::Filesystem],
            allowed_calls: vec!["read".into(), "write".into()],
        }
    }

    // -- AgentId --

    #[test]
    fn agent_id_display_prefix() {
        let id = AgentId::from_uuid(Uuid::from_u128(1));
        let s = format!("{id}");
        assert!(
            s.starts_with("agent-"),
            "AgentId display should have 'agent-' prefix, got: {s}"
        );
    }

    proptest! {
        #[test]
        fn agent_id_roundtrip_postcard(n in any::<u128>()) {
            let id = AgentId::from_uuid(Uuid::from_u128(n));
            let bytes = postcard::to_allocvec(&id).unwrap();
            let decoded: AgentId = postcard::from_bytes(&bytes).unwrap();
            prop_assert_eq!(id, decoded);
        }

        #[test]
        fn agent_id_roundtrip_json(n in any::<u128>()) {
            let id = AgentId::from_uuid(Uuid::from_u128(n));
            let json = serde_json::to_string(&id).unwrap();
            let decoded: AgentId = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(id, decoded);
        }
    }

    // -- CryptoConfig enums --

    #[test]
    fn crypto_config_default_is_leading_edge() {
        let cfg = CryptoConfig::default();
        assert_eq!(cfg.kdf, KdfAlgorithm::Argon2id);
        assert_eq!(cfg.hkdf, HkdfAlgorithm::Blake3);
        assert_eq!(cfg.noise_cipher, NoiseCipher::ChaChaPoly);
        assert_eq!(cfg.noise_hash, NoiseHash::Blake2s);
        assert_eq!(cfg.audit_hash, AuditHash::Blake3);
        assert_eq!(cfg.minimum_peer_profile, CryptoProfile::LeadingEdge);
    }

    #[test]
    fn kdf_algorithm_roundtrip_json() {
        for alg in [KdfAlgorithm::Argon2id, KdfAlgorithm::Pbkdf2Sha256] {
            let json = serde_json::to_string(&alg).unwrap();
            let decoded: KdfAlgorithm = serde_json::from_str(&json).unwrap();
            assert_eq!(alg, decoded);
        }
    }

    #[test]
    fn hkdf_algorithm_roundtrip_json() {
        for alg in [HkdfAlgorithm::Blake3, HkdfAlgorithm::HkdfSha256] {
            let json = serde_json::to_string(&alg).unwrap();
            let decoded: HkdfAlgorithm = serde_json::from_str(&json).unwrap();
            assert_eq!(alg, decoded);
        }
    }

    #[test]
    fn noise_cipher_roundtrip_json() {
        for c in [NoiseCipher::ChaChaPoly, NoiseCipher::AesGcm] {
            let json = serde_json::to_string(&c).unwrap();
            let decoded: NoiseCipher = serde_json::from_str(&json).unwrap();
            assert_eq!(c, decoded);
        }
    }

    #[test]
    fn noise_hash_roundtrip_json() {
        for h in [NoiseHash::Blake2s, NoiseHash::Sha256] {
            let json = serde_json::to_string(&h).unwrap();
            let decoded: NoiseHash = serde_json::from_str(&json).unwrap();
            assert_eq!(h, decoded);
        }
    }

    #[test]
    fn audit_hash_roundtrip_json() {
        for h in [AuditHash::Blake3, AuditHash::Sha256] {
            let json = serde_json::to_string(&h).unwrap();
            let decoded: AuditHash = serde_json::from_str(&json).unwrap();
            assert_eq!(h, decoded);
        }
    }

    #[test]
    fn crypto_profile_roundtrip_json() {
        for p in [
            CryptoProfile::LeadingEdge,
            CryptoProfile::GovernanceCompatible,
            CryptoProfile::Custom,
        ] {
            let json = serde_json::to_string(&p).unwrap();
            let decoded: CryptoProfile = serde_json::from_str(&json).unwrap();
            assert_eq!(p, decoded);
        }
    }

    #[test]
    fn crypto_config_roundtrip_postcard() {
        let cfg = CryptoConfig::default();
        let bytes = postcard::to_allocvec(&cfg).unwrap();
        let decoded: CryptoConfig = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(cfg, decoded);
    }

    #[test]
    fn kdf_algorithm_kebab_case_serialization() {
        let json = serde_json::to_string(&KdfAlgorithm::Pbkdf2Sha256).unwrap();
        assert_eq!(json, "\"pbkdf2-sha256\"");
        let json = serde_json::to_string(&KdfAlgorithm::Argon2id).unwrap();
        assert_eq!(json, "\"argon2id\"");
    }

    // -- InstallationId --

    #[test]
    fn installation_id_roundtrip_json() {
        let install = InstallationId {
            id: Uuid::from_u128(42),
            org_ns: Some(OrganizationNamespace {
                domain: "example.invalid".into(),
                namespace: Uuid::from_u128(99),
            }),
            namespace: Uuid::from_u128(123),
            machine_binding: Some(MachineBinding {
                binding_hash: [0xAB; 32],
                binding_type: MachineBindingType::MachineId,
            }),
        };
        let json = serde_json::to_string(&install).unwrap();
        let decoded: InstallationId = serde_json::from_str(&json).unwrap();
        assert_eq!(install, decoded);
    }

    #[test]
    fn installation_id_roundtrip_postcard() {
        let install = InstallationId {
            id: Uuid::from_u128(1),
            org_ns: None,
            namespace: Uuid::from_u128(2),
            machine_binding: None,
        };
        let bytes = postcard::to_allocvec(&install).unwrap();
        let decoded: InstallationId = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(install, decoded);
    }

    // Reference values computed with Python's uuid.uuid5, independently of
    // the uuid crate. Persisted installation files hold these derivations.
    #[test]
    fn organization_namespace_is_pinned() {
        let org = OrganizationNamespace::for_domain("example.invalid");
        assert_eq!(org.domain, "example.invalid");
        assert_eq!(
            org.namespace,
            Uuid::parse_str("fcd83bf9-93b6-5abd-9df1-5368ff40358a").unwrap()
        );
    }

    #[test]
    fn installation_namespace_is_pinned() {
        let id = Uuid::from_u128(42);
        assert_eq!(
            InstallationId::derive_namespace(&id, None),
            Uuid::parse_str("c6c2be52-03c3-5ca9-a79b-92db5d5d5715").unwrap()
        );
        let org = OrganizationNamespace::for_domain("example.invalid");
        assert_eq!(
            InstallationId::derive_namespace(&id, Some(&org)),
            Uuid::parse_str("9c78f7f8-136e-5d7b-ad0c-1853a1ea94cd").unwrap()
        );
    }

    // -- OciReference --

    #[test]
    fn oci_reference_parse_full() {
        let r = OciReference::parse("registry.example.com/principal/scope:1.0.0@sha256:abc123")
            .unwrap();
        assert_eq!(r.registry, "registry.example.com");
        assert_eq!(r.principal, "principal");
        assert_eq!(r.scope, "scope");
        assert_eq!(r.revision, "1.0.0");
        assert_eq!(r.provenance.as_deref(), Some("sha256:abc123"));
    }

    #[test]
    fn oci_reference_parse_without_provenance() {
        let r = OciReference::parse("registry.example.com/org/ext:2.0").unwrap();
        assert_eq!(r.registry, "registry.example.com");
        assert_eq!(r.principal, "org");
        assert_eq!(r.scope, "ext");
        assert_eq!(r.revision, "2.0");
        assert!(r.provenance.is_none());
    }

    #[test]
    fn oci_reference_display_roundtrip() {
        let r = OciReference::parse("reg.io/org/ext:1.0@sha256:def").unwrap();
        let s = r.to_string();
        let r2 = OciReference::parse(&s).unwrap();
        assert_eq!(r, r2);
    }

    #[test]
    fn oci_reference_display_roundtrip_no_provenance() {
        let r = OciReference::parse("reg.io/org/ext:1.0").unwrap();
        let s = r.to_string();
        let r2 = OciReference::parse(&s).unwrap();
        assert_eq!(r, r2);
    }

    #[test]
    fn oci_reference_rejects_empty() {
        assert!(OciReference::parse("").is_err());
    }

    #[test]
    fn oci_reference_rejects_missing_revision() {
        assert!(OciReference::parse("reg.io/org/ext").is_err());
    }

    #[test]
    fn oci_reference_rejects_too_few_segments() {
        assert!(OciReference::parse("reg.io/ext:1.0").is_err());
    }

    #[test]
    fn oci_reference_roundtrip_json() {
        let r = OciReference::parse("reg.io/org/ext:1.0@sha256:abc").unwrap();
        let json = serde_json::to_string(&r).unwrap();
        let decoded: OciReference = serde_json::from_str(&json).unwrap();
        assert_eq!(r, decoded);
    }

    // -- CapabilitySet lattice --

    #[test]
    fn capability_set_empty_is_subset_of_all() {
        assert!(CapabilitySet::empty().is_subset(&CapabilitySet::all()));
    }

    #[test]
    fn capability_set_all_is_superset_of_empty() {
        assert!(CapabilitySet::all().is_superset(&CapabilitySet::empty()));
    }

    #[test]
    fn capability_set_union_identity() {
        let a = CapabilitySet::all();
        let empty = CapabilitySet::empty();
        assert_eq!(a.union(&empty), a);
        assert_eq!(empty.union(&a), a);
    }

    #[test]
    fn capability_set_intersection_identity() {
        let a = CapabilitySet::all();
        let empty = CapabilitySet::empty();
        assert_eq!(a.intersection(&empty), empty);
        assert_eq!(empty.intersection(&a), empty);
    }

    #[test]
    fn capability_set_intersection_self_is_self() {
        let a = CapabilitySet::all();
        assert_eq!(a.intersection(&a), a);
    }

    #[test]
    fn capability_set_roundtrip_json() {
        let cs = CapabilitySet::all();
        let json = serde_json::to_string(&cs).unwrap();
        let decoded: CapabilitySet = serde_json::from_str(&json).unwrap();
        assert_eq!(cs, decoded);
    }

    #[test]
    fn capability_delegate_roundtrip_json() {
        let cap = Capability::Delegate {
            max_depth: 3,
            scope: Box::new(CapabilitySet::empty()),
        };
        let json = serde_json::to_string(&cap).unwrap();
        let decoded: Capability = serde_json::from_str(&json).unwrap();
        assert_eq!(cap, decoded);
    }

    // -- DelegationGrant --

    #[test]
    fn delegation_grant_roundtrip_json() {
        use std::time::Duration;
        let grant = DelegationGrant {
            delegator: AgentId::from_uuid(Uuid::from_u128(1)),
            scope: CapabilitySet::empty(),
            initial_ttl: Duration::from_hours(1),
            heartbeat_interval: Duration::from_mins(1),
            nonce: [0xAA; 16],
            point_of_use_filter: None,
            signature: vec![0xBB; 64],
        };
        let json = serde_json::to_string(&grant).unwrap();
        let decoded: DelegationGrant = serde_json::from_str(&json).unwrap();
        assert_eq!(grant, decoded);
    }

    // -- Attestation --

    #[test]
    fn attestation_ucred_roundtrip_json() {
        let att = Attestation::UCred {
            pid: 1234,
            uid: 1000,
            gid: 1000,
        };
        let json = serde_json::to_string(&att).unwrap();
        let decoded: Attestation = serde_json::from_str(&json).unwrap();
        assert_eq!(att, decoded);
    }

    #[test]
    fn attestation_delegation_roundtrip_json() {
        let att = Attestation::Delegation {
            delegator: AgentId::from_uuid(Uuid::from_u128(5)),
            scope: CapabilitySet::empty(),
            chain_depth: 2,
        };
        let json = serde_json::to_string(&att).unwrap();
        let decoded: Attestation = serde_json::from_str(&json).unwrap();
        assert_eq!(att, decoded);
    }

    #[test]
    fn attestation_type_roundtrip_json() {
        for at in [
            AttestationType::UCred,
            AttestationType::NoiseIK,
            AttestationType::MasterPassword,
            AttestationType::Delegation,
            AttestationType::DeviceAttestation,
        ] {
            let json = serde_json::to_string(&at).unwrap();
            let decoded: AttestationType = serde_json::from_str(&json).unwrap();
            assert_eq!(at, decoded);
        }
    }

    // -- AgentType / AgentIdentity --

    #[test]
    fn agent_type_roundtrip_json() {
        let at = AgentType::AI {
            model_family: "claude".into(),
        };
        let json = serde_json::to_string(&at).unwrap();
        let decoded: AgentType = serde_json::from_str(&json).unwrap();
        assert_eq!(at, decoded);
    }

    #[test]
    fn agent_identity_roundtrip_json() {
        let identity = AgentIdentity {
            id: AgentId::from_uuid(Uuid::from_u128(10)),
            agent_type: AgentType::Human,
            local_id: LocalAgentId::UnixUid(1000),
            installation: InstallationId {
                id: Uuid::from_u128(1),
                org_ns: None,
                namespace: Uuid::from_u128(2),
                machine_binding: None,
            },
            attestations: vec![Attestation::UCred {
                pid: 100,
                uid: 1000,
                gid: 1000,
            }],
            session_scope: CapabilitySet::all(),
            delegation_chain: vec![],
        };
        let json = serde_json::to_string(&identity).unwrap();
        let decoded: AgentIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(identity, decoded);
    }

    // -- TrustLevel ordering --

    #[test]
    fn trust_level_ordering() {
        assert!(TrustLevel::None < TrustLevel::Low);
        assert!(TrustLevel::Low < TrustLevel::Medium);
        assert!(TrustLevel::Medium < TrustLevel::High);
        assert!(TrustLevel::High < TrustLevel::Hardware);
    }

    // -- NetworkTrust ordering --

    #[test]
    fn network_trust_ordering() {
        assert!(NetworkTrust::Local < NetworkTrust::Encrypted);
        assert!(NetworkTrust::Encrypted < NetworkTrust::Onion);
        assert!(NetworkTrust::Onion < NetworkTrust::PublicInternet);
    }

    // -- TrustVector --

    #[test]
    fn trust_vector_roundtrip_json() {
        use std::time::Duration;
        let tv = TrustVector {
            authn_strength: TrustLevel::High,
            authz_freshness: Duration::from_secs(30),
            delegation_depth: 0,
            device_posture: 0.95,
            network_exposure: NetworkTrust::Local,
            agent_type: AgentType::Human,
        };
        let json = serde_json::to_string(&tv).unwrap();
        let decoded: TrustVector = serde_json::from_str(&json).unwrap();
        assert_eq!(tv, decoded);
    }

    // -- ProfileRef --

    #[test]
    fn profile_ref_roundtrip_json() {
        let pr = ProfileRef {
            name: TrustProfileName::try_from("work").unwrap(),
            id: ProfileId::from_uuid(Uuid::from_u128(77)),
            installation: InstallationId {
                id: Uuid::from_u128(1),
                org_ns: None,
                namespace: Uuid::from_u128(2),
                machine_binding: None,
            },
        };
        let json = serde_json::to_string(&pr).unwrap();
        let decoded: ProfileRef = serde_json::from_str(&json).unwrap();
        assert_eq!(pr, decoded);
    }

    // -- CapabilitySet lattice property tests --

    #[test]
    fn capability_set_lattice_properties() {
        let caps_a = CapabilitySet {
            capabilities: [
                Capability::SecretRead { key_pattern: None },
                Capability::SecretWrite { key_pattern: None },
                Capability::ProfileActivate,
            ]
            .into_iter()
            .collect(),
        };
        let caps_b = CapabilitySet {
            capabilities: [
                Capability::SecretWrite { key_pattern: None },
                Capability::Admin,
                Capability::StatusRead,
            ]
            .into_iter()
            .collect(),
        };
        let caps_c = CapabilitySet {
            capabilities: [
                Capability::SecretRead { key_pattern: None },
                Capability::Admin,
                Capability::Lock,
            ]
            .into_iter()
            .collect(),
        };

        // Commutativity of intersection
        assert_eq!(caps_a.intersection(&caps_b), caps_b.intersection(&caps_a));

        // Commutativity of union
        assert_eq!(caps_a.union(&caps_b), caps_b.union(&caps_a));

        // Associativity of intersection
        assert_eq!(
            caps_a.intersection(&caps_b).intersection(&caps_c),
            caps_a.intersection(&caps_b.intersection(&caps_c))
        );

        // Associativity of union
        assert_eq!(
            caps_a.union(&caps_b).union(&caps_c),
            caps_a.union(&caps_b.union(&caps_c))
        );

        // Union is superset of both operands
        let ab = caps_a.union(&caps_b);
        assert!(ab.is_superset(&caps_a));
        assert!(ab.is_superset(&caps_b));

        // Intersection is subset of both operands
        let ab_inter = caps_a.intersection(&caps_b);
        assert!(caps_a.is_superset(&ab_inter));
        assert!(caps_b.is_superset(&ab_inter));

        // Empty is subset of everything
        let empty = CapabilitySet::empty();
        assert!(caps_a.is_superset(&empty));
        assert!(caps_b.is_superset(&empty));
        assert!(caps_c.is_superset(&empty));

        // All is superset of everything
        let all = CapabilitySet::all();
        assert!(all.is_superset(&caps_a));
        assert!(all.is_superset(&caps_b));
        assert!(all.is_superset(&caps_c));

        // Idempotence: union with self is self
        assert_eq!(caps_a.union(&caps_a), caps_a);

        // Idempotence: intersection with self is self
        assert_eq!(caps_a.intersection(&caps_a), caps_a);

        // Absorption: a union (a intersect b) == a
        assert_eq!(caps_a.union(&caps_a.intersection(&caps_b)), caps_a);
    }

    // -- Namespace derivation determinism --

    #[test]
    fn namespace_derivation_determinism() {
        let ns1 = PROFILE_NAMESPACE;
        let ns2 = uuid::Uuid::from_bytes([0xaa; 16]);

        // Same namespace + same name = same ID across 100 iterations
        let expected = uuid::Uuid::new_v5(&ns1, b"profile:work");
        for _ in 0..100 {
            assert_eq!(uuid::Uuid::new_v5(&ns1, b"profile:work"), expected);
        }

        // Different namespace + same name = different ID
        assert_ne!(
            uuid::Uuid::new_v5(&ns1, b"profile:work"),
            uuid::Uuid::new_v5(&ns2, b"profile:work"),
        );

        // Same namespace + different name = different ID
        assert_ne!(
            uuid::Uuid::new_v5(&ns1, b"profile:work"),
            uuid::Uuid::new_v5(&ns1, b"profile:personal"),
        );
    }

    // -- OciReference fuzz / adversarial input tests --

    #[test]
    fn oci_reference_never_panics_on_adversarial_input() {
        let long_input = "a".repeat(65536);
        let inputs: Vec<&str> = vec![
            "",
            " ",
            "/",
            "//",
            ":",
            "@",
            "a@",
            "@a",
            "a:b@c",
            "registry/principal/scope:rev@prov",
            "\0",
            "\0\0\0",
            &long_input,
            "emoji/\u{1f525}/scope:rev",
            "registry/principal/scope:",
            "registry//scope:rev",
            "///:",
            ":@",
            "a/b/c:d@",
            "a/b/c:d@e@f",
        ];
        for input in &inputs {
            let _ = input.parse::<OciReference>(); // must not panic
        }
    }

    // -- Per-vault unlock IPC protocol tests --

    #[test]
    fn vault_state_announcements_roundtrip_postcard() {
        let work = TrustProfileName::try_from("work").unwrap();
        for event in [
            Event::VaultUnlocked {
                profile: work.clone(),
            },
            Event::VaultsLocked {
                profiles: vec![work],
            },
        ] {
            let bytes = postcard::to_allocvec(&event).unwrap();
            let decoded: Event = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(format!("{decoded:?}"), format!("{event:?}"));
        }
    }

    #[test]
    fn launch_outcomes_roundtrip_postcard() {
        let denied = |denial| LaunchOutcome::NotLaunched(LaunchFailure::Denied(denial));
        for outcome in [
            LaunchOutcome::Launched {
                processes: vec![LaunchedProcess {
                    pid: Some(7),
                    unit: "app-sesame-firefox@1a2b.service".into(),
                    uris: vec!["https://example.invalid/".into()],
                    state: ProcessState::Running,
                }],
            },
            LaunchOutcome::PartiallyLaunched {
                processes: vec![LaunchedProcess {
                    pid: None,
                    unit: "app-sesame-viewer@3c4d.service".into(),
                    uris: vec!["file:///a.png".into()],
                    state: ProcessState::Unobserved,
                }],
                failure: LaunchFailure::Denied(LaunchDenial::ProgramNotFound {
                    program: "viewer".into(),
                }),
            },
            LaunchOutcome::NotLaunched(LaunchFailure::Unconfirmed(
                "start not confirmed; its unit is stopped".into(),
            )),
            denied(LaunchDenial::UriInvalid {
                uri: "file://other/x".into(),
                reason: "names another host".into(),
            }),
            denied(LaunchDenial::ServiceManagerUnavailable {
                reason: "no session bus".into(),
            }),
            LaunchOutcome::Activated {
                bus_name: "com.system76.CosmicFiles".into(),
            },
            denied(LaunchDenial::ProtectedVariable {
                variable: "LD_PRELOAD".into(),
            }),
            denied(LaunchDenial::NotShownIn {
                desktops: vec!["COSMIC".into()],
            }),
            denied(LaunchDenial::TerminalUnavailable),
            denied(LaunchDenial::ProgramNotFound {
                program: "absent".into(),
            }),
            denied(LaunchDenial::ProgramNotExecutable {
                path: "/opt/app/run".into(),
            }),
            LaunchOutcome::NotLaunched(LaunchFailure::Failed("spawn failed".into())),
        ] {
            let reply = Reply::LaunchExecute {
                outcome: outcome.clone(),
            };
            let bytes = postcard::to_allocvec(&reply).unwrap();
            match postcard::from_bytes::<Reply>(&bytes).unwrap() {
                Reply::LaunchExecute { outcome: decoded } => {
                    assert_eq!(decoded, outcome);
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }
    }

    #[test]
    fn default_apps_roundtrip_postcard() {
        let resolved = ResolvedApps {
            roles: vec![DefaultApp {
                role: AppRole::WebBrowser,
                entry_id: "com.microsoft.Edge".into(),
                window_app_ids: vec!["com.microsoft.Edge".into(), "microsoft-edge".into()],
            }],
            launches: vec![LaunchApp {
                name: "chromium".into(),
                entry_id: "chromium_chromium".into(),
                window_app_ids: vec!["chromium_chromium".into(), "chromium".into()],
            }],
        };
        let reply = Reply::LaunchDefaultApps {
            resolved: resolved.clone(),
        };
        let bytes = postcard::to_allocvec(&reply).unwrap();
        match postcard::from_bytes::<Reply>(&bytes).unwrap() {
            Reply::LaunchDefaultApps { resolved: decoded } => {
                assert_eq!(decoded, resolved);
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let names = vec!["chromium".to_owned(), "code".to_owned()];
        let request = Request::from(LauncherRequest::LaunchDefaultApps {
            launch_names: names.clone(),
        });
        let bytes = postcard::to_allocvec(&request).unwrap();
        match postcard::from_bytes::<Request>(&bytes).unwrap() {
            Request::Launcher(LauncherRequest::LaunchDefaultApps { launch_names }) => {
                assert_eq!(launch_names, names);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn a_missing_required_field_is_a_decode_error() {
        // serde decodes an absent `Option` field as `None`; every other
        // field must be present.
        for json in [
            r#"{"SecretSet":{"denial":null}}"#,
            r#"{"Status":{"active_profiles":["work"],"default_profile":"work","daemon_uptimes_ms":[],"lock_state":null}}"#,
        ] {
            assert!(serde_json::from_str::<Reply>(json).is_err(), "{json}");
        }
        assert!(
            serde_json::from_str::<Request>(
                r#"{"Clipboard":{"ClipboardHistory":{"profile":"work"}}}"#
            )
            .is_err(),
            "a history request without its limit"
        );
    }

    #[test]
    fn an_unknown_variant_is_a_decode_error() {
        let json = r#""FutureEventV99""#;
        assert!(serde_json::from_str::<Event>(json).is_err());
        assert!(serde_json::from_str::<Request>(json).is_err());
        assert!(serde_json::from_str::<Reply>(json).is_err());
        let past_last = postcard::to_allocvec(&u32::MAX).unwrap();
        assert!(postcard::from_bytes::<Event>(&past_last).is_err());
        assert!(postcard::from_bytes::<Request>(&past_last).is_err());
        assert!(postcard::from_bytes::<Reply>(&past_last).is_err());
    }

    #[test]
    fn test_status_response_lock_state_roundtrips() {
        let mut lock_state = std::collections::BTreeMap::new();
        lock_state.insert(TrustProfileName::try_from("work").unwrap(), false);
        lock_state.insert(TrustProfileName::try_from("personal").unwrap(), true);

        let process =
            |transport_io, user_namespace, custody_home: Option<&str>| ProcessEnforcement {
                transport_io,
                user_namespace,
                custody_home: custody_home.map(Into::into),
                unit_unenforced: vec![],
                process_unenforced: vec![],
                helper_unenforced: HelperProtection::ALL.to_vec(),
            };
        let reported = |confinement, process| DaemonEnforcement {
            confinement,
            process,
        };
        let enforcements = vec![
            (
                Daemon::Profile,
                reported(
                    Confinement::Sandboxed(sandboxed()),
                    process(
                        TransportIo::Ring,
                        UserNamespace::Private { mapped: 1 },
                        Some("/home/alice"),
                    ),
                ),
            ),
            (
                Daemon::Launcher,
                reported(
                    Confinement::UnitOnly,
                    process(
                        TransportIo::Blocking {
                            cause: "io_uring_setup returned ENOSYS".into(),
                        },
                        UserNamespace::Initial,
                        None,
                    ),
                ),
            ),
            (
                Daemon::Snippets,
                reported(
                    Confinement::Unsupported,
                    process(TransportIo::Ring, UserNamespace::Unsupported, None),
                ),
            ),
        ];
        let vaults = VaultsObserved::Observed {
            observed_ms_ago: 12,
            locked: false,
            active_profiles: vec![TrustProfileName::try_from("work").unwrap()],
            lock_state: Ok(lock_state),
            unrenewed: Some("the secrets daemon did not answer".into()),
        };
        let meter = ConnectionMeter::default();
        meter.opened();
        meter.completed(std::time::Duration::from_millis(4));
        let connections = Connections {
            sessions: vec![SessionMeasured {
                daemon: Daemon::Secrets,
                age_ms: 9000,
                admissions: 2,
            }],
            user_sessions: 1,
            audit: Some(Box::new(AuditConnections {
                holder: CustodyHolder::Helper,
                custody: Some(meter.measured()),
                witness: None,
            })),
        };
        let reply = Reply::Status {
            default_profile: TrustProfileName::try_from("work").unwrap(),
            daemon_uptimes_ms: vec![],
            vaults: vaults.clone(),
            enforcement: enforcements.clone(),
            connections: connections.clone(),
        };
        let json = serde_json::to_string(&reply).unwrap();
        let decoded: Reply = serde_json::from_str(&json).unwrap();
        let wire = postcard::to_allocvec(&reply).unwrap();
        for decoded in [decoded, postcard::from_bytes::<Reply>(&wire).unwrap()] {
            match decoded {
                Reply::Status {
                    vaults: v,
                    enforcement: e,
                    connections: c,
                    ..
                } => {
                    assert_eq!(v, vaults);
                    assert_eq!(e, enforcements);
                    assert_eq!(c, connections);
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }
    }

    /// Vaults the hub knows nothing recent of, vaults whose inventory the
    /// secrets daemon could not read, and no vaults at all are three
    /// values, each read back as itself.
    #[test]
    fn vaults_not_known_an_unread_inventory_and_no_vaults_are_distinct() {
        let observed = |lock_state| VaultsObserved::Observed {
            observed_ms_ago: 0,
            locked: true,
            active_profiles: vec![],
            lock_state,
            unrenewed: None,
        };
        let each = [
            VaultsObserved::Unknown {
                reason: "the secrets daemon did not answer".into(),
            },
            observed(Err("inventory unavailable".into())),
            observed(Ok(std::collections::BTreeMap::new())),
        ];
        for vaults in &each {
            let reply = Reply::Status {
                default_profile: TrustProfileName::try_from("work").unwrap(),
                daemon_uptimes_ms: vec![],
                vaults: vaults.clone(),
                enforcement: vec![],
                connections: Connections {
                    sessions: vec![],
                    user_sessions: 0,
                    audit: None,
                },
            };
            let wire = postcard::to_allocvec(&reply).unwrap();
            match postcard::from_bytes::<Reply>(&wire).unwrap() {
                Reply::Status { vaults: read, .. } => assert_eq!(&read, vaults),
                other => panic!("wrong variant: {other:?}"),
            }
        }
        assert_ne!(each[0], each[1]);
        assert_ne!(each[1], each[2]);
    }
}
