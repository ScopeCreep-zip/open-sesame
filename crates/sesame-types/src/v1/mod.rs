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
#[macro_use]
mod configuration_names;
pub use crate::configuration_names;
// After the name tables it expands to, before every module that declares a
// set of members.
#[macro_use]
mod members;

pub mod archive;
mod attestation;
mod audit_custody;
mod auth;
mod bounded_output;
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
pub mod exact;
mod exit;
mod future;
mod ids;
pub mod keysym;
mod lifecycle;
pub mod lines;
pub mod log_frame;
mod member_set;
mod oci;
mod overlay;
mod per_mille;
mod product_identity;
mod profile;
mod rpc;
mod sandbox;
pub mod secret_env;
mod security;
mod sensitive;
mod shortcut;
mod text;
mod uri;
mod window;

pub use attestation::*;
pub use audit_custody::*;
pub use auth::*;
pub use bounded_output::*;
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
pub use member_set::MemberSet;
pub use oci::*;
pub use overlay::*;
pub use per_mille::*;
pub use product_identity::*;
pub use profile::*;
pub use rpc::*;
pub use sandbox::*;
pub use security::*;
pub use sensitive::*;
pub use shortcut::*;
pub use text::{own_path, own_text};
pub use uri::*;
pub use window::*;

// Reserve independent storage only for a known count of admitted fields.
fn reserved<T>(count: usize) -> std::result::Result<Vec<T>, std::collections::TryReserveError> {
    let mut values = Vec::new();
    #[cfg(test)]
    let count = if count != 0 && REFUSE_VECTOR.take() {
        usize::MAX
    } else {
        count
    };
    values.try_reserve_exact(count)?;
    Ok(values)
}

#[cfg(test)]
std::thread_local! {
    static REFUSE_VECTOR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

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
    use super::exact::identifier::SecretKey;
    use super::exact::test_seams::refuses;
    use super::*;
    use uuid::Uuid;

    fn profile(name: &str) -> TrustProfileName {
        TrustProfileName::try_from(name).unwrap()
    }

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

    /// A reference names where a secret is and never holds its value.
    #[test]
    fn a_secret_reference_states_its_source() {
        let reference = SecretRef::Keyring {
            secret: "work/token".into(),
        };
        assert_eq!(format!("{reference:?}"), "SecretRef(keyring:work/token)");
    }

    /// Admission compares these: each is less than the one after it.
    #[test]
    fn classifications_ascend_in_strength() {
        use NetworkTrust as N;
        use SecurityLevel as L;
        use SensitivityClass as S;
        use TrustLevel as T;
        assert!([S::Public, S::Confidential, S::Secret, S::TopSecret].is_sorted_by(|a, b| a < b));
        assert!(
            [L::Open, L::Internal, L::ProfileScoped, L::SecretsOnly].is_sorted_by(|a, b| a < b)
        );
        assert!([T::None, T::Low, T::Medium, T::High, T::Hardware].is_sorted_by(|a, b| a < b));
        assert!([N::Local, N::Encrypted, N::Onion, N::PublicInternet].is_sorted_by(|a, b| a < b));
    }

    #[test]
    fn a_profile_name_is_no_path() {
        for name in ["default", "corporate-aws", "my_profile", "a", "A1-b_2"] {
            let valid = profile(name);
            assert_eq!(&*valid, name);
            assert_eq!(valid.to_string(), name);
        }
        for name in [
            ".",
            "..",
            "../../etc/passwd",
            "foo/bar",
            "foo\\bar",
            "foo bar",
            "foo\0bar",
        ] {
            assert!(TrustProfileName::try_from(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_secret_key_is_one_name_of_at_most_256_bytes() {
        for key in ["api-key", "a", &"x".repeat(256)] {
            assert!(validate_secret_key(key).is_ok(), "{key:?}");
        }
        for key in [
            "",
            &"x".repeat(257),
            "..",
            "foo/../bar",
            "foo/bar",
            "foo\\bar",
            "foo\0bar",
            "\0",
        ] {
            assert!(validate_secret_key(key).is_err(), "{key:?}");
        }
    }

    #[test]
    fn a_launch_of_one_profile_refuses_conflicts() {
        let launch = LaunchProfile::single(profile("work"));
        assert_eq!(launch.trust_profiles, [profile("work")]);
        assert_eq!(launch.conflict_policy, ConflictPolicy::Strict);
        assert_eq!(ConflictPolicy::default(), ConflictPolicy::Strict);
    }

    /// `bytes` held as a secret, on a host whose limit has room for a
    /// test's secrets.
    fn sensitive(bytes: &[u8]) -> SensitiveBytes {
        SensitiveBytes::try_from_slice(bytes).expect("the limit has room")
    }

    #[test]
    fn a_secret_is_read_by_its_holder_and_never_printed() {
        let secret = sensitive(b"super_secret");
        assert_eq!(secret.as_bytes(), b"super_secret");
        assert_eq!(secret.len(), 12);
        assert!(!secret.is_empty());
        assert_eq!(format!("{secret:?}"), "[REDACTED; 12 bytes]");
        let empty = sensitive(b"");
        assert!(empty.is_empty());
        assert_eq!(empty, SensitiveBytes::empty());
    }

    /// Secrets are equal when their bytes are, wherever a difference lies
    /// and whatever their lengths.
    #[test]
    fn secrets_are_equal_when_their_bytes_are() {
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
        assert_ne!(sensitive(&[]), secret());
    }

    /// The byte string of no bytes and of every byte value.
    #[test]
    fn a_secret_is_encoded_as_a_byte_string_into_guarded_storage() {
        struct Frame;
        impl exact::driver::Contract for Frame {
            const BYTES: usize = 1024;
        }
        impl exact::driver::Carries<SensitiveBytes> for Frame {}

        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<Frame>();
        let every: Vec<u8> = (0..=255).collect();
        for (secret, head) in [(&[][..], &b"\x40"[..]), (&every, b"\x59\x01\x00")] {
            let expected = GuardedRecord::try_from([head, secret].concat().as_slice()).unwrap();
            let encoded = exact::encode_guarded_bounded(&scope, &sensitive(secret)).unwrap();
            assert_eq!(encoded, expected);
        }
    }

    /// A message's diagnostic is its operation alone: a field that becomes
    /// private changes nothing here.
    #[test]
    fn a_message_is_printed_as_its_operation_without_its_fields() {
        let factor = Request::from(SecretsRequest::FactorSubmit {
            factor_id: AuthFactorId::Password,
            key_material: sensitive(b"hunter2"),
            profile: profile("myprofile"),
            audit_metadata: FactorMetadata::default(),
        });
        assert_eq!(factor.name(), "FactorSubmit");
        assert_eq!(format!("{factor:?}"), "Secrets(FactorSubmit)");
        let read = Reply::SecretGet(SecretRead::Found {
            key: SecretKey::new("api-key").unwrap(),
            value: sensitive(b"secret123"),
        });
        assert_eq!(read.name(), "SecretGet");
        assert_eq!(format!("{read:?}"), "SecretGet { .. }");
        let shown = Event::MacroTriggered {
            macro_id: exact::identifier::Identifier::new("m").unwrap(),
            expansion_preview: GuardedText::try_from("private").unwrap(),
        };
        assert_eq!(format!("{shown:?}"), "MacroTriggered { .. }");
    }

    #[test]
    fn a_request_every_daemon_serves_names_its_one_receiver() {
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
    fn a_request_is_no_other_familys_and_states_every_required_field() {
        for wire in [
            // The input daemon's status, as the clipboard daemon's and as no
            // daemon's.
            &b"\x82\x04\x01"[..],
            b"\x01",
            // A clipboard history without its limit, and with a null one.
            b"\x82\x04\x82\x00\xa1\x00\x61p",
            b"\x82\x04\x82\x00\xa2\x00\x61p\x01\xf6",
            // A lock of every vault says so by stating no profile.
            b"\x82\x00\x82\x06\xa1\x00\xf6",
        ] {
            refuses::<Request>(wire);
        }
        // A secret listing asked for is not the listing answered.
        refuses::<Reply>(b"\x82\x00\x82\x03\xa1\x00\x61p");
    }

    #[test]
    fn an_agent_is_shown_under_its_prefix() {
        let id = AgentId::from_uuid(Uuid::from_u128(1));
        assert_eq!(id.to_string(), "agent-00000000-0000-0000-0000-000000000001");
    }

    #[test]
    fn the_default_algorithms_are_the_leading_edge() {
        let config = CryptoConfig::default();
        assert_eq!(config.kdf, KdfAlgorithm::Argon2id);
        assert_eq!(config.hkdf, HkdfAlgorithm::Blake3);
        assert_eq!(config.noise_cipher, NoiseCipher::ChaChaPoly);
        assert_eq!(config.noise_hash, NoiseHash::Blake2s);
        assert_eq!(config.audit_hash, AuditHash::Blake3);
        assert_eq!(config.minimum_peer_profile, CryptoProfile::LeadingEdge);
    }

    /// Vaults the hub knows nothing recent of, vaults whose inventory the
    /// secrets daemon could not read, and no vaults at all are three answers.
    #[test]
    fn vaults_not_known_an_unread_inventory_and_no_vaults_are_distinct() {
        let observed = |lock_state| VaultsObserved::Observed {
            observed_ms_ago: 0,
            active_profiles: vec![],
            lock_state,
            unrenewed: None,
        };
        let each = [
            VaultsObserved::Unknown {
                reason: AccountFailure::Unanswered,
            },
            observed(VaultInventory::Unavailable(InventoryFailure::Io)),
            observed(VaultInventory::Known(VaultLocks::default())),
        ];
        assert_eq!(
            each.each_ref().map(VaultsObserved::locked),
            [None, None, Some(true)]
        );
        assert_ne!(each[0], each[1]);
        assert_ne!(each[1], each[2]);
    }
}
