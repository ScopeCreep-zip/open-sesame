//! Product identity: the single source of truth for signing,
//! service registration, authorization rights, and packaging.
//!
//! `build.rs` validates exactly two inputs, `OPEN_SESAME_TEAM_ID` and
//! `OPEN_SESAME_DOMAIN`, derives every identifier from the domain,
//! and generates literal constants plus a machine-readable manifest
//! (`OUT_DIR/product-identity.json`, also available as
//! [`IDENTITY_MANIFEST_JSON`]). No identifier can be overridden
//! independently.
//!
//! Without both inputs the build uses explicitly marked development
//! identity ([`IS_DEVELOPMENT_IDENTITY`] is `true`). Release and
//! packaging builds set `OPEN_SESAME_REQUIRE_PRODUCTION_IDENTITY=1`,
//! which turns development identity into a build failure.

/// The constants `build.rs` generates, alone in their module: generated
/// source and hand-written items stay apart.
mod generated {
    include!(concat!(env!("OUT_DIR"), "/product_identity.rs"));
}

pub use generated::*;

// ============================================================================
// Fixed operational constants
// ============================================================================

/// Canonical managed workspace mount point.
pub const CANONICAL_WORKSPACE_MOUNT: &str = "/workspace";

/// Installed path of the storage helper's executable on FHS Linux: what
/// its service unit starts. The Nix package rewrites
/// `/usr/bin/` to its store path, as it does for every other unit in
/// `contrib/systemd`.
pub const LINUX_HELPER_INSTALL_PATH: &str = "/usr/bin/sesame-storage-helper";

// Every identity-bearing location and systemd name
// (`MACOS_HELPER_STATE_DIR`, `LINUX_HELPER_STATE_DIR`,
// `LINUX_HELPER_RUNTIME_DIR`, `LINUX_HELPER_SOCKET_PATH`,
// `LINUX_HELPER_SERVICE_UNIT`, `LINUX_HELPER_SOCKET_UNIT`,
// `LINUX_HELPER_FD_NAME`) is generated from `OPEN_SESAME_DOMAIN` by
// `build.rs`. The fixed names a derivation is built from
// (`LINUX_HELPER_SOCKET_FILENAME`, the macOS system directories) are
// `sesame_product_identity::v1`'s; the storage helper's own filenames
// live here.

/// Journal filename: binary records of schema 3. A journal of an earlier
/// schema has another name, so this reader never opens one.
pub const JOURNAL_FILENAME: &str = "workspace-journal.log";

/// APFS enrollment filename: one binary record of schema 2. An enrollment
/// of schema 1 has another name, so neither the helper nor the boot mounter
/// opens one.
pub const ENROLLMENT_FILENAME: &str = "workspace-enrollment.record";

/// The directory of the storage helper's state that holds every account's
/// audit histories.
pub const HELPER_AUDIT_DIRECTORY: &str = "audit";

/// Where the storage helper keeps the audit history of `installation` for
/// the account of `uid`, under its state directory `state`:
/// `<state>/audit/<uid>/<installation>`. The helper stores a history there
/// and nowhere else, and a report that names the history names this path.
#[must_use]
pub fn helper_audit_history(
    state: &std::path::Path,
    uid: u32,
    installation: uuid::Uuid,
) -> std::path::PathBuf {
    state
        .join(HELPER_AUDIT_DIRECTORY)
        .join(uid.to_string())
        .join(installation.to_string())
}

// ============================================================================
// Typed authorization rights
// ============================================================================

/// The rights the storage helper's platform authority decides, one per
/// operation class. Each has its own name, its own message, and the
/// default the platform's policy ships for it.
///
/// Authority flows one way: typed class → compiled right name. There
/// is no parsing, `Display`, or arbitrary-string constructor.
///
/// ```compile_fail,E0599
/// use sesame_types::v1::AuthorizationRight;
/// let _ = AuthorizationRight::named("untrusted");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthorizationRight {
    /// Non-destructive administrative operations on the workspace storage.
    Administrative = 0,
    /// Destructive operations on the workspace storage (purge volume and
    /// all data).
    Destructive = 1,
    /// Enrolling an installation's audit history in the helper's custody.
    AuditEnrollment = 2,
    /// Running one of the asker's own daemons as a service of the system's
    /// service manager, under the asker's uid.
    ServiceRun = 3,
}

configuration_names!(@forward AuthorizationRight {
    Administrative => AUTH_RIGHT_WORKSPACE_ADMIN,
    Destructive => AUTH_RIGHT_WORKSPACE_DESTROY,
    AuditEnrollment => AUTH_RIGHT_AUDIT_ENROLL,
    ServiceRun => AUTH_RIGHT_SERVICE_RUN,
});

impl AuthorizationRight {
    /// The right a grant of `self` also grants: the destructive right
    /// implies the administrative one; nothing implies the destructive, and
    /// the audit enrollment right and the service right each neither imply
    /// nor are implied by another.
    #[must_use]
    pub const fn implies(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Administrative, Self::Administrative)
                | (Self::Destructive, Self::Administrative | Self::Destructive)
                | (Self::AuditEnrollment, Self::AuditEnrollment)
                | (Self::ServiceRun, Self::ServiceRun)
        )
    }
}

/// Whether the platform's authority may interact with the user to decide
/// a request: an authentication dialog or prompt. The requester states it;
/// without it a decision that needs the user is its own outcome, never a
/// prompt nobody answers.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    dcbor::CBORBoundedEncodable,
    dcbor::CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum AuthorizationInteraction {
    /// No interaction.
    #[default]
    #[cbor(n = 0)]
    Refused,
    /// The authority may ask the user.
    #[cbor(n = 1)]
    Allowed,
}

// ============================================================================
// Helper capabilities
// ============================================================================

members!(
    /// The operation families a storage helper offers on a connection: what
    /// its hello states and a client requires.
    HelperCapabilities,
    /// An operation family the storage helper advertises. A capability gates
    /// every operation of its family; negotiation alone needs none.
    HelperCapability,
    "helper capability",
    Inspect = 0 => "inspect",
    Plan = 1 => "plan",
    Apply = 2 => "apply",
    Verify = 3 => "verify",
    Status = 4 => "status",
    Cancel = 5 => "cancel",
    AuthorizeRecovery = 6 => "authorize-recovery",
    Attach = 7 => "attach",
    AuditCustody = 8 => "audit-custody",
    /// Issuing and listing leases.
    Lease = 9 => "lease",
    /// Running and reloading the asker's daemons as system services.
    Service = 10 => "service",
);

// ============================================================================
// Build identity queries
// ============================================================================

/// Whether production identity was supplied at build time.
#[must_use]
pub const fn has_production_identity() -> bool {
    !IS_DEVELOPMENT_IDENTITY
}

/// Whether this build uses development identity.
#[must_use]
pub const fn is_development_build() -> bool {
    IS_DEVELOPMENT_IDENTITY
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_product_identity::v1::{
        self as identity, validate_domain, validate_reverse_dns, validate_team_id,
    };

    #[test]
    fn generated_identity_is_valid() {
        validate_team_id(APPLE_TEAM_ID).unwrap();
        validate_domain(PRODUCT_DOMAIN).unwrap();
        for value in [
            CLI_SIGNING_ID,
            HELPER_SIGNING_ID,
            MOUNTER_SIGNING_ID,
            HELPER_MACH_SERVICE,
            HELPER_LAUNCHD_LABEL,
            MOUNTER_LAUNCHD_LABEL,
            PACKAGE_IDENTIFIER,
            AUTH_RIGHT_WORKSPACE_ADMIN,
            AUTH_RIGHT_WORKSPACE_DESTROY,
            AUTH_RIGHT_AUDIT_ENROLL,
            AUTH_RIGHT_SERVICE_RUN,
        ] {
            validate_reverse_dns("generated", value, 3).unwrap();
            assert!(value.starts_with(PRODUCT_DOMAIN));
        }
    }

    #[test]
    fn rights_are_distinct_and_typed() {
        let names = AuthorizationRight::ALL.map(AuthorizationRight::name);
        assert_eq!(
            names,
            [
                AUTH_RIGHT_WORKSPACE_ADMIN,
                AUTH_RIGHT_WORKSPACE_DESTROY,
                AUTH_RIGHT_AUDIT_ENROLL,
                AUTH_RIGHT_SERVICE_RUN
            ]
        );
        for (index, name) in names.iter().enumerate() {
            assert!(!names[index + 1..].contains(name), "{name}");
        }
    }

    #[test]
    fn the_destructive_right_implies_the_administrative_and_nothing_implies_the_destructive() {
        use AuthorizationRight::{Administrative, AuditEnrollment, Destructive, ServiceRun};
        assert!(Destructive.implies(Administrative));
        assert!(Destructive.implies(Destructive));
        assert!(Administrative.implies(Administrative));
        assert!(!Administrative.implies(Destructive));
        for own in [AuditEnrollment, ServiceRun] {
            assert!(own.implies(own));
            for other in AuthorizationRight::ALL {
                if other != own {
                    assert!(!own.implies(other), "{own:?} implies {other:?}");
                    assert!(!other.implies(own), "{other:?} implies {own:?}");
                }
            }
        }
    }

    #[test]
    fn interaction_is_refused_unless_requested() {
        assert_eq!(
            AuthorizationInteraction::default(),
            AuthorizationInteraction::Refused
        );
        crate::v1::exact::test_seams::wire_cases(&[
            (&[0x00][..], AuthorizationInteraction::Refused),
            (&[0x01], AuthorizationInteraction::Allowed),
        ]);
        // A report's name in a number's place.
        crate::v1::exact::test_seams::refuses::<AuthorizationInteraction>(b"\x67allowed");
    }

    /// A set of capabilities is the integer of its members' bits: one
    /// encoding however they were stated, and no bit past the last.
    #[test]
    fn a_set_of_capabilities_is_the_integer_of_its_members() {
        use crate::v1::exact::test_seams::{refuses, vector};
        use HelperCapability::{Inspect, Service};
        vector(&HelperCapabilities::EMPTY, &[0x00]);
        vector(
            &HelperCapabilities::of(&[Service, Inspect, Service]),
            &[0x19, 0x04, 0x01],
        );
        vector(&HelperCapabilities::ALL, &[0x19, 0x07, 0xff]);
        assert_eq!(HelperCapabilities::ALL.len(), HelperCapability::ALL.len());
        assert_eq!(
            HelperCapabilities::of(&[Service, Inspect])
                .members()
                .collect::<Vec<_>>(),
            [Inspect, Service]
        );
        // A twelfth bit, a list of members, and a member's name.
        refuses::<HelperCapabilities>(&[0x19, 0x08, 0x00]);
        refuses::<HelperCapabilities>(&[0x82, 0x00, 0x0a]);
        refuses::<HelperCapabilities>(b"\x67inspect");
        vector(&Service, &[0x0a]);
        assert_eq!(
            HelperCapability::named("audit-custody"),
            Some(HelperCapability::AuditCustody)
        );
    }

    #[test]
    fn helper_and_mounter_identities_differ() {
        assert_ne!(HELPER_SIGNING_ID, MOUNTER_SIGNING_ID);
        assert_ne!(HELPER_LAUNCHD_LABEL, MOUNTER_LAUNCHD_LABEL);
        assert_ne!(CLI_SIGNING_ID, HELPER_SIGNING_ID);
    }

    #[test]
    fn manifest_is_structurally_exact() {
        let parsed: serde_json::Value =
            crate::v1::archive::decode(IDENTITY_MANIFEST_JSON.as_bytes()).unwrap();
        let object = parsed.as_object().unwrap();
        let expected = generated_fields();
        assert_eq!(object.len(), expected.len() + 2, "unexpected manifest keys");
        assert_eq!(
            object["schema_version"],
            serde_json::json!(identity::MANIFEST_SCHEMA_VERSION)
        );
        assert_eq!(
            object["development"],
            serde_json::json!(IS_DEVELOPMENT_IDENTITY)
        );
        for (name, value) in expected {
            assert_eq!(object[name], serde_json::json!(value), "{name}");
        }
    }

    fn generated_fields() -> [(&'static str, &'static str); 24] {
        [
            ("APPLE_TEAM_ID", APPLE_TEAM_ID),
            ("PRODUCT_DOMAIN", PRODUCT_DOMAIN),
            ("CLI_SIGNING_ID", CLI_SIGNING_ID),
            ("HELPER_SIGNING_ID", HELPER_SIGNING_ID),
            ("MOUNTER_SIGNING_ID", MOUNTER_SIGNING_ID),
            ("HELPER_MACH_SERVICE", HELPER_MACH_SERVICE),
            ("HELPER_LAUNCHD_LABEL", HELPER_LAUNCHD_LABEL),
            ("MOUNTER_LAUNCHD_LABEL", MOUNTER_LAUNCHD_LABEL),
            ("PACKAGE_IDENTIFIER", PACKAGE_IDENTIFIER),
            ("AUTH_RIGHT_WORKSPACE_ADMIN", AUTH_RIGHT_WORKSPACE_ADMIN),
            ("AUTH_RIGHT_WORKSPACE_DESTROY", AUTH_RIGHT_WORKSPACE_DESTROY),
            ("AUTH_RIGHT_AUDIT_ENROLL", AUTH_RIGHT_AUDIT_ENROLL),
            ("AUTH_RIGHT_SERVICE_RUN", AUTH_RIGHT_SERVICE_RUN),
            ("MACOS_HELPER_STATE_DIR", MACOS_HELPER_STATE_DIR),
            ("MACOS_HELPER_INSTALL_PATH", MACOS_HELPER_INSTALL_PATH),
            ("MACOS_MOUNTER_INSTALL_PATH", MACOS_MOUNTER_INSTALL_PATH),
            ("MACOS_HELPER_LAUNCHD_PLIST", MACOS_HELPER_LAUNCHD_PLIST),
            ("MACOS_MOUNTER_LAUNCHD_PLIST", MACOS_MOUNTER_LAUNCHD_PLIST),
            ("LINUX_HELPER_STATE_DIR", LINUX_HELPER_STATE_DIR),
            ("LINUX_HELPER_RUNTIME_DIR", LINUX_HELPER_RUNTIME_DIR),
            ("LINUX_HELPER_SOCKET_PATH", LINUX_HELPER_SOCKET_PATH),
            ("LINUX_HELPER_SERVICE_UNIT", LINUX_HELPER_SERVICE_UNIT),
            ("LINUX_HELPER_SOCKET_UNIT", LINUX_HELPER_SOCKET_UNIT),
            ("LINUX_HELPER_FD_NAME", LINUX_HELPER_FD_NAME),
        ]
    }

    #[test]
    fn development_flag_is_consistent() {
        assert_eq!(is_development_build(), !has_production_identity());
        if IS_DEVELOPMENT_IDENTITY {
            assert_eq!(APPLE_TEAM_ID, identity::DEVELOPMENT_TEAM_ID);
        } else {
            assert_ne!(APPLE_TEAM_ID, identity::DEVELOPMENT_TEAM_ID);
        }
    }

    #[test]
    fn fixed_filenames_are_plain_names() {
        for name in [
            JOURNAL_FILENAME,
            ENROLLMENT_FILENAME,
            identity::LINUX_HELPER_SOCKET_FILENAME,
        ] {
            assert!(!name.contains('/') && !name.is_empty(), "{name}");
        }
    }

    #[test]
    fn locations_derive_from_the_complete_domain() {
        assert_eq!(LINUX_HELPER_STATE_DIR, format!("/var/lib/{PRODUCT_DOMAIN}"));
        assert_eq!(LINUX_HELPER_RUNTIME_DIR, format!("/run/{PRODUCT_DOMAIN}"));
        assert_eq!(
            LINUX_HELPER_SOCKET_PATH,
            format!(
                "{LINUX_HELPER_RUNTIME_DIR}/{}",
                identity::LINUX_HELPER_SOCKET_FILENAME
            )
        );
        assert_eq!(
            MACOS_HELPER_STATE_DIR,
            format!("/Library/Application Support/{PRODUCT_DOMAIN}")
        );
        assert_eq!(
            MACOS_HELPER_INSTALL_PATH,
            format!("/Library/PrivilegedHelperTools/{HELPER_LAUNCHD_LABEL}")
        );
        assert_eq!(
            MACOS_MOUNTER_INSTALL_PATH,
            format!("/Library/PrivilegedHelperTools/{MOUNTER_LAUNCHD_LABEL}")
        );
        assert_eq!(
            MACOS_HELPER_LAUNCHD_PLIST,
            format!("/Library/LaunchDaemons/{HELPER_LAUNCHD_LABEL}.plist")
        );
        assert_eq!(
            MACOS_MOUNTER_LAUNCHD_PLIST,
            format!("/Library/LaunchDaemons/{MOUNTER_LAUNCHD_LABEL}.plist")
        );
        assert_eq!(
            LINUX_HELPER_SERVICE_UNIT,
            format!("{PRODUCT_DOMAIN}.{LINUX_HELPER_FD_NAME}.service")
        );
        assert_eq!(
            LINUX_HELPER_SOCKET_UNIT,
            format!("{PRODUCT_DOMAIN}.{LINUX_HELPER_FD_NAME}.socket")
        );
        assert!(LINUX_HELPER_SOCKET_PATH.len() <= identity::MAX_UNIX_SOCKET_PATH_LENGTH);
    }

    #[test]
    fn an_audit_history_is_kept_by_account_and_installation() {
        let installation = uuid::Uuid::from_u128(7);
        assert_eq!(
            helper_audit_history(std::path::Path::new("/var/lib/helper"), 1000, installation),
            std::path::Path::new("/var/lib/helper/audit/1000")
                .join("00000000-0000-0000-0000-000000000007")
        );
    }

    #[test]
    fn canonical_mount_is_workspace() {
        assert_eq!(CANONICAL_WORKSPACE_MOUNT, "/workspace");
    }
}
