use dcbor::{Rule, State, Step, ValueRule};
use std::fmt;
use uuid::Uuid;

use super::exact::identifier::Identifier;

// ============================================================================
// Identity Types
// ============================================================================

/// The bytes of any UUID but nil: a [`dcbor::FixedBytes`] value's rule.
pub enum NonNil {}

impl ValueRule for NonNil {
    const RULE: Rule = Rule::new(&[
        State::open(&[Step::bytes(0, 0, 0), Step::bytes(1, 0xFF, 1)]),
        State::ending(&[Step::bytes(0, 0xFF, 1)]),
    ]);
}

/// Declare a nominal UUID with explicit acceptance, issuance and display policies.
/// Its wire form is the UUID's 16 bytes in network order, a byte string. The nil
/// policy is the bytes' own rule, so decoding refuses what construction refuses.
#[macro_export]
macro_rules! v1_uuid_identifier {
    ($(#[$attr:meta])* $name:ident, $nil:ident $(($error:ident))?, $generator:ident,
     $display:ident $(($prefix:literal))?) => {
        $crate::v1_uuid_identifier!(@nil [$(#[$attr])*] $name, $nil $(($error))?);
        $crate::v1_uuid_identifier!(@issue $name, $generator);
        $crate::v1_uuid_identifier!(@display $name, $display $(($prefix))?);
    };
    (@declare [$(#[$attr:meta])*] $name:ident, $($rule:tt)*) => {
        $(#[$attr])*
        #[derive(
            Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord,
            dcbor::CBORBoundedEncodable, dcbor::CBORBoundedDecodable, dcbor::CBORTryClone,
        )]
        pub struct $name(dcbor::FixedBytes<16, $($rule)*>);

        impl $name {
            #[must_use]
            pub fn as_uuid(&self) -> &uuid::Uuid {
                uuid::Uuid::from_bytes_ref(self.0.as_array())
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_tuple(stringify!($name)).field(self.as_uuid()).finish()
            }
        }

        impl From<$name> for uuid::Uuid {
            fn from(value: $name) -> Self {
                *value.as_uuid()
            }
        }
    };
    (@nil $attrs:tt $name:ident, allow) => {
        $crate::v1_uuid_identifier!(@declare $attrs $name, dcbor::AnyBytes);
        impl $name {
            #[must_use]
            pub const fn from_uuid(uuid: uuid::Uuid) -> Self {
                Self(dcbor::FixedBytes::new(uuid.into_bytes()))
            }
        }
        impl From<uuid::Uuid> for $name {
            fn from(value: uuid::Uuid) -> Self {
                Self::from_uuid(value)
            }
        }
    };
    (@nil $attrs:tt $name:ident, reject($error:ident)) => {
        $crate::v1_uuid_identifier!(@declare $attrs $name, $crate::v1::NonNil);
        impl $name {
            /// # Errors
            /// Refuses the nil UUID.
            pub fn new(value: uuid::Uuid) -> std::result::Result<Self, $error> {
                Self::try_from(value)
            }
        }
        impl TryFrom<uuid::Uuid> for $name {
            type Error = $error;
            fn try_from(value: uuid::Uuid) -> std::result::Result<Self, Self::Error> {
                dcbor::FixedBytes::try_new(value.into_bytes())
                    .map(Self)
                    .map_err(|_| $error)
            }
        }
    };
    (@issue $name:ident, observed) => {};
    (@issue $name:ident, random_v4) => {
        impl $name {
            /// Set the UUID version and variant on caller-supplied entropy.
            #[must_use]
            pub fn from_random_bytes(bytes: [u8; 16]) -> Self {
                Self::try_from(uuid::Builder::from_random_bytes(bytes).into_uuid())
                    .expect("a versioned UUID is not nil")
            }
        }
    };
    (@issue $name:ident, ordered_v7) => {
        $crate::v1_uuid_identifier!(@v7 $name, generate);
    };
    (@v7 $name:ident, $method:ident) => {
        impl $name {
            #[must_use]
            pub fn $method() -> Self {
                Self::try_from(uuid::Uuid::now_v7()).expect("a versioned UUID is not nil")
            }
        }
    };
    (@issue $name:ident, default_v7) => {
        $crate::v1_uuid_identifier!(@v7 $name, new);
        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
    (@display $name:ident, opaque) => {};
    (@display $name:ident, bare) => {
        $crate::v1_uuid_identifier!(@display $name, prefix(""));
    };
    (@display $name:ident, prefix($prefix:literal)) => {
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str($prefix)?;
                std::fmt::Display::fmt(self.as_uuid(), f)
            }
        }
    };
}

v1_uuid_identifier!(ProfileId, allow, default_v7, prefix("prof-"));

impl ProfileId {
    /// The installation-scoped identity of profile `name`: UUID v5 of
    /// `profile:<name>` in `installation_namespace`
    /// (`InstallationConfig::namespace`), stable across restarts and
    /// distinct between installations.
    #[must_use]
    pub fn of_profile(installation_namespace: &Uuid, name: &str) -> Self {
        Self::from_uuid(Uuid::new_v5(
            installation_namespace,
            format!("profile:{name}").as_bytes(),
        ))
    }
}

v1_uuid_identifier!(WindowId, allow, default_v7, prefix("win-"));
v1_uuid_identifier!(CompositorWorkspaceId, allow, default_v7, prefix("ws-"));
v1_uuid_identifier!(MonitorId, allow, default_v7, prefix("mon-"));
v1_uuid_identifier!(ClipboardEntryId, allow, default_v7, prefix("clip-"));
v1_uuid_identifier!(DaemonId, allow, default_v7, prefix("dmon-"));
v1_uuid_identifier!(ExtensionId, allow, default_v7, prefix("ext-"));
v1_uuid_identifier!(AgentId, allow, default_v7, prefix("agent-"));

// One attempt of a consumer to apply a configuration revision: what tells a
// repeated attempt at the same revision from the one before it.
v1_uuid_identifier!(ConfigAttempt, allow, default_v7, bare);

// One run of a daemon's process: made once when the process starts and the
// same in every announcement it sends, so a restart is told from a rotation
// of the daemon's key.
v1_uuid_identifier!(Incarnation, allow, default_v7, bare);

// One installation, generated once at `sesame init` and read back from its
// file ever after: never issued anywhere else.
v1_uuid_identifier!(InstallationUuid, allow, observed, bare);

// The namespace deterministic identifiers are derived in (UUID v5): an
// organization's, or an installation's. Derived, never issued.
v1_uuid_identifier!(Namespace, allow, observed, bare);

// One request for an authorization, one delegation and one federation
// session: each names its own events and audit records and no other kind's.
// No end of this installation issues one; each is read as it was stated.
v1_uuid_identifier!(AuthorizationRequestId, allow, observed, bare);
v1_uuid_identifier!(DelegationId, allow, observed, bare);
v1_uuid_identifier!(FederationSessionId, allow, observed, bare);

/// Refusal of the nil UUID as an audit history's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an audit history's identity must not be the nil UUID")]
pub struct NilAuditLog;

// One audit history: made once when its genesis is provisioned and named by
// every record of its trust. Never nil, on the wire as in construction.
v1_uuid_identifier!(AuditLogId, reject(NilAuditLog), random_v4, bare);

/// Refusal of the nil UUID as a profile transition's operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a transition's operation must not be the nil UUID")]
pub struct NilTransition;

// One profile transition's operation: what its intent, its execution, its
// answers and its audit evidence are correlated by. Never nil, on the wire as
// in construction, so no later check can be skipped.
v1_uuid_identifier!(TransitionId, reject(NilTransition), ordered_v7, bare);

impl dcbor::bounded::decode::construction::in_place::CanonicalKey for TransitionId {
    fn canonical_cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.canonical_cmp(&other.0)
    }
}

// ============================================================================
// AppId
// ============================================================================

/// An application's id as its windows report it, in its exact spelling.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Hash,
    dcbor::CBORBoundedEncodable,
    dcbor::CBORBoundedDecodable,
    dcbor::CBORTryClone,
)]
pub struct AppId(Identifier);

impl AppId {
    /// # Errors
    /// Refuses an empty id and one holding a control character.
    pub fn new(id: impl Into<String>) -> dcbor::Result<Self> {
        Identifier::new(id).map(Self)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<Identifier> for AppId {
    fn from(id: Identifier) -> Self {
        Self(id)
    }
}

impl From<AppId> for Identifier {
    fn from(id: AppId) -> Self {
        id.0
    }
}

/// An app's name: the last dot-separated segment of its id
/// (`com.mitchellh.ghostty` → `ghostty`, `firefox` → `firefox`).
#[must_use]
pub fn app_name(app_id: &str) -> &str {
    app_id.rsplit('.').next().unwrap_or(app_id)
}

/// Whether `name` names the app `app_id`: it equals the id or the id's
/// name ([`app_name`]), ignoring ASCII case. A configured name (a key
/// binding's `apps` pattern, a launch name) denotes an app id by this rule
/// in sesame-daemon-wm (`hints::covers`) and in sesame-daemon-launcher
/// (`Catalog::resolve`).
#[must_use]
pub fn app_is_named(app_id: &str, name: &str) -> bool {
    name.eq_ignore_ascii_case(app_id) || name.eq_ignore_ascii_case(app_name(app_id))
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_id_keeps_its_spelling_and_is_never_empty() {
        use dcbor::bounded::{Ceilings, governance::Governor};

        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let id = AppId::new("com.mitchellh.ghostty").unwrap();
        assert_eq!(id.to_string(), "com.mitchellh.ghostty");
        let encoded = scope.encode(&id).unwrap();
        assert_eq!(encoded.as_ref(), b"\x55com.mitchellh.ghostty");
        assert_eq!(
            scope.decode::<AppId>(encoded.as_ref()).unwrap().value(),
            &id
        );
        for (refused, wire) in [("", &b"\x40"[..]), ("a\n", b"\x42a\n")] {
            assert!(AppId::new(refused).is_err());
            assert!(scope.decode::<AppId>(wire).is_err());
        }
    }

    fn ns() -> Uuid {
        Uuid::new_v5(&Uuid::NAMESPACE_OID, b"installation")
    }

    #[test]
    fn nil_is_a_value_and_generation_uses_version_seven() {
        let nil = ProfileId::from_uuid(Uuid::nil());
        assert_eq!(nil.to_string(), "prof-00000000-0000-0000-0000-000000000000");
        assert_eq!(
            format!("{nil:?}"),
            "ProfileId(00000000-0000-0000-0000-000000000000)"
        );
        assert_eq!(DaemonId::default().as_uuid().as_bytes()[6] >> 4, 7);
    }

    #[test]
    fn an_identifier_is_sixteen_bytes_and_its_nil_policy_holds_on_the_wire() {
        use dcbor::bounded::{Ceilings, governance::Governor};

        #[derive(Debug, PartialEq)]
        pub struct Nil;
        v1_uuid_identifier!(Observed, reject(Nil), observed, opaque);

        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let id = b"\x50\x01\x90\xa5\xd8\0\0\x70\0\x80\0\0\0\0\0\0\x01";
        let nil = b"\x50\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let uuid = Uuid::from_u128(0x0190_a5d8_0000_7000_8000_0000_0000_0001);
        assert_eq!(
            scope.encode(&ProfileId::from_uuid(uuid)).unwrap().as_ref(),
            id
        );
        assert_eq!(
            scope
                .encode(&Observed::new(uuid).unwrap())
                .unwrap()
                .as_ref(),
            id
        );
        for wire in [id, nil] {
            let decoded = scope.decode::<ProfileId>(wire).unwrap();
            assert_eq!(decoded.value().as_uuid().as_bytes(), &wire[1..]);
        }
        assert_eq!(
            *scope.decode::<Observed>(id).unwrap().value().as_uuid(),
            uuid
        );
        assert_eq!(Observed::new(Uuid::nil()), Err(Nil));
        assert!(scope.decode::<Observed>(nil).is_err());
        // Fifteen bytes, a suffix, a text and an array of the length.
        for invalid in [
            &b"\x4f\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01"[..],
            b"\x50\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\0",
            b"\x70\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01",
            b"\x90\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01",
        ] {
            assert!(scope.decode::<ProfileId>(invalid).is_err());
            assert!(scope.decode::<Observed>(invalid).is_err());
        }
    }

    #[test]
    fn profile_ids_are_installation_scoped_and_stable() {
        assert_eq!(
            ProfileId::of_profile(&ns(), "work"),
            ProfileId::of_profile(&ns(), "work")
        );
        assert_ne!(
            ProfileId::of_profile(&ns(), "work"),
            ProfileId::of_profile(&ns(), "home")
        );
        let other = Uuid::new_v5(&Uuid::NAMESPACE_OID, b"other");
        assert_ne!(
            ProfileId::of_profile(&ns(), "work"),
            ProfileId::of_profile(&other, "work")
        );
        // The persisted derivation: audit entries and clipboard rows carry it.
        assert_eq!(
            *ProfileId::of_profile(&ns(), "work").as_uuid(),
            Uuid::new_v5(&ns(), b"profile:work")
        );
    }
}
