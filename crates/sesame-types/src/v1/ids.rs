use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

// ============================================================================
// Identity Types
// ============================================================================

/// Declare a nominal UUID with explicit acceptance, issuance and display policies.
/// The checked conversion is also the only decode path.
#[macro_export]
macro_rules! v1_uuid_identifier {
    ($(#[$attr:meta])* $name:ident, $nil:ident $(($error:ident))?, $generator:ident,
     $display:ident $(($prefix:literal))?) => {
        $(#[$attr])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord,
            serde::Serialize, serde::Deserialize,
        )]
        #[serde(try_from = "uuid::Uuid", into = "uuid::Uuid")]
        pub struct $name(uuid::Uuid);

        impl $name {
            #[must_use]
            pub const fn as_uuid(&self) -> &uuid::Uuid {
                &self.0
            }
        }

        impl From<$name> for uuid::Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        $crate::v1_uuid_identifier!(@nil $name, $nil $(($error))?);
        $crate::v1_uuid_identifier!(@issue $name, $generator);
        $crate::v1_uuid_identifier!(@display $name, $display $(($prefix))?);
    };
    (@nil $name:ident, allow) => {
        impl $name {
            #[must_use]
            pub const fn from_uuid(uuid: uuid::Uuid) -> Self {
                Self(uuid)
            }
        }
        impl From<uuid::Uuid> for $name {
            fn from(value: uuid::Uuid) -> Self {
                Self::from_uuid(value)
            }
        }
    };
    (@nil $name:ident, reject($error:ident)) => {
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
                if value.is_nil() {
                    Err($error)
                } else {
                    Ok(Self(value))
                }
            }
        }
    };
    (@issue $name:ident, observed) => {};
    (@issue $name:ident, random_v4) => {
        impl $name {
            /// Set the UUID version and variant on caller-supplied entropy.
            #[must_use]
            pub const fn from_random_bytes(bytes: [u8; 16]) -> Self {
                Self(uuid::Builder::from_random_bytes(bytes).into_uuid())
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
                Self(uuid::Uuid::now_v7())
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
                std::fmt::Display::fmt(&self.0, f)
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
        Self(Uuid::new_v5(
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

// ============================================================================
// AppId
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppId(#[serde(with = "super::exact::identifier")] String);

impl AppId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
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
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns() -> Uuid {
        Uuid::new_v5(&Uuid::NAMESPACE_OID, b"installation")
    }

    #[test]
    fn nil_is_a_value_and_generation_uses_version_seven() {
        let nil = ProfileId::from_uuid(Uuid::nil());
        assert_eq!(nil.to_string(), "prof-00000000-0000-0000-0000-000000000000");
        let bytes = crate::v1::exact::encode(&nil).unwrap();
        assert_eq!(bytes, [16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(crate::v1::exact::decode::<ProfileId>(&bytes).unwrap(), nil);
        assert_eq!(DaemonId::default().as_uuid().as_bytes()[6] >> 4, 7);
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
