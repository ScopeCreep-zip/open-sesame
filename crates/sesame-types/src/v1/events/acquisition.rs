//! Independent ownership for admitted message fields. The frame and all its
//! allocations remain with the decoder, including on partial failure.

use super::{AuthFactorId, ClipboardEntryId, ForgetTarget, LaunchExecuteRequest, OverlayRequest};
use crate::v1::{
    AgentId, AgentType, AppId, AttestationType, CapabilitySet, CompositorWorkspaceId,
    ConfigRevision, Confinement, DaemonAnnouncement, DaemonId, HelperProtection, InstallationId,
    KernelEnforcement, LaunchTarget, MachineBinding, MonitorId, OciReference,
    OrganizationNamespace, ProcessEnforcement, ProcessProtection, ProfileId, SandboxEnforcement,
    SandboxProtection, SensitivityClass, Timestamp, TransitionIntent, TrustProfileName,
    UnitProtection, WindowId, exact, own_text,
};
use exact::Ordered;
use std::collections::{BTreeMap, TryReserveError};

pub(super) trait Field: Sized {
    fn retain(&self) -> Result<Self, TryReserveError>;
}

macro_rules! inline {
    ($($field:ty),+) => {$(
        impl Field for $field {
            fn retain(&self) -> Result<Self, TryReserveError> {
                Ok(*self)
            }
        }
    )+};
}

inline!(
    super::AgentDisconnect,
    super::AuthorizationDenial,
    super::DaemonStop,
    super::DelegationRevocation,
    super::FederationTermination,
    super::RotationFailure,
    super::SecretAction,
    super::SecretOutcome,
    AuthFactorId,
    ClipboardEntryId,
    OverlayRequest,
    u32,
    bool,
    crate::v1::PerMille,
    crate::v1::TransitionUncertainty,
    uuid::Uuid,
    [u8; 32],
    AgentId,
    AttestationType,
    CompositorWorkspaceId,
    ConfigRevision,
    DaemonId,
    HelperProtection,
    MonitorId,
    ProcessProtection,
    ProfileId,
    SandboxProtection,
    SensitivityClass,
    UnitProtection,
    WindowId
);

impl Field for AppId {
    fn retain(&self) -> Result<Self, TryReserveError> {
        own_text(self.as_str()).map(Self::new)
    }
}

impl Field for std::path::PathBuf {
    fn retain(&self) -> Result<Self, TryReserveError> {
        let mut name = std::ffi::OsString::new();
        name.try_reserve_exact(self.as_os_str().len())?;
        name.push(self.as_os_str());
        Ok(name.into())
    }
}

impl Field for CapabilitySet {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Self::try_from(self)
    }
}

// Struct update can only carry fields that are Copy from a shared borrow.
// Adding another allocated field therefore requires an acquisition decision.
macro_rules! record {
    ($($record:ident { $($field:ident),* }),+ $(,)?) => {$(
        impl Field for $record {
            fn retain(&self) -> Result<Self, TryReserveError> {
                Ok(Self {
                    $($field: Field::retain(&self.$field)?,)*
                    ..*self
                })
            }
        }
    )+};
}

macro_rules! retained {
    ($($field:ty),+) => {$(
        impl TryFrom<&Self> for $field {
            type Error = TryReserveError;

            fn try_from(value: &Self) -> Result<Self, Self::Error> {
                value.retain()
            }
        }
    )+};
}

retained!(TransitionIntent, AgentType, InstallationId);

mod reply;

record!(
    Timestamp {},
    MachineBinding {},
    OrganizationNamespace { domain },
    InstallationId {
        org_ns,
        machine_binding
    },
    DaemonAnnouncement {
        version,
        confinement,
        process
    },
    KernelEnforcement { unenforced },
    ProcessEnforcement {
        custody_home,
        unit_unenforced,
        process_unenforced,
        helper_unenforced
    },
    TransitionIntent { profile },
);

impl Field for OciReference {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Ok(Self {
            registry: own_text(&self.registry)?,
            principal: own_text(&self.principal)?,
            scope: own_text(&self.scope)?,
            revision: own_text(&self.revision)?,
            provenance: self.provenance.retain()?,
        })
    }
}

impl Field for AgentType {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Ok(match self {
            Self::Human => Self::Human,
            Self::AI { model_family } => Self::AI {
                model_family: own_text(model_family)?,
            },
            Self::Service { unit } => Self::Service {
                unit: own_text(unit)?,
            },
            Self::Extension { manifest_hash } => Self::Extension {
                manifest_hash: *manifest_hash,
            },
        })
    }
}

impl Field for Confinement {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Ok(match self {
            Self::UnitOnly => Self::UnitOnly,
            Self::Unsupported => Self::Unsupported,
            Self::Sandboxed(sandbox) => Self::Sandboxed(SandboxEnforcement {
                architecture: sandbox.architecture,
                capabilities: sandbox.capabilities,
                kernel: sandbox.kernel.retain()?,
                required: Field::retain(&sandbox.required)?,
                allowed_calls: sandbox.allowed_calls,
            }),
        })
    }
}

impl Field for String {
    fn retain(&self) -> Result<Self, TryReserveError> {
        own_text(self)
    }
}

impl Field for TrustProfileName {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Self::try_from(self)
    }
}

impl<T: Field> Field for Option<T> {
    fn retain(&self) -> Result<Self, TryReserveError> {
        self.as_ref().map(Field::retain).transpose()
    }
}

impl<T: Field> Field for Vec<T> {
    fn retain(&self) -> Result<Self, TryReserveError> {
        let mut values = crate::v1::reserved(self.len())?;
        for value in self {
            values.push(value.retain()?);
        }
        Ok(values)
    }
}

impl Field for ForgetTarget {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Ok(match self {
            Self::All => Self::All,
            Self::App { name, query } => Self::App {
                name: name.retain()?,
                query: query.retain()?,
            },
        })
    }
}

impl Field for LaunchTarget {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Ok(match self {
            Self::Entry { id } => Self::Entry { id: id.retain()? },
            Self::Action { id, action } => Self::Action {
                id: id.retain()?,
                action: action.retain()?,
            },
        })
    }
}

impl Field for LaunchExecuteRequest {
    fn retain(&self) -> Result<Self, TryReserveError> {
        Ok(Self {
            target: self.target.retain()?,
            profile: self.profile.retain()?,
            tags: Field::retain(&self.tags)?,
            launch_args: Field::retain(&self.launch_args)?,
            uris: Field::retain(&self.uris)?,
            activation_token: self.activation_token.retain()?,
            query: self.query.retain()?,
        })
    }
}

/// Wire map of backend audit identifiers to public text.
/// See [`VaultLocks`] for the shared map ordering and storage contract.
#[derive(Debug, Default, serde::Serialize)]
#[serde(transparent)]
pub struct FactorMetadata(Ordered<String, String>);

impl FactorMetadata {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }
}

impl<K: Ord + Field, V: Field> Field for Ordered<K, V> {
    fn retain(&self) -> Result<Self, TryReserveError> {
        self.try_copy(Field::retain, Field::retain)
    }
}

/// Wire map of ruled profile names to lock flags. Both this map and
/// [`FactorMetadata`] require distinct decoded keys. The codec determines
/// wire order: JSON and postcard admit any permutation. The stock-std
/// vector is sorted by key for lookup and deterministic local emission.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct VaultLocks(Ordered<TrustProfileName, bool>);

impl TryFrom<std::collections::HashMap<TrustProfileName, bool>> for VaultLocks {
    type Error = TryReserveError;

    fn try_from(
        states: std::collections::HashMap<TrustProfileName, bool>,
    ) -> Result<Self, Self::Error> {
        Ordered::from_distinct(states.into_iter()).map(Self)
    }
}

impl VaultLocks {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn get(&self, profile: &TrustProfileName) -> Option<&bool> {
        self.0.get(profile)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&TrustProfileName, &bool)> {
        self.0.iter()
    }

    pub fn lock_all(&mut self) {
        for locked in self.0.values_mut() {
            *locked = true;
        }
    }

    /// Apply an authenticated announcement. Existing keys need no allocation.
    ///
    /// # Errors
    /// A new name or its slot could not be reserved.
    pub fn set(&mut self, profile: &TrustProfileName, locked: bool) -> Result<(), TryReserveError> {
        if let Some(value) = self.0.get_mut(profile) {
            *value = locked;
            return Ok(());
        }
        self.0.set(TrustProfileName::try_from(profile)?, locked)
    }
}

macro_rules! tables {
    ($($table:ident($key:ty, $value:ty) => $read:path),+ $(,)?) => {$(
        impl<'de> serde::Deserialize<'de> for $table {
            fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                let entries = $read(decoder)?;
                exact::acquire(|| Ordered::from_distinct(entries).map(Self))
            }
        }

        impl TryFrom<BTreeMap<$key, $value>> for $table {
            type Error = TryReserveError;

            fn try_from(map: BTreeMap<$key, $value>) -> Result<Self, Self::Error> {
                Ordered::from_distinct(map.into_iter()).map(Self)
            }
        }

        impl Field for $table {
            fn retain(&self) -> Result<Self, TryReserveError> {
                self.0.retain().map(Self)
            }
        }
    )+};
}
tables!(
    FactorMetadata(String, String) => exact::distinct_text,
    VaultLocks(TrustProfileName, bool) => exact::distinct_pairs,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{LauncherRequest, archive};

    #[test]
    fn inventory_moves_names_only_after_reserving_the_rows() {
        let name = TrustProfileName::try_from("work").unwrap();
        let address = name.as_ptr();
        let states = std::collections::HashMap::from([(name, false)]);
        let locks = VaultLocks::try_from(states).unwrap();
        let (held, locked) = locks.iter().next().unwrap();
        assert_eq!(held.as_ptr(), address);
        assert!(!locked);
        crate::v1::REFUSE_VECTOR.set(true);
        let states =
            std::collections::HashMap::from([(TrustProfileName::try_from(held).unwrap(), true)]);
        assert!(VaultLocks::try_from(states).is_err());
        assert_eq!(locks.get(held), Some(&false));
    }

    #[test]
    fn maps_admit_permutations_but_never_replace_a_decoded_key() {
        let binary = exact::decode::<VaultLocks>(b"\x02\x01z\x00\x01a\x01").unwrap();
        let json = archive::decode::<VaultLocks>(br#"{"z":false,"a":true}"#).unwrap();
        assert_eq!(binary, json);
        assert_eq!(
            binary,
            exact::decode::<VaultLocks>(b"\x02\x01a\x01\x01z\x00").unwrap()
        );
        assert_eq!(
            exact::decode::<VaultLocks>(b"\x02\x01a\x01\x01a\x00"),
            Err(exact::DecodeError::Malformed)
        );
        assert!(archive::decode::<VaultLocks>(br#"{"a":true,"\u0061":false}"#).is_err());

        let metadata = archive::decode::<FactorMetadata>(br#"{"z":"1","a":"2"}"#).unwrap();
        assert_eq!(metadata.get("a"), Some("2"));
        assert_eq!(metadata.get("z"), Some("1"));
        assert!(archive::decode::<FactorMetadata>(br#"{"a":"1","\u0061":"2"}"#).is_err());
    }

    #[test]
    fn admitted_launch_keeps_every_opaque_field_after_wire_release() {
        let wire = LauncherRequest::LaunchExecute {
            request: LaunchExecuteRequest {
                target: LaunchTarget::Action {
                    id: "editor".into(),
                    action: "new".into(),
                },
                profile: Some(TrustProfileName::try_from("work").unwrap()),
                tags: vec!["demo".into()],
                launch_args: vec!["e\u{301}".into()],
                uris: vec!["file:///tmp/a".into()],
                activation_token: Some("activate".into()),
                query: Some("query".into()),
            },
        };
        let LauncherRequest::LaunchExecute { request: owned } =
            LauncherRequest::try_from(&wire).unwrap()
        else {
            panic!("expected launch")
        };
        let LauncherRequest::LaunchExecute { request } = &wire else {
            panic!("expected launch")
        };
        assert_eq!(&owned, request);
        assert_ne!(
            owned.launch_args[0].as_ptr(),
            request.launch_args[0].as_ptr()
        );
        drop(wire);
        assert_eq!(owned.launch_args[0].as_bytes(), b"e\xcc\x81");
    }

    #[test]
    fn metadata_keeps_distinct_keys_and_independent_storage() {
        let wire = exact::decode::<FactorMetadata>(b"\x02\x01z\x011\x01a\x012").unwrap();
        let owned = wire.retain().unwrap();
        assert_ne!(
            wire.get("z").unwrap().as_ptr(),
            owned.get("z").unwrap().as_ptr()
        );
        drop(wire);
        assert_eq!(owned.get("a"), Some("2"));
        assert_eq!(owned.get("z"), Some("1"));
        assert_eq!(owned.get("missing"), None);
        assert!(exact::decode::<FactorMetadata>(b"\x02\x01z\x011\x01z\x012").is_err());
        let request = crate::v1::Request::from(crate::v1::SecretsRequest::FactorSubmit {
            factor_id: AuthFactorId::Password,
            key_material: crate::v1::SensitiveBytes::empty(),
            profile: TrustProfileName::try_from("p").unwrap(),
            audit_metadata: owned,
        });
        let crate::v1::MessageStorage::Guarded(body) = request.storage() else {
            panic!("factor submission requires guarded storage")
        };
        let frame = exact::encode_guarded(&body).unwrap();
        assert_eq!(
            frame.as_ref(),
            b"\x00\x04\x00\x00\x01p\x02\x01a\x012\x01z\x011"
        );
    }
}
