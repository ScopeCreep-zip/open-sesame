//! Installation identity configuration types.
//!
//! Stored at `Layout::installation_file`, generated once at `sesame init`.

use serde::{Deserialize, Serialize};
use sesame_types::v1::exact::identifier::ProductDomain;
use sesame_types::v1::{
    InstallationId, InstallationUuid, MachineBinding, MachineBindingType, OrganizationNamespace,
};
use uuid::Uuid;

/// BLAKE3 key-derivation context of the machine binding: the application
/// key machine-id(5) requires for an identifier derived from the machine ID.
const MACHINE_BINDING_CONTEXT: &str = "pds v2 machine-binding";

/// Installation identity stored in `installation.toml`.
///
/// Generated once at `sesame init` and never modified unless the user
/// explicitly re-initializes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationConfig {
    /// Unique installation identifier (UUID v4).
    pub id: Uuid,
    /// Derived namespace for deterministic ID generation
    /// (`InstallationId::derive_namespace`).
    pub namespace: Uuid,
    /// Optional organizational namespace for enterprise deployments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    org: Option<Organization>,
    /// Optional machine binding for hardware attestation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_binding: Option<MachineBindingConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Organization {
    #[serde(with = "domain")]
    domain: ProductDomain,
    namespace: Uuid,
}

/// The organization's domain, admitted once as the reverse DNS name every
/// record carries it as.
mod domain {
    use super::ProductDomain;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        domain: &ProductDomain,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        out.serialize_str(domain.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        input: D,
    ) -> Result<ProductDomain, D::Error> {
        ProductDomain::new(String::deserialize(input)?).map_err(|_| {
            serde::de::Error::custom("installation organization domain is not a reverse DNS name")
        })
    }
}

impl From<OrganizationNamespace> for Organization {
    fn from(value: OrganizationNamespace) -> Self {
        let OrganizationNamespace { domain, namespace } = value;
        Self {
            domain,
            namespace: namespace.into(),
        }
    }
}

impl From<&Organization> for OrganizationNamespace {
    fn from(value: &Organization) -> Self {
        Self {
            domain: value.domain.clone(),
            namespace: value.namespace.into(),
        }
    }
}

/// Machine binding configuration (the hash serialized as hex in TOML).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineBindingConfig {
    #[serde(with = "binding_hash")]
    binding_hash: blake3::Hash,
    binding_type: Binding,
}

mod binding_hash {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(hash: &blake3::Hash, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(hash.to_hex().as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        input: D,
    ) -> Result<blake3::Hash, D::Error> {
        blake3::Hash::from_hex(String::deserialize(input)?).map_err(|_| {
            serde::de::Error::custom("installation machine binding hash is not 32-byte hex")
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Binding {
    MachineId,
    TpmBound,
}

impl From<&MachineBindingConfig> for MachineBinding {
    fn from(value: &MachineBindingConfig) -> Self {
        Self {
            binding_hash: (*value.binding_hash.as_bytes()).into(),
            binding_type: match value.binding_type {
                Binding::MachineId => MachineBindingType::MachineId,
                Binding::TpmBound => MachineBindingType::TpmBound,
            },
        }
    }
}

impl InstallationConfig {
    /// A new installation identity for `id`: the organization namespace of
    /// `org_domain`, the installation namespace derived from both, and a
    /// machine binding when `machine_id` (the contents of the machine
    /// identity file) is present.
    #[must_use]
    pub fn new(id: Uuid, org_domain: Option<ProductDomain>, machine_id: Option<&str>) -> Self {
        let org = org_domain.map(OrganizationNamespace::for_domain);
        Self {
            id,
            namespace: InstallationId::derive_namespace(
                InstallationUuid::from_uuid(id),
                org.as_ref(),
            )
            .into(),
            org: org.map(Organization::from),
            machine_binding: machine_id.map(|machine_id| MachineBindingConfig {
                binding_hash: machine_binding_hash(machine_id, &id),
                binding_type: Binding::MachineId,
            }),
        }
    }
}

/// Stored namespaces determine existing profile IDs and must survive reads verbatim.
impl From<&InstallationConfig> for InstallationId {
    fn from(value: &InstallationConfig) -> Self {
        Self {
            id: value.id.into(),
            org_ns: value.org.as_ref().map(OrganizationNamespace::from),
            namespace: value.namespace.into(),
            machine_binding: value.machine_binding.as_ref().map(MachineBinding::from),
        }
    }
}

/// The binding of installation `id` to the machine whose identity file
/// holds `machine_id`: BLAKE3 `derive_key` under [`MACHINE_BINDING_CONTEXT`]
/// over the trimmed machine ID and the installation ID, so the machine ID
/// cannot be recovered from it.
fn machine_binding_hash(machine_id: &str, id: &Uuid) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_derive_key(MACHINE_BINDING_CONTEXT);
    hasher.update(machine_id.trim().as_bytes());
    hasher.update(id.as_bytes());
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> ProductDomain {
        ProductDomain::new("example.invalid").unwrap()
    }

    #[test]
    fn new_identity_derives_its_namespaces() {
        let id = Uuid::from_u128(42);
        let config = InstallationConfig::new(id, Some(example()), None);
        let org = OrganizationNamespace::for_domain(example());
        assert_eq!(
            config.namespace,
            Uuid::from(InstallationId::derive_namespace(
                InstallationUuid::from_uuid(id),
                Some(&org)
            ))
        );
        assert_eq!(InstallationId::from(&config).org_ns, Some(org));
        assert!(config.machine_binding.is_none());
    }

    #[test]
    fn identity_carries_every_persisted_field() {
        let id = Uuid::from_u128(7);
        let config = InstallationConfig::new(id, Some(example()), Some("0123abcd\n"));
        let identity = InstallationId::from(&config);
        assert_eq!(*identity.id.as_uuid(), id);
        assert_eq!(*identity.namespace.as_uuid(), config.namespace);
        assert_eq!(
            identity.org_ns,
            Some(OrganizationNamespace::for_domain(example()))
        );
        let binding = identity.machine_binding.unwrap();
        assert_eq!(
            binding.binding_hash.as_array(),
            machine_binding_hash("0123abcd", &id).as_bytes()
        );
        assert_eq!(binding.binding_type, MachineBindingType::MachineId);
    }

    #[test]
    fn binding_is_keyed_and_installation_scoped() {
        let a = machine_binding_hash("0123abcd", &Uuid::from_u128(1));
        let b = machine_binding_hash("0123abcd", &Uuid::from_u128(2));
        assert_ne!(a, b);
        let mut unkeyed = blake3::Hasher::new();
        unkeyed.update(b"0123abcd");
        unkeyed.update(Uuid::from_u128(1).as_bytes());
        assert_ne!(a, unkeyed.finalize());
    }

    #[test]
    fn malformed_binding_hash_is_an_error() {
        let config = InstallationConfig::new(Uuid::from_u128(1), None, Some("0123abcd"));
        let written = toml::to_string(&config).unwrap();
        let hash = config.machine_binding.unwrap().binding_hash.to_hex();
        for invalid in ["zz", &"0".repeat(62), &"0".repeat(66), &"g".repeat(64)] {
            let malformed = written.replace(hash.as_str(), invalid);
            assert!(toml::from_str::<InstallationConfig>(&malformed).is_err());
        }
    }

    #[test]
    fn persisted_format_reads_back() {
        let toml_str = "id = \"00000000-0000-0000-0000-000000000001\"\n\
                        namespace = \"00000000-0000-0000-0000-000000000002\"\n\
                        [org]\ndomain = \"example.invalid\"\n\
                        namespace = \"00000000-0000-0000-0000-000000000003\"\n\
                        [machine_binding]\n\
                        binding_hash = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
                        binding_type = \"machine-id\"\n";
        let config: InstallationConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(
            config.org.as_ref().unwrap().domain.as_str(),
            "example.invalid"
        );
        assert_eq!(
            toml::from_str::<InstallationConfig>(&toml::to_string(&config).unwrap()),
            Ok(config.clone())
        );
        assert_eq!(
            InstallationId::from(&config)
                .machine_binding
                .unwrap()
                .binding_type,
            MachineBindingType::MachineId
        );
        let tpm: InstallationConfig =
            toml::from_str(&toml_str.replace("machine-id", "tpm-bound")).unwrap();
        let identity = InstallationId::from(&tpm);
        assert_eq!(
            identity.machine_binding.unwrap().binding_type,
            MachineBindingType::TpmBound
        );
        assert_eq!(*identity.namespace.as_uuid(), Uuid::from_u128(2));
        assert_eq!(
            *identity.org_ns.unwrap().namespace.as_uuid(),
            Uuid::from_u128(3)
        );
        for section in ["id =", "domain =", "binding_hash ="] {
            let extra = toml_str.replace(section, &format!("extra = true\n{section}"));
            assert!(toml::from_str::<InstallationConfig>(&extra).is_err());
        }
        let unknown = toml_str.replace("machine-id\"", "fingerprint\"");
        assert!(toml::from_str::<InstallationConfig>(&unknown).is_err());
        // A domain no record could carry is refused where the file is read.
        for domain in ["example", "example..invalid", "-a.b", "a_b.c"] {
            let invalid = toml_str.replace("example.invalid", domain);
            assert!(
                toml::from_str::<InstallationConfig>(&invalid).is_err(),
                "{domain}"
            );
        }
    }
}
