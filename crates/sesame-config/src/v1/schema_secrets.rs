//! Authentication and secrets configuration types.
//!
//! Config sections for vault unlock policy and per-profile secret storage.

use serde::{Deserialize, Serialize};
use sesame_types::v1::SecretRef;
use std::collections::BTreeMap;

/// Authentication policy configuration for a profile's vault.
///
/// Determines how enrolled authentication factors combine to unlock the
/// vault. Stored in `[profiles.<name>.auth]` in `config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// How factors combine: "any", "all", or "policy".
    pub mode: String,
    /// For mode="policy": factors always required (e.g., `["password", "ssh-agent"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    /// For mode="policy": how many additional enrolled factors beyond `required` must succeed.
    #[serde(default)]
    pub additional_required: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            mode: "any".into(),
            required: Vec::new(),
            additional_required: 0,
        }
    }
}

impl AuthConfig {
    /// Convert to the validated typed representation.
    ///
    /// # Errors
    ///
    /// Returns an error if the mode or any factor name is unrecognized.
    pub fn to_typed(&self) -> sesame_types::v1::Result<sesame_types::v1::AuthCombineMode> {
        match self.mode.as_str() {
            "any" => Ok(sesame_types::v1::AuthCombineMode::Any),
            "all" => Ok(sesame_types::v1::AuthCombineMode::All),
            "policy" => {
                let mut required = Vec::with_capacity(self.required.len());
                for name in &self.required {
                    let factor = sesame_types::v1::AuthFactorId::named(name).ok_or_else(|| {
                        sesame_types::v1::Error::Config(
                            format!("unknown auth factor: {name}").into(),
                        )
                    })?;
                    required.push(factor);
                }
                Ok(sesame_types::v1::AuthCombineMode::Policy(
                    sesame_types::v1::AuthPolicy {
                        required,
                        additional_required: self.additional_required,
                    },
                ))
            }
            other => Err(sesame_types::v1::Error::Config(
                format!("unknown auth mode: {other}").into(),
            )),
        }
    }
}

/// A single provider key selects the TOML representation unambiguously.
#[derive(Clone, Serialize, Deserialize)]
pub enum SecretSource {
    #[serde(rename = "secret")]
    Keyring(String),
    #[serde(rename = "op")]
    OnePassword(String),
    #[serde(rename = "env")]
    Env(String),
}

impl std::fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Keyring(_) => "Keyring",
            Self::OnePassword(_) => "OnePassword",
            Self::Env(_) => "Env",
        })
    }
}

impl TryFrom<SecretSource> for SecretRef {
    type Error = sesame_types::v1::Error;

    fn try_from(source: SecretSource) -> Result<Self, Self::Error> {
        let (SecretSource::Keyring(value)
        | SecretSource::OnePassword(value)
        | SecretSource::Env(value)) = &source;
        sesame_types::v1::exact::identifier::Identifier::check(value)
            .map_err(|_| Self::Error::Config("invalid secret reference".into()))?;
        Ok(match source {
            SecretSource::Keyring(secret) => Self::Keyring { secret },
            SecretSource::OnePassword(op) => Self::OnePassword { op },
            SecretSource::Env(env) => Self::Env { env },
        })
    }
}

/// Secrets configuration for a profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    /// Default secret provider for this profile.
    pub provider: Option<String>,
    /// Pre-resolved secrets for this profile.
    pub secrets: BTreeMap<String, SecretSource>,
    /// Access to this profile's secrets: a principal's name (a daemon's
    /// `Daemon::name`, or `user`) mapped to the secret keys it may use.
    /// The secrets daemon's access check decides each request from it (its
    /// `acl` module states the rule); an empty map is no policy for the
    /// profile.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub access: BTreeMap<String, Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_one_secret_provider_selects_the_domain_variant() {
        for (key, value) in [
            ("secret", "work/token"),
            ("op", "op://vault/item"),
            ("env", "TOKEN"),
        ] {
            let input = format!("secrets.item = {{ {key} = \"{value}\" }}");
            let config: SecretsConfig = toml::from_str(&input).unwrap();
            let output = toml::to_string(&config).unwrap();
            let mut parsed: SecretsConfig = toml::from_str(&output).unwrap();
            let source = parsed.secrets.remove("item").unwrap();
            assert!(!format!("{source:?}").contains(value));
            match SecretRef::try_from(source).unwrap() {
                SecretRef::Keyring { secret } => {
                    assert_eq!(("secret", secret.as_str()), (key, value));
                }
                SecretRef::OnePassword { op } => assert_eq!(("op", op.as_str()), (key, value)),
                SecretRef::Env { env } => assert_eq!(("env", env.as_str()), (key, value)),
            }
        }
        for bad in ["{}", "{ unknown = 'a' }", "{ env = 'A', secret = 'b' }"] {
            assert!(toml::from_str::<SecretsConfig>(&format!("secrets.item = {bad}")).is_err());
        }
    }

    #[test]
    fn auth_config_default_is_any() {
        let ac = AuthConfig::default();
        assert_eq!(ac.mode, "any");
        assert_eq!(ac.required, Vec::<String>::new());
        assert_eq!(ac.additional_required, 0);
    }

    #[test]
    fn auth_config_to_typed_any() {
        let ac = AuthConfig::default();
        let typed = ac.to_typed().unwrap();
        assert_eq!(typed, sesame_types::v1::AuthCombineMode::Any);
    }

    #[test]
    fn auth_config_to_typed_all() {
        let ac = AuthConfig {
            mode: "all".into(),
            required: Vec::new(),
            additional_required: 0,
        };
        assert_eq!(
            ac.to_typed().unwrap(),
            sesame_types::v1::AuthCombineMode::All
        );
    }

    #[test]
    fn auth_config_to_typed_policy() {
        let ac = AuthConfig {
            mode: "policy".into(),
            required: vec!["password".into(), "ssh-agent".into()],
            additional_required: 1,
        };
        let typed = ac.to_typed().unwrap();
        match typed {
            sesame_types::v1::AuthCombineMode::Policy(p) => {
                assert_eq!(p.required.len(), 2);
                assert!(
                    p.required
                        .contains(&sesame_types::v1::AuthFactorId::Password)
                );
                assert!(
                    p.required
                        .contains(&sesame_types::v1::AuthFactorId::SshAgent)
                );
                assert_eq!(p.additional_required, 1);
            }
            other => panic!("expected Policy, got {other:?}"),
        }
    }

    #[test]
    fn auth_config_to_typed_unknown_mode_errors() {
        let ac = AuthConfig {
            mode: "bogus".into(),
            required: Vec::new(),
            additional_required: 0,
        };
        assert!(ac.to_typed().is_err());
    }

    #[test]
    fn auth_config_to_typed_unknown_factor_errors() {
        let ac = AuthConfig {
            mode: "policy".into(),
            required: vec!["unknown-factor".into()],
            additional_required: 0,
        };
        assert!(ac.to_typed().is_err());
    }

    #[test]
    fn auth_config_roundtrips_toml() {
        let ac = AuthConfig {
            mode: "policy".into(),
            required: vec!["password".into(), "ssh-agent".into()],
            additional_required: 2,
        };
        let toml_str = toml::to_string_pretty(&ac).unwrap();
        let parsed: AuthConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.mode, "policy");
        assert_eq!(parsed.required, vec!["password", "ssh-agent"]);
        assert_eq!(parsed.additional_required, 2);
    }
}
