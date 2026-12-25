//! Git transport preference.
//!
//! Determines which protocol to use when constructing clone URLs
//! from shorthand input. Explicit URLs are never rewritten.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The preferred transport protocol for git clone operations.
///
/// Controls how shorthand inputs like `org/repo` are expanded into
/// full URLs. Explicit URLs with a scheme or SCP syntax are never
/// modified regardless of this setting.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GitTransport {
    /// Use HTTPS URLs: `https://server/namespace/repo`
    #[default]
    Https = 0,
    /// Use SSH URLs: `git@server:namespace/repo.git`
    ///
    /// SCP-style syntax is used for standard port 22. For nonstandard
    /// ports, `ssh://git@server:port/namespace/repo` is generated
    /// instead because SCP syntax does not support port specification.
    Ssh = 1,
}

sesame_types::v1::configuration_names!(GitTransport { Https => "https", Ssh => "ssh" });

impl fmt::Display for GitTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Serialize for GitTransport {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for GitTransport {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct TransportName;

        impl serde::de::Visitor<'_> for TransportName {
            type Value = GitTransport;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Git transport name")
            }

            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Self::Value, E> {
                GitTransport::named(name).ok_or_else(|| E::custom("unknown Git transport"))
            }
        }

        input.deserialize_str(TransportName)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_https() {
        assert_eq!(GitTransport::default(), GitTransport::Https);
    }

    #[test]
    fn display_https() {
        assert_eq!(GitTransport::Https.to_string(), "https");
    }

    #[test]
    fn display_ssh() {
        assert_eq!(GitTransport::Ssh.to_string(), "ssh");
    }

    #[test]
    fn transport_names_are_exact_and_shared_by_display_and_serde() {
        use sesame_types::v1::archive::decode;

        assert_eq!(GitTransport::ALL, [GitTransport::Https, GitTransport::Ssh]);
        assert_eq!(
            GitTransport::NAMES,
            [(GitTransport::Https, "https"), (GitTransport::Ssh, "ssh")]
        );
        for value in GitTransport::ALL {
            let name = match value {
                GitTransport::Https => "https",
                GitTransport::Ssh => "ssh",
            };
            assert_eq!(value.name(), name);
            assert_eq!(GitTransport::named(name), Some(value));
            assert_eq!(value.to_string(), name);
            let json = format!("\"{name}\"");
            assert_eq!(serde_json::to_string(&value).unwrap(), json);
            assert_eq!(decode::<GitTransport>(json.as_bytes()).unwrap(), value);
        }
        for name in ["", "SSH", "Https", "ssh ", "git"] {
            assert_eq!(GitTransport::named(name), None);
            assert!(decode::<GitTransport>(format!("\"{name}\"").as_bytes()).is_err());
        }
        assert_eq!(
            decode::<GitTransport>(br#""s\u0073h""#).unwrap(),
            GitTransport::Ssh
        );
    }

    #[test]
    fn serde_roundtrip() {
        let json = serde_json::to_string(&GitTransport::Ssh).unwrap();
        assert_eq!(json, "\"ssh\"");
        let parsed: GitTransport = sesame_types::v1::archive::decode(json.as_bytes()).unwrap();
        assert_eq!(parsed, GitTransport::Ssh);
    }
}
