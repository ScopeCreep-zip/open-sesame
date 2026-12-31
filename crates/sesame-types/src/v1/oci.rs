use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use std::fmt;

use super::error::{Error, Result};
use super::exact::identifier::Identifier;

/// OCI-style content-addressable reference for extensions and policies.
///
/// Format: `registry/principal/scope:revision[@provenance]`
///
/// Examples:
/// - `registry.example.com/org/extension:1.0.0`
/// - `registry.example.com/org/extension:1.0.0@sha256:abc123`
#[derive(Debug, Clone, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct OciReference {
    #[cbor(n = 0)]
    pub registry: Identifier,
    #[cbor(n = 1)]
    pub principal: Identifier,
    #[cbor(n = 2)]
    pub scope: Identifier,
    #[cbor(n = 3)]
    pub revision: Identifier,
    #[cbor(n = 4)]
    pub provenance: Option<Identifier>,
}

impl OciReference {
    /// Parse an OCI reference string.
    ///
    /// Expected format: `registry/principal/scope:revision[@provenance]`
    ///
    /// # Errors
    ///
    /// Returns `Error::Validation` if the input is empty or malformed, naming
    /// the component and nothing of its text.
    pub fn parse(input: &str) -> Result<Self> {
        input.parse()
    }
}

/// The component `name`, which is neither empty nor holds a control character.
fn component(name: &str, value: &str) -> Result<Identifier> {
    value.parse().map_err(|_| {
        Error::Validation(format!(
            "OCI reference {name} must be nonempty and hold no control character"
        ))
    })
}

impl std::str::FromStr for OciReference {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.is_empty() {
            return Err(Error::Validation("OCI reference must not be empty".into()));
        }
        let (main, provenance) = match s.rsplit_once('@') {
            Some((main, provenance)) => (main, Some(component("provenance", provenance)?)),
            None => (s, None),
        };
        let (path, revision) = main
            .rsplit_once(':')
            .ok_or_else(|| Error::Validation("OCI reference missing ':revision'".into()))?;
        // A scope may hold '/' itself.
        let mut segments = path.splitn(3, '/');
        let (Some(registry), Some(principal), Some(scope)) =
            (segments.next(), segments.next(), segments.next())
        else {
            return Err(Error::Validation(
                "OCI reference path must have at least 3 segments (registry/principal/scope)"
                    .into(),
            ));
        };
        Ok(Self {
            registry: component("registry", registry)?,
            principal: component("principal", principal)?,
            scope: component("scope", scope)?,
            revision: component("revision", revision)?,
            provenance,
        })
    }
}

impl fmt::Display for OciReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}:{}",
            self.registry, self.principal, self.scope, self.revision
        )?;
        if let Some(provenance) = &self.provenance {
            write!(f, "@{provenance}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector};

    #[test]
    fn a_reference_is_its_components_in_text_and_on_the_wire() {
        for (text, provenance, wire) in [
            (
                "r.io/org/ext:1.0@sha256:abc",
                Some("sha256:abc"),
                &b"\xa5\x00\x44r.io\x01\x43org\x02\x43ext\x03\x431.0\x04\x4asha256:abc"[..],
            ),
            (
                "r.io/org/ext:1.0",
                None,
                b"\xa4\x00\x44r.io\x01\x43org\x02\x43ext\x03\x431.0",
            ),
        ] {
            let reference = OciReference::parse(text).unwrap();
            assert_eq!(reference.registry.as_str(), "r.io");
            assert_eq!(reference.principal.as_str(), "org");
            assert_eq!(reference.scope.as_str(), "ext");
            assert_eq!(reference.revision.as_str(), "1.0");
            assert_eq!(
                reference.provenance.as_ref().map(Identifier::as_str),
                provenance
            );
            assert_eq!(reference.to_string(), text);
            vector(&reference, wire);
        }
        for wire in [
            // An empty registry, no revision, and a null provenance.
            &b"\xa4\x00\x40\x01\x43org\x02\x43ext\x03\x431.0"[..],
            b"\xa3\x00\x44r.io\x01\x43org\x02\x43ext",
            b"\xa5\x00\x44r.io\x01\x43org\x02\x43ext\x03\x431.0\x04\xf6",
        ] {
            refuses::<OciReference>(wire);
        }
    }

    #[test]
    fn a_malformed_reference_is_refused_without_its_text() {
        let long = "a".repeat(65536);
        for text in [
            "",
            " ",
            "/",
            "//",
            ":",
            "@",
            "a@",
            "@a",
            "a:b@c",
            "\0",
            "\0\0\0",
            &long,
            "r.io/org/ext",
            "r.io/ext:1.0",
            "r.io/org/ext:",
            "r.io//ext:1.0",
            "r.io/org/ext:1.0@",
            "r.io/org/e\0t:1.0",
            "///:",
            ":@",
        ] {
            assert!(OciReference::parse(text).is_err(), "{text:?}");
        }
        let error = OciReference::parse("private-marker/org:1").unwrap_err();
        assert!(!format!("{error} {error:?}").contains("private-marker"));
    }
}
