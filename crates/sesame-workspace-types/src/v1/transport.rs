//! Git transport preference.
//!
//! Determines which protocol to use when constructing clone URLs
//! from shorthand input. Explicit URLs are never rewritten.

use std::fmt;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_https() {
        assert_eq!(GitTransport::default(), GitTransport::Https);
    }

    #[test]
    fn transport_names_are_exact_and_shared_by_display() {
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
        }
        for name in ["", "SSH", "Https", "ssh ", "git"] {
            assert_eq!(GitTransport::named(name), None);
        }
    }
}
