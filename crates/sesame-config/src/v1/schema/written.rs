//! How the configuration files spell the product's types. A type is read
//! and written here, so no type outside this crate knows the file format.

use std::fmt::Display;

/// The refusal of a name that is none of its kind's: the names there are,
/// never the name read.
fn unknown(kind: impl Display, names: impl Display) -> String {
    format!("unknown {kind}; expected {names}")
}

/// A value a file states as one string, read under its type's own rule and
/// written as it is displayed.
pub(crate) mod text {
    use super::unknown;
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::{AuditCustodyFloor, KeyCombo, Level, TrustProfileName};
    use sesame_workspace_types::v1::{GitHost, GitTransport, RepositoryName, ValidationError};
    use std::fmt::Display;

    pub(crate) trait Stated: Display + Sized {
        type Refusal: Display;

        fn read(text: &str) -> Result<Self, Self::Refusal>;
    }

    impl Stated for TrustProfileName {
        type Refusal = sesame_types::v1::Error;

        fn read(text: &str) -> Result<Self, Self::Refusal> {
            Self::try_from(text)
        }
    }

    impl Stated for KeyCombo {
        type Refusal = sesame_types::v1::Error;

        fn read(text: &str) -> Result<Self, Self::Refusal> {
            text.parse()
        }
    }

    impl Stated for GitHost {
        type Refusal = ValidationError;

        fn read(text: &str) -> Result<Self, Self::Refusal> {
            Self::from_canonical(text)
        }
    }

    impl Stated for RepositoryName {
        type Refusal = ValidationError;

        fn read(text: &str) -> Result<Self, Self::Refusal> {
            Self::from_spelling(text)
        }
    }

    impl Stated for GitTransport {
        type Refusal = String;

        fn read(text: &str) -> Result<Self, Self::Refusal> {
            Self::named(text)
                .ok_or_else(|| unknown("Git transport", Self::ALL.map(Self::name).join(", ")))
        }
    }

    impl Stated for AuditCustodyFloor {
        type Refusal = String;

        fn read(text: &str) -> Result<Self, Self::Refusal> {
            Self::named(text).ok_or_else(|| {
                unknown(
                    format_args!("level for {}", Self::FLOOR),
                    Self::ALL.map(Self::name).join(", "),
                )
            })
        }
    }

    pub(crate) fn serialize<S: Serializer, T: Stated>(
        value: &T,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        out.collect_str(value)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, T: Stated>(
        input: D,
    ) -> Result<T, D::Error> {
        T::read(&String::deserialize(input)?).map_err(serde::de::Error::custom)
    }
}

/// A [`text`] a file may leave out.
pub(crate) mod optional_text {
    use super::text::{self, Stated};
    use serde::{Deserializer, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde's `with` passes the field by reference"
    )]
    pub(crate) fn serialize<S: Serializer, T: Stated>(
        value: &Option<T>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => text::serialize(value, out),
            None => out.serialize_none(),
        }
    }

    // TOML represents absence by omitting the key. A present value is read.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>, T: Stated>(
        input: D,
    ) -> Result<Option<T>, D::Error> {
        text::deserialize(input).map(Some)
    }
}

pub(super) mod floor {
    use serde::de::{Error as _, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use sesame_types::v1::{Condition, Floor, Floored, MemberSet, names};

    /// The floor as the list of its members' names, in the kind's order.
    pub(crate) fn serialize<S: Serializer, P: Floored>(
        floor: &Floor<P>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        out.collect_seq(floor.protections().members().map(Condition::name))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, P: Floored>(
        input: D,
    ) -> Result<Floor<P>, D::Error> {
        input.deserialize_seq(Protections(std::marker::PhantomData))
    }

    struct Protections<P>(std::marker::PhantomData<P>);

    impl<'de, P: Floored> Visitor<'de> for Protections<P> {
        type Value = Floor<P>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a list of protections for {}", P::FLOOR)
        }

        /// A file may state a member twice, or in any order: the floor is
        /// the set of what it names. The first name that is no member is
        /// refused with the kind's names, never the name read.
        fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            let mut protections = P::Set::default();
            while let Some(name) = input.next_element::<String>()? {
                let member = P::named(&name).ok_or_else(|| {
                    A::Error::custom(super::unknown(
                        format_args!("protection for {}", P::FLOOR),
                        names(P::ALL.iter().copied().collect::<P::Set>()),
                    ))
                })?;
                protections = protections.union(std::iter::once(member).collect());
            }
            Ok(Floor::stated(protections))
        }
    }
}

/// A floor of a [`Level`](sesame_types::v1::Level), which a file states as
/// the level alone: the layers that raised it are the loader's to record.
pub(super) mod minimum {
    use super::super::ByteSize;
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::{AuditCustodyFloor, Level, Minimum};

    /// A level a file can state: a [`text`](super::text), or a size, which
    /// may be a number. It is written as it is displayed.
    pub(crate) trait StatedLevel: Level {
        fn read<'de, D: Deserializer<'de>>(input: D) -> Result<Self, D::Error>;
    }

    impl StatedLevel for ByteSize {
        fn read<'de, D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            Self::deserialize(input)
        }
    }

    impl StatedLevel for AuditCustodyFloor {
        fn read<'de, D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            super::text::deserialize(input)
        }
    }

    pub(crate) fn serialize<S: Serializer, L: StatedLevel>(
        floor: &Minimum<L>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        out.collect_str(&floor.level())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, L: StatedLevel>(
        input: D,
    ) -> Result<Minimum<L>, D::Error> {
        L::read(input).map(Minimum::from)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AuditCustodyConfig, Config, SandboxConfig};
    use sesame_types::v1::{
        Floor, ProcessProtection, ProcessProtections, SandboxProtection, SandboxProtections,
    };

    #[test]
    fn profile_names_and_shortcuts_follow_their_checked_constructors() {
        let config: Config = toml::from_str(
            "[global]\ndefault_profile = 'a-b'\nlauncher_key = 'Alt+space'\n\
             [profiles.work]\nname = 'work'\nextends = 'a-b'\n",
        )
        .unwrap();
        let written = toml::to_string(&config).unwrap();
        assert!(written.contains("launcher_key = \"alt+space\""));
        assert!(written.contains("default_profile = \"a-b\""));
        assert!(written.contains("extends = \"a-b\""));
        let parsed: Config = toml::from_str(&written).unwrap();
        assert_eq!(parsed.global.launcher_key, "alt+space".parse().unwrap());
        assert_eq!(
            parsed.profiles["work"].extends.as_ref(),
            Some(&parsed.global.default_profile)
        );
        assert_eq!(parsed.profiles["work"].name.as_ref(), "work");
        for invalid in [
            "[global]\nlauncher_key = 'meta+x'",
            "[global]\ndefault_profile = '-ab'",
            "[profiles.work]\nname = '_ab'",
            "[profiles.work]\nextends = '../other'",
        ] {
            assert!(toml::from_str::<Config>(invalid).is_err());
        }
    }

    /// A custody floor is stated and written by name. What is no name is
    /// refused with the names there are, and a floor left out is the default.
    #[test]
    fn a_custody_floor_is_its_name() {
        use sesame_types::v1::AuditCustodyFloor;
        for floor in AuditCustodyFloor::ALL {
            let line = format!("custody = \"{floor}\"\n");
            let stated: AuditCustodyConfig = toml::from_str(&line).unwrap();
            assert_eq!(stated.custody.level(), floor);
            assert_eq!(stated.custody.origin(), "default");
            assert_eq!(toml::to_string(&stated).unwrap(), line);
        }
        let absent: AuditCustodyConfig = toml::from_str("").unwrap();
        assert_eq!(absent, AuditCustodyConfig::default());
        for invalid in ["'Prefer'", "'require '", "'allow'", "2", "['require']"] {
            let refused = toml::from_str::<AuditCustodyConfig>(&format!("custody = {invalid}"));
            assert!(refused.is_err(), "{invalid}");
        }
        let error = toml::from_str::<AuditCustodyConfig>("custody = 'allow'").unwrap_err();
        assert!(
            error
                .message()
                .contains("[global.audit] custody; expected prefer, witnessed, require"),
            "{}",
            error.message()
        );
        assert!(!error.message().contains("allow"));
    }

    /// A layer states a set: a repeat and the written order do not
    /// survive reading, and only the merge records the layer.
    #[test]
    fn a_layer_is_the_set_of_what_it_names() {
        let layer: SandboxConfig = toml::from_str("require = ['udp', 'scopes', 'udp']").unwrap();
        assert_eq!(
            layer.require.protections(),
            SandboxProtections::of(&[SandboxProtection::Scopes, SandboxProtection::Udp])
        );
        let mut merged = SandboxConfig::default();
        merged.raise(std::path::Path::new("system.toml"), &layer);
        assert_eq!(layer.require.origin(), "default");
        assert_eq!(merged.require.origin(), "system.toml");
        for stated in [&layer, &merged] {
            let written = toml::to_string(stated).unwrap();
            assert!(
                written.starts_with("require = [\"scopes\", \"udp\"]"),
                "{written}"
            );
            assert!(!written.contains("system.toml"));
        }
    }

    /// A list is refused at its first name that is no member of the kind,
    /// with the kind's key and names and never the name read; an element
    /// that is no name is refused as the list's type.
    #[test]
    fn a_floor_refuses_the_first_name_that_is_no_member() {
        #[derive(serde::Deserialize, serde::Serialize)]
        struct Layer {
            #[serde(with = "super::floor")]
            require_process: Floor<ProcessProtection>,
        }
        let layer: Layer = toml::from_str("require_process = ['untraceable']").unwrap();
        assert_eq!(layer.require_process.protections(), ProcessProtections::ALL);
        assert_eq!(
            toml::to_string(&layer).unwrap().trim(),
            "require_process = [\"untraceable\"]"
        );
        let none: Layer = toml::from_str("require_process = []").unwrap();
        assert_eq!(none.require_process, Floor::default());
        assert_eq!(
            toml::to_string(&none).unwrap().trim(),
            "require_process = []"
        );
        // `none` is what a report prints for an empty set, not a member.
        assert!(toml::from_str::<Layer>("require_process = ['none']").is_err());
        let error = toml::from_str::<Layer>("require_process = ['ptrace-me', 42]")
            .err()
            .unwrap();
        assert!(
            error
                .message()
                .contains("unknown protection for require_process; expected untraceable"),
            "{}",
            error.message()
        );
        assert!(!error.message().contains("ptrace-me"));
        assert!(toml::from_str::<Layer>("require_process = ['untraceable', 42]").is_err());
        assert!(toml::from_str::<Layer>("require_process = 'untraceable'").is_err());
    }
}
