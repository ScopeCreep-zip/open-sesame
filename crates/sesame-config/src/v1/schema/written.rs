//! Operator spellings are independent of the bus representation.

pub(super) mod profile {
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::TrustProfileName;

    pub(crate) fn serialize<S: Serializer>(
        name: &TrustProfileName,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        out.serialize_str(name.as_ref())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        input: D,
    ) -> Result<TrustProfileName, D::Error> {
        TrustProfileName::try_from(String::deserialize(input)?).map_err(serde::de::Error::custom)
    }
}

pub(super) mod parent {
    use serde::{Deserializer, Serializer};
    use sesame_types::v1::TrustProfileName;

    #[expect(
        clippy::ref_option,
        reason = "serde's `with` passes the field by reference"
    )]
    pub(crate) fn serialize<S: Serializer>(
        name: &Option<TrustProfileName>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        match name {
            Some(name) => super::profile::serialize(name, out),
            None => out.serialize_none(),
        }
    }

    // TOML represents absence by omitting the key. A present value must be a name.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        input: D,
    ) -> Result<Option<TrustProfileName>, D::Error> {
        super::profile::deserialize(input).map(Some)
    }
}

pub(super) mod shortcut {
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::KeyCombo;

    pub(crate) fn serialize<S: Serializer>(combo: &KeyCombo, out: S) -> Result<S::Ok, S::Error> {
        out.collect_str(combo)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<KeyCombo, D::Error> {
        String::deserialize(input)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

pub(super) mod floor {
    use serde::de::{Error as _, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use sesame_types::v1::{Condition, Floor, Floored, names};

    pub(crate) fn serialize<S: Serializer, P: Floored>(
        floor: &Floor<P>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        out.collect_seq(floor.protections().iter().copied().map(Condition::name))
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

        fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            let mut protections = Vec::new();
            while let Some(name) = input.next_element::<String>()? {
                let member = P::named(&name).ok_or_else(|| {
                    A::Error::custom(format_args!(
                        "unknown protection for {}; expected {}",
                        P::FLOOR,
                        names(P::ALL)
                    ))
                })?;
                protections.try_reserve(1).map_err(A::Error::custom)?;
                protections.push(member);
            }
            Ok(Floor::stated(protections))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, SandboxConfig};
    use sesame_types::v1::{Condition, Floor, Floored, Provision};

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

    #[test]
    fn a_layer_keeps_written_order_until_merge() {
        let layer: SandboxConfig = toml::from_str("require = ['udp', 'scopes', 'udp']").unwrap();
        let mut merged = SandboxConfig::default();
        merged.raise(std::path::Path::new("system.toml"), &layer);
        assert_eq!(layer.require.origin(), "default");
        assert_eq!(merged.require.origin(), "system.toml");
        assert!(
            toml::to_string(&layer)
                .unwrap()
                .starts_with("require = [\"udp\", \"scopes\", \"udp\"]")
        );
        let written = toml::to_string(&merged).unwrap();
        assert!(written.starts_with("require = [\"scopes\", \"udp\"]"));
        assert!(!written.contains("system.toml"));
    }

    #[test]
    fn a_floor_needs_no_wire_codec_for_its_members() {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        #[repr(u8)]
        enum Local {
            Required = 0,
        }
        sesame_types::v1::configuration_names!(Local { Required => "local-only" });
        impl Condition for Local {
            sesame_types::v1::configuration_names!(@condition Local);

            fn enforces(self) -> &'static str {
                "The local policy applies"
            }
            fn provision(self) -> Provision {
                Provision::Action("Apply the local policy")
            }
        }
        impl Floored for Local {
            const FLOOR: &'static str = "local";
        }
        #[derive(serde::Deserialize, serde::Serialize)]
        struct Layer {
            #[serde(with = "super::floor")]
            local: Floor<Local>,
        }
        let layer: Layer = toml::from_str("local = ['local-only']").unwrap();
        assert_eq!(layer.local.protections(), [Local::Required]);
        assert_eq!(
            toml::to_string(&layer).unwrap().trim(),
            "local = [\"local-only\"]"
        );
        assert!(toml::from_str::<Layer>("local = ['none']").is_err());
        let error = toml::from_str::<Layer>("local = ['none', 42]")
            .err()
            .unwrap();
        assert!(error.message().contains("expected local-only"));
        assert!(!error.message().contains("none"));
    }
}
