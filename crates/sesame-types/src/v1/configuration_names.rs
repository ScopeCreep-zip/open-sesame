/// Declare external names in discriminant order. `@forward` omits parsing for platform rights.
#[macro_export]
macro_rules! configuration_names {
    (@condition $kind:ident) => {
        const ALL: &'static [Self] = &$kind::ALL;
        fn name(self) -> &'static str {
            $kind::name(self)
        }
        fn named(name: &str) -> Option<Self> {
            $kind::named(name)
        }
    };
    (@forward $kind:ident { $($variant:ident => $name:expr),+ $(,)? }) => {
        impl $kind {
            /// All members in discriminant order.
            pub const ALL: [Self; [$($name),+].len()] = [$(Self::$variant),+];
            /// External names in discriminant order.
            pub const NAMES: [(Self, &'static str); Self::ALL.len()] =
                [$( (Self::$variant, $name) ),+];

            #[must_use]
            #[deny(unreachable_patterns)]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }
        }

        const _: () = {
            const fn distinct(mut left: &[u8], mut right: &[u8]) -> bool {
                while let ([a, more_left @ ..], [b, more_right @ ..]) = (left, right) {
                    if *a != *b {
                        return true;
                    }
                    left = more_left;
                    right = more_right;
                }
                left.len() != right.len()
            }

            let mut rest: &[($kind, &str)] = &$kind::NAMES;
            let mut index = 0;
            while let [(member, name), tail @ ..] = rest {
                assert!(*member as usize == index);
                assert!(!name.is_empty());
                let mut later = tail;
                while let [(_, other), remaining @ ..] = later {
                    assert!(distinct(name.as_bytes(), other.as_bytes()), "duplicate configuration name");
                    later = remaining;
                }
                rest = tail;
                index += 1;
            }
        };
    };
    ($kind:ident { $($variant:ident => $name:literal),+ $(,)? }) => {
        $crate::configuration_names!(@forward $kind { $($variant => $name),+ });
        impl $kind {
            #[must_use]
            pub fn named(name: &str) -> Option<Self> {
                Self::NAMES.into_iter().find_map(|(member, spelling)| {
                    (name == spelling).then_some(member)
                })
            }
        }
    };
}
