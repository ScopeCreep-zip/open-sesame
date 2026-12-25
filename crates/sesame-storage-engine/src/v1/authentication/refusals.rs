macro_rules! refusals {
    ($( $(#[$doc:meta])* $variant:ident => $class:literal, )+) => {
        /// Why the host's authorization policy did not authorize an operation.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum AuthorizationRefusal {
            $( $(#[$doc])* $variant, )+
        }

        impl AuthorizationRefusal {
            /// Every class in declaration order.
            pub const ALL: [Self; [$($class),+].len()] = [$(Self::$variant),+];

            /// Stable diagnostic label independent of the host's protocol codes.
            #[must_use]
            pub const fn class(self) -> &'static str {
                match self {
                    $(Self::$variant => $class,)+
                }
            }
        }

        // Distinct variants must remain distinguishable in redacted diagnostics.
        #[deny(unreachable_patterns)]
        const _: fn(&str) = |label| match label {
            "" => (),
            $($class => (),)+
            _ => (),
        };
    };
}
