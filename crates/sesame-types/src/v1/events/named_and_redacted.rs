/// Name a message's variants once and decide each one's custody. The generated
/// kind holds no field, so what is decided on it (custody, routing, who may
/// ask) is decided once for the message and for its view over a frame.
///
/// Diagnostics name the kind alone: no field of a message is rendered, so a
/// field that becomes private needs no change here.
macro_rules! named_and_redacted {
    (
        $message:ident $(viewed $view:ty)? as $kind:ident
        sensitive $sensitive:tt transparent $transparent:tt
    ) => {
        named_and_redacted!(@describe $message as $kind $sensitive $transparent);
        $(named_and_redacted!(@view $view as $kind $sensitive $transparent);)?
    };
    (@describe $message:ident as $kind:ident
        { $($private:ident),* $(,)? } { $($public:ident),* $(,)? }
    ) => {
        #[doc = concat!("Which [`", stringify!($message), "`] a message is, without its fields.")]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $kind {
            $($private,)*
            $($public,)*
        }

        impl $kind {
            /// Whether the encoded variant needs storage that is erased.
            #[must_use]
            pub const fn is_sensitive(self) -> bool {
                match self {
                    $(Self::$private => true,)*
                    $(Self::$public => false,)*
                }
            }

            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$private => stringify!($private),)*
                    $(Self::$public => stringify!($public),)*
                }
            }
        }

        impl $message {
            #[must_use]
            pub const fn kind(&self) -> $kind {
                match self {
                    $(Self::$private { .. } => $kind::$private,)*
                    $(Self::$public { .. } => $kind::$public,)*
                }
            }

            /// The variant's name, without inspecting a field.
            #[must_use]
            pub const fn name(&self) -> &'static str {
                self.kind().name()
            }
        }

        impl std::fmt::Debug for $message {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(self.name()).finish_non_exhaustive()
            }
        }
    };
    // The view's uninhabited variant needs no arm: it is matched by value.
    (@view $view:ty as $kind:ident
        { $($private:ident),* $(,)? } { $($public:ident),* $(,)? }
    ) => {
        impl $view {
            /// As the message's own `kind`.
            #[must_use]
            pub fn kind(self) -> $kind {
                match self {
                    $(Self::$private { .. } => $kind::$private,)*
                    $(Self::$public { .. } => $kind::$public,)*
                }
            }
        }
    };
}
