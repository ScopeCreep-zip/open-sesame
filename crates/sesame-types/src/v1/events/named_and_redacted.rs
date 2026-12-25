/// Classify a variant once for both diagnostic redaction and wire custody.
/// The exhaustive patterns also require a decision on each new field.
macro_rules! named_and_redacted {
    (
        $message:ident $(<$($storage:ident),+>)? $(from $borrowed:ident)?
        sensitive $sensitive:tt transparent $transparent:tt
    ) => {
        named_and_redacted!(@describe $message $(<$($storage),+>)? $sensitive $transparent);
        message_fields! {
            $message $(<$($storage),+>)? $(from $borrowed)?
            sensitive $sensitive transparent $transparent
        }
    };
    (@describe $message:ident $(<$($storage:ident),+>)?
        { $( $private:ident { $($secret:ident $( => $redact:tt)?),* } ),* $(,)? }
        { $( $public:ident $({ $($field:ident),* })? ),* $(,)? }
    ) => {
        impl $(<$($storage),+>)? $message $(<$($storage),+>)? {
            #[deny(unreachable_patterns)]
            const fn description(&self) -> (&'static str, bool) {
                match self {
                    $(Self::$private { $($secret: _),* } => (stringify!($private), true),)*
                    $(Self::$public $({ $($field: _),* })? => (stringify!($public), false),)*
                }
            }

            /// Whether the serialized variant requires wipe-guarded storage.
            #[must_use]
            pub const fn is_sensitive(&self) -> bool {
                self.description().1
            }

            /// Operation name without inspecting field values.
            #[must_use]
            pub const fn name(&self) -> &'static str {
                self.description().0
            }
        }
    };
}
