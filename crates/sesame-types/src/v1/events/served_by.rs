/// Declare the request families, each with its number and the one daemon that
/// serves it. A request every daemon serves of itself names its receiver in
/// the envelope, under the number after the last family's. A semicolon ends
/// the families: both kinds of row begin with a name.
macro_rules! served_by {
    (
        $(#[$meta:meta])*
        $($variant:ident($family:ident as $kind:ident) = $code:tt => $daemon:ident),+;
        Daemon = $explicit:tt;
    ) => {
        served_by!(@destinations $($daemon),+);

        const _: () = {
            let mut rest: &[u8] = &[$($code,)+ $explicit];
            let mut number = 0_u8;
            while let [first, tail @ ..] = rest {
                assert!(*first == number, "request families are numbered from 0 in order");
                rest = tail;
                number += 1;
            }
        };

        $(#[$meta])*
        #[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
        #[repr(u8)]
        pub enum Request {
            $(#[cbor(n = $code)] $variant($family),)+
            /// A request every daemon serves of itself, asked of `daemon`.
            #[cbor(n = $explicit)]
            Daemon {
                #[cbor(n = 0)]
                daemon: Daemon,
                #[cbor(n = 1)]
                request: DaemonRequest,
            },
        }

        /// What a request is and who serves it, without its fields. Admission
        /// is decided on it alone, for a request still in its frame as for a
        /// constructed one.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum RequestRoute {
            $($variant($kind),)+
            Daemon { daemon: Daemon, request: DaemonOperation },
        }

        impl RequestRoute {
            /// Whether the encoded request needs storage that is erased.
            #[must_use]
            pub const fn is_sensitive(self) -> bool {
                match self {
                    $(Self::$variant(kind) => kind.is_sensitive(),)+
                    Self::Daemon { request, .. } => request.is_sensitive(),
                }
            }

            /// The one daemon the request is served by.
            #[must_use]
            pub const fn server(self) -> Daemon {
                match self {
                    $(Self::$variant(_) => <$family as Serves>::SERVER,)+
                    Self::Daemon { daemon, .. } => daemon,
                }
            }

            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant(kind) => kind.name(),)+
                    Self::Daemon { request, .. } => request.name(),
                }
            }
        }

        impl Request {
            #[must_use]
            pub const fn route(&self) -> RequestRoute {
                match self {
                    $(Self::$variant(request) => RequestRoute::$variant(request.kind()),)+
                    Self::Daemon { daemon, request } => RequestRoute::Daemon {
                        daemon: *daemon,
                        request: request.kind(),
                    },
                }
            }
        }

        impl RequestView<'_, '_> {
            /// As [`Request::route`], for a request still in its frame.
            #[must_use]
            pub fn route(self) -> RequestRoute {
                match self {
                    $(Self::$variant(request) => RequestRoute::$variant(request.kind()),)+
                    Self::Daemon { daemon, request } => RequestRoute::Daemon {
                        daemon,
                        request: request.kind(),
                    },
                }
            }
        }

        // An infallible copy would bypass field admission. A second applicable
        // marker makes inference ambiguous if any family implements Clone.
        const _: () = {
            trait Unique<Marker> {
                const CHECK: () = ();
            }
            impl<T> Unique<()> for T {}
            impl<T: Clone> Unique<u8> for T {}
            let () = <Request as Unique<_>>::CHECK;
            let () = <DaemonRequest as Unique<_>>::CHECK;
            $(let () = <$family as Unique<_>>::CHECK;)+
        };

        $(
            impl From<$family> for Request {
                fn from(request: $family) -> Self {
                    Self::$variant(request)
                }
            }

            impl sealed::Family for $family {}
            impl Serves for $family {
                const SERVER: Daemon = Daemon::$daemon;

                fn of(request: &Request) -> Option<&Self> {
                    match request {
                        Request::$variant(own) => Some(own),
                        _ => None,
                    }
                }

                fn name(&self) -> &'static str {
                    Self::name(self)
                }
            }
        )+
    };
    (@destinations $($daemon:ident),+) => {
        #[deny(unreachable_patterns)]
        const _: fn(Daemon) = |daemon| match daemon {
            $(Daemon::$daemon => (),)+
        };
    };
}
