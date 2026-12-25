macro_rules! capabilities {
    ($(#[$meta:meta])* enum { $($(#[$doc:meta])* $name:ident = $code:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[repr(u8)]
        pub enum HelperCapability {
            $($(#[$doc])* $name = $code,)+
        }

        impl HelperCapability {
            /// Every capability, in declaration order.
            pub const ALL: [Self; [$(stringify!($name)),+].len()] = [$(Self::$name),+];
        }

        const _: () = {
            let mut rest: &[u8] = &[$($code),+];
            let mut index = 0_usize;
            while let [first, tail @ ..] = rest {
                assert!(*first as usize == index);
                rest = tail;
                index += 1;
            }
        };
    };
}
